"""Flow file -> training -> bundle -> ingest -> SQLite -> API -> static export."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from sentinelai import experiments, export, pipeline, splits, store, training
from sentinelai.api import MAX_UPLOAD_BYTES, create_app
from sentinelai.datasets import cicids2018
from sentinelai.model import Bundle, BundleError

from .conftest import write_csv


@pytest.fixture(scope="module")
def trained(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    root = tmp_path_factory.mktemp("e2e")
    frame, report = cicids2018.load(write_csv(root / "flows.csv", n=6000, seed=3))
    config = training.TrainConfig(
        split=splits.SplitConfig(block_seconds=60), threads=2, rf_max_rows=5000
    )
    record = training.train(frame, root / "bundle", config, {"name": "synthetic"})
    db = root / "events.db"
    conn = store.connect(db)
    test_part = frame[splits.assign(frame, config.split) == splits.TEST].reset_index(drop=True)
    bundle = Bundle.load(root / "bundle")
    run = pipeline.ingest(conn, test_part, bundle, "synthetic:test", "synthetic", report.as_dict())
    store.save_experiment(conn, record)
    return {"root": root, "record": record, "db": db, "run": run, "test": test_part}


@pytest.fixture
def client(trained: dict[str, Any]) -> TestClient:
    return TestClient(create_app(trained["db"], trained["root"] / "bundle"))


def test_record_is_complete_and_valid(trained: dict[str, Any]) -> None:
    record = trained["record"]
    experiments.validate(record)
    assert set(record["models"]) == {"logistic_regression", "random_forest", "lightgbm"}
    detector = record["models"]["lightgbm"]["test"]
    for key in ("roc_auc", "pr_auc"):
        assert 0.5 < detector[key] <= 1.0
    assert record["thresholds"]["uncertain"] <= record["thresholds"]["alert"]
    assert "dst_port" not in record["features"]["used"]
    assert "timestamp" not in record["features"]["used"]


def test_bundle_rejects_tampered_model(trained: dict[str, Any], tmp_path: Path) -> None:
    source = trained["root"] / "bundle"
    copy = tmp_path / "bundle"
    copy.mkdir()
    for f in source.iterdir():
        (copy / f.name).write_bytes(f.read_bytes())
    model = copy / "detector.txt"
    model.write_text(model.read_text() + "\n", encoding="utf-8")
    with pytest.raises(BundleError, match="SHA-256"):
        Bundle.load(copy)


def test_run_counts_match_store(trained: dict[str, Any]) -> None:
    run = trained["run"]
    conn = store.connect(trained["db"])
    assert run["status"] == "completed"
    assert run["flows"] == len(trained["test"])
    assert run["events"] == conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    non_benign = conn.execute("SELECT COUNT(*) FROM flows WHERE verdict != 'benign'").fetchone()[0]
    assert run["events"] == non_benign
    statuses = {r[0] for r in conn.execute("SELECT DISTINCT review_status FROM events")}
    assert statuses == {"new"}


def test_overview_reflects_database(client: TestClient, trained: dict[str, Any]) -> None:
    data = client.get("/api/v1/overview").json()
    conn = store.connect(trained["db"])
    assert data["flows"]["total"] == len(trained["test"])
    alerts = conn.execute("SELECT COUNT(*) FROM flows WHERE verdict = 'model_alert'").fetchone()[0]
    assert data["flows"]["model_alert"] == alerts
    assert sum(p["flows"] for p in data["timeline"]["points"]) == data["flows"]["total"]
    assert data["model"]["model_version"] == trained["record"]["model_version"]
    assert data["alerts"]["open"] == alerts


def test_flow_filters_and_pagination(client: TestClient) -> None:
    page = client.get("/api/v1/flows", params={"verdict": "model_alert", "page_size": 7}).json()
    assert len(page["items"]) <= 7
    assert all(f["verdict"] == "model_alert" for f in page["items"])
    by_score = client.get("/api/v1/flows", params={"sort": "score", "order": "desc"}).json()
    scores = [f["score"] for f in by_score["items"]]
    assert scores == sorted(scores, reverse=True)
    assert client.get("/api/v1/flows", params={"page_size": 1000}).status_code == 422
    assert client.get("/api/v1/flows", params={"sort": "flow_id; DROP"}).status_code == 422
    assert client.get("/api/v1/flows/does-not-exist").status_code == 404


def test_alert_detail_explanation_matches_model(
    client: TestClient, trained: dict[str, Any]
) -> None:
    listing = client.get("/api/v1/alerts", params={"verdict": "model_alert"}).json()
    assert listing["total"] > 0
    detail = client.get(f"/api/v1/alerts/{listing['items'][0]['event_id']}").json()
    assert detail["flow"]["flow_id"] == detail["flow_id"]
    assert detail["attributions"]
    assert set(detail["benign_reference"]) <= {a["feature"] for a in detail["attributions"]}
    assert detail["score"] >= detail["thresholds"]["alert"]

    # The stored attributions are TreeSHAP values: with all features included they sum, with
    # the bias term, to the detector's raw log-odds.
    bundle = Bundle.load(trained["root"] / "bundle")
    flow = trained["test"].iloc[[int(detail["flow_id"].rsplit("-", 1)[1])]]
    full = bundle.contributions(flow, top=len(bundle.features))[0]
    raw = float(bundle.detector.predict(bundle.matrix(flow))[0])
    bias = float(bundle.detector.predict(bundle.matrix(flow), pred_contrib=True)[0][-1])
    assert math.isclose(
        sum(c["contribution"] for c in full) + bias,
        math.log(raw / (1 - raw)),
        rel_tol=1e-5,
        abs_tol=1e-5,
    )
    top = {a["feature"]: a["contribution"] for a in detail["attributions"]}
    for item in full[: len(top)]:
        assert top[item["feature"]] == pytest.approx(item["contribution"])


def test_review_workflow(client: TestClient) -> None:
    event_id = client.get("/api/v1/alerts").json()["items"][0]["event_id"]
    url = f"/api/v1/alerts/{event_id}"
    assert (
        client.patch(url, json={"status": "investigating", "note": "checking"}).status_code == 200
    )
    assert client.patch(url, json={"status": "new"}).status_code == 409
    assert client.patch(url, json={"status": "escalated"}).status_code == 422
    done = client.patch(url, json={"status": "benign", "note": "scheduled backup"})
    assert done.json()["from_status"] == "investigating"
    history = client.get(url).json()["reviews"]
    assert [r["to_status"] for r in history] == ["investigating", "benign"]
    assert client.patch("/api/v1/alerts/missing", json={"status": "benign"}).status_code == 404


def test_uploads_disabled_by_default(client: TestClient) -> None:
    response = client.post("/api/v1/analysis", content=b"x", headers={"content-type": "text/csv"})
    assert response.status_code == 403


def test_upload_validation(trained: dict[str, Any], tmp_path: Path) -> None:
    db = tmp_path / "upload.db"
    app = create_app(db, trained["root"] / "bundle", allow_uploads=True)
    client = TestClient(app)
    assert (
        client.post(
            "/api/v1/analysis", content=b"a,b", headers={"content-type": "text/plain"}
        ).status_code
        == 415
    )
    too_big = {"content-type": "text/csv", "content-length": str(MAX_UPLOAD_BYTES + 1)}
    assert client.post("/api/v1/analysis", content=b"x", headers=too_big).status_code == 413
    assert (
        client.post(
            "/api/v1/analysis",
            content=b"not,a,flow,file\n1,2,3,4",
            headers={"content-type": "text/csv"},
        ).status_code
        == 422
    )
    body = write_csv(tmp_path / "small.csv", n=300, seed=9).read_bytes()
    created = client.post("/api/v1/analysis", content=body, headers={"content-type": "text/csv"})
    assert created.status_code == 201
    assert created.json()["flows"] == 300 - 0


def test_experiments_endpoint(client: TestClient, trained: dict[str, Any]) -> None:
    listing = client.get("/api/v1/experiments").json()
    assert listing[0]["experiment_id"] == trained["record"]["experiment_id"]
    full = client.get(f"/api/v1/experiments/{listing[0]['experiment_id']}").json()
    assert full["models"]["lightgbm"]["test"]["pr_auc"] == listing[0]["pr_auc"]
    assert client.get("/api/v1/experiments/unknown").status_code == 404


def test_experiment_validation_rejects_bad_records(trained: dict[str, Any]) -> None:
    bad = json.loads(json.dumps(trained["record"]))
    bad["models"]["lightgbm"]["test"]["pr_auc"] = 1.7
    with pytest.raises(experiments.RecordError, match="pr_auc"):
        experiments.validate(bad)
    with pytest.raises(experiments.RecordError, match="lacks"):
        experiments.validate({"experiment_id": "x"})


def test_static_export_matches_api(
    trained: dict[str, Any], tmp_path: Path, client: TestClient
) -> None:
    out = tmp_path / "static"
    export.export_static(trained["db"], trained["root"] / "bundle", out, max_flows=100)
    overview = json.loads((out / "overview.json").read_text())
    assert overview["flows"] == client.get("/api/v1/overview").json()["flows"]
    alerts = json.loads((out / "alerts.json").read_text())
    for alert in alerts[:5]:
        assert (out / "alerts" / f"{alert['event_id']}.json").is_file()
    flows = {f["flow_id"] for f in json.loads((out / "flows.json").read_text())}
    assert {a["flow_id"] for a in alerts} <= flows
    meta = json.loads((out / "meta.json").read_text())
    assert meta["mode"] == "static"
    assert meta["flows_total"] == len(trained["test"])
