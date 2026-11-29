"""HTTP API over the event store, and static hosting for the built console.

The API binds to localhost by default. Capture analysis uploads are disabled unless the server is
started with uploads enabled; when enabled they accept only CSV bodies below a fixed size.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from sentinelai import __version__, pipeline, store
from sentinelai.datasets import cicids2018
from sentinelai.model import Bundle

MAX_PAGE_SIZE = 200
MAX_UPLOAD_BYTES = 64 * 1024 * 1024
RELATED_WINDOW_SECONDS = 60
_ALERT_COLUMNS = (
    "e.event_id, e.flow_id, e.observed_at, e.verdict, e.score, e.threshold, "
    "e.predicted_category, e.category_confidence, e.severity, e.model_version, e.source, "
    "e.review_status, fl.dst_port, fl.protocol, fl.ground_truth"
)

Verdict = Literal["model_alert", "uncertain", "benign"]
Severity = Literal["low", "medium", "high", "critical"]
ReviewStatus = Literal["new", "investigating", "benign", "confirmed", "unresolved"]


class Flow(BaseModel):
    flow_id: str
    run_id: str
    observed_at: str
    dst_port: int
    protocol: int
    duration_us: float
    fwd_packets: int
    bwd_packets: int
    fwd_bytes: int
    bwd_bytes: int
    score: float
    verdict: Verdict
    ground_truth: str | None


class AlertSummary(BaseModel):
    event_id: str
    flow_id: str
    observed_at: str
    verdict: Literal["model_alert", "uncertain"]
    score: float
    threshold: float
    predicted_category: str | None
    category_confidence: float | None
    severity: Severity
    model_version: str
    source: str
    review_status: ReviewStatus
    dst_port: int
    protocol: int
    ground_truth: str | None


class Page(BaseModel):
    total: int
    page: int
    page_size: int


class FlowPage(Page):
    items: list[Flow]


class AlertPage(Page):
    items: list[AlertSummary]


class ReviewRequest(BaseModel):
    status: ReviewStatus
    note: str = Field(default="", max_length=2000)


class Review(BaseModel):
    review_id: int
    event_id: str
    from_status: str
    to_status: str
    note: str
    created_at: str


def _rows(cursor: sqlite3.Cursor) -> list[dict[str, Any]]:
    return [dict(r) for r in cursor.fetchall()]


class _Filter:
    def __init__(self) -> None:
        self.clauses: list[str] = []
        self.params: list[Any] = []

    def add(self, clause: str, value: Any) -> None:
        if value is not None:
            self.clauses.append(clause)
            self.params.append(value)

    @property
    def where(self) -> str:
        return f"WHERE {' AND '.join(self.clauses)}" if self.clauses else ""


def create_app(
    db_path: Path | str,
    bundle_dir: Path | None = None,
    static_dir: Path | None = None,
    allow_uploads: bool = False,
) -> FastAPI:
    conn = store.connect(db_path)
    lock = threading.Lock()
    bundle = Bundle.load(bundle_dir) if bundle_dir is not None else None
    app = FastAPI(
        title="SentinelAI",
        version=__version__,
        description="Offline flow-level intrusion detection: flows, detection events, reviews "
        "and experiment records.",
    )

    def query(sql: str, params: tuple[Any, ...] | list[Any] = ()) -> list[dict[str, Any]]:
        with lock:
            return _rows(conn.execute(sql, params))

    def scalar(sql: str, params: tuple[Any, ...] | list[Any] = ()) -> Any:
        with lock:
            return conn.execute(sql, params).fetchone()[0]

    @app.get("/api/v1/health")
    def health() -> dict[str, Any]:
        last = query(
            "SELECT run_id, status, finished_at FROM runs ORDER BY started_at DESC LIMIT 1"
        )
        return {
            "status": "ok",
            "version": __version__,
            "database_schema": store.SCHEMA_VERSION,
            "model_loaded": bundle is not None,
            "model_version": bundle.version if bundle else None,
            "flows": scalar("SELECT COUNT(*) FROM flows"),
            "last_run": last[0] if last else None,
        }

    @app.get("/api/v1/overview")
    def overview(bucket_minutes: Annotated[int, Query(ge=1, le=1440)] = 10) -> dict[str, Any]:
        verdicts = {
            r["verdict"]: r["n"]
            for r in query("SELECT verdict, COUNT(*) AS n FROM flows GROUP BY verdict")
        }
        severity = {
            r["severity"]: r["n"]
            for r in query(
                "SELECT severity, COUNT(*) AS n FROM events WHERE verdict = 'model_alert' "
                "GROUP BY severity"
            )
        }
        review = {
            r["review_status"]: r["n"]
            for r in query("SELECT review_status, COUNT(*) AS n FROM events GROUP BY review_status")
        }
        categories = {
            r["c"] or "unknown": r["n"]
            for r in query(
                "SELECT predicted_category AS c, COUNT(*) AS n FROM events "
                "WHERE verdict = 'model_alert' GROUP BY c ORDER BY n DESC"
            )
        }
        protocols = query(
            "SELECT protocol, COUNT(*) AS flows, SUM(fwd_bytes + bwd_bytes) AS bytes "
            "FROM flows GROUP BY protocol ORDER BY flows DESC"
        )
        ports = query(
            "SELECT dst_port, protocol, COUNT(*) AS flows, "
            "SUM(verdict = 'model_alert') AS alerts FROM flows "
            "GROUP BY dst_port, protocol ORDER BY flows DESC LIMIT 10"
        )
        bucket = bucket_minutes * 60
        timeline = query(
            "SELECT (CAST(strftime('%s', observed_at) AS INTEGER) / ?) * ? AS bucket, "
            "COUNT(*) AS flows, SUM(verdict = 'model_alert') AS alerts, "
            "SUM(verdict = 'uncertain') AS uncertain, SUM(fwd_bytes + bwd_bytes) AS bytes "
            "FROM flows GROUP BY bucket ORDER BY bucket",
            (bucket, bucket),
        )
        # Ground truth is the dataset's own label. It is shown to evaluate the model, and is not
        # available for traffic from unlabeled sources.
        truth = query(
            "SELECT verdict, ground_truth = 'Benign' AS truth_benign, COUNT(*) AS n FROM flows "
            "WHERE ground_truth IS NOT NULL GROUP BY verdict, truth_benign"
        )
        runs = query(
            "SELECT run_id, source, dataset, model_version, started_at, status, flows, events, "
            "seconds FROM runs ORDER BY started_at DESC LIMIT 20"
        )
        span = query("SELECT MIN(observed_at) AS first, MAX(observed_at) AS last FROM flows")[0]
        return {
            "flows": {
                "total": sum(verdicts.values()),
                "benign": verdicts.get("benign", 0),
                "uncertain": verdicts.get("uncertain", 0),
                "model_alert": verdicts.get("model_alert", 0),
            },
            "alerts": {
                "by_severity": severity,
                "by_review_status": review,
                "by_category": categories,
                "open": scalar(
                    "SELECT COUNT(*) FROM events WHERE verdict = 'model_alert' "
                    "AND review_status IN ('new', 'investigating', 'unresolved')"
                ),
            },
            "protocols": protocols,
            "top_ports": ports,
            "timeline": {"bucket_seconds": bucket, "points": timeline},
            "ground_truth": truth,
            "observed_span": span,
            "runs": runs,
            "model": _model_summary(bundle),
        }

    @app.get("/api/v1/flows", response_model=FlowPage)
    def flows(
        verdict: Verdict | None = None,
        protocol: Annotated[int | None, Query(ge=0, le=255)] = None,
        dst_port: Annotated[int | None, Query(ge=0, le=65535)] = None,
        min_score: Annotated[float | None, Query(ge=0, le=1)] = None,
        start: str | None = None,
        end: str | None = None,
        sort: Literal["observed_at", "score", "duration_us", "fwd_bytes"] = "observed_at",
        order: Literal["asc", "desc"] = "desc",
        page: Annotated[int, Query(ge=1)] = 1,
        page_size: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = 50,
    ) -> dict[str, Any]:
        f = _Filter()
        f.add("verdict = ?", verdict)
        f.add("protocol = ?", protocol)
        f.add("dst_port = ?", dst_port)
        f.add("score >= ?", min_score)
        f.add("observed_at >= ?", start)
        f.add("observed_at <= ?", end)
        total = scalar(f"SELECT COUNT(*) FROM flows {f.where}", f.params)  # noqa: S608
        # `sort` and `order` are validated against fixed literals above.
        items = query(
            f"SELECT * FROM flows {f.where} ORDER BY {sort} {order}, flow_id "  # noqa: S608
            "LIMIT ? OFFSET ?",
            [*f.params, page_size, (page - 1) * page_size],
        )
        return {"total": total, "page": page, "page_size": page_size, "items": items}

    @app.get("/api/v1/flows/{flow_id}")
    def flow(flow_id: str) -> dict[str, Any]:
        rows = query("SELECT * FROM flows WHERE flow_id = ?", (flow_id,))
        if not rows:
            raise HTTPException(404, "flow not found")
        event = query("SELECT event_id FROM events WHERE flow_id = ?", (flow_id,))
        return {**rows[0], "event_id": event[0]["event_id"] if event else None}

    @app.get("/api/v1/alerts", response_model=AlertPage)
    def alerts(
        severity: Severity | None = None,
        status: ReviewStatus | None = None,
        verdict: Literal["model_alert", "uncertain"] | None = None,
        category: Annotated[str | None, Query(max_length=64)] = None,
        sort: Literal["observed_at", "score"] = "observed_at",
        order: Literal["asc", "desc"] = "desc",
        page: Annotated[int, Query(ge=1)] = 1,
        page_size: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = 50,
    ) -> dict[str, Any]:
        f = _Filter()
        f.add("e.severity = ?", severity)
        f.add("e.review_status = ?", status)
        f.add("e.verdict = ?", verdict)
        f.add("e.predicted_category = ?", category)
        total = scalar(f"SELECT COUNT(*) FROM events e {f.where}", f.params)  # noqa: S608
        # `sort` and `order` are validated against fixed literals above.
        sql = (
            f"SELECT {_ALERT_COLUMNS} FROM events e JOIN flows fl USING (flow_id) {f.where} "  # noqa: S608
            f"ORDER BY e.{sort} {order}, e.event_id LIMIT ? OFFSET ?"
        )
        items = query(
            sql,
            [*f.params, page_size, (page - 1) * page_size],
        )
        return {"total": total, "page": page, "page_size": page_size, "items": items}

    @app.get("/api/v1/alerts/{event_id}")
    def alert(event_id: str) -> dict[str, Any]:
        rows = query("SELECT * FROM events WHERE event_id = ?", (event_id,))
        if not rows:
            raise HTTPException(404, "alert not found")
        event = rows[0]
        event["features"] = json.loads(event["features"])
        event["attributions"] = json.loads(event["attributions"]) if event["attributions"] else None
        flow_row = query("SELECT * FROM flows WHERE flow_id = ?", (event["flow_id"],))[0]
        reviews = query("SELECT * FROM reviews WHERE event_id = ? ORDER BY review_id", (event_id,))
        related = query(
            "SELECT * FROM flows WHERE dst_port = ? AND protocol = ? AND flow_id != ? "
            "AND observed_at BETWEEN datetime(?, ?) AND datetime(?, ?) "
            "ORDER BY observed_at LIMIT 25",
            (
                flow_row["dst_port"],
                flow_row["protocol"],
                flow_row["flow_id"],
                event["observed_at"],
                f"-{RELATED_WINDOW_SECONDS} seconds",
                event["observed_at"],
                f"+{RELATED_WINDOW_SECONDS} seconds",
            ),
        )
        reference = None
        if bundle is not None and event["model_version"] == bundle.version:
            ref = bundle.manifest.get("benign_reference", {})
            names = [a["feature"] for a in event["attributions"] or []]
            reference = {n: ref[n] for n in names if n in ref}
        return {
            **event,
            "flow": flow_row,
            "reviews": reviews,
            "related_flows": {"window_seconds": RELATED_WINDOW_SECONDS, "items": related},
            "benign_reference": reference,
            "thresholds": bundle.manifest["thresholds"] if bundle else None,
        }

    @app.patch("/api/v1/alerts/{event_id}", response_model=Review)
    def review(event_id: str, body: ReviewRequest) -> dict[str, Any]:
        try:
            with lock:
                return store.review_event(conn, event_id, body.status, body.note)
        except KeyError:
            raise HTTPException(404, "alert not found") from None
        except store.StoreError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.get("/api/v1/models")
    def models() -> dict[str, Any]:
        return {"active": _model_summary(bundle)}

    @app.get("/api/v1/experiments")
    def experiments() -> list[dict[str, Any]]:
        rows = query("SELECT * FROM experiments ORDER BY created_at DESC")
        out = []
        for row in rows:
            record = json.loads(row["record"])
            detector = record["models"].get(record.get("detector", ""), {})
            out.append(
                {
                    "experiment_id": row["experiment_id"],
                    "created_at": row["created_at"],
                    "model_version": row["model_version"],
                    "kind": row["kind"],
                    "dataset": record.get("dataset", {}).get("name"),
                    "pr_auc": detector.get("test", {}).get("pr_auc"),
                    "recall": detector.get("test", {}).get("at_threshold", {}).get("recall"),
                    "false_positive_rate": detector.get("test", {})
                    .get("at_threshold", {})
                    .get("false_positive_rate"),
                }
            )
        return out

    @app.get("/api/v1/experiments/{experiment_id}")
    def experiment(experiment_id: str) -> dict[str, Any]:
        rows = query("SELECT record FROM experiments WHERE experiment_id = ?", (experiment_id,))
        if not rows:
            raise HTTPException(404, "experiment not found")
        record: dict[str, Any] = json.loads(rows[0]["record"])
        return record

    @app.get("/api/v1/network")
    def network() -> dict[str, Any]:
        return {
            "supported": False,
            "reason": "Stored flows come from CSE-CIC-IDS2018 processed files, which record "
            "destination ports but no endpoint addresses. Communication graphs require "
            "address-bearing input such as flows extracted from packet captures.",
        }

    @app.post("/api/v1/analysis", status_code=201)
    async def analysis(request: Request) -> dict[str, Any]:
        if not allow_uploads:
            raise HTTPException(403, "uploads are disabled on this server")
        if bundle is None:
            raise HTTPException(503, "no model loaded")
        if request.headers.get("content-type", "").split(";")[0].strip() != "text/csv":
            raise HTTPException(415, "body must be text/csv in the CSE-CIC-IDS2018 format")
        declared = request.headers.get("content-length", "0")
        if not declared.isdigit():
            raise HTTPException(400, "invalid Content-Length")
        if int(declared) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, f"upload exceeds {MAX_UPLOAD_BYTES} bytes")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "upload.csv"
            size = 0
            with path.open("wb") as handle:
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > MAX_UPLOAD_BYTES:
                        raise HTTPException(413, f"upload exceeds {MAX_UPLOAD_BYTES} bytes")
                    handle.write(chunk)
            try:
                frame, report = cicids2018.load(path)
            except (ValueError, UnicodeDecodeError) as exc:
                raise HTTPException(422, f"invalid flow file: {exc}") from None
        with lock:
            run = pipeline.ingest(
                conn, frame, bundle, "upload", cicids2018.DATASET, report.as_dict()
            )
        return run

    if static_dir is not None and (static_dir / "index.html").is_file():
        index = static_dir / "index.html"
        app.mount("/assets", StaticFiles(directory=static_dir / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str) -> FileResponse:
            if path.startswith("api/"):
                raise HTTPException(404, "not found")
            candidate = (static_dir / path).resolve()
            if path and candidate.is_file() and candidate.is_relative_to(static_dir.resolve()):
                return FileResponse(candidate)
            return FileResponse(index)

    return app


def _model_summary(bundle: Bundle | None) -> dict[str, Any] | None:
    if bundle is None:
        return None
    m = bundle.manifest
    return {
        "model_version": m["model_version"],
        "created_at": m["created_at"],
        "experiment_id": m.get("experiment_id"),
        "schema": m["schema"],
        "thresholds": m["thresholds"],
        "fpr_targets": m.get("fpr_targets"),
        "categories": m.get("categories", []),
        "features": len(m["features"]),
        "dataset": m.get("dataset"),
    }
