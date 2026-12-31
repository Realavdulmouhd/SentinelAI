"""Export a static snapshot of the API for the console's static build.

The snapshot is produced by calling the API itself, so its JSON has exactly the shape the console
reads from a live server. It holds a bounded subset of flows and alerts; `meta.json` records what
was included and from how much.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from sentinelai import store
from sentinelai.api import MAX_PAGE_SIZE, create_app

MAX_ALERTS_PER_CATEGORY = 150


def _ordinal(n: int) -> str:
    suffix = "th" if n % 100 in (11, 12, 13) else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    return f"{n}{suffix}"


def _write(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")


def _get(client: TestClient, url: str, **params: Any) -> Any:
    response = client.get(url, params=params)
    response.raise_for_status()
    return response.json()


def _pages(client: TestClient, url: str, limit: int, **params: Any) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    page = 1
    while len(items) < limit:
        data = _get(client, url, page=page, page_size=MAX_PAGE_SIZE, **params)
        items.extend(data["items"])
        if page * MAX_PAGE_SIZE >= data["total"]:
            break
        page += 1
    return items[:limit]


def export_static(db: Path, bundle: Path | None, out: Path, max_flows: int = 5000) -> None:
    client = TestClient(create_app(db, bundle))
    for name in ("health", "overview", "models", "network"):
        _write(out / f"{name}.json", _get(client, f"/api/v1/{name}"))

    overview = _get(client, "/api/v1/overview")
    alerts: list[dict[str, Any]] = []
    for category in overview["alerts"]["by_category"]:
        alerts += _pages(
            client,
            "/api/v1/alerts",
            MAX_ALERTS_PER_CATEGORY,
            verdict="model_alert",
            category=category,
            sort="score",
        )
    alerts += _pages(client, "/api/v1/alerts", MAX_ALERTS_PER_CATEGORY, verdict="uncertain")
    alerts.sort(key=lambda a: a["observed_at"], reverse=True)
    _write(out / "alerts.json", alerts)
    for alert in alerts:
        _write(
            out / "alerts" / f"{alert['event_id']}.json",
            _get(client, f"/api/v1/alerts/{alert['event_id']}"),
        )

    total_flows = overview["flows"]["total"]
    stride = max(total_flows // max_flows, 1)
    conn = store.connect(db)
    sampled = [
        dict(row)
        for row in conn.execute(
            "SELECT * FROM flows WHERE rowid % ? = 0 ORDER BY observed_at", (stride,)
        )
    ]
    flow_ids = {f["flow_id"] for f in sampled}
    for alert in alerts:
        if alert["flow_id"] not in flow_ids:
            sampled.append(_get(client, f"/api/v1/flows/{alert['flow_id']}"))
            flow_ids.add(alert["flow_id"])
    for flow in sampled:
        flow.pop("event_id", None)
    sampled.sort(key=lambda f: f["observed_at"], reverse=True)
    _write(out / "flows.json", sampled)

    experiments = _get(client, "/api/v1/experiments")
    _write(out / "experiments.json", experiments)
    for e in experiments:
        _write(
            out / "experiments" / f"{e['experiment_id']}.json",
            _get(client, f"/api/v1/experiments/{e['experiment_id']}"),
        )

    _write(
        out / "meta.json",
        {
            "mode": "static",
            "generated_at": dt.datetime.now(dt.UTC).isoformat(),
            "flows_included": len(sampled),
            "flows_total": total_flows,
            "flow_sampling": f"every {_ordinal(stride)} flow by time, "
            "plus flows behind included alerts",
            "alerts_included": len(alerts),
            "alerts_total": sum(overview["alerts"]["by_review_status"].values()),
            "alert_sampling": f"up to {MAX_ALERTS_PER_CATEGORY} highest-scoring model alerts per "
            f"predicted category and {MAX_ALERTS_PER_CATEGORY} uncertain events",
        },
    )
