"""Ingest a flow table: validate, score, create events and store the results."""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
import time
import uuid
from typing import Any

import pandas as pd

from sentinelai import detection, schema, store
from sentinelai.model import Bundle

BATCH_ROWS = 50_000
# SQLite date functions emit this layout; storing it keeps range comparisons lexicographic.
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def _now() -> str:
    return dt.datetime.now(dt.UTC).isoformat()


def ingest(
    conn: sqlite3.Connection,
    frame: pd.DataFrame,
    bundle: Bundle,
    source: str,
    dataset: str,
    load_report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Process `frame` as one run. Returns the run row. Failed runs are recorded, then re-raised."""
    run_id = str(uuid.uuid4())
    started = time.perf_counter()
    with conn:
        conn.execute(
            "INSERT INTO runs (run_id, source, dataset, model_version, started_at, status, "
            "load_report) VALUES (?, ?, ?, ?, ?, 'running', ?)",
            (run_id, source, dataset, bundle.version, _now(), json.dumps(load_report or {})),
        )
    total_events = 0
    try:
        schema.validate(frame)
        for start in range(0, len(frame), BATCH_ROWS):
            batch = frame.iloc[start : start + BATCH_ROWS]
            scores = bundle.score(batch)
            verdict = detection.verdicts(scores.calibrated, bundle.thresholds)
            flow_ids = [f"{run_id[:8]}-{start + i}" for i in range(len(batch))]
            flows = [
                {
                    "flow_id": flow_ids[i],
                    "run_id": run_id,
                    "observed_at": ts.strftime(TIME_FORMAT),
                    "dst_port": int(port),
                    "protocol": int(proto),
                    "duration_us": float(duration),
                    "fwd_packets": int(fp),
                    "bwd_packets": int(bp),
                    "fwd_bytes": int(fb),
                    "bwd_bytes": int(bb),
                    "score": float(scores.calibrated[i]),
                    "verdict": str(verdict[i]),
                    "ground_truth": truth,
                }
                for i, (ts, port, proto, duration, fp, bp, fb, bb, truth) in enumerate(
                    zip(
                        batch["timestamp"],
                        batch["dst_port"],
                        batch["protocol"],
                        batch["flow_duration"],
                        batch["tot_fwd_pkts"],
                        batch["tot_bwd_pkts"],
                        batch["totlen_fwd_pkts"],
                        batch["totlen_bwd_pkts"],
                        batch[schema.LABEL],
                        strict=True,
                    )
                )
            ]
            events = detection.build_events(
                batch, flow_ids, verdict, scores, bundle, run_id, source
            )
            with conn:
                store.insert_rows(conn, "flows", flows)
                store.insert_rows(conn, "events", events)
            total_events += len(events)
    except Exception as exc:
        with conn:
            conn.execute(
                "UPDATE runs SET status = 'failed', finished_at = ?, error = ?, seconds = ? "
                "WHERE run_id = ?",
                (_now(), str(exc)[:500], time.perf_counter() - started, run_id),
            )
        raise
    seconds = time.perf_counter() - started
    with conn:
        conn.execute(
            "UPDATE runs SET status = 'completed', finished_at = ?, flows = ?, events = ?, "
            "seconds = ? WHERE run_id = ?",
            (_now(), len(frame), total_events, seconds, run_id),
        )
    return dict(conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone())
