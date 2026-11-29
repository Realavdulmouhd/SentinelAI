"""SQLite storage for processing runs, flows, detection events, reviews and experiments.

Packet payloads are never stored. Flow rows hold the identifying fields available in the source
schema plus volume statistics; full feature vectors are kept only for flows that produced an event.
Migrations are numbered and tracked with PRAGMA user_version.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

REVIEW_STATUSES = ("new", "investigating", "benign", "confirmed", "unresolved")
VERDICTS = ("model_alert", "uncertain", "benign")
SEVERITIES = ("low", "medium", "high", "critical")

# Allowed analyst transitions. "confirmed" and "benign" are analyst conclusions; no code path
# other than an explicit review sets them.
TRANSITIONS: dict[str, frozenset[str]] = {
    "new": frozenset({"investigating", "benign", "confirmed", "unresolved"}),
    "investigating": frozenset({"benign", "confirmed", "unresolved"}),
    "unresolved": frozenset({"investigating", "benign", "confirmed"}),
    "benign": frozenset({"investigating"}),
    "confirmed": frozenset({"investigating"}),
}

_MIGRATIONS: tuple[str, ...] = (
    """
    CREATE TABLE runs (
        run_id TEXT PRIMARY KEY,
        source TEXT NOT NULL,
        dataset TEXT NOT NULL,
        model_version TEXT NOT NULL,
        started_at TEXT NOT NULL,
        finished_at TEXT,
        status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'failed')),
        flows INTEGER NOT NULL DEFAULT 0,
        events INTEGER NOT NULL DEFAULT 0,
        seconds REAL,
        load_report TEXT,
        error TEXT
    );
    CREATE TABLE flows (
        flow_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        observed_at TEXT NOT NULL,
        dst_port INTEGER NOT NULL,
        protocol INTEGER NOT NULL,
        duration_us REAL NOT NULL,
        fwd_packets INTEGER NOT NULL,
        bwd_packets INTEGER NOT NULL,
        fwd_bytes INTEGER NOT NULL,
        bwd_bytes INTEGER NOT NULL,
        score REAL NOT NULL,
        verdict TEXT NOT NULL CHECK (verdict IN ('model_alert', 'uncertain', 'benign')),
        ground_truth TEXT
    );
    CREATE INDEX flows_observed ON flows(observed_at);
    CREATE INDEX flows_verdict ON flows(verdict, observed_at);
    CREATE INDEX flows_port ON flows(dst_port, protocol, observed_at);
    CREATE TABLE events (
        event_id TEXT PRIMARY KEY,
        flow_id TEXT NOT NULL UNIQUE REFERENCES flows(flow_id) ON DELETE CASCADE,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        observed_at TEXT NOT NULL,
        verdict TEXT NOT NULL CHECK (verdict IN ('model_alert', 'uncertain')),
        score REAL NOT NULL,
        raw_score REAL NOT NULL,
        threshold REAL NOT NULL,
        predicted_category TEXT,
        category_confidence REAL,
        severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
        model_version TEXT NOT NULL,
        source TEXT NOT NULL,
        review_status TEXT NOT NULL DEFAULT 'new'
            CHECK (review_status IN ('new', 'investigating', 'benign', 'confirmed', 'unresolved')),
        features TEXT NOT NULL,
        attributions TEXT
    );
    CREATE INDEX events_observed ON events(observed_at);
    CREATE INDEX events_status ON events(review_status, severity);
    CREATE TABLE reviews (
        review_id INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL REFERENCES events(event_id) ON DELETE CASCADE,
        from_status TEXT NOT NULL,
        to_status TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );
    CREATE INDEX reviews_event ON reviews(event_id, review_id);
    CREATE TABLE experiments (
        experiment_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        model_version TEXT,
        kind TEXT NOT NULL,
        record TEXT NOT NULL
    );
    """,
)

SCHEMA_VERSION = len(_MIGRATIONS)


class StoreError(ValueError):
    """An operation violates the event store's rules."""


def connect(path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    if str(path) != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")
    migrate(conn)
    return conn


def migrate(conn: sqlite3.Connection) -> None:
    current = conn.execute("PRAGMA user_version").fetchone()[0]
    if current > SCHEMA_VERSION:
        raise StoreError(f"database schema {current} is newer than this code ({SCHEMA_VERSION})")
    for version in range(current, SCHEMA_VERSION):
        with conn:
            conn.executescript(_MIGRATIONS[version])
            conn.execute(f"PRAGMA user_version = {version + 1}")


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    with conn:
        yield conn


def insert_rows(conn: sqlite3.Connection, table: str, rows: Sequence[dict[str, Any]]) -> None:
    if not rows:
        return
    columns = list(rows[0].keys())
    placeholders = ", ".join("?" for _ in columns)
    # Table and column names come from this module, never from request input.
    sql = f"INSERT INTO {table} ({', '.join(columns)}) VALUES ({placeholders})"  # noqa: S608
    conn.executemany(sql, [tuple(row[c] for c in columns) for row in rows])


def review_event(
    conn: sqlite3.Connection, event_id: str, to_status: str, note: str
) -> dict[str, Any]:
    if to_status not in REVIEW_STATUSES:
        raise StoreError(f"unknown review status {to_status!r}")
    with conn:
        row = conn.execute(
            "SELECT review_status FROM events WHERE event_id = ?", (event_id,)
        ).fetchone()
        if row is None:
            raise KeyError(event_id)
        current = row["review_status"]
        if to_status not in TRANSITIONS[current]:
            raise StoreError(f"cannot move an event from {current!r} to {to_status!r}")
        conn.execute(
            "UPDATE events SET review_status = ? WHERE event_id = ?", (to_status, event_id)
        )
        cursor = conn.execute(
            "INSERT INTO reviews (event_id, from_status, to_status, note) VALUES (?, ?, ?, ?)",
            (event_id, current, to_status, note),
        )
    return dict(
        conn.execute("SELECT * FROM reviews WHERE review_id = ?", (cursor.lastrowid,)).fetchone()
    )


def save_experiment(conn: sqlite3.Connection, record: dict[str, Any]) -> None:
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO experiments VALUES (?, ?, ?, ?, ?)",
            (
                record["experiment_id"],
                record["created_at"],
                record.get("model_version"),
                record.get("kind", "baseline"),
                json.dumps(record),
            ),
        )


def delete_run(conn: sqlite3.Connection, run_id: str) -> int:
    with conn:
        return conn.execute("DELETE FROM runs WHERE run_id = ?", (run_id,)).rowcount
