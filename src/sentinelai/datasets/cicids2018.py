"""Adapter for the CSE-CIC-IDS2018 processed flow files (CICFlowMeter output).

Source: s3://cse-cic-ids2018/Processed Traffic Data for ML Algorithms/ (AWS Open Data Registry,
https://registry.opendata.aws/cse-cic-ids2018/). Defects handled here were measured on the
2026-11-29 download and are described in docs/datasets/cse-cic-ids2018.md.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np
import pandas as pd

from sentinelai import schema

DATASET = "cse-cic-ids2018"

CATEGORY_BY_LABEL: dict[str, str] = {
    "Benign": schema.BENIGN,
    "FTP-BruteForce": "brute_force",
    "SSH-Bruteforce": "brute_force",
    "DoS attacks-GoldenEye": "dos",
    "DoS attacks-Slowloris": "dos",
    "DoS attacks-SlowHTTPTest": "dos",
    "DoS attacks-Hulk": "dos",
    "DDoS attacks-LOIC-HTTP": "ddos",
    "DDOS attack-LOIC-UDP": "ddos",
    "DDOS attack-HOIC": "ddos",
    "Brute Force -Web": "web_attack",
    "Brute Force -XSS": "web_attack",
    "SQL Injection": "web_attack",
    "Bot": "bot",
    "Infilteration": "infiltration",  # Spelling as published.
}

# The files record times on a 12-hour clock without an AM/PM marker: no hour from 13 to 23
# occurs, and hours 1-7 hold afternoon traffic. Testbed activity runs from about 08:00, so
# hours below this cutoff are moved to the afternoon.
_AFTERNOON_CUTOFF_HOUR = 8

# Label quarantine: rows whose published label is contradicted by measurement are removed before
# training and evaluation. On 2018-02-16, 446,386 of 446,653 "Benign" flows fall inside the
# DoS-Hulk window (13:45:27-13:48:44 after clock correction) and 99.9% of them go to ephemeral
# ports, the pattern of the attack connections' return direction. Outside attack windows the day
# has about 300 benign flows. See docs/datasets/cse-cic-ids2018.md.
QUARANTINE: tuple[tuple[str, str, str], ...] = (
    ("2018-02-16 13:45:00", "2018-02-16 13:49:00", "Benign"),
)

_FLOAT_FEATURES = [
    n for n in schema.FEATURE_NAMES if n not in ("timestamp", "dst_port", "protocol")
]


class AdapterError(ValueError):
    """The input file does not match the CSE-CIC-IDS2018 processed format."""


@dataclass(frozen=True, slots=True)
class LoadReport:
    source: str
    rows_read: int
    repeated_header_rows: int
    unknown_label_rows: int
    non_finite_rows: int
    negative_rows: int
    duplicate_rows: int
    quarantined_rows: int
    rows_kept: int

    def as_dict(self) -> dict[str, int | str]:
        return asdict(self)


def _correct_clock(timestamps: pd.Series) -> pd.Series:
    hours = timestamps.dt.hour
    shift = (hours < _AFTERNOON_CUTOFF_HOUR).astype("int64") * 12
    corrected: pd.Series = timestamps + pd.to_timedelta(shift, unit="h")
    return corrected


def load(path: Path) -> tuple[pd.DataFrame, LoadReport]:
    """Read one processed CSV and return a schema-conformant frame with its cleaning report."""
    raw = pd.read_csv(path, dtype=str, keep_default_na=False)
    expected = [f.source for f in schema.FEATURES] + ["Label"]
    unexpected = set(raw.columns) - set(expected)
    absent = set(expected) - set(raw.columns)
    if absent:
        raise AdapterError(f"{path.name}: missing columns {sorted(absent)}")
    if unexpected:
        # The Tuesday 20-02 file adds Flow ID and address columns; they are dropped so that all
        # days share one schema.
        raw = raw[expected]
    rows_read = len(raw)

    header_rows = raw["Dst Port"] == "Dst Port"
    raw = raw[~header_rows]

    known = raw["Label"].isin(CATEGORY_BY_LABEL.keys())
    unknown_label_rows = int((~known).sum())
    raw = raw[known]

    frame = pd.DataFrame(index=raw.index)
    for feature in schema.FEATURES:
        column = raw[feature.source]
        if feature.name == "timestamp":
            parsed = pd.to_datetime(column, format="%d/%m/%Y %H:%M:%S", errors="raise")
            frame["timestamp"] = _correct_clock(parsed)
        elif feature.name in ("dst_port", "protocol"):
            frame[feature.name] = pd.to_numeric(column, errors="raise").astype("int32")
        else:
            # Rate columns hold "Infinity" and "NaN" as text. Infinity parses as a float; NaN is
            # masked explicitly so that any other unparseable text still raises.
            column = column.mask(column == "NaN")
            frame[feature.name] = pd.to_numeric(column, errors="raise").astype("float64")
    frame[schema.LABEL] = raw["Label"].to_numpy()
    frame[schema.CATEGORY] = raw["Label"].map(CATEGORY_BY_LABEL).to_numpy()

    values = frame[_FLOAT_FEATURES].to_numpy()
    non_finite = ~np.isfinite(values).all(axis=1)
    negative = (frame[["flow_duration", "tot_fwd_pkts", "tot_bwd_pkts"]] < 0).any(axis=1)
    negative_only = negative.to_numpy() & ~non_finite
    frame = frame[~non_finite & ~negative.to_numpy()]

    quarantined = np.zeros(len(frame), dtype=bool)
    for start, end, label in QUARANTINE:
        quarantined |= (
            (frame["timestamp"] >= pd.Timestamp(start))
            & (frame["timestamp"] <= pd.Timestamp(end))
            & (frame[schema.LABEL] == label)
        ).to_numpy()
    frame = frame[~quarantined]

    before = len(frame)
    frame = frame.drop_duplicates()
    duplicate_rows = before - len(frame)

    frame[_FLOAT_FEATURES] = frame[_FLOAT_FEATURES].astype("float32")
    frame = frame.sort_values("timestamp", kind="stable").reset_index(drop=True)

    report = LoadReport(
        source=path.name,
        rows_read=rows_read,
        repeated_header_rows=int(header_rows.sum()),
        unknown_label_rows=unknown_label_rows,
        non_finite_rows=int(non_finite.sum()),
        negative_rows=int(negative_only.sum()),
        duplicate_rows=duplicate_rows,
        quarantined_rows=int(quarantined.sum()),
        rows_kept=len(frame),
    )
    schema.validate(frame)
    return frame, report
