"""Synthetic CSE-CIC-IDS2018-format flow files for tests.

The rows are generated, not taken from the dataset. Attack rows differ from benign rows in a few
rate and size features so that a classifier can separate them. The generator reproduces the
format defects measured in the published files: a repeated header row, "Infinity" and "NaN"
in rate columns, a negative duration, a duplicate row and 12-hour timestamps without AM/PM.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import numpy as np
import pytest

from sentinelai import schema

HEADER = [f.source for f in schema.FEATURES] + ["Label"]
START = dt.datetime(2018, 2, 14, 9, 0, 0)


def _clock(ts: dt.datetime) -> str:
    # 12-hour clock without a marker, as in the published files.
    hour = ts.hour - 12 if ts.hour > 12 else ts.hour
    return ts.strftime(f"%d/%m/%Y {hour:02d}:%M:%S")


def synthetic_rows(n: int, seed: int = 1) -> list[list[str]]:
    rng = np.random.default_rng(seed)
    rows = []
    for i in range(n):
        ts = START + dt.timedelta(seconds=int(i * 7200 / n))
        minute = (ts - START).seconds // 60
        if 20 <= minute < 45:
            label = "FTP-BruteForce"
        elif 70 <= minute < 95:
            label = "DoS attacks-Hulk"
        else:
            label = "Benign"
        attack = label != "Benign"
        values: dict[str, float | int | str] = {}
        for feature in schema.FEATURES:
            values[feature.source] = float(rng.lognormal(3, 1))
        values["Dst Port"] = 21 if label == "FTP-BruteForce" else (80 if attack else 443)
        values["Protocol"] = 6
        values["Timestamp"] = _clock(ts)
        values["Init Fwd Win Byts"] = -1 if rng.random() < 0.3 else 8192
        if label == "FTP-BruteForce":
            values["Flow Pkts/s"] = float(rng.normal(900, 50))
            values["Fwd Pkt Len Mean"] = float(rng.normal(12, 2))
        elif label == "DoS attacks-Hulk":
            values["Flow Pkts/s"] = float(rng.normal(400, 40))
            values["Bwd Pkt Len Max"] = float(rng.normal(2000, 100))
        for name in (
            "Flow Duration",
            "Tot Fwd Pkts",
            "Tot Bwd Pkts",
            "TotLen Fwd Pkts",
            "TotLen Bwd Pkts",
        ):
            values[name] = int(abs(float(values[name])))
        values["Label"] = label
        rows.append([str(values[h]) for h in HEADER])
    return rows


def write_csv(path: Path, n: int = 4000, seed: int = 1, defects: bool = True) -> Path:
    rows = synthetic_rows(n, seed)
    lines = [",".join(HEADER)]
    for i, row in enumerate(rows):
        lines.append(",".join(row))
        if defects and i == 10:
            lines.append(",".join(HEADER))  # repeated header
            lines.append(",".join(row))  # exact duplicate
        if defects and i == 20:
            broken = list(row)
            broken[HEADER.index("Flow Byts/s")] = "Infinity"
            lines.append(",".join(broken))
            missing = list(row)
            missing[HEADER.index("Flow Byts/s")] = "NaN"
            lines.append(",".join(missing))
            negative = list(row)
            negative[HEADER.index("Flow Duration")] = "-5"
            negative[HEADER.index("Flow IAT Min")] = "-5"
            lines.append(",".join(negative))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@pytest.fixture
def flow_csv(tmp_path: Path) -> Path:
    return write_csv(tmp_path / "Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv")
