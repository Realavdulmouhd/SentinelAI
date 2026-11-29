from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from sentinelai import schema
from sentinelai.datasets import cicids2018

from .conftest import HEADER, write_csv


def test_cleaning_report_counts_each_defect(flow_csv: Path) -> None:
    frame, report = cicids2018.load(flow_csv)
    assert report.rows_read == 4000 + 5
    assert report.repeated_header_rows == 1
    assert report.non_finite_rows == 2
    assert report.negative_rows == 1
    assert report.duplicate_rows == 1
    assert report.rows_kept == 4000
    assert len(frame) == 4000


def test_twelve_hour_clock_is_moved_to_the_afternoon(flow_csv: Path) -> None:
    frame, _ = cicids2018.load(flow_csv)
    assert frame["timestamp"].min() == pd.Timestamp("2018-02-14 09:00:00")
    # The generator spans 09:00-11:00 and writes 13:xx as 01:xx; none exist here, so check the
    # correction directly on a known value.
    corrected = cicids2018._correct_clock(pd.Series(pd.to_datetime(["2018-02-14 01:30:00"])))
    assert corrected.iloc[0] == pd.Timestamp("2018-02-14 13:30:00")
    unchanged = cicids2018._correct_clock(pd.Series(pd.to_datetime(["2018-02-14 12:15:00"])))
    assert unchanged.iloc[0] == pd.Timestamp("2018-02-14 12:15:00")


def test_frame_conforms_to_schema(flow_csv: Path) -> None:
    frame, _ = cicids2018.load(flow_csv)
    report = schema.validate(frame)
    assert report.non_finite_rows == 0
    assert set(frame[schema.CATEGORY]) == {"benign", "brute_force", "dos"}
    assert frame["timestamp"].is_monotonic_increasing


def test_missing_column_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "bad.csv"
    path.write_text(",".join(h for h in HEADER if h != "Flow Duration") + "\n", encoding="utf-8")
    with pytest.raises(cicids2018.AdapterError, match="Flow Duration"):
        cicids2018.load(path)


def test_unknown_labels_are_counted_and_dropped(tmp_path: Path) -> None:
    path = write_csv(tmp_path / "x.csv", n=200, defects=False)
    text = path.read_text(encoding="utf-8").replace(",Benign\n", ",Mystery\n", 1)
    path.write_text(text, encoding="utf-8")
    frame, report = cicids2018.load(path)
    assert report.unknown_label_rows == 1
    assert len(frame) == 199


def test_unparseable_numbers_raise(tmp_path: Path) -> None:
    path = write_csv(tmp_path / "x.csv", n=50, defects=False)
    lines = path.read_text(encoding="utf-8").splitlines()
    cells = lines[5].split(",")
    cells[HEADER.index("Tot Fwd Pkts")] = "seven"
    lines[5] = ",".join(cells)
    path.write_text("\n".join(lines), encoding="utf-8")
    with pytest.raises(ValueError, match="seven"):
        cicids2018.load(path)


def test_quarantine_removes_benign_rows_in_the_hulk_window(tmp_path: Path) -> None:
    path = write_csv(tmp_path / "x.csv", n=600, defects=False)
    lines = path.read_text(encoding="utf-8").splitlines()
    ts_col = HEADER.index("Timestamp")
    for i in (1, 2, 3):
        cells = lines[i].split(",")
        cells[ts_col] = "16/02/2018 01:46:00"  # 13:46 after clock correction
        cells[-1] = "Benign"
        lines[i] = ",".join(cells)
    cells = lines[4].split(",")
    cells[ts_col] = "16/02/2018 01:46:30"
    cells[-1] = "DoS attacks-Hulk"
    lines[4] = ",".join(cells)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    frame, report = cicids2018.load(path)
    assert report.quarantined_rows == 3
    on_day = frame[frame["timestamp"].dt.strftime("%Y-%m-%d") == "2018-02-16"]
    assert on_day[schema.LABEL].tolist() == ["DoS attacks-Hulk"]
