from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from sentinelai import evaluation, schema, splits
from sentinelai.datasets import cicids2018


def test_blocks_never_straddle_partitions(flow_csv: Path) -> None:
    frame, _ = cicids2018.load(flow_csv)
    config = splits.SplitConfig(block_seconds=60)
    partition = splits.assign(frame, config)
    blocks = splits.block_ids(frame["timestamp"], 60)
    for block in np.unique(blocks):
        assert len(set(partition[blocks == block])) == 1
    for name in (splits.TRAIN, splits.VALIDATION, splits.TEST):
        part = frame[partition == name]
        assert (part[schema.CATEGORY] != schema.BENIGN).any(), name


def test_assignment_is_deterministic(flow_csv: Path) -> None:
    frame, _ = cicids2018.load(flow_csv)
    config = splits.SplitConfig()
    assert (splits.assign(frame, config) == splits.assign(frame, config)).all()


@pytest.mark.parametrize(
    "kwargs",
    [
        {"block_seconds": 0},
        {"train_fraction": 0.9, "validation_fraction": 0.2},
        {"train_fraction": 1.2},
    ],
)
def test_invalid_split_config(kwargs: dict[str, float]) -> None:
    with pytest.raises(ValueError, match=r"block_seconds|fraction"):
        splits.SplitConfig(**kwargs)  # type: ignore[arg-type]


def test_threshold_for_fpr_respects_budget() -> None:
    rng = np.random.default_rng(0)
    y = np.r_[np.zeros(10_000, dtype=int), np.ones(1_000, dtype=int)]
    scores = np.r_[rng.random(10_000) * 0.8, 0.5 + rng.random(1_000) * 0.5]
    for target in (0.0, 0.001, 0.01, 0.1):
        threshold = evaluation.threshold_for_fpr(y, scores, target)
        fpr = ((scores >= threshold) & (y == 0)).sum() / 10_000
        assert fpr <= target


def test_binary_metrics_counts() -> None:
    y = np.array([0, 0, 0, 1, 1])
    scores = np.array([0.1, 0.6, 0.2, 0.7, 0.4])
    m = evaluation.binary_metrics(y, scores, 0.5)
    assert m["confusion"] == {"tn": 2, "fp": 1, "fn": 1, "tp": 1}
    assert m["false_positive_rate"] == pytest.approx(1 / 3)
    assert m["false_negative_rate"] == pytest.approx(0.5)


def test_ece_is_zero_for_perfect_calibration() -> None:
    scores = np.repeat(np.linspace(0.05, 0.95, 10), 1000)
    rng = np.random.default_rng(1)
    y = (rng.random(len(scores)) < scores).astype(int)
    assert evaluation.expected_calibration_error(y, scores) < 0.02
    assert evaluation.expected_calibration_error(y, np.clip(scores + 0.3, 0, 1)) > 0.2


def test_holdout_date_puts_whole_day_in_test(tmp_path: Path) -> None:
    from .conftest import write_csv

    day1, _ = cicids2018.load(write_csv(tmp_path / "a.csv", n=3000, seed=1, defects=False))
    day2 = day1.copy()
    day2["timestamp"] = day2["timestamp"] + np.timedelta64(1, "D")
    frame = pd.concat([day1, day2], ignore_index=True)
    partition = splits.assign(frame, splits.SplitConfig(holdout_date="2018-02-15"))
    dates = frame["timestamp"].dt.strftime("%Y-%m-%d").to_numpy()
    assert set(partition[dates == "2018-02-15"]) == {splits.TEST}
    assert set(partition[dates == "2018-02-14"]) == {splits.TRAIN, splits.VALIDATION}
    with pytest.raises(ValueError, match="holdout"):
        splits.assign(frame, splits.SplitConfig(holdout_date="2019-01-01"))


def test_training_reports_categories_unseen_in_training(tmp_path: Path) -> None:
    from sentinelai import training

    from .conftest import write_csv

    day1, _ = cicids2018.load(write_csv(tmp_path / "a.csv", n=4000, seed=2, defects=False))
    day2 = day1.copy()
    day2["timestamp"] = day2["timestamp"] + np.timedelta64(1, "D")
    day2.loc[day2[schema.CATEGORY] != schema.BENIGN, schema.CATEGORY] = "web_attack"
    frame = pd.concat([day1, day2], ignore_index=True)
    config = training.TrainConfig(
        split=splits.SplitConfig(holdout_date="2018-02-15"),
        include_random_forest=False,
        threads=2,
    )
    record = training.train(frame, tmp_path / "bundle", config, {"name": "synthetic"})
    assert record["split"]["method"] == "holdout_day"
    assert record["split"]["holdout_date"] == "2018-02-15"
    assert record["categorizer"]["test_unseen_categories"] == ["web_attack"]
    assert record["categorizer"]["test_support"] == 0
    assert "test_macro_f1" not in record["categorizer"]
