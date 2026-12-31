import json
import re
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pytest

from sentinelai import schema
from sentinelai.model import DETECTOR_FILE, MANIFEST_FILE, Bundle, BundleError, sha256_bytes


def _saved(directory: Path, rounds: int = 3) -> Path:
    rng = np.random.default_rng(0)
    x = rng.normal(size=(400, 3))
    y = (x[:, 0] + x[:, 1] > 0).astype(int)
    params = {"objective": "binary", "num_leaves": 7, "verbose": -1, "num_threads": 1}
    booster = lgb.train(params, lgb.Dataset(x, y), num_boost_round=rounds)
    manifest = {
        "model_version": "test",
        "schema": {"name": schema.SCHEMA_NAME, "version": schema.SCHEMA_VERSION},
        "features": ["a", "b", "c"],
        "calibration": {"x": [0.0, 1.0], "y": [0.0, 1.0]},
        "thresholds": {"alert": 0.5, "uncertain": 0.4},
    }
    Bundle(manifest, booster, None).save(directory)
    return directory


def _tamper(directory: Path, key: str, value: str) -> None:
    """Replace the first entry of an array in the first tree and record the new hash."""
    path = directory / DETECTOR_FILE
    text = path.read_text(encoding="utf-8")
    changed = re.sub(rf"(?m)^{key}=\S+", f"{key}={value}", text, count=1)
    assert changed != text
    # LightGBM uses these byte counts to find each tree.
    grown = len(changed) - len(text)
    changed = re.sub(
        r"(?m)^tree_sizes=(\d+)", lambda m: f"tree_sizes={int(m[1]) + grown}", changed, count=1
    )
    data = changed.encode()
    path.write_bytes(data)
    manifest = json.loads((directory / MANIFEST_FILE).read_text(encoding="utf-8"))
    manifest["files"][DETECTOR_FILE] = sha256_bytes(data)
    (directory / MANIFEST_FILE).write_text(json.dumps(manifest), encoding="utf-8")


def test_a_trained_bundle_loads(tmp_path: Path) -> None:
    assert Bundle.load(_saved(tmp_path)).version == "test"


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("left_child", "5000"),
        ("left_child", "-5000"),
        ("right_child", "5000"),
        ("left_child", "0"),
        ("split_feature", "99"),
        ("split_feature", "-1"),
        ("split_feature", "x"),
        ("num_leaves", "3"),
        ("num_leaves", "900000000"),
        ("num_cat", "1"),
    ],
)
def test_a_broken_tree_is_refused(tmp_path: Path, key: str, value: str) -> None:
    _saved(tmp_path)
    _tamper(tmp_path, key, value)
    with pytest.raises(BundleError, match="not a valid model"):
        Bundle.load(tmp_path)


def test_wrong_tree_sizes_are_refused(tmp_path: Path) -> None:
    _saved(tmp_path)
    _tamper(tmp_path, "tree_sizes", "1")
    with pytest.raises(BundleError, match="recorded size"):
        Bundle.load(tmp_path)


def test_a_repeated_field_is_refused(tmp_path: Path) -> None:
    _saved(tmp_path)
    _tamper(tmp_path, "num_cat", "0\nleft_child=5000")
    with pytest.raises(BundleError, match="repeated field"):
        Bundle.load(tmp_path)


def test_a_tree_with_one_leaf_loads(tmp_path: Path) -> None:
    booster = lgb.train(
        {"objective": "binary", "verbose": -1},
        lgb.Dataset(np.zeros((50, 3)), np.arange(50) % 2),
        num_boost_round=1,
    )
    bundle = Bundle.load(_saved(tmp_path))
    Bundle(bundle.manifest, booster, None).save(tmp_path)
    assert Bundle.load(tmp_path).detector.num_trees() == 1
