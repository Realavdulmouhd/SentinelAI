"""Model bundles: storage, integrity checks and scoring.

A bundle is a directory holding LightGBM text models and a `bundle.json` manifest. Text models and
JSON avoid pickle, so loading a bundle never executes code from the files. The manifest records the
SHA-256 of each model file, and loading fails if a file has changed.

LightGBM does not check the node references in a text model, and a bad one makes TreeSHAP write
outside its buffers (CVE-2026-92786). Loading therefore checks every tree before it is used.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import lightgbm as lgb
import numpy as np
import pandas as pd

from sentinelai import schema

BUNDLE_FORMAT = 1
DETECTOR_FILE = "detector.txt"
CATEGORIZER_FILE = "categorizer.txt"
MANIFEST_FILE = "bundle.json"


class BundleError(ValueError):
    """A model bundle is missing, malformed or fails its integrity check."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_booster(text: str, name: str) -> lgb.Booster:
    # The check reads the text itself: LightGBM can already crash while it loads a bad tree.
    try:
        _check_trees(text)
    except (KeyError, ValueError) as exc:
        raise BundleError(f"{name} is not a valid model: {exc}") from exc
    return lgb.Booster(model_str=text)


def _check_trees(text: str) -> None:
    head, mark, rest = text.partition("\nTree=0\n")
    body, end, _ = ("Tree=0\n" + rest).partition("end of trees\n")
    if not mark or not end or "\r" in text or not text.isascii():
        raise ValueError("unexpected layout")
    header = _fields(head)
    features = _integers(header["max_feature_idx"])[0] + 1
    # LightGBM finds each tree by these sizes, so they must describe the same blocks read here.
    start = 0
    for index, size in enumerate(_integers(header["tree_sizes"])):
        block = body[start : start + size]
        first, _, lines = block.partition("\n")
        if first != f"Tree={index}" or "\nTree=" in block or not block.endswith("\n"):
            raise ValueError(f"tree {index} does not match its recorded size")
        if not _is_tree(_fields(lines), features):
            raise ValueError(f"tree {index} has invalid node references")
        start += size
    if start != len(body):
        raise ValueError("trees do not match their recorded sizes")


def _fields(text: str) -> dict[str, str]:
    pairs = [line.split("=", 1) for line in text.split("\n") if "=" in line]
    fields = {key: value for key, value in pairs}
    if len(fields) != len(pairs):
        raise ValueError("repeated field")
    return fields


def _integers(text: str) -> list[int]:
    values = text.split(" ") if text else []
    if any(re.fullmatch(r"-?[0-9]{1,9}", value) is None for value in values):
        raise ValueError("expected integers")
    return [int(value) for value in values]


def _is_tree(fields: dict[str, str], features: int) -> bool:
    # The features are all numeric and the trees are plain, so other kinds are refused.
    if fields["num_cat"] != "0" or fields.get("is_linear", "0") != "0":
        return False
    (leaves,) = _integers(fields["num_leaves"])
    if leaves == 1:
        return True
    left = _integers(fields["left_child"])
    right = _integers(fields["right_child"])
    split = _integers(fields["split_feature"])
    if any(len(values) != leaves - 1 for values in (left, right, split)):
        return False
    # Inner nodes count up from 0, and leaf n is stored as -(n + 1). Every node except the root,
    # and every leaf, is the child of exactly one node that comes before it.
    if sorted(left + right) != [*range(-leaves, 0), *range(1, leaves - 1)]:
        return False
    if any(0 <= child <= node for side in (left, right) for node, child in enumerate(side)):
        return False
    return all(0 <= feature < features for feature in split)


@dataclass(frozen=True, slots=True)
class Thresholds:
    alert: float
    uncertain: float


@dataclass(slots=True)
class Scores:
    raw: np.ndarray
    calibrated: np.ndarray
    category: np.ndarray
    category_confidence: np.ndarray


class Bundle:
    def __init__(
        self,
        manifest: dict[str, Any],
        detector: lgb.Booster,
        categorizer: lgb.Booster | None,
    ) -> None:
        self.manifest = manifest
        self.detector = detector
        self.categorizer = categorizer
        self.features: list[str] = list(manifest["features"])
        calibration = manifest["calibration"]
        self._cal_x = np.asarray(calibration["x"], dtype=np.float64)
        self._cal_y = np.asarray(calibration["y"], dtype=np.float64)
        self.thresholds = Thresholds(**manifest["thresholds"])
        self.categories: list[str] = list(manifest.get("categories", []))

    @property
    def version(self) -> str:
        return str(self.manifest["model_version"])

    def matrix(self, frame: pd.DataFrame) -> np.ndarray:
        missing = [f for f in self.features if f not in frame.columns]
        if missing:
            raise schema.SchemaError(f"flows lack model features: {', '.join(missing)}")
        return frame[self.features].to_numpy(dtype=np.float32)

    def calibrate(self, raw: np.ndarray) -> np.ndarray:
        # Isotonic regression predicts by linear interpolation between its fitted points and
        # clips outside them, which np.interp reproduces exactly.
        calibrated: np.ndarray = np.interp(raw, self._cal_x, self._cal_y)
        return calibrated

    def score(self, frame: pd.DataFrame) -> Scores:
        x = self.matrix(frame)
        raw = np.asarray(self.detector.predict(x), dtype=np.float64)
        calibrated = self.calibrate(raw)
        if self.categorizer is not None and self.categories:
            probabilities = np.asarray(self.categorizer.predict(x), dtype=np.float64)
            best = probabilities.argmax(axis=1)
            category = np.asarray(self.categories, dtype=object)[best]
            confidence = probabilities[np.arange(len(best)), best]
        else:
            category = np.full(len(raw), None, dtype=object)
            confidence = np.full(len(raw), np.nan)
        return Scores(raw, calibrated, category, confidence)

    def contributions(self, frame: pd.DataFrame, top: int = 8) -> list[list[dict[str, Any]]]:
        """Per-flow TreeSHAP contributions to the detector's log-odds, largest magnitude first."""
        x = self.matrix(frame)
        values = np.asarray(self.detector.predict(x, pred_contrib=True))
        out = []
        for row, contrib in zip(x, values[:, :-1], strict=True):
            order = np.argsort(-np.abs(contrib))[:top]
            out.append(
                [
                    {
                        "feature": self.features[i],
                        "value": float(row[i]),
                        "contribution": float(contrib[i]),
                    }
                    for i in order
                ]
            )
        return out

    def save(self, directory: Path) -> None:
        directory.mkdir(parents=True, exist_ok=True)
        files = {DETECTOR_FILE: self.detector.model_to_string().encode()}
        if self.categorizer is not None:
            files[CATEGORIZER_FILE] = self.categorizer.model_to_string().encode()
        for name, data in files.items():
            (directory / name).write_bytes(data)
        manifest = dict(self.manifest)
        manifest["format"] = BUNDLE_FORMAT
        manifest["files"] = {name: sha256_bytes(data) for name, data in files.items()}
        (directory / MANIFEST_FILE).write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, directory: Path) -> Bundle:
        manifest_path = directory / MANIFEST_FILE
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise BundleError(f"cannot read {manifest_path}: {exc}") from exc
        if manifest.get("format") != BUNDLE_FORMAT:
            raise BundleError(f"unsupported bundle format {manifest.get('format')!r}")
        if manifest.get("schema") != {"name": schema.SCHEMA_NAME, "version": schema.SCHEMA_VERSION}:
            raise BundleError("bundle was trained on a different feature schema")

        texts: dict[str, str] = {}
        for name, expected in manifest.get("files", {}).items():
            if name not in (DETECTOR_FILE, CATEGORIZER_FILE):
                raise BundleError(f"unexpected file in manifest: {name}")
            data = (directory / name).read_bytes()
            if sha256_bytes(data) != expected:
                raise BundleError(f"{name} does not match its recorded SHA-256")
            texts[name] = data.decode()
        if DETECTOR_FILE not in texts:
            raise BundleError("bundle has no detector model")

        detector = _load_booster(texts[DETECTOR_FILE], DETECTOR_FILE)
        categorizer = (
            _load_booster(texts[CATEGORIZER_FILE], CATEGORIZER_FILE)
            if CATEGORIZER_FILE in texts
            else None
        )
        return cls(manifest, detector, categorizer)
