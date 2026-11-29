"""Model bundles: storage, integrity checks and scoring.

A bundle is a directory holding LightGBM text models and a `bundle.json` manifest. Text models and
JSON avoid pickle, so loading a bundle never executes code from the files. The manifest records the
SHA-256 of each model file, and loading fails if a file has changed.
"""

from __future__ import annotations

import hashlib
import json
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

        detector = lgb.Booster(model_str=texts[DETECTOR_FILE])
        categorizer = (
            lgb.Booster(model_str=texts[CATEGORIZER_FILE]) if CATEGORIZER_FILE in texts else None
        )
        return cls(manifest, detector, categorizer)
