"""Baseline training: logistic regression, random forest and LightGBM on time-blocked splits.

Model selection, early stopping, calibration and threshold choice use the validation partition
only. The test partition is scored once per model after all choices are fixed.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import importlib.metadata
import os
import platform
import resource
import subprocess
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import lightgbm as lgb
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.isotonic import IsotonicRegression
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler

from sentinelai import evaluation, schema, splits
from sentinelai.model import Bundle

DETECTOR_MODEL = "lightgbm"


@dataclass(frozen=True, slots=True)
class TrainConfig:
    split: splits.SplitConfig = field(default_factory=splits.SplitConfig)
    alert_fpr: float = 1e-3
    uncertain_fpr: float = 1e-2
    seed: int = 7
    lr_max_rows: int = 400_000
    rf_max_rows: int = 1_000_000
    include_random_forest: bool = True
    exclude_features: tuple[str, ...] = ()
    threads: int = os.cpu_count() or 1


def _signed_log1p(x: np.ndarray) -> np.ndarray:
    scaled: np.ndarray = np.sign(x) * np.log1p(np.abs(x))
    return scaled


def _subsample(n: int, limit: int, rng: np.random.Generator) -> np.ndarray:
    return np.arange(n) if n <= limit else np.sort(rng.choice(n, size=limit, replace=False))


def _git_commit() -> str | None:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],  # noqa: S607 - git is resolved from PATH by design
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() or None


def _environment(threads: int) -> dict[str, Any]:
    packages = ["lightgbm", "scikit-learn", "numpy", "pandas"]
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "threads": threads,
        "packages": {p: importlib.metadata.version(p) for p in packages},
        "git_commit": _git_commit(),
    }


def _peak_rss_mb() -> float:
    # ru_maxrss is reported in kilobytes on Linux.
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024


def _evaluate_scores(
    y: np.ndarray, categories: np.ndarray, scores: np.ndarray, threshold: float
) -> dict[str, Any]:
    return {
        **evaluation.ranking_metrics(y, scores),
        "at_threshold": evaluation.binary_metrics(y, scores, threshold),
        "per_category": evaluation.per_category_recall(categories, scores, threshold),
        "threshold_sweep": evaluation.threshold_sweep(y, scores),
    }


def train(
    frame: pd.DataFrame,
    output: Path,
    config: TrainConfig,
    dataset: dict[str, Any],
) -> dict[str, Any]:
    """Train baselines on `frame`, write the LightGBM bundle to `output`, return the record."""
    schema.validate(frame)
    dataset = {**dataset, "split": asdict(config.split)}
    started = time.perf_counter()
    rng = np.random.default_rng(config.seed)

    partition = splits.assign(frame, config.split)
    parts = {
        name: frame[partition == name] for name in (splits.TRAIN, splits.VALIDATION, splits.TEST)
    }
    train_df, val_df, test_df = parts[splits.TRAIN], parts[splits.VALIDATION], parts[splits.TEST]
    for name in (splits.TRAIN, splits.VALIDATION):
        if parts[name][schema.CATEGORY].eq(schema.BENIGN).all():
            raise ValueError(f"{name} partition contains no attack flows")

    unknown = set(config.exclude_features) - set(schema.MODEL_FEATURES)
    if unknown:
        raise ValueError(f"cannot exclude unknown features: {sorted(unknown)}")
    candidate = [f for f in schema.MODEL_FEATURES if f not in config.exclude_features]
    variances = train_df[candidate].astype("float64").var()
    constant = sorted(variances[variances == 0].index.tolist())
    features = [f for f in candidate if f not in constant]

    def xy(part: pd.DataFrame) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        y = (part[schema.CATEGORY] != schema.BENIGN).to_numpy(dtype=np.int8)
        return part[features].to_numpy(dtype=np.float32), y, part[schema.CATEGORY].to_numpy()

    x_train, y_train, _ = xy(train_df)
    x_val, y_val, _ = xy(val_df)
    x_test, y_test, c_test = xy(test_df)

    models: dict[str, Any] = {}

    # Logistic regression on log-scaled features: the linear reference point.
    t0 = time.perf_counter()
    idx = _subsample(len(x_train), config.lr_max_rows, rng)
    lr = make_pipeline(
        FunctionTransformer(_signed_log1p),
        StandardScaler(),
        LogisticRegression(max_iter=500),
    )
    lr.fit(x_train[idx], y_train[idx])
    lr_seconds = time.perf_counter() - t0
    models["logistic_regression"] = {
        "train_rows": len(idx),
        "train_seconds": lr_seconds,
        "test": _evaluate_scores(y_test, c_test, lr.predict_proba(x_test)[:, 1], 0.5),
    }

    if config.include_random_forest:
        t0 = time.perf_counter()
        idx = _subsample(len(x_train), config.rf_max_rows, rng)
        rf = RandomForestClassifier(
            n_estimators=100,
            min_samples_leaf=5,
            max_samples=0.25,
            n_jobs=config.threads,
            random_state=config.seed,
        )
        rf.fit(x_train[idx], y_train[idx])
        models["random_forest"] = {
            "train_rows": len(idx),
            "train_seconds": time.perf_counter() - t0,
            "test": _evaluate_scores(y_test, c_test, rf.predict_proba(x_test)[:, 1], 0.5),
        }

    params = {
        "objective": "binary",
        "learning_rate": 0.1,
        "num_leaves": 63,
        "min_data_in_leaf": 50,
        "feature_fraction": 0.9,
        "seed": config.seed,
        "deterministic": True,
        "num_threads": config.threads,
        "verbosity": -1,
    }
    t0 = time.perf_counter()
    detector = lgb.train(
        params,
        lgb.Dataset(x_train, y_train, feature_name=features, free_raw_data=False),
        num_boost_round=400,
        valid_sets=[lgb.Dataset(x_val, y_val, feature_name=features)],
        callbacks=[lgb.early_stopping(30, verbose=False)],
    )
    lgb_seconds = time.perf_counter() - t0

    raw_val = np.asarray(detector.predict(x_val), dtype=np.float64)
    isotonic = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
    isotonic.fit(raw_val, y_val)
    cal_val = isotonic.predict(raw_val)
    alert = evaluation.threshold_for_fpr(y_val, cal_val, config.alert_fpr)
    uncertain = min(evaluation.threshold_for_fpr(y_val, cal_val, config.uncertain_fpr), alert)

    t0 = time.perf_counter()
    raw_test = np.asarray(detector.predict(x_test), dtype=np.float64)
    inference_seconds = time.perf_counter() - t0
    cal_test = isotonic.predict(raw_test)

    lgb_record = {
        "train_rows": len(x_train),
        "train_seconds": lgb_seconds,
        "best_iteration": detector.best_iteration,
        "test": _evaluate_scores(y_test, c_test, cal_test, alert),
        "test_raw_at_0_5": evaluation.binary_metrics(y_test, raw_test, 0.5),
        "calibration": {
            "ece_raw": evaluation.expected_calibration_error(y_test, raw_test),
            "ece_calibrated": evaluation.expected_calibration_error(y_test, cal_test),
            "reliability_raw": evaluation.reliability(y_test, raw_test),
            "reliability_calibrated": evaluation.reliability(y_test, cal_test),
        },
        "inference": {
            "flows": len(x_test),
            "seconds": inference_seconds,
            "microseconds_per_flow": inference_seconds / max(len(x_test), 1) * 1e6,
        },
        "feature_importance": [
            {"feature": f, "gain": float(g)}
            for g, f in sorted(
                zip(detector.feature_importance(importance_type="gain"), features, strict=True),
                reverse=True,
            )[:25]
        ],
    }
    models[DETECTOR_MODEL] = lgb_record

    # Categorizer: attack flows only, so its classes are the attack categories.
    train_attacks = train_df[train_df[schema.CATEGORY] != schema.BENIGN]
    val_attacks = val_df[val_df[schema.CATEGORY] != schema.BENIGN]
    test_attacks = test_df[test_df[schema.CATEGORY] != schema.BENIGN]
    categories = sorted(train_attacks[schema.CATEGORY].unique().tolist())
    categorizer = None
    categorizer_record: dict[str, Any] = {"categories": categories}
    if len(categories) >= 2:
        index = {c: i for i, c in enumerate(categories)}
        val_known = val_attacks[val_attacks[schema.CATEGORY].isin(categories)]
        categorizer = lgb.train(
            {**params, "objective": "multiclass", "num_class": len(categories)},
            lgb.Dataset(
                train_attacks[features].to_numpy(np.float32),
                train_attacks[schema.CATEGORY].map(index).to_numpy(),
                feature_name=features,
            ),
            num_boost_round=200,
            valid_sets=[
                lgb.Dataset(
                    val_known[features].to_numpy(np.float32),
                    val_known[schema.CATEGORY].map(index).to_numpy(),
                    feature_name=features,
                )
            ],
            callbacks=[lgb.early_stopping(20, verbose=False)],
        )
        known = test_attacks[test_attacks[schema.CATEGORY].isin(categories)]
        # Categories absent from training (for example on a held-out day) cannot be predicted;
        # they are reported instead of scored.
        categorizer_record["test_unseen_categories"] = sorted(
            set(test_attacks[schema.CATEGORY]) - set(categories)
        )
        categorizer_record["test_support"] = len(known)
        if len(known):
            probabilities = np.asarray(categorizer.predict(known[features].to_numpy(np.float32)))
            predicted = probabilities.reshape(len(known), len(categories)).argmax(axis=1)
            truth = known[schema.CATEGORY].map(index).to_numpy()
            categorizer_record["test_macro_f1"] = float(f1_score(truth, predicted, average="macro"))
            categorizer_record["test_confusion"] = confusion_matrix(
                truth, predicted, labels=list(range(len(categories)))
            ).tolist()

    benign_train = train_df[train_df[schema.CATEGORY] == schema.BENIGN][features]
    reference = {
        f: {
            "median": float(benign_train[f].median()),
            "p95": float(benign_train[f].quantile(0.95)),
        }
        for f in features
    }

    detector_text = detector.model_to_string()
    digest = hashlib.sha256(detector_text.encode()).hexdigest()[:8]
    created = dt.datetime.now(dt.UTC)
    model_version = f"lgbm-{created:%Y%m%d}-{digest}"
    experiment_id = str(uuid.uuid4())

    bundle = Bundle(
        {
            "model_version": model_version,
            "created_at": created.isoformat(),
            "experiment_id": experiment_id,
            "schema": {"name": schema.SCHEMA_NAME, "version": schema.SCHEMA_VERSION},
            "features": features,
            "calibration": {
                "method": "isotonic",
                "x": isotonic.X_thresholds_.tolist(),
                "y": isotonic.y_thresholds_.tolist(),
            },
            "thresholds": {"alert": alert, "uncertain": uncertain},
            "fpr_targets": {"alert": config.alert_fpr, "uncertain": config.uncertain_fpr},
            "categories": categories,
            "benign_reference": reference,
            "dataset": dataset,
        },
        detector,
        categorizer,
    )
    bundle.save(output)

    def partition_summary(part: pd.DataFrame) -> dict[str, Any]:
        return {
            "rows": len(part),
            "categories": part[schema.CATEGORY].value_counts().to_dict(),
        }

    return {
        "experiment_id": experiment_id,
        "kind": "baseline",
        "created_at": created.isoformat(),
        "model_version": model_version,
        "dataset": dataset,
        "schema": {"name": schema.SCHEMA_NAME, "version": schema.SCHEMA_VERSION},
        "config": {
            **{k: v for k, v in asdict(config).items() if k != "split"},
            "split": asdict(config.split),
        },
        "split": {
            "method": "holdout_day" if config.split.holdout_date else "time_blocked",
            "holdout_date": config.split.holdout_date,
            "partitions": {name: partition_summary(part) for name, part in parts.items()},
        },
        "features": {
            "used": features,
            "dropped_constant": constant,
            "excluded": list(config.exclude_features),
        },
        "thresholds": {"alert": alert, "uncertain": uncertain},
        "detector": DETECTOR_MODEL,
        "models": models,
        "categorizer": categorizer_record,
        "resources": {
            "total_seconds": time.perf_counter() - started,
            "peak_rss_mb": _peak_rss_mb(),
        },
        "environment": _environment(config.threads),
    }
