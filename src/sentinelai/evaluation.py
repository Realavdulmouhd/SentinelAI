"""Detection metrics, curves and calibration measures for binary attack scores."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn import metrics as skm

CURVE_POINTS = 200


def expected_calibration_error(y_true: np.ndarray, scores: np.ndarray, bins: int = 15) -> float:
    edges = np.linspace(0.0, 1.0, bins + 1)
    index = np.clip(np.digitize(scores, edges[1:-1]), 0, bins - 1)
    total = len(scores)
    error = 0.0
    for b in range(bins):
        mask = index == b
        if mask.any():
            error += mask.sum() / total * abs(y_true[mask].mean() - scores[mask].mean())
    return float(error)


def reliability(y_true: np.ndarray, scores: np.ndarray, bins: int = 15) -> list[dict[str, float]]:
    edges = np.linspace(0.0, 1.0, bins + 1)
    index = np.clip(np.digitize(scores, edges[1:-1]), 0, bins - 1)
    out = []
    for b in range(bins):
        mask = index == b
        if mask.any():
            out.append(
                {
                    "bin_low": float(edges[b]),
                    "bin_high": float(edges[b + 1]),
                    "mean_score": float(scores[mask].mean()),
                    "observed_rate": float(y_true[mask].mean()),
                    "count": int(mask.sum()),
                }
            )
    return out


def _thin(*arrays: np.ndarray) -> list[np.ndarray]:
    # Curves on millions of flows have millions of points; an evenly spaced subset keeps the
    # experiment record small while preserving the shape, including both end points.
    n = len(arrays[0])
    if n <= CURVE_POINTS:
        return list(arrays)
    keep = np.unique(np.linspace(0, n - 1, CURVE_POINTS).round().astype(int))
    return [a[keep] for a in arrays]


def binary_metrics(y_true: np.ndarray, scores: np.ndarray, threshold: float) -> dict[str, Any]:
    predicted = scores >= threshold
    tn, fp, fn, tp = skm.confusion_matrix(y_true, predicted, labels=[0, 1]).ravel()
    negatives, positives = tn + fp, tp + fn
    fpr = fp / negatives if negatives else 0.0
    return {
        "threshold": float(threshold),
        "support": {"benign": int(negatives), "attack": int(positives)},
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "precision": float(skm.precision_score(y_true, predicted, zero_division=0)),
        "recall": float(skm.recall_score(y_true, predicted, zero_division=0)),
        "f1": float(skm.f1_score(y_true, predicted, zero_division=0)),
        "macro_f1": float(skm.f1_score(y_true, predicted, average="macro", zero_division=0)),
        "false_positive_rate": float(fpr),
        "false_negative_rate": float(fn / positives) if positives else 0.0,
        "false_alerts_per_million_benign": float(fpr * 1e6),
        "balanced_accuracy": float(skm.balanced_accuracy_score(y_true, predicted)),
        "mcc": float(skm.matthews_corrcoef(y_true, predicted)),
        "accuracy": float(skm.accuracy_score(y_true, predicted)),
    }


def ranking_metrics(y_true: np.ndarray, scores: np.ndarray) -> dict[str, Any]:
    fpr, tpr, roc_thresholds = skm.roc_curve(y_true, scores)
    precision, recall, _ = skm.precision_recall_curve(y_true, scores)
    fpr, tpr, roc_thresholds = _thin(fpr, tpr, roc_thresholds)
    precision, recall = _thin(precision, recall)
    return {
        "roc_auc": float(skm.roc_auc_score(y_true, scores)),
        "pr_auc": float(skm.average_precision_score(y_true, scores)),
        "roc_curve": {"fpr": fpr.tolist(), "tpr": tpr.tolist()},
        "pr_curve": {"precision": precision.tolist(), "recall": recall.tolist()},
    }


def threshold_sweep(y_true: np.ndarray, scores: np.ndarray) -> list[dict[str, float]]:
    rows = []
    negatives = max(int((y_true == 0).sum()), 1)
    positives = max(int((y_true == 1).sum()), 1)
    for threshold in np.concatenate([np.linspace(0.05, 0.95, 19), [0.99, 0.999]]):
        predicted = scores >= threshold
        fp = int((predicted & (y_true == 0)).sum())
        tp = int((predicted & (y_true == 1)).sum())
        rows.append(
            {
                "threshold": float(threshold),
                "recall": tp / positives,
                "false_positive_rate": fp / negatives,
                "alerts": tp + fp,
            }
        )
    return rows


def per_category_recall(
    categories: np.ndarray, scores: np.ndarray, threshold: float
) -> list[dict[str, Any]]:
    out = []
    for category in sorted(set(categories.tolist())):
        mask = categories == category
        detected = scores[mask] >= threshold
        out.append(
            {
                "category": category,
                "support": int(mask.sum()),
                "flagged_fraction": float(detected.mean()),
            }
        )
    return out


def threshold_for_fpr(y_true: np.ndarray, scores: np.ndarray, target_fpr: float) -> float:
    """Lowest threshold whose false-positive rate on (y_true, scores) does not exceed target."""
    benign = np.sort(scores[y_true == 0])[::-1]
    if len(benign) == 0:
        return 0.5
    allowed = int(np.floor(target_fpr * len(benign)))
    # A threshold strictly above the (allowed + 1)-th highest benign score admits at most
    # `allowed` false positives; nextafter avoids admitting tied scores.
    if allowed >= len(benign):
        return float(benign[-1])
    return float(np.nextafter(benign[allowed], np.inf))
