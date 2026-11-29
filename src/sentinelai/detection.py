"""Turn model scores into verdicts, severities and detection events.

A verdict records what the model concluded, never what happened: `model_alert` means the
calibrated score reached the alert threshold chosen on validation data. Only an analyst review can
mark an event `confirmed`. The severity policy is documented in docs/detection.md.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import numpy as np
import pandas as pd

from sentinelai import schema
from sentinelai.model import Bundle, Thresholds

# Severity by predicted attack category, reflecting the impact class of the behaviour:
# confirmed-host-compromise indicators rank above availability attacks, which rank above
# guessing attempts whose success the flow record cannot show.
CATEGORY_SEVERITY: dict[str, str] = {
    "infiltration": "critical",
    "bot": "high",
    "web_attack": "high",
    "dos": "high",
    "ddos": "high",
    "brute_force": "medium",
}
DEFAULT_SEVERITY = "medium"


def verdicts(calibrated: np.ndarray, thresholds: Thresholds) -> np.ndarray:
    out = np.full(len(calibrated), "benign", dtype=object)
    out[calibrated >= thresholds.uncertain] = "uncertain"
    out[calibrated >= thresholds.alert] = "model_alert"
    return out


def severity(verdict: str, category: str | None) -> str:
    if verdict == "uncertain":
        return "low"
    return CATEGORY_SEVERITY.get(category or "", DEFAULT_SEVERITY)


def build_events(
    flows: pd.DataFrame,
    flow_ids: list[str],
    verdict: np.ndarray,
    scores: Any,
    bundle: Bundle,
    run_id: str,
    source: str,
) -> list[dict[str, Any]]:
    """Create event rows for every flow whose verdict is not benign."""
    selected = np.flatnonzero(verdict != "benign")
    if len(selected) == 0:
        return []
    subset = flows.iloc[selected]
    attributions = bundle.contributions(subset)
    feature_columns = [name for name in schema.FEATURE_NAMES if name != "timestamp"]
    feature_rows = subset[feature_columns].astype("float64").to_dict("records")
    observed = [ts.strftime("%Y-%m-%d %H:%M:%S") for ts in subset["timestamp"]]
    events = []
    for position, row_index in enumerate(selected):
        v = str(verdict[row_index])
        category = scores.category[row_index]
        confidence = scores.category_confidence[row_index]
        events.append(
            {
                "event_id": str(uuid.uuid4()),
                "flow_id": flow_ids[row_index],
                "run_id": run_id,
                "observed_at": observed[position],
                "verdict": v,
                "score": float(scores.calibrated[row_index]),
                "raw_score": float(scores.raw[row_index]),
                "threshold": bundle.thresholds.alert,
                "predicted_category": category,
                "category_confidence": None if np.isnan(confidence) else float(confidence),
                "severity": severity(v, category),
                "model_version": bundle.version,
                "source": source,
                "review_status": "new",
                "features": json.dumps(feature_rows[position]),
                "attributions": json.dumps(attributions[position]),
            }
        )
    return events
