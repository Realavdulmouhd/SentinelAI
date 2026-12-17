"""Validation of experiment records before they enter the event store or the console."""

from __future__ import annotations

from typing import Any

from sentinelai import schema


class RecordError(ValueError):
    """An experiment record is incomplete or inconsistent."""


_REQUIRED = ("experiment_id", "created_at", "kind", "dataset", "schema", "config", "models")
_REQUIRED_TEST = ("roc_auc", "pr_auc", "at_threshold", "per_category")


def validate(record: dict[str, Any]) -> None:
    missing = [key for key in _REQUIRED if key not in record]
    if missing:
        raise RecordError(f"record lacks {', '.join(missing)}")
    if record["schema"] != {"name": schema.SCHEMA_NAME, "version": schema.SCHEMA_VERSION}:
        raise RecordError("record uses a different feature schema")
    if not isinstance(record["models"], dict) or not record["models"]:
        raise RecordError("record has no model results")
    for name, result in record["models"].items():
        test = result.get("test")
        if not isinstance(test, dict):
            raise RecordError(f"model {name!r} has no test results")
        absent = [key for key in _REQUIRED_TEST if key not in test]
        if absent:
            raise RecordError(f"model {name!r} test results lack {', '.join(absent)}")
        for key in ("roc_auc", "pr_auc"):
            value = test[key]
            if not isinstance(value, int | float) or not 0.0 <= value <= 1.0:
                raise RecordError(f"model {name!r} {key} must lie in [0, 1]")
    detector = record.get("detector")
    if detector is not None and detector not in record["models"]:
        raise RecordError(f"detector {detector!r} has no results")
