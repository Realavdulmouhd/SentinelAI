"""Flow feature schema shared by dataset adapters, the detector and the event store.

Schema version 1 follows the CICFlowMeter feature set used by CSE-CIC-IDS2018. Column names are
canonical snake_case; adapters map source headers onto them. Units follow CICFlowMeter: durations
and inter-arrival times in microseconds, lengths in bytes.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

SCHEMA_NAME = "cicflowmeter"
SCHEMA_VERSION = 1


class SchemaError(ValueError):
    """A flow table does not satisfy the schema."""


@dataclass(frozen=True, slots=True)
class Feature:
    name: str
    source: str
    unit: str
    model_input: bool = True


# Identifier-like columns stay out of model input: destination ports and timestamps encode the
# testbed's attack schedule and service layout rather than flow behaviour.
FEATURES: tuple[Feature, ...] = (
    Feature("dst_port", "Dst Port", "port", model_input=False),
    Feature("protocol", "Protocol", "IANA number"),
    Feature("timestamp", "Timestamp", "datetime", model_input=False),
    Feature("flow_duration", "Flow Duration", "us"),
    Feature("tot_fwd_pkts", "Tot Fwd Pkts", "packets"),
    Feature("tot_bwd_pkts", "Tot Bwd Pkts", "packets"),
    Feature("totlen_fwd_pkts", "TotLen Fwd Pkts", "bytes"),
    Feature("totlen_bwd_pkts", "TotLen Bwd Pkts", "bytes"),
    Feature("fwd_pkt_len_max", "Fwd Pkt Len Max", "bytes"),
    Feature("fwd_pkt_len_min", "Fwd Pkt Len Min", "bytes"),
    Feature("fwd_pkt_len_mean", "Fwd Pkt Len Mean", "bytes"),
    Feature("fwd_pkt_len_std", "Fwd Pkt Len Std", "bytes"),
    Feature("bwd_pkt_len_max", "Bwd Pkt Len Max", "bytes"),
    Feature("bwd_pkt_len_min", "Bwd Pkt Len Min", "bytes"),
    Feature("bwd_pkt_len_mean", "Bwd Pkt Len Mean", "bytes"),
    Feature("bwd_pkt_len_std", "Bwd Pkt Len Std", "bytes"),
    Feature("flow_byts_s", "Flow Byts/s", "bytes/s"),
    Feature("flow_pkts_s", "Flow Pkts/s", "packets/s"),
    Feature("flow_iat_mean", "Flow IAT Mean", "us"),
    Feature("flow_iat_std", "Flow IAT Std", "us"),
    Feature("flow_iat_max", "Flow IAT Max", "us"),
    Feature("flow_iat_min", "Flow IAT Min", "us"),
    Feature("fwd_iat_tot", "Fwd IAT Tot", "us"),
    Feature("fwd_iat_mean", "Fwd IAT Mean", "us"),
    Feature("fwd_iat_std", "Fwd IAT Std", "us"),
    Feature("fwd_iat_max", "Fwd IAT Max", "us"),
    Feature("fwd_iat_min", "Fwd IAT Min", "us"),
    Feature("bwd_iat_tot", "Bwd IAT Tot", "us"),
    Feature("bwd_iat_mean", "Bwd IAT Mean", "us"),
    Feature("bwd_iat_std", "Bwd IAT Std", "us"),
    Feature("bwd_iat_max", "Bwd IAT Max", "us"),
    Feature("bwd_iat_min", "Bwd IAT Min", "us"),
    Feature("fwd_psh_flags", "Fwd PSH Flags", "count"),
    Feature("bwd_psh_flags", "Bwd PSH Flags", "count"),
    Feature("fwd_urg_flags", "Fwd URG Flags", "count"),
    Feature("bwd_urg_flags", "Bwd URG Flags", "count"),
    Feature("fwd_header_len", "Fwd Header Len", "bytes"),
    Feature("bwd_header_len", "Bwd Header Len", "bytes"),
    Feature("fwd_pkts_s", "Fwd Pkts/s", "packets/s"),
    Feature("bwd_pkts_s", "Bwd Pkts/s", "packets/s"),
    Feature("pkt_len_min", "Pkt Len Min", "bytes"),
    Feature("pkt_len_max", "Pkt Len Max", "bytes"),
    Feature("pkt_len_mean", "Pkt Len Mean", "bytes"),
    Feature("pkt_len_std", "Pkt Len Std", "bytes"),
    Feature("pkt_len_var", "Pkt Len Var", "bytes^2"),
    Feature("fin_flag_cnt", "FIN Flag Cnt", "count"),
    Feature("syn_flag_cnt", "SYN Flag Cnt", "count"),
    Feature("rst_flag_cnt", "RST Flag Cnt", "count"),
    Feature("psh_flag_cnt", "PSH Flag Cnt", "count"),
    Feature("ack_flag_cnt", "ACK Flag Cnt", "count"),
    Feature("urg_flag_cnt", "URG Flag Cnt", "count"),
    Feature("cwe_flag_count", "CWE Flag Count", "count"),
    Feature("ece_flag_cnt", "ECE Flag Cnt", "count"),
    Feature("down_up_ratio", "Down/Up Ratio", "ratio"),
    Feature("pkt_size_avg", "Pkt Size Avg", "bytes"),
    Feature("fwd_seg_size_avg", "Fwd Seg Size Avg", "bytes"),
    Feature("bwd_seg_size_avg", "Bwd Seg Size Avg", "bytes"),
    Feature("fwd_byts_b_avg", "Fwd Byts/b Avg", "bytes"),
    Feature("fwd_pkts_b_avg", "Fwd Pkts/b Avg", "packets"),
    Feature("fwd_blk_rate_avg", "Fwd Blk Rate Avg", "rate"),
    Feature("bwd_byts_b_avg", "Bwd Byts/b Avg", "bytes"),
    Feature("bwd_pkts_b_avg", "Bwd Pkts/b Avg", "packets"),
    Feature("bwd_blk_rate_avg", "Bwd Blk Rate Avg", "rate"),
    Feature("subflow_fwd_pkts", "Subflow Fwd Pkts", "packets"),
    Feature("subflow_fwd_byts", "Subflow Fwd Byts", "bytes"),
    Feature("subflow_bwd_pkts", "Subflow Bwd Pkts", "packets"),
    Feature("subflow_bwd_byts", "Subflow Bwd Byts", "bytes"),
    Feature("init_fwd_win_byts", "Init Fwd Win Byts", "bytes"),
    Feature("init_bwd_win_byts", "Init Bwd Win Byts", "bytes"),
    Feature("fwd_act_data_pkts", "Fwd Act Data Pkts", "packets"),
    Feature("fwd_seg_size_min", "Fwd Seg Size Min", "bytes"),
    Feature("active_mean", "Active Mean", "us"),
    Feature("active_std", "Active Std", "us"),
    Feature("active_max", "Active Max", "us"),
    Feature("active_min", "Active Min", "us"),
    Feature("idle_mean", "Idle Mean", "us"),
    Feature("idle_std", "Idle Std", "us"),
    Feature("idle_max", "Idle Max", "us"),
    Feature("idle_min", "Idle Min", "us"),
)

FEATURE_NAMES: tuple[str, ...] = tuple(f.name for f in FEATURES)
MODEL_FEATURES: tuple[str, ...] = tuple(f.name for f in FEATURES if f.model_input)
SOURCE_TO_CANONICAL: dict[str, str] = {f.source: f.name for f in FEATURES}

LABEL = "label"
CATEGORY = "category"
BENIGN = "benign"

# Columns that must not be negative. Initial window sizes are exempt because CICFlowMeter writes
# -1 when no packet was seen in that direction.
_NON_NEGATIVE: frozenset[str] = frozenset(
    {
        "flow_duration",
        "tot_fwd_pkts",
        "tot_bwd_pkts",
        "totlen_fwd_pkts",
        "totlen_bwd_pkts",
        "protocol",
        "dst_port",
    }
)


@dataclass(frozen=True, slots=True)
class ValidationReport:
    rows: int
    non_finite_rows: int
    negative_rows: int


def validate(frame: pd.DataFrame) -> ValidationReport:
    """Check columns, types and value ranges. Raises SchemaError on structural problems.

    Non-finite and negative values are counted rather than rejected: the adapter decides whether
    to drop the affected rows, and the counts are recorded with the run.
    """
    missing = [name for name in (*FEATURE_NAMES, LABEL, CATEGORY) if name not in frame.columns]
    if missing:
        raise SchemaError(f"missing columns: {', '.join(missing)}")
    if not pd.api.types.is_datetime64_any_dtype(frame["timestamp"]):
        raise SchemaError("timestamp must be a datetime column")
    numeric = [name for name in FEATURE_NAMES if name != "timestamp"]
    non_numeric = [n for n in numeric if not pd.api.types.is_numeric_dtype(frame[n])]
    if non_numeric:
        raise SchemaError(f"non-numeric feature columns: {', '.join(non_numeric)}")
    if frame["timestamp"].isna().any():
        raise SchemaError("timestamp contains missing values")
    if not frame["protocol"].isin([0, 1, 6, 17]).all():
        raise SchemaError("protocol outside {0, 1, 6, 17}")
    if not frame["dst_port"].between(0, 65535).all():
        raise SchemaError("dst_port outside 0-65535")

    values = frame[numeric].to_numpy(dtype=np.float64, copy=False)
    non_finite = ~np.isfinite(values).all(axis=1)
    negative = (frame[sorted(_NON_NEGATIVE)] < 0).any(axis=1).to_numpy()
    return ValidationReport(
        rows=len(frame),
        non_finite_rows=int(non_finite.sum()),
        negative_rows=int(negative.sum()),
    )
