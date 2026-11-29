"""Time-blocked train/validation/test partitions.

Flows are grouped into fixed time blocks per capture day and whole blocks are assigned to one
partition, so flows that share a connection burst or an attack second never straddle partitions.
Blocks containing attack traffic and benign-only blocks are permuted separately, which keeps every
attack category present in each partition when it spans enough blocks.

Blocks from the same attack campaign still appear in more than one partition. Results on these
splits therefore measure detection of known campaigns; generalisation to unseen campaigns and
networks requires the cross-day and cross-dataset protocols in docs/plan.md.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

from sentinelai import schema

TRAIN, VALIDATION, TEST = "train", "validation", "test"


@dataclass(frozen=True, slots=True)
class SplitConfig:
    block_seconds: int = 60
    train_fraction: float = 0.6
    validation_fraction: float = 0.2
    seed: int = 20260101
    # When set (YYYY-MM-DD), every flow of that capture day is test data and the remaining days
    # are divided into train and validation blocks. This measures detection of attack campaigns
    # absent from training.
    holdout_date: str | None = None

    def __post_init__(self) -> None:
        if self.block_seconds <= 0:
            raise ValueError("block_seconds must be positive")
        if not 0 < self.train_fraction < 1 or not 0 < self.validation_fraction < 1:
            raise ValueError("fractions must lie in (0, 1)")
        if self.train_fraction + self.validation_fraction >= 1:
            raise ValueError("train and validation fractions must leave room for a test set")


def block_ids(timestamps: pd.Series, block_seconds: int) -> np.ndarray:
    seconds = timestamps.astype("datetime64[s]").astype("int64").to_numpy()
    return seconds // block_seconds


def assign(frame: pd.DataFrame, config: SplitConfig) -> np.ndarray:
    """Return the partition name for every row of `frame`."""
    if config.holdout_date is not None:
        held = (frame["timestamp"].dt.strftime("%Y-%m-%d") == config.holdout_date).to_numpy()
        if not held.any():
            raise ValueError(f"no flows on holdout date {config.holdout_date}")
        rest = frame[~held]
        share = config.train_fraction / (config.train_fraction + config.validation_fraction)
        inner = SplitConfig(
            block_seconds=config.block_seconds,
            train_fraction=share * 0.999,
            validation_fraction=(1 - share) * 0.999,
            seed=config.seed,
        )
        out = np.full(len(frame), TEST, dtype=object)
        inner_assignment = assign(rest, inner)
        # The 0.001 left for a nested test set is folded into validation.
        inner_assignment[inner_assignment == TEST] = VALIDATION
        out[~held] = inner_assignment
        return out
    blocks = block_ids(frame["timestamp"], config.block_seconds)
    is_attack = (frame[schema.CATEGORY] != schema.BENIGN).to_numpy()
    attack_blocks = np.unique(blocks[is_attack])
    benign_blocks = np.setdiff1d(np.unique(blocks), attack_blocks)

    rng = np.random.default_rng(config.seed)
    mapping: dict[int, str] = {}
    for group in (attack_blocks, benign_blocks):
        order = rng.permutation(group)
        n_train = round(len(order) * config.train_fraction)
        n_validation = round(len(order) * config.validation_fraction)
        for index, block in enumerate(order):
            if index < n_train:
                mapping[int(block)] = TRAIN
            elif index < n_train + n_validation:
                mapping[int(block)] = VALIDATION
            else:
                mapping[int(block)] = TEST
    return pd.Series(blocks).map(mapping).to_numpy(dtype=object)
