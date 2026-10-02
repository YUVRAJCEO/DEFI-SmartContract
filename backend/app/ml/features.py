"""Behavioral feature extraction, matching the synopsis's example feature list, so the anomaly
model operates on the same signals DeFiSentinel's own on-chain/runtime data would eventually
supply: transaction value, gas usage, function selector frequency, caller frequency, failed calls,
unique callers, transfer frequency, contract interactions, time-window statistics.

This module only shapes dict records into the numeric matrix the model expects; it does not source
real transaction data (that requires a chain indexer / Anvil trace capture, out of scope here).
"""
from __future__ import annotations

import numpy as np

FEATURE_NAMES = ["value_eth", "gas_used", "selector_freq", "caller_freq", "failed_rate",
                 "unique_callers", "transfer_freq", "calls_per_window"]


def to_matrix(records: list[dict]) -> np.ndarray:
    if not records:
        return np.zeros((0, len(FEATURE_NAMES)))
    return np.array([[float(r.get(k, 0.0)) for k in FEATURE_NAMES] for r in records])
