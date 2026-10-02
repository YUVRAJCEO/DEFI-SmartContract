"""Hand-labeled synthetic training set for the finding-prioritization model.

Each row is a finding PROFILE (not a real finding) with an expert-assigned label: 1 = "an analyst
should investigate this first", 0 = "lower priority". Labels are domain judgment calls, independent
of app/intelligence/risk.py's formula, so the model is a genuinely separate signal rather than a
restatement of the deterministic engine. This is intentionally small and inspectable; replace with
real analyst-labeled triage history once the platform has some.

Features (all in [0,1] or small integers): severity_rank(0-4), evidence_rank(0-3), is_secret,
is_smart_contract, is_sca, confidence_high, has_cwe.
"""
from __future__ import annotations

import numpy as np

COLUMNS = ["severity_rank", "evidence_rank", "is_secret", "is_smart_contract", "is_sca",
          "confidence_high", "has_cwe"]

# fmt: off
_ROWS = [
    # severity, evidence, secret, sc, sca, conf_high, cwe -> label
    (4, 3, 0, 1, 0, 1, 1, 1), (4, 1, 0, 1, 0, 1, 1, 1), (4, 0, 0, 1, 0, 0, 1, 1),
    (4, 3, 1, 0, 0, 1, 1, 1), (4, 1, 1, 0, 0, 1, 1, 1), (4, 1, 0, 0, 1, 1, 1, 1),
    (3, 3, 0, 1, 0, 1, 1, 1), (3, 2, 0, 1, 0, 1, 1, 1), (3, 1, 1, 0, 0, 1, 1, 1),
    (3, 1, 0, 0, 1, 1, 1, 1), (3, 0, 0, 1, 0, 1, 1, 1), (3, 3, 0, 0, 0, 1, 1, 1),
    (3, 1, 0, 0, 0, 1, 1, 0), (3, 0, 0, 0, 1, 0, 1, 0), (3, 0, 1, 0, 0, 0, 0, 0),
    (2, 3, 0, 1, 0, 1, 1, 1), (2, 1, 0, 1, 0, 1, 0, 0), (2, 0, 0, 1, 0, 0, 0, 0),
    (2, 1, 0, 0, 1, 1, 1, 0), (2, 0, 0, 0, 1, 0, 1, 0), (2, 1, 0, 0, 0, 1, 0, 0),
    (2, 0, 0, 0, 0, 0, 0, 0), (2, 0, 0, 0, 0, 1, 1, 0), (2, 1, 0, 0, 0, 0, 0, 0),
    (1, 3, 0, 1, 0, 1, 0, 0), (1, 1, 0, 0, 0, 1, 0, 0), (1, 0, 0, 0, 1, 0, 0, 0),
    (1, 0, 0, 0, 0, 0, 0, 0), (1, 1, 0, 0, 0, 0, 1, 0), (1, 0, 0, 1, 0, 0, 0, 0),
    (0, 0, 0, 0, 0, 0, 0, 0), (0, 1, 0, 0, 0, 1, 0, 0), (0, 3, 0, 0, 0, 1, 0, 0),
    (4, 2, 0, 0, 0, 0, 1, 1), (4, 0, 1, 0, 0, 0, 1, 1), (3, 2, 1, 0, 0, 0, 1, 1),
    (3, 0, 0, 1, 0, 0, 0, 0), (2, 3, 1, 0, 0, 1, 1, 1), (2, 2, 0, 1, 0, 1, 1, 0),
    (1, 3, 1, 0, 0, 1, 1, 0), (0, 3, 1, 0, 0, 1, 1, 0),
]
# fmt: on


def training_data() -> tuple[np.ndarray, np.ndarray]:
    arr = np.array(_ROWS, dtype=float)
    return arr[:, :-1], arr[:, -1]
