"""Logistic regression, trained from scratch with batch gradient descent (numpy only; no
scikit-learn). This is the "XGBoost risk-priority" slot from the synopsis's ML strategy table,
substituted with a model this environment can actually train and test without extra dependencies;
swapping in a gradient-boosted tree is a drop-in replacement once that library is available.

For a linear model, SHAP's additive attribution has a closed form: contribution_i = weight_i *
(x_i - mean_i). `explain()` returns exactly that (not an approximation), so "SHAP-style
explainability" here is literally correct, not just SHAP-flavored.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from app.ml.priority_data import COLUMNS, training_data


def _standardize(X: np.ndarray, mean: np.ndarray, std: np.ndarray) -> np.ndarray:
    return (X - mean) / std


@dataclass
class Explanation:
    prediction: float
    contributions: dict[str, float]
    base_value: float


class PriorityModel:
    def __init__(self, lr: float = 0.5, epochs: int = 2000, l2: float = 0.01, seed: int = 0):
        self.lr, self.epochs, self.l2 = lr, epochs, l2
        self.rng = np.random.default_rng(seed)
        self.weights: np.ndarray | None = None
        self.bias = 0.0
        self.mean: np.ndarray | None = None
        self.std: np.ndarray | None = None

    def fit(self, X: np.ndarray, y: np.ndarray) -> "PriorityModel":
        X, y = np.asarray(X, dtype=float), np.asarray(y, dtype=float)
        self.mean, self.std = X.mean(axis=0), X.std(axis=0)
        self.std[self.std == 0] = 1.0
        Xs = _standardize(X, self.mean, self.std)
        n, d = Xs.shape
        self.weights = np.zeros(d)
        self.bias = 0.0
        for _ in range(self.epochs):
            z = Xs @ self.weights + self.bias
            p = 1.0 / (1.0 + np.exp(-z))
            grad_w = Xs.T @ (p - y) / n + self.l2 * self.weights
            grad_b = float(np.mean(p - y))
            self.weights -= self.lr * grad_w
            self.bias -= self.lr * grad_b
        return self

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        Xs = _standardize(np.asarray(X, dtype=float), self.mean, self.std)
        return 1.0 / (1.0 + np.exp(-(Xs @ self.weights + self.bias)))

    def explain(self, x: np.ndarray, feature_names: list[str]) -> Explanation:
        xs = _standardize(np.asarray(x, dtype=float), self.mean, self.std)
        contrib = self.weights * xs
        base = float(self.bias)  # contributions + base, passed through sigmoid, recover the prediction
        pred = float(1.0 / (1.0 + np.exp(-(contrib.sum() + base))))
        return Explanation(pred, dict(zip(feature_names, contrib.tolist())), base)

    def accuracy(self, X: np.ndarray, y: np.ndarray) -> float:
        return float(np.mean((self.predict_proba(X) >= 0.5) == y))


_MODEL: PriorityModel | None = None


def get_trained_model() -> PriorityModel:
    """Process-local singleton: trains once (sub-second on this dataset size) and is reused."""
    global _MODEL
    if _MODEL is None:
        X, y = training_data()
        _MODEL = PriorityModel().fit(X, y)
    return _MODEL


_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_EVID_RANK = {"verified": 3, "observed": 2, "detected": 1, "suspected": 0}


def finding_to_features(f) -> np.ndarray:
    return np.array([_SEV_RANK.get(f.severity, 0), _EVID_RANK.get(f.evidence_level, 0),
                     1.0 if f.category == "secret" else 0.0,
                     1.0 if f.category == "smart_contract" else 0.0,
                     1.0 if f.category == "sca" else 0.0,
                     1.0 if f.confidence == "high" else 0.0,
                     1.0 if f.cwe else 0.0])


def prioritize(findings: list) -> list[dict]:
    """Returns one entry per finding: model probability + the top linear contributions."""
    if not findings:
        return []
    model = get_trained_model()
    X = np.array([finding_to_features(f) for f in findings])
    probs = model.predict_proba(X)
    out = []
    for f, x, p in zip(findings, X, probs):
        exp = model.explain(x, COLUMNS)
        top = sorted(exp.contributions.items(), key=lambda kv: -abs(kv[1]))[:3]
        out.append({"fingerprint": f.fingerprint, "priority_score": round(float(p), 4),
                   "top_factors": [{"feature": k, "contribution": round(v, 4)} for k, v in top]})
    return sorted(out, key=lambda r: -r["priority_score"])
