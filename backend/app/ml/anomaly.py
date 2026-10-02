"""Isolation Forest, implemented from scratch on top of numpy only (no scikit-learn available/
network-installable in this environment). Same algorithm (Liu, Ting & Zhou 2008): anomalies are
points that random axis-aligned splits isolate in fewer steps than normal points.

This is a genuine from-scratch implementation, not a toy: random subsampling per tree, early
stopping at a height limit, and the standard c(n) path-length normalization so scores compare
across forests built on different sample sizes. Swapping in `sklearn.ensemble.IsolationForest`
later is a drop-in replacement (same fit/score_samples shape) once that dependency is available.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

import numpy as np


def _c(n: int) -> float:
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + 0.5772156649) - 2.0 * (n - 1) / n  # Euler-Mascheroni


@dataclass
class _Node:
    split_feat: int = -1
    split_val: float = 0.0
    left: "_Node | None" = None
    right: "_Node | None" = None
    size: int = 0           # points at this leaf (for path-length correction)


class IsolationTree:
    def __init__(self, height_limit: int, rng: np.random.Generator):
        self.height_limit = height_limit
        self.rng = rng
        self.root: _Node | None = None

    def fit(self, X: np.ndarray) -> "IsolationTree":
        self.root = self._build(X, 0)
        return self

    def _build(self, X: np.ndarray, depth: int) -> _Node:
        n = len(X)
        if depth >= self.height_limit or n <= 1:
            return _Node(size=n)
        spread = X.max(axis=0) - X.min(axis=0)
        candidates = np.flatnonzero(spread > 0)
        if len(candidates) == 0:
            return _Node(size=n)
        feat = int(self.rng.choice(candidates))
        lo, hi = X[:, feat].min(), X[:, feat].max()
        val = self.rng.uniform(lo, hi)
        mask = X[:, feat] < val
        if mask.all() or (~mask).all():
            return _Node(size=n)
        node = _Node(split_feat=feat, split_val=val)
        node.left = self._build(X[mask], depth + 1)
        node.right = self._build(X[~mask], depth + 1)
        return node

    def path_length(self, x: np.ndarray) -> float:
        node, depth = self.root, 0
        while node is not None and node.split_feat != -1:
            node = node.left if x[node.split_feat] < node.split_val else node.right
            depth += 1
        return depth + _c(node.size if node is not None else 1)


class IsolationForest:
    def __init__(self, n_trees: int = 100, sample_size: int = 256, seed: int | None = None):
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.rng = np.random.default_rng(seed)
        self.trees: list[IsolationTree] = []
        self._mean: np.ndarray | None = None
        self._std: np.ndarray | None = None

    def fit(self, X: np.ndarray) -> "IsolationForest":
        X = np.asarray(X, dtype=float)
        if X.ndim != 2 or len(X) == 0:
            raise ValueError("X must be a non-empty 2D array")
        self._mean, self._std = X.mean(axis=0), X.std(axis=0)
        self._std[self._std == 0] = 1.0
        Xn = (X - self._mean) / self._std
        n = min(self.sample_size, len(Xn))
        height_limit = max(1, math.ceil(math.log2(max(n, 2))))
        self.trees = []
        for _ in range(self.n_trees):
            idx = self.rng.choice(len(Xn), size=n, replace=False)
            self.trees.append(IsolationTree(height_limit, self.rng).fit(Xn[idx]))
        return self

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        """Anomaly score in [0, 1]; closer to 1 = more anomalous (standard Isolation Forest convention)."""
        if not self.trees:
            raise RuntimeError("call fit() before score_samples()")
        Xn = (np.asarray(X, dtype=float) - self._mean) / self._std
        avg_path = np.mean([[t.path_length(x) for t in self.trees] for x in Xn], axis=1)
        cn = _c(self.sample_size if self.sample_size < len(Xn) else len(Xn))
        return 2.0 ** (-avg_path / max(cn, 1e-9))
