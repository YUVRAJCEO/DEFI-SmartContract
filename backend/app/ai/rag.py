"""Minimal TF-IDF + cosine-similarity retrieval (numpy only). Standing in for the pgvector-backed
semantic search the synopsis specifies; the retrieval API (`retrieve(query, k)`) is the same shape,
so swapping in embeddings + pgvector later does not change any caller.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass

import numpy as np

from app.ai.corpus import CORPUS

_TOKEN = re.compile(r"[a-z0-9]+")


def tokenize(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


@dataclass
class Hit:
    doc_id: str
    title: str
    text: str
    score: float


class TfidfIndex:
    def __init__(self, docs: list[dict]):
        self.docs = docs
        self._vocab: dict[str, int] = {}
        self._matrix: np.ndarray | None = None
        self._build()

    def _build(self) -> None:
        token_lists = [tokenize(d["title"] + " " + d["text"] + " " + " ".join(d.get("tags", [])))
                      for d in self.docs]
        for toks in token_lists:
            for t in toks:
                self._vocab.setdefault(t, len(self._vocab))
        n, v = len(self.docs), len(self._vocab)
        tf = np.zeros((n, v))
        for i, toks in enumerate(token_lists):
            for t in toks:
                tf[i, self._vocab[t]] += 1
            if toks:
                tf[i] /= len(toks)
        df = (tf > 0).sum(axis=0)
        idf = np.log((1 + n) / (1 + df)) + 1
        self._matrix = tf * idf
        norms = np.linalg.norm(self._matrix, axis=1, keepdims=True)
        norms[norms == 0] = 1
        self._matrix = self._matrix / norms

    def _vectorize(self, text: str) -> np.ndarray:
        v = np.zeros(len(self._vocab))
        toks = tokenize(text)
        for t in toks:
            if t in self._vocab:
                v[self._vocab[t]] += 1
        if toks:
            v /= len(toks)
        norm = np.linalg.norm(v)
        return v if norm == 0 else v / norm

    def search(self, query: str, k: int = 3) -> list[Hit]:
        q = self._vectorize(query)
        sims = self._matrix @ q
        order = np.argsort(-sims)[:k]
        return [Hit(self.docs[i]["id"], self.docs[i]["title"], self.docs[i]["text"], float(sims[i]))
                for i in order if sims[i] > 0]


_INDEX: TfidfIndex | None = None


def get_index() -> TfidfIndex:
    global _INDEX
    if _INDEX is None:
        _INDEX = TfidfIndex(CORPUS)
    return _INDEX


def retrieve_for_rule(rule_id: str, title: str = "", k: int = 2) -> list[Hit]:
    """Exact tag match first (precise, cheap); TF-IDF fallback for anything not explicitly tagged."""
    exact = [d for d in CORPUS if rule_id in d.get("tags", [])]
    if exact:
        return [Hit(d["id"], d["title"], d["text"], 1.0) for d in exact[:k]]
    return get_index().search(f"{rule_id} {title}", k=k)
