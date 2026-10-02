"""Tiny detector framework: a detector is a function (src_dir) -> list[NormalizedFinding]."""
from __future__ import annotations

import os
from collections.abc import Callable, Iterator

from app.findings.schema import NormalizedFinding

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target", "vendor"}
MAX_BYTES = 1_000_000

Detector = Callable[[str], list[NormalizedFinding]]
REGISTRY: dict[str, Detector] = {}


def register(name: str):
    def deco(fn: Detector) -> Detector:
        REGISTRY[name] = fn
        return fn
    return deco


def iter_files(root: str) -> Iterator[tuple[str, str]]:
    """Yield (relative_path, text) for regular, non-symlink, reasonably small text files."""
    for dp, dns, fns in os.walk(root, followlinks=False):
        dns[:] = [d for d in dns if d not in SKIP_DIRS and not os.path.islink(os.path.join(dp, d))]
        for fn in fns:
            full = os.path.join(dp, fn)
            try:
                if os.path.islink(full) or os.path.getsize(full) > MAX_BYTES:
                    continue
                with open(full, "rb") as f:
                    data = f.read()
            except OSError:
                continue
            if b"\x00" in data[:4096]:
                continue
            yield os.path.relpath(full, root).replace(os.sep, "/"), data.decode("utf-8", "replace")


def run_all(root: str) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    for fn in REGISTRY.values():
        out.extend(fn(root))
    return out
