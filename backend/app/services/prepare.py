"""Scan workspace lifecycle: quarantine -> safe extract -> (profile, plan, analyze) -> destroy.
No DB or Celery imports, so it is easy to test. The workspace is ALWAYS destroyed."""
from __future__ import annotations

import os
import shutil
import tempfile
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

from app.services.extractor import extract_zip
from app.services.planner import plan_analyzers
from app.services.profiler import profile_project
from app.services.zip_validator import UnsafeArchive


@contextmanager
def scan_workspace(artifact_path: str, settings: Any):
    quarantine = os.path.realpath(os.path.join(settings.artifact_dir, "quarantine"))
    src = os.path.realpath(artifact_path)
    if os.path.commonpath([quarantine, src]) != quarantine:
        raise UnsafeArchive("artifact is not inside quarantine")
    os.makedirs(settings.workspace_dir, mode=0o700, exist_ok=True)
    work = tempfile.mkdtemp(prefix="scan-", dir=settings.workspace_dir)
    try:
        os.chmod(work, 0o700)
        src_dir = os.path.join(work, "src")
        stats = extract_zip(src, src_dir, settings)
        yield SimpleNamespace(src=src_dir, work=work, stats=stats)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def profile_workspace(ws: Any) -> dict:
    profile = profile_project(ws.src)
    return {"extraction": ws.stats, "profile": profile, "analyzer_plan": plan_analyzers(profile)}


def prepare_scan(artifact_path: str, settings: Any) -> dict:
    with scan_workspace(artifact_path, settings) as ws:
        return profile_workspace(ws)
