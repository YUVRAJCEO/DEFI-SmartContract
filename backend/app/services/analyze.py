"""ANALYZING stage: builtin detectors (always, in-process, static) + planned external engines
(sandboxed). Every engine reports an explicit status so gaps in coverage are never silent."""
from __future__ import annotations

import json
import os
import tempfile
from typing import Any, Callable

from app.findings.dedup import dedup
from app.findings.detectors import run_all as run_builtin
from app.findings.schema import NormalizedFinding
from app.services.engines import ENGINES, PLAN_TOOL_TO_ENGINE
from app.services.sandbox import SandboxPolicy, run_in_sandbox


MAX_OUTPUT_BYTES = 50 * 1024 * 1024  # engine output is untrusted


def _run_engine(key: str, src_dir: str, work_dir: str, settings: Any,
                runner: Callable) -> tuple[list[NormalizedFinding], dict]:
    eng = ENGINES[key]
    out_dir = tempfile.mkdtemp(prefix=f"out-{key}-", dir=work_dir)
    os.chmod(out_dir, 0o777)  # sandbox user (65534) must write here; parent workspace is 0700
    policy = SandboxPolicy(image=f"{settings.sandbox_image_prefix}{key}:{settings.sandbox_image_tag}",
                           memory_mb=eng.memory_mb, timeout_s=settings.engine_timeout_s)
    res = runner(policy, src_dir, eng.command, out_dir)
    if res.timed_out:
        return [], {"status": "failed", "detail": "timeout"}
    path = os.path.join(out_dir, eng.output_file)
    if not os.path.exists(path):
        return [], {"status": "failed", "detail": f"no output (exit {res.exit_code}): {res.stderr[:300]}"}
    if os.path.islink(path) or os.path.getsize(path) > MAX_OUTPUT_BYTES:
        return [], {"status": "failed", "detail": "engine output rejected (symlink or too large)"}
    try:
        with open(path, encoding="utf-8") as f:
            findings = eng.parser(json.load(f))
    except (ValueError, OSError, AttributeError, TypeError) as e:
        return [], {"status": "failed", "detail": f"unparseable output: {type(e).__name__}"}
    return findings, {"status": "ok", "findings": len(findings)}


def run_analysis(src_dir: str, work_dir: str, plan: list[dict], settings: Any,
                 runner: Callable = run_in_sandbox) -> tuple[list[NormalizedFinding], dict]:
    findings = run_builtin(src_dir)
    status: dict[str, dict] = {"builtin": {"status": "ok", "findings": len(findings)}}

    wanted: dict[str, str] = {}
    for item in plan:
        key = PLAN_TOOL_TO_ENGINE.get(item["tool"], None)
        if key is None:
            status.setdefault(item["tool"], {"status": "not_implemented", "detail": "planned for a later phase"})
        elif key not in ("builtin", "verifier"):
            wanted.setdefault(key, item["tool"])

    for key in wanted:
        if not settings.sandbox_enabled:
            status[key] = {"status": "skipped", "detail": "sandbox disabled"}
            continue
        try:
            got, st = _run_engine(key, src_dir, work_dir, settings, runner)
        except Exception as e:  # noqa: BLE001 - one broken engine must not sink the scan
            got, st = [], {"status": "failed", "detail": f"{type(e).__name__}: {str(e)[:200]}"}
        findings.extend(got)
        status[key] = st
    return dedup(findings), status
