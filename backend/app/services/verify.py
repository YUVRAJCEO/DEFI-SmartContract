"""VERIFYING stage: Static detector flags -> select/generate Foundry test -> sandboxed run ->
Reproduced => verified finding | otherwise => unverified, needs review.

Executes project-influenced code, so it ONLY runs inside the sandbox (never in-process).
Honesty rules: a finding is never 'verified' without an executed, passing exploit test."""
from __future__ import annotations

import os
import shlex
import tempfile
from typing import Any, Callable

from app.contracts.forge import parse_forge_json
from app.contracts.testgen import NAME_RE, TestCase, find_annotated_tests, generate_test
from app.findings.schema import NormalizedFinding
from app.services.sandbox import SandboxPolicy, run_in_sandbox

# Slither detector ids -> DeFiSentinel canonical rule ids (so one test serves both tools)
ALIASES = {"reentrancy-eth": "sol.reentrancy-eth", "tx-origin": "sol.tx-origin-auth",
           "controlled-delegatecall": "sol.delegatecall", "suicidal": "sol.missing-access-control",
           "unprotected-upgrade": "sol.missing-access-control"}
SCRIPT = ("export HOME=/opt/foundry-home FOUNDRY_OFFLINE=true; "
          "mkdir -p /output/proj/test && cp -r /workspace/. /output/proj/ && "
          "cp /output/gen/*.t.sol /output/proj/test/ 2>/dev/null; "
          "cd /output/proj && forge test --offline --json --match-test {regex} "
          "> /output/forge.json 2> /output/forge.err")


def canonical_rule(f: NormalizedFinding) -> str:
    return ALIASES.get(f.rule_id, f.rule_id)


def _run_forge(tests: list[TestCase], src_dir: str, work_dir: str, settings: Any, runner: Callable):
    out_dir = tempfile.mkdtemp(prefix="out-forge-", dir=work_dir)
    os.chmod(out_dir, 0o777)
    gen = os.path.join(out_dir, "gen")
    os.makedirs(gen, mode=0o755)
    for t in tests:
        if t.code:
            with open(os.path.join(gen, t.filename), "w", encoding="utf-8") as f:
                f.write(t.code)
    regex = shlex.quote("^(" + "|".join(t.name for t in tests) + ")$")
    policy = SandboxPolicy(image=f"{settings.sandbox_image_prefix}foundry:{settings.sandbox_image_tag}",
                           memory_mb=2048, cpus=2.0, timeout_s=settings.verify_timeout_s)
    res = runner(policy, src_dir, ["sh", "-c", SCRIPT.format(regex=regex)], out_dir)
    if res.timed_out:
        return None, "timeout"
    path = os.path.join(out_dir, "forge.json")
    if os.path.islink(path) or not os.path.exists(path) or os.path.getsize(path) > 20 * 1024 * 1024:
        return None, "no forge output (build failed? is forge-std vendored in lib/?)"
    with open(path, encoding="utf-8", errors="replace") as f:
        parsed = parse_forge_json(f.read())
    return (parsed, "") if parsed is not None else (None, "unparseable forge output")



def run_verification(src_dir: str, work_dir: str, findings: list[NormalizedFinding], profile: dict,
                     settings: Any, runner: Callable = run_in_sandbox) -> dict:
    cands = [f for f in findings if f.category == "smart_contract"]
    if not cands:
        return {"status": "skipped", "detail": "no smart-contract findings"}
    if "Foundry" not in profile["smart_contracts"]["frameworks"]:
        for f in cands:
            f.mark_unverified("no Foundry project detected", "not_attempted")
        return {"status": "skipped", "detail": "no Foundry project"}
    if not settings.sandbox_enabled:
        for f in cands:
            f.mark_unverified("sandbox disabled", "not_attempted")
        return {"status": "skipped", "detail": "sandbox disabled"}

    groups: dict[tuple, list[NormalizedFinding]] = {}
    for f in cands:
        groups.setdefault((canonical_rule(f), f.extra.get("contract", ""), f.extra.get("function", "")), []).append(f)

    annotated = find_annotated_tests(src_dir)
    plan: list[tuple[tuple, TestCase]] = []
    no_test = 0
    for key, fs in groups.items():
        canon, contract, function = key
        ann = next((a for a in annotated if ALIASES.get(a[0], a[0]) == canon
                    and a[1] in (None, contract) and a[2] in (None, function)), None)
        tc = TestCase(ann[3], "project_test") if ann else generate_test(canon, contract, function,
                                                                        fs[0].file_path, src_dir)
        if tc is None or not NAME_RE.match(tc.name):
            for f in fs:
                f.mark_unverified("no verification test available for this finding", "not_attempted")
            no_test += len(fs)
        else:
            plan.append((key, tc))
    plan = plan[: settings.max_verifications]
    attempted = {id(f) for key, _ in plan for f in groups[key]}
    for key, fs in groups.items():  # over the cap
        for f in fs:
            if "verification" not in f.extra and id(f) not in attempted:
                f.mark_unverified("verification cap reached", "not_attempted")
    if not plan:
        return {"status": "ok", "attempted": 0, "verified": 0, "unverified": 0, "no_test": no_test}

    results, detail = _run_forge([t for _, t in plan], src_dir, work_dir, settings, runner)
    per_test: dict[str, tuple[dict | None, str]] = {}
    if results is None and len(plan) > 1:  # one bad generated test must not sink the rest
        for _, tc in plan:
            per_test[tc.name] = _run_forge([tc], src_dir, work_dir, settings, runner)
    verified = unverified = 0
    for key, tc in plan:
        res, why = (results, detail) if not per_test else per_test[tc.name]
        status = (res or {}).get(tc.name)
        for f in groups[key]:
            if status == "Success":
                f.mark_verified(tc.method, tc.name, "exploit test passed: issue reproduced in an isolated EVM")
                verified += 1
            else:
                f.mark_unverified(why if res is None else
                                  f"exploit test did not reproduce the issue ({status or 'did not run'})")
                unverified += 1
    return {"status": "ok", "attempted": len(plan), "verified": verified, "unverified": unverified,
            "no_test": no_test}
