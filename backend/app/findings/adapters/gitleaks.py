"""Gitleaks adapter. SECRET VALUES ARE NEVER STORED: Secret/Match fields are dropped on purpose."""
from __future__ import annotations

from app.findings.schema import NormalizedFinding


def parse(data: list) -> list[NormalizedFinding]:
    out = []
    for r in data or []:
        out.append(NormalizedFinding(
            tool="gitleaks", rule_id=r.get("RuleID", "unknown"),
            title=f"Possible hardcoded secret: {r.get('Description', r.get('RuleID', ''))}",
            severity="high", category="secret", file_path=r.get("File", ""),
            line=r.get("StartLine", 0), end_line=r.get("EndLine", 0), confidence="high",
            cwe="CWE-798",
            remediation="Revoke and rotate this credential, remove it from source and history, "
                        "and load it from a secret manager or environment at runtime.",
        ).finalize())
    return out
