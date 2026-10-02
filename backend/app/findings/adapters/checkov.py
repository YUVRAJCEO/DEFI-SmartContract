from __future__ import annotations

from app.findings.schema import NormalizedFinding


def parse(data: dict | list) -> list[NormalizedFinding]:
    reports = data if isinstance(data, list) else [data or {}]
    out = []
    for rep in reports:
        for c in ((rep.get("results") or {}).get("failed_checks")) or []:
            rng = c.get("file_line_range") or [0, 0]
            out.append(NormalizedFinding(
                tool="checkov", rule_id=c.get("check_id", "unknown"),
                title=f"{c.get('check_name', '')} ({c.get('resource', '')})",
                severity=c.get("severity") or "medium", category="iac",
                file_path=c.get("file_path", ""), line=rng[0], end_line=rng[-1], confidence="high",
                references=[c["guideline"]] if c.get("guideline") else [],
                remediation="See the linked guideline for the secure configuration.",
            ).finalize(discriminator=c.get("resource", "")))
    return out
