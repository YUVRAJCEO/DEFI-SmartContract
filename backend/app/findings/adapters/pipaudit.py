"""pip-audit JSON adapter (needs network for its vuln DB: intended for CI / online scans)."""
from __future__ import annotations

from app.findings.schema import NormalizedFinding


def parse(data: dict) -> list[NormalizedFinding]:
    out = []
    for dep in (data or {}).get("dependencies", []):
        for v in dep.get("vulns") or []:
            fixes = v.get("fix_versions") or []
            aliases = v.get("aliases") or []
            out.append(NormalizedFinding(
                tool="pip-audit", rule_id=v.get("id", "unknown"),
                title=f"{dep.get('name')} {dep.get('version')}: {(v.get('description') or v.get('id', ''))[:200]}",
                severity="high", category="sca", file_path="requirements", confidence="high",
                remediation=f"Upgrade to {', '.join(fixes)}" if fixes else "No fix published yet",
                extra={"package": dep.get("name"), "installed": dep.get("version"), "aliases": aliases},
            ).finalize(discriminator=f"{dep.get('name')}@{dep.get('version')}"))
    return out
