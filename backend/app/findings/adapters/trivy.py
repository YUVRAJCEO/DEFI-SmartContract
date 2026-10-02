"""Trivy adapter: vulnerabilities (SCA) and misconfigurations (Dockerfile/IaC)."""
from __future__ import annotations

from app.findings.schema import NormalizedFinding


def parse(data: dict) -> list[NormalizedFinding]:
    out = []
    for res in (data or {}).get("Results", []) or []:
        target = res.get("Target", "")
        for v in res.get("Vulnerabilities") or []:
            pkg, ver, fixed = v.get("PkgName", ""), v.get("InstalledVersion", ""), v.get("FixedVersion", "")
            cwes = v.get("CweIDs") or []
            out.append(NormalizedFinding(
                tool="trivy", rule_id=v.get("VulnerabilityID", "unknown"),
                title=f"{pkg} {ver}: {v.get('Title') or v.get('VulnerabilityID', '')}",
                severity=v.get("Severity", "medium"), category="sca", file_path=target,
                confidence="high", cwe=cwes[0] if cwes else "",
                remediation=f"Upgrade {pkg} to {fixed}" if fixed else f"No fixed version of {pkg} published yet",
                references=[v["PrimaryURL"]] if v.get("PrimaryURL") else [],
                extra={"package": pkg, "installed": ver, "fixed": fixed},
            ).finalize(discriminator=f"{pkg}@{ver}"))
        for m in res.get("Misconfigurations") or []:
            cm = m.get("CauseMetadata") or {}
            cat = "container" if res.get("Type") == "dockerfile" else "iac"
            out.append(NormalizedFinding(
                tool="trivy", rule_id=m.get("ID", "unknown"), title=m.get("Title", "") or m.get("Message", ""),
                severity=m.get("Severity", "medium"), category=cat, file_path=target,
                line=cm.get("StartLine", 0), end_line=cm.get("EndLine", 0), confidence="high",
                remediation=m.get("Resolution", ""),
                references=[m["PrimaryURL"]] if m.get("PrimaryURL") else [],
            ).finalize())
    return out
