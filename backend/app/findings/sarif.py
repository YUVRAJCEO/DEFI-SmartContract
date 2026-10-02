"""SARIF 2.1.0 export (GitHub Code Scanning compatible). Stdlib only."""
from __future__ import annotations

from app.findings.schema import NormalizedFinding

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.5"}


def to_sarif(findings: list[NormalizedFinding], tool_name: str = "DeFiSentinel",
             version: str = "0.1.0", run_properties: dict | None = None) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rid = f"{f.tool}/{f.rule_id}"
        if rid not in rules:
            tags = ["security"] + ([f.category] if f.category else []) + ([f.cwe] if f.cwe else [])
            rule = {"id": rid, "name": f.rule_id, "shortDescription": {"text": f.title[:200]},
                    "defaultConfiguration": {"level": _LEVEL[f.severity]},
                    "properties": {"tags": tags, "security-severity": _SECURITY_SEVERITY[f.severity]}}
            if f.remediation:
                rule["help"] = {"text": f.remediation}
            if f.references:
                rule["helpUri"] = f.references[0]
            rules[rid] = rule
        res = {"ruleId": rid, "level": _LEVEL[f.severity],
               "message": {"text": f.title + (f" - {f.remediation}" if f.remediation else "")},
               "partialFingerprints": {"defisentinel/v1": f.fingerprint},
               "properties": {"severity": f.severity, "confidence": f.confidence,
                              "evidenceLevel": f.evidence_level, "category": f.category,
                              "sources": f.sources, "verification": f.extra.get("verification")}}
        if f.file_path:
            region = {"startLine": max(f.line, 1)}
            if f.end_line >= max(f.line, 1):
                region["endLine"] = f.end_line
            res["locations"] = [{"physicalLocation": {
                "artifactLocation": {"uri": f.file_path, "uriBaseId": "%SRCROOT%"}, "region": region}}]
        results.append(res)
    run = {"tool": {"driver": {"name": tool_name, "version": version,
                               "informationUri": "https://github.com/", "rules": list(rules.values())}},
           "results": results}
    if run_properties:
        run["properties"] = run_properties
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}
