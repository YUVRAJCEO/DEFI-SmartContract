from __future__ import annotations

from app.findings.schema import NormalizedFinding, norm_confidence


def parse(data: dict) -> list[NormalizedFinding]:
    out = []
    for r in (data or {}).get("results", []):
        extra = r.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        cwe = meta.get("cwe") or ""
        if isinstance(cwe, list):
            cwe = cwe[0] if cwe else ""
        refs = meta.get("references") or []
        out.append(NormalizedFinding(
            tool="semgrep", rule_id=r.get("check_id", "unknown"), title=extra.get("message", ""),
            severity=extra.get("severity", "medium"), category="sast", file_path=r.get("path", ""),
            line=(r.get("start") or {}).get("line", 0), end_line=(r.get("end") or {}).get("line", 0),
            confidence=norm_confidence(meta.get("confidence")), cwe=str(cwe).split(":")[0],
            remediation=str(extra.get("fix", "") or ""), references=[x for x in refs if isinstance(x, str)],
        ).finalize())
    return out
