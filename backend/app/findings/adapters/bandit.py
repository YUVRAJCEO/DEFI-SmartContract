from __future__ import annotations

from app.findings.schema import NormalizedFinding, norm_confidence


def parse(data: dict) -> list[NormalizedFinding]:
    out = []
    for r in (data or {}).get("results", []):
        cwe = (r.get("issue_cwe") or {}).get("id")
        refs = [r["more_info"]] if r.get("more_info") else []
        out.append(NormalizedFinding(
            tool="bandit", rule_id=r.get("test_id", "unknown"),
            title=f"{r.get('test_name', '')}: {r.get('issue_text', '')}".strip(": "),
            severity=r.get("issue_severity", "medium"), category="sast",
            file_path=r.get("filename", ""), line=r.get("line_number", 0),
            confidence=norm_confidence(r.get("issue_confidence")),
            cwe=f"CWE-{cwe}" if cwe else "", references=refs,
        ).finalize())
    return out
