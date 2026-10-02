from __future__ import annotations

from app.findings.schema import NormalizedFinding, sev_rank


def dedup(findings: list[NormalizedFinding]) -> list[NormalizedFinding]:
    """Exact-fingerprint dedup (same tool/rule/location). Cross-tool correlation is Phase 5."""
    best: dict[str, NormalizedFinding] = {}
    for f in findings:
        cur = best.get(f.fingerprint)
        if cur is None or sev_rank(f.severity) > sev_rank(cur.severity):
            best[f.fingerprint] = f
    return sorted(best.values(), key=lambda f: (-sev_rank(f.severity), f.file_path, f.line))
