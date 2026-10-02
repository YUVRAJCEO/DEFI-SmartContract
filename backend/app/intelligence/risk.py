"""Risk engine: prioritization score. Deterministic here (rule-based); Phase 6 adds XGBoost/SHAP
as an ADDITIONAL prioritization signal layered on top, never a replacement for evidence."""
from __future__ import annotations

from app.findings.schema import sev_rank

_SEV_W = {"critical": 40, "high": 25, "medium": 12, "low": 4, "info": 0}
_EVID_W = {"verified": 30, "observed": 15, "detected": 5, "suspected": 0}
_CAT_W = {"secret": 15, "smart_contract": 15, "sca": 8, "sast": 8, "container": 5, "iac": 5, "ci_cd": 2}


def score_finding(f) -> int:
    return min(100, _SEV_W.get(f.severity, 0) + _EVID_W.get(f.evidence_level, 0)
              + _CAT_W.get(f.category, 0) + (10 if f.confidence == "high" else 0))


def score_attack_path(p) -> int:
    label_w = {"verified": 50, "observed": 25, "potential": 10}[p.label]
    return min(100, label_w + min(30, p.finding_count * 5) + 10 * len(p.evidence_types))


def risk_summary(findings: list, paths: list, gaps: list) -> dict:
    scored = sorted(((score_finding(f), f) for f in findings), key=lambda t: -t[0])
    top = [{"fingerprint": f.fingerprint, "title": f.title, "score": s, "severity": f.severity,
           "evidence_level": f.evidence_level} for s, f in scored[:10]]
    overall = 0
    if findings:
        crit_high = sum(1 for f in findings if f.severity in ("critical", "high"))
        overall = min(100, crit_high * 8 + sum(1 for p in paths if p.label == "verified") * 15
                     + sum(1 for g in gaps if g.severity in ("high", "medium")) * 3)
    return {"overall_risk_score": overall, "top_findings": top,
            "verified_attack_paths": sum(1 for p in paths if p.label == "verified"),
            "observed_attack_paths": sum(1 for p in paths if p.label == "observed"),
            "potential_attack_paths": sum(1 for p in paths if p.label == "potential")}
