"""Policy Engine: the final "Policy decides" step. Pure function, DB/HTTP free, easy to test.

A policy is a small declarative rule set (JSON) with sane defaults. It NEVER re-derives risk; it
only reads findings / attack paths / security gaps already produced by earlier stages, so the gate
is reproducible from the same evidence a human reviewer sees in the report.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from app.findings.schema import sev_rank

DEFAULT_RULES = {
    "block_on": {
        "verified_attack_paths_at_least": 1,
        "finding_severity_at_least": "critical",
        "finding_min_evidence": "detected",    # detected | suspected | observed | verified
    },
    "warn_on": {
        "finding_severity_at_least": "high",
        "finding_min_evidence": "detected",
        "security_gaps_at_least": 3,
        "observed_attack_paths_at_least": 1,
    },
    "ignore_rule_ids": [],        # accepted-risk / false-positive suppressions, e.g. "semgrep.some-rule"
    "ignore_categories": [],
}
EVIDENCE_RANK = {"suspected": 0, "detected": 1, "observed": 2, "verified": 3}


@dataclass
class PolicyResult:
    decision: str                  # PASS | WARN | BLOCK
    reasons: list[str] = field(default_factory=list)
    policy_version: int = 1

    def to_dict(self) -> dict:
        return asdict(self)


def merge_rules(overrides: dict | None) -> dict:
    merged = {k: (dict(v) if isinstance(v, dict) else list(v)) for k, v in DEFAULT_RULES.items()}
    for k, v in (overrides or {}).items():
        if isinstance(v, dict) and isinstance(merged.get(k), dict):
            merged[k].update(v)
        else:
            merged[k] = v
    return merged


def _active(findings, rules) -> list:
    ignore_rules = set(rules.get("ignore_rule_ids", []))
    ignore_cats = set(rules.get("ignore_categories", []))
    return [f for f in findings if f.rule_id not in ignore_rules and f.category not in ignore_cats]


def _label(p) -> str:
    return p.get("label") if isinstance(p, dict) else p.label


def _finding_trips(findings, min_sev: str | None, min_evidence: str | None) -> list:
    if not min_sev:
        return []
    return [f for f in findings if sev_rank(f.severity) >= sev_rank(min_sev)
            and EVIDENCE_RANK.get(f.evidence_level, 0) >= EVIDENCE_RANK.get(min_evidence or "detected", 1)]


def evaluate(findings: list, attack_paths: list, gaps: list, rules_override: dict | None = None,
            policy_version: int = 1) -> PolicyResult:
    rules = merge_rules(rules_override)
    findings = _active(findings, rules)
    verified_paths = sum(1 for p in attack_paths if _label(p) == "verified")
    observed_paths = sum(1 for p in attack_paths if _label(p) == "observed")

    block = rules["block_on"]
    reasons: list[str] = []
    if verified_paths >= block.get("verified_attack_paths_at_least", 10**9):
        reasons.append(f"{verified_paths} verified attack path(s) found (block threshold: "
                       f"{block['verified_attack_paths_at_least']})")
    hits = _finding_trips(findings, block.get("finding_severity_at_least"), block.get("finding_min_evidence"))
    if hits:
        reasons.append(f"{len(hits)} finding(s) at severity >= {block['finding_severity_at_least']} "
                       f"with evidence >= {block.get('finding_min_evidence', 'detected')}: "
                       + ", ".join(sorted({f.rule_id for f in hits})[:5]))
    if reasons:
        return PolicyResult("BLOCK", reasons, policy_version)

    warn = rules["warn_on"]
    if observed_paths >= warn.get("observed_attack_paths_at_least", 10**9):
        reasons.append(f"{observed_paths} observed attack path(s) found")
    whits = _finding_trips(findings, warn.get("finding_severity_at_least"), warn.get("finding_min_evidence"))
    if whits:
        reasons.append(f"{len(whits)} finding(s) at severity >= {warn['finding_severity_at_least']}")
    if len(gaps) >= warn.get("security_gaps_at_least", 10**9):
        reasons.append(f"{len(gaps)} security gap(s) found (threshold: {warn['security_gaps_at_least']})")
    if reasons:
        return PolicyResult("WARN", reasons, policy_version)

    return PolicyResult("PASS", [], policy_version)
