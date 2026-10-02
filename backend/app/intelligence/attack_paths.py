"""Attack-path construction from evidence chains + correlation patterns.

Every path is explicitly labeled potential / observed / verified, matching the synopsis's
requirement never to present a hypothetical chain as a proven exploit:
  - verified: contains at least one dynamically-verified finding (an exploit test passed)
  - observed: multiple independent tools/evidence types agree on the same component
  - potential: a single piece of static evidence
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from app.intelligence.correlate import EvidenceChain

# Rule-id substrings, in priority order, that name an entry step (attacker-reachable surface).
ENTRY_HINTS = ("missing-access-control", "unprotected-initializer", "tx-origin", "sast", "secret")
IMPACT_HINTS = {"reentrancy": "Loss of funds via reentrant withdrawal",
               "missing-access-control": "Unauthorized privileged state change",
               "unprotected-initializer": "Contract takeover via re-initialization",
               "tx-origin": "Authorization bypass via phishing",
               "unchecked-low-level-call": "Silent failure masking a broken invariant",
               "spot-price-oracle": "Price manipulation via flash-loaned reserves"}


@dataclass
class AttackPath:
    id: str
    label: str                 # potential | observed | verified
    component: str
    function: str
    steps: list[str]
    impact: str
    evidence_types: list[str]
    tools: list[str]
    finding_count: int

    def to_dict(self) -> dict:
        return asdict(self)


def _impact_for(chain: EvidenceChain, fingerprints_by_id: dict) -> str:
    for fp in chain.findings:
        f = fingerprints_by_id.get(fp)
        if not f:
            continue
        for hint, impact in IMPACT_HINTS.items():
            if hint in f.rule_id:
                return impact
    return "Unspecified impact: needs manual review of the linked findings"


def build_attack_paths(chains: list[EvidenceChain], findings: list) -> list[AttackPath]:
    by_fp = {f.fingerprint: f for f in findings}
    paths: list[AttackPath] = []
    for i, c in enumerate(chains):
        if c.max_severity in ("info", "low") and not c.any_verified:
            continue
        if c.any_verified:
            label = "verified"
        elif len(c.tools) > 1 or len(c.evidence_types) > 1:
            label = "observed"
        else:
            label = "potential"
        steps = [f"Reach {c.component}" + (f".{c.function}()" if c.function else "")]
        if c.any_verified:
            steps.append("Exploit condition reproduced by an executed test in an isolated EVM/sandbox")
        else:
            steps.append(f"Trigger the condition flagged by: {', '.join(sorted(c.tools))}")
        paths.append(AttackPath(id=f"ap-{i:04d}", label=label, component=c.component, function=c.function,
                                steps=steps, impact=_impact_for(c, by_fp), evidence_types=sorted(c.evidence_types),
                                tools=sorted(c.tools), finding_count=len(c.findings)))
    order = {"verified": 0, "observed": 1, "potential": 2}
    return sorted(paths, key=lambda p: (order[p.label], -p.finding_count))
