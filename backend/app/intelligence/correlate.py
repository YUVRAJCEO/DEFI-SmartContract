"""Evidence correlation engine: Project -> Component -> Function -> Finding, with evidence chains.

A Component here is a coarse-grained code unit (a file, or a Solidity contract) so findings that
touch the same unit can be linked even when they came from different tools. Correlation stays
conservative: it links by identical (file, function/contract) location, never by guessed semantics.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, field


@dataclass
class EvidenceChain:
    component: str                      # file path, or "file::Contract"
    function: str
    findings: list[str] = field(default_factory=list)   # fingerprints
    evidence_types: set = field(default_factory=set)     # static | dynamic | dependency | secret
    tools: set = field(default_factory=set)
    max_severity: str = "info"
    any_verified: bool = False

    def to_dict(self) -> dict:
        d = asdict(self)
        d["evidence_types"] = sorted(self.evidence_types)
        d["tools"] = sorted(self.tools)
        return d


_EVIDENCE_TYPE = {"sast": "static", "smart_contract": "static", "sca": "dependency",
                  "secret": "secret", "container": "static", "iac": "static", "ci_cd": "static"}
from app.findings.schema import sev_rank  # noqa: E402


def _component_key(f) -> tuple[str, str]:
    contract = (f.extra or {}).get("contract") if f.category == "smart_contract" else None
    fn = (f.extra or {}).get("function", "") if f.category == "smart_contract" else ""
    comp = f"{f.file_path}::{contract}" if contract else f.file_path
    return comp, fn


def correlate(findings: list) -> list[EvidenceChain]:
    chains: dict[tuple[str, str], EvidenceChain] = {}
    for f in findings:
        key = _component_key(f)
        c = chains.setdefault(key, EvidenceChain(component=key[0], function=key[1]))
        c.findings.append(f.fingerprint)
        c.evidence_types.add(_EVIDENCE_TYPE.get(f.category, "static"))
        c.tools.add(f.tool)
        if sev_rank(f.severity) > sev_rank(c.max_severity):
            c.max_severity = f.severity
        if f.evidence_level == "verified":
            c.any_verified = True
    return sorted(chains.values(), key=lambda c: (-sev_rank(c.max_severity), -len(c.findings)))
