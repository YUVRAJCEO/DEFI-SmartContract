"""Investigation output schema + validator. Pydantic is used at the API layer elsewhere in this
backend, but this module intentionally has zero dependencies beyond stdlib/dataclasses so the AI
layer stays easy to unit test and easy to port if the LLM runs in a separate service later.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

REQUIRED_NONEMPTY = ("root_cause", "impact", "remediation")


@dataclass
class Investigation:
    finding_fingerprint: str
    root_cause: str
    evidence: list[str]
    impact: str
    confidence: str              # low | medium | high (the investigator's OWN confidence, not the finding's)
    remediation: str
    references: list[str] = field(default_factory=list)
    model: str = ""
    provider: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class InvestigationValidationError(ValueError):
    pass


def validate(inv: Investigation, known_fingerprints: set[str], allowed_references: set[str]) -> None:
    """Enforces the evidence-citation and no-hallucinated-source rules from the synopsis's AI
    Security Controls: every fact must trace back to real evidence this scan actually produced."""
    for field_name in REQUIRED_NONEMPTY:
        if not (getattr(inv, field_name) or "").strip():
            raise InvestigationValidationError(f"'{field_name}' must not be empty")
    if inv.confidence not in ("low", "medium", "high"):
        raise InvestigationValidationError(f"invalid confidence: {inv.confidence!r}")
    if inv.finding_fingerprint not in known_fingerprints:
        raise InvestigationValidationError("finding_fingerprint does not match any finding in this scan")
    if not inv.evidence:
        raise InvestigationValidationError("evidence must cite at least one concrete item")
    bad_refs = [r for r in inv.references if r not in allowed_references]
    if bad_refs:
        raise InvestigationValidationError(f"references not found in the retrieved corpus: {bad_refs}")
    if len(inv.root_cause) > 2000 or len(inv.impact) > 2000 or len(inv.remediation) > 2000:
        raise InvestigationValidationError("a text field exceeds the length limit")
