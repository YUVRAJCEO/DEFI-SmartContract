"""Normalized finding model shared by every engine. Stdlib only.

Design rules:
 - adapters store curated fields only, never a tool's raw output (size + secret leakage risk)
 - evidence_level: detected | suspected | verified | observed. Scanners emit detected/suspected;
   only dynamic verification (Phase 4) may promote a finding to verified.
"""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
_SEV = {"critical": "critical", "high": "high", "error": "high", "medium": "medium",
        "moderate": "medium", "warning": "medium", "warn": "medium", "low": "low",
        "info": "info", "note": "info", "informational": "info"}
_CONF = {"high": "high", "medium": "medium", "low": "low"}
MOUNT_PREFIXES = ("/workspace/", "/src/")


def norm_severity(value: Any, default: str = "medium") -> str:
    return _SEV.get(str(value or "").strip().lower(), default)


def norm_confidence(value: Any, default: str = "medium") -> str:
    return _CONF.get(str(value or "").strip().lower(), default)


def rel_path(path: str | None) -> str:
    p = (path or "").replace("\\", "/")
    for pre in MOUNT_PREFIXES:
        if p.startswith(pre):
            p = p[len(pre):]
    return p.lstrip("/")


def sev_rank(s: str) -> int:
    return SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else 2


@dataclass
class NormalizedFinding:
    tool: str
    rule_id: str
    title: str
    severity: str
    category: str = ""            # sast | sca | secret | container | iac | ci_cd
    file_path: str = ""
    line: int = 0
    end_line: int = 0
    confidence: str = "medium"
    evidence_level: str = "detected"
    remediation: str = ""
    cwe: str = ""
    references: list[str] = field(default_factory=list)
    fingerprint: str = ""
    sources: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)   # curated, non-sensitive (e.g. package/version)

    def finalize(self, discriminator: str = "") -> "NormalizedFinding":
        self.severity = norm_severity(self.severity)
        self.confidence = norm_confidence(self.confidence)
        if self.confidence == "low" and self.evidence_level == "detected":
            self.evidence_level = "suspected"
        self.file_path = rel_path(self.file_path)
        self.title = (self.title or self.rule_id)[:500]
        self.references = list(dict.fromkeys(self.references))[:10]
        key = "|".join([self.tool, self.rule_id, self.file_path, str(self.line), discriminator])
        self.fingerprint = hashlib.sha256(key.encode()).hexdigest()[:32]
        self.sources = self.sources or [self.tool]
        return self

    def mark_verified(self, method: str, test: str, detail: str) -> None:
        """ONLY the verification stage may call this, after an executed test reproduced the issue."""
        self.evidence_level = "verified"
        self.confidence = "high"
        self.extra["verification"] = {"status": "verified", "method": method, "test": test, "detail": detail}

    def mark_unverified(self, reason: str, status: str = "unverified_needs_review") -> None:
        self.extra["verification"] = {"status": status, "reason": reason}

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_row(cls, row: Any) -> "NormalizedFinding":
        raw = getattr(row, "raw", None) or {}
        sev = getattr(row.severity, "value", row.severity)
        return cls(tool=row.tool, rule_id=row.rule_id, title=row.title, severity=sev,
                   category=raw.get("category", ""), file_path=row.file_path, line=row.line,
                   end_line=raw.get("end_line", 0), confidence=row.confidence,
                   evidence_level=row.evidence_level, remediation=row.remediation,
                   cwe=getattr(row, "cwe", "") or "", references=raw.get("references", []),
                   fingerprint=getattr(row, "fingerprint", ""), sources=raw.get("sources", [row.tool]),
                   extra=raw.get("extra", {}))
