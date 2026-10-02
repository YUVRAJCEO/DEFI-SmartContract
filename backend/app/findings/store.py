"""Persist normalized findings. Curated extras only; secrets are never in these objects."""
from __future__ import annotations

from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.findings.schema import NormalizedFinding
from app.models import Finding, Scan, Severity


def save_findings(db: Session, scan: Scan, findings: list[NormalizedFinding]) -> int:
    db.execute(delete(Finding).where(Finding.scan_id == scan.id))  # idempotent on retry
    for f in findings:
        db.add(Finding(
            org_id=scan.org_id, scan_id=scan.id, tool=f.tool, rule_id=f.rule_id, title=f.title,
            severity=Severity(f.severity), evidence_level=f.evidence_level, fingerprint=f.fingerprint,
            cwe=f.cwe, file_path=f.file_path, line=f.line, confidence=f.confidence,
            remediation=f.remediation,
            raw={"category": f.category, "references": f.references, "sources": f.sources,
                 "end_line": f.end_line, "extra": f.extra}))
    db.commit()
    return len(findings)
