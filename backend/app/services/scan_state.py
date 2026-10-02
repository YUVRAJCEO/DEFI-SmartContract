"""Explicit scan lifecycle state machine.

CREATED -> QUEUED -> PREPARING -> ANALYZING -> VERIFYING -> CORRELATING
        -> RISK_ASSESSMENT -> POLICY_EVALUATION -> COMPLETED
Any state -> FAILED -> (RETRY -> QUEUED) | DEAD_LETTER
"""
from sqlalchemy.orm import Session
from app.models import AuditLog, Scan, ScanStatus as S

_HAPPY = [S.CREATED, S.QUEUED, S.PREPARING, S.ANALYZING, S.VERIFYING,
          S.CORRELATING, S.RISK_ASSESSMENT, S.POLICY_EVALUATION, S.COMPLETED]
MAX_RETRIES = 3

ALLOWED: dict[S, set[S]] = {a: {b, S.FAILED} for a, b in zip(_HAPPY, _HAPPY[1:])}
ALLOWED[S.COMPLETED] = set()
ALLOWED[S.FAILED] = {S.QUEUED, S.DEAD_LETTER}
ALLOWED[S.DEAD_LETTER] = set()


class InvalidTransition(Exception):
    pass


def transition(db: Session, scan: Scan, new: S, error: str = "") -> Scan:
    if new not in ALLOWED[scan.status]:
        raise InvalidTransition(f"{scan.status.value} -> {new.value}")
    old = scan.status
    if old == S.FAILED and new == S.QUEUED:
        scan.retries += 1
    scan.status = new
    if error:
        scan.error = error[:2000]
    db.add(AuditLog(org_id=scan.org_id, action="scan.transition", target=str(scan.id),
                    detail={"from": old.value, "to": new.value}))
    db.commit()
    return scan


def fail_or_dead_letter(db: Session, scan: Scan, error: str) -> Scan:
    transition(db, scan, S.FAILED, error)
    if scan.retries >= MAX_RETRIES:
        return transition(db, scan, S.DEAD_LETTER)
    return scan
