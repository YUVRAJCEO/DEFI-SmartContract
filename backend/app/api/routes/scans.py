import hashlib
import os
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Ctx, require_role
from app.api.routes.projects import get_owned_project
from app.core.config import Settings, get_settings
from app.core.db import get_db
from app.models import AuditLog, Finding, Role, Scan, ScanStatus
from app.findings.sarif import to_sarif
from app.findings.schema import NormalizedFinding, SEVERITY_ORDER
from app.schemas import ScanOut
from app.services.scan_state import transition
from app.services.zip_validator import UnsafeArchive, validate_zip

router = APIRouter(tags=["scans"])


@router.post("/projects/{project_id}/scans", response_model=ScanOut, status_code=202)
def upload_and_scan(project_id: uuid.UUID, file: UploadFile,
                    ctx: Ctx = Depends(require_role(Role.DEVELOPER)),
                    db: Session = Depends(get_db), s: Settings = Depends(get_settings)):
    project = get_owned_project(db, ctx, project_id)
    scan = Scan(org_id=ctx.org_id, project_id=project.id)
    db.add(scan)
    db.flush()

    # Quarantine: server-generated filename only; the client filename is never used on disk.
    qdir = os.path.join(s.artifact_dir, "quarantine", str(ctx.org_id))
    os.makedirs(qdir, exist_ok=True)
    path = os.path.join(qdir, f"{scan.id}.zip")
    h, size = hashlib.sha256(), 0
    try:
        with open(path, "wb") as out:
            while chunk := file.file.read(1024 * 1024):
                size += len(chunk)
                if size > s.max_zip_bytes:
                    raise UnsafeArchive("archive too large")
                h.update(chunk)
                out.write(chunk)
        info = validate_zip(path, s)
    except UnsafeArchive as e:
        if os.path.exists(path):
            os.remove(path)
        db.rollback()
        raise HTTPException(400, f"Rejected archive: {e}")

    scan.source_sha256 = h.hexdigest()
    scan.artifact_path = path
    scan.metadata_ = {"zip": info}
    db.add(AuditLog(org_id=ctx.org_id, user_id=ctx.user.id, action="scan.create", target=str(scan.id)))
    db.commit()
    transition(db, scan, ScanStatus.QUEUED)
    if s.enqueue_scans:
        from app.workers.tasks import run_scan
        run_scan.delay(str(scan.id))
    return scan


def _owned_scan(db: Session, ctx: Ctx, scan_id: uuid.UUID) -> Scan:
    scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.org_id == ctx.org_id))
    if scan is None:
        raise HTTPException(404, "Scan not found")
    return scan


@router.get("/projects/{project_id}/scans", response_model=list[ScanOut])
def list_scans(project_id: uuid.UUID, ctx: Ctx = Depends(require_role(Role.VIEWER)),
               db: Session = Depends(get_db)):
    get_owned_project(db, ctx, project_id)
    return db.scalars(select(Scan).where(Scan.project_id == project_id, Scan.org_id == ctx.org_id)
                      .order_by(Scan.created_at.desc())).all()


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: uuid.UUID, ctx: Ctx = Depends(require_role(Role.VIEWER)),
             db: Session = Depends(get_db)):
    return _owned_scan(db, ctx, scan_id)


def _scan_findings(db: Session, ctx: Ctx, scan_id: uuid.UUID) -> list[Finding]:
    _owned_scan(db, ctx, scan_id)
    return list(db.scalars(select(Finding).where(Finding.scan_id == scan_id,
                                                 Finding.org_id == ctx.org_id)).all())


@router.get("/scans/{scan_id}/findings")
def list_findings(scan_id: uuid.UUID, severity: str | None = Query(default=None),
                  category: str | None = Query(default=None),
                  ctx: Ctx = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    items = [NormalizedFinding.from_row(r) for r in _scan_findings(db, ctx, scan_id)]
    if severity:
        items = [f for f in items if f.severity == severity]
    if category:
        items = [f for f in items if f.category == category]
    return [f.to_dict() for f in items]


@router.get("/scans/{scan_id}/summary")
def scan_summary(scan_id: uuid.UUID, ctx: Ctx = Depends(require_role(Role.VIEWER)),
                 db: Session = Depends(get_db)):
    scan = _owned_scan(db, ctx, scan_id)
    items = [NormalizedFinding.from_row(r) for r in _scan_findings(db, ctx, scan_id)]
    by_sev = {s: sum(1 for f in items if f.severity == s) for s in reversed(SEVERITY_ORDER)}
    by_cat: dict[str, int] = {}
    for f in items:
        by_cat[f.category or "other"] = by_cat.get(f.category or "other", 0) + 1
    meta = scan.metadata_ or {}
    return {"status": scan.status.value, "total": len(items), "by_severity": by_sev,
            "by_category": by_cat, "engines": meta.get("engines", {}),
            "verification": meta.get("verification"),
            "by_evidence": {lvl: sum(1 for f in items if f.evidence_level == lvl)
                            for lvl in ("verified", "detected", "suspected", "observed")},
            "risk": meta.get("risk"),
            "attack_path_counts": {lvl: sum(1 for p in meta.get("attack_paths", []) if p["label"] == lvl)
                                   for lvl in ("verified", "observed", "potential")},
            "security_gap_count": len(meta.get("security_gaps", [])),
            "investigation_count": len(meta.get("investigations", []))}


@router.get("/scans/{scan_id}/priority")
def scan_priority(scan_id: uuid.UUID, ctx: Ctx = Depends(require_role(Role.VIEWER)),
                  db: Session = Depends(get_db)):
    scan = _owned_scan(db, ctx, scan_id)
    return (scan.metadata_ or {}).get("ml_priority", [])


@router.get("/scans/{scan_id}/investigations")
def scan_investigations(scan_id: uuid.UUID, ctx: Ctx = Depends(require_role(Role.VIEWER)),
                        db: Session = Depends(get_db)):
    scan = _owned_scan(db, ctx, scan_id)
    return (scan.metadata_ or {}).get("investigations", [])


@router.get("/scans/{scan_id}/attack-paths")
def scan_attack_paths(scan_id: uuid.UUID, ctx: Ctx = Depends(require_role(Role.VIEWER)),
                      db: Session = Depends(get_db)):
    scan = _owned_scan(db, ctx, scan_id)
    return (scan.metadata_ or {}).get("attack_paths", [])


@router.get("/scans/{scan_id}/security-gaps")
def scan_security_gaps(scan_id: uuid.UUID, ctx: Ctx = Depends(require_role(Role.VIEWER)),
                       db: Session = Depends(get_db)):
    scan = _owned_scan(db, ctx, scan_id)
    return (scan.metadata_ or {}).get("security_gaps", [])


@router.get("/scans/{scan_id}/evidence-chains")
def scan_evidence_chains(scan_id: uuid.UUID, ctx: Ctx = Depends(require_role(Role.VIEWER)),
                         db: Session = Depends(get_db)):
    scan = _owned_scan(db, ctx, scan_id)
    return (scan.metadata_ or {}).get("evidence_chains", [])


@router.get("/scans/{scan_id}/policy")
def scan_policy(scan_id: uuid.UUID, ctx: Ctx = Depends(require_role(Role.VIEWER)),
                db: Session = Depends(get_db)):
    scan = _owned_scan(db, ctx, scan_id)
    result = (scan.metadata_ or {}).get("policy")
    if result is None:
        return {"decision": "PENDING", "reasons": [], "policy_version": None}
    return result


@router.get("/scans/{scan_id}/sarif")
def scan_sarif(scan_id: uuid.UUID, ctx: Ctx = Depends(require_role(Role.VIEWER)),
               db: Session = Depends(get_db)):
    scan = _owned_scan(db, ctx, scan_id)
    items = [NormalizedFinding.from_row(r) for r in _scan_findings(db, ctx, scan_id)]
    props = {"scanId": str(scan.id), "sourceSha256": scan.source_sha256}
    return JSONResponse(to_sarif(items, run_properties=props), media_type="application/sarif+json")


@router.get("/scans/{scan_id}/profile")
def get_profile(scan_id: uuid.UUID, ctx: Ctx = Depends(require_role(Role.VIEWER)),
                db: Session = Depends(get_db)):
    scan = _owned_scan(db, ctx, scan_id)
    meta = scan.metadata_ or {}
    return {"profile": meta.get("profile"), "analyzer_plan": meta.get("analyzer_plan", []),
            "extraction": meta.get("extraction")}
