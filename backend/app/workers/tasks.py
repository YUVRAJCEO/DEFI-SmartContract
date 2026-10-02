"""Scan pipeline. PREPARING (extract+profile+plan), ANALYZING (detectors + engines),
VERIFYING (Foundry exploit tests), CORRELATING (evidence chains, attack paths, security gaps),
RISK_ASSESSMENT (prioritization). Still a placeholder: POLICY_EVALUATION (Phase 7)."""
import uuid
from types import SimpleNamespace
from app.core.config import get_settings
from app.core.db import SessionLocal
from app.models import Scan, ScanStatus as S
from app.findings.store import save_findings
from app.services.analyze import run_analysis
from app.services.prepare import profile_workspace, scan_workspace
from app.services.scan_state import fail_or_dead_letter, transition
from app.services.verify import run_verification
from app.intelligence.correlate import correlate
from app.intelligence.attack_paths import build_attack_paths
from app.intelligence.gaps import find_security_gaps
from app.intelligence.risk import risk_summary
from app.ml.priority_model import prioritize
from app.ai.investigator import investigate
from app.services.policy import evaluate as evaluate_policy
from app.models import Policy
from app.workers.celery_app import celery

PIPELINE = [S.PREPARING, S.ANALYZING, S.VERIFYING, S.CORRELATING, S.RISK_ASSESSMENT,
            S.POLICY_EVALUATION, S.COMPLETED]


@celery.task(name="scan.run")
def run_scan(scan_id: str) -> str:
    db = SessionLocal()
    settings = get_settings()
    try:
        scan = db.get(Scan, uuid.UUID(scan_id))
        if scan is None:
            return "missing"
        try:
            with scan_workspace(scan.artifact_path, settings) as ws:
                plan: list[dict] = []
                profile: dict = {}
                findings: list = []
                for stage in PIPELINE:
                    transition(db, scan, stage)
                    if stage == S.PREPARING:
                        result = profile_workspace(ws)
                        plan, profile = result["analyzer_plan"], result["profile"]
                        scan.metadata_ = {**(scan.metadata_ or {}), **result}
                        db.commit()
                    elif stage == S.ANALYZING:
                        findings, engines = run_analysis(ws.src, ws.work, plan, settings)
                        save_findings(db, scan, findings)
                        scan.metadata_ = {**(scan.metadata_ or {}), "engines": engines,
                                          "finding_count": len(findings)}
                        db.commit()
                    elif stage == S.VERIFYING:
                        vstatus = run_verification(ws.src, ws.work, findings, profile, settings)
                        save_findings(db, scan, findings)  # persists evidence-level changes
                        scan.metadata_ = {**(scan.metadata_ or {}), "verification": vstatus}
                        db.commit()
                    elif stage == S.CORRELATING:
                        engines = (scan.metadata_ or {}).get("engines", {})
                        chains = correlate(findings)
                        paths = build_attack_paths(chains, findings)
                        gaps = find_security_gaps(profile, engines, [f.to_dict() for f in findings])
                        scan.metadata_ = {**(scan.metadata_ or {}),
                                          "evidence_chains": [c.to_dict() for c in chains],
                                          "attack_paths": [p.to_dict() for p in paths],
                                          "security_gaps": [g.to_dict() for g in gaps]}
                        db.commit()
                    elif stage == S.RISK_ASSESSMENT:
                        meta = scan.metadata_ or {}
                        path_objs = [SimpleNamespace(**p) for p in meta.get("attack_paths", [])]
                        risk = risk_summary(findings, path_objs, meta.get("security_gaps", []))
                        ml_priority = prioritize(findings)
                        investigations = []
                        if settings.investigator_enabled and findings:
                            by_fp = {f.fingerprint: f for f in findings}
                            top_fps = [r["fingerprint"] for r in ml_priority[:settings.max_investigations]]
                            for fp in top_fps:
                                f = by_fp.get(fp)
                                if f is None:
                                    continue
                                try:
                                    inv = investigate(f.to_dict())
                                    investigations.append(inv.to_dict())
                                except Exception:  # noqa: BLE001 - one bad investigation must not sink the scan
                                    continue
                        scan.metadata_ = {**meta, "risk": risk, "ml_priority": ml_priority,
                                          "investigations": investigations}
                        db.commit()
                    elif stage == S.POLICY_EVALUATION:
                        meta = scan.metadata_ or {}
                        policy_row = db.query(Policy).filter(Policy.org_id == scan.org_id).one_or_none()
                        rules = policy_row.rules if policy_row else None
                        version = policy_row.version if policy_row else 1
                        path_objs = [SimpleNamespace(**p) for p in meta.get("attack_paths", [])]
                        result = evaluate_policy(findings, path_objs, meta.get("security_gaps", []),
                                                 rules, version)
                        scan.metadata_ = {**meta, "policy": result.to_dict()}
                        db.commit()
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            fail_or_dead_letter(db, scan, str(exc))
            raise
        return scan.status.value
    finally:
        db.close()
