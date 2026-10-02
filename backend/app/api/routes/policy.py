import uuid

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Ctx, require_role
from app.core.db import get_db
from app.models import AuditLog, Policy, Role
from app.services.policy import DEFAULT_RULES

router = APIRouter(prefix="/policy", tags=["policy"])


@router.get("")
def get_policy(ctx: Ctx = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    row = db.scalar(select(Policy).where(Policy.org_id == ctx.org_id))
    if row is None:
        return {"version": 1, "rules": DEFAULT_RULES, "is_default": True}
    return {"version": row.version, "rules": row.rules, "is_default": False}


@router.put("")
def set_policy(rules: dict, ctx: Ctx = Depends(require_role(Role.ADMIN)), db: Session = Depends(get_db)):
    row = db.scalar(select(Policy).where(Policy.org_id == ctx.org_id))
    if row is None:
        row = Policy(org_id=ctx.org_id, version=1, rules=rules)
        db.add(row)
    else:
        row.version += 1
        row.rules = rules
    db.add(AuditLog(org_id=ctx.org_id, user_id=ctx.user.id, action="policy.update",
                    target=str(ctx.org_id), detail={"version": row.version}))
    db.commit()
    return {"version": row.version, "rules": row.rules, "is_default": False}
