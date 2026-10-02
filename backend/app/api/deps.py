"""Auth + tenant context + server-side RBAC. Every tenant-owned query must filter on ctx.org_id."""
import uuid
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.security import decode_access_token
from app.models import ROLE_RANK, Membership, Role, User

bearer = HTTPBearer(auto_error=False)


@dataclass
class Ctx:
    user: User
    org_id: uuid.UUID
    role: Role


def get_ctx(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    x_org_id: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> Ctx:
    unauthorized = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or missing credentials")
    if creds is None:
        raise unauthorized
    sub = decode_access_token(creds.credentials)
    if not sub:
        raise unauthorized
    try:
        user = db.get(User, uuid.UUID(sub))
    except ValueError:
        raise unauthorized
    if user is None:
        raise unauthorized

    q = select(Membership).where(Membership.user_id == user.id)
    if x_org_id:
        try:
            q = q.where(Membership.org_id == uuid.UUID(x_org_id))
        except ValueError:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "Bad X-Org-Id")
    m = db.scalars(q.order_by(Membership.id)).first()
    if m is None:  # not a member: same response whether the org exists or not
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No access to this organization")
    return Ctx(user=user, org_id=m.org_id, role=m.role)


def require_role(minimum: Role):
    def dep(ctx: Ctx = Depends(get_ctx)) -> Ctx:
        if ROLE_RANK[ctx.role] < ROLE_RANK[minimum]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient role")
        return ctx
    return dep
