from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Ctx, get_ctx, require_role
from app.core.db import get_db
from app.core.security import create_access_token, hash_password, verify_password
from app.models import AuditLog, Membership, Organization, Role, User
from app.schemas import LoginIn, MemberIn, RegisterIn, TokenOut

router = APIRouter(prefix="/auth", tags=["auth"])
_DUMMY = hash_password("dummy-password-for-timing")


@router.post("/register", response_model=TokenOut, status_code=201)
def register(body: RegisterIn, db: Session = Depends(get_db)):
    email = body.email.lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered")
    org = Organization(name=body.org_name)
    user = User(email=email, password_hash=hash_password(body.password))
    db.add_all([org, user])
    db.flush()
    db.add(Membership(user_id=user.id, org_id=org.id, role=Role.OWNER))
    db.add(AuditLog(org_id=org.id, user_id=user.id, action="user.register", target=str(user.id)))
    db.commit()
    return TokenOut(access_token=create_access_token(str(user.id)))


@router.post("/login", response_model=TokenOut)
def login(body: LoginIn, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    ok = verify_password(body.password, user.password_hash if user else _DUMMY)
    if not user or not ok:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    return TokenOut(access_token=create_access_token(str(user.id)))


@router.get("/me")
def me(ctx: Ctx = Depends(get_ctx)):
    return {"id": str(ctx.user.id), "email": ctx.user.email,
            "org_id": str(ctx.org_id), "role": ctx.role.value}


@router.post("/members", status_code=201)
def add_member(body: MemberIn, ctx: Ctx = Depends(require_role(Role.ADMIN)),
               db: Session = Depends(get_db)):
    try:
        role = Role(body.role)
    except ValueError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Unknown role")
    if role == Role.OWNER and ctx.role != Role.OWNER:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only owners can grant owner")
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    if not user:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "User not found")
    if db.scalar(select(Membership).where(Membership.user_id == user.id,
                                          Membership.org_id == ctx.org_id)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Already a member")
    db.add(Membership(user_id=user.id, org_id=ctx.org_id, role=role))
    db.add(AuditLog(org_id=ctx.org_id, user_id=ctx.user.id, action="member.add",
                    target=str(user.id), detail={"role": role.value}))
    db.commit()
    return {"status": "added"}
