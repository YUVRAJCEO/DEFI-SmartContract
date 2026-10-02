import uuid
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Ctx, require_role
from app.core.db import get_db
from app.models import AuditLog, Project, Role
from app.schemas import ProjectIn, ProjectOut

router = APIRouter(prefix="/projects", tags=["projects"])


@router.post("", response_model=ProjectOut, status_code=201)
def create_project(body: ProjectIn, ctx: Ctx = Depends(require_role(Role.DEVELOPER)),
                   db: Session = Depends(get_db)):
    p = Project(org_id=ctx.org_id, name=body.name, description=body.description)
    db.add(p)
    db.flush()
    db.add(AuditLog(org_id=ctx.org_id, user_id=ctx.user.id, action="project.create", target=str(p.id)))
    db.commit()
    return p


@router.get("", response_model=list[ProjectOut])
def list_projects(ctx: Ctx = Depends(require_role(Role.VIEWER)), db: Session = Depends(get_db)):
    return db.scalars(select(Project).where(Project.org_id == ctx.org_id)
                      .order_by(Project.created_at.desc())).all()


def get_owned_project(db: Session, ctx: Ctx, project_id: uuid.UUID) -> Project:
    p = db.scalar(select(Project).where(Project.id == project_id, Project.org_id == ctx.org_id))
    if p is None:  # 404 (not 403) so IDs from other tenants are not confirmable
        raise HTTPException(404, "Project not found")
    return p


@router.get("/{project_id}", response_model=ProjectOut)
def get_project(project_id: uuid.UUID, ctx: Ctx = Depends(require_role(Role.VIEWER)),
                db: Session = Depends(get_db)):
    return get_owned_project(db, ctx, project_id)
