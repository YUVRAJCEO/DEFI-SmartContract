import uuid
from datetime import datetime
from pydantic import BaseModel, ConfigDict, EmailStr, Field


class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    org_name: str = Field(min_length=1, max_length=200)


class LoginIn(BaseModel):
    email: EmailStr
    password: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class MemberIn(BaseModel):
    email: EmailStr
    role: str


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class ProjectOut(ORM):
    id: uuid.UUID
    name: str
    description: str
    created_at: datetime


class ScanOut(ORM):
    id: uuid.UUID
    project_id: uuid.UUID
    status: str
    source_sha256: str
    error: str
    created_at: datetime
    updated_at: datetime
