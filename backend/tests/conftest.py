import os

os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("ENQUEUE_SCANS", "false")
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("ARTIFACT_DIR", "/tmp/defisentinel-test-artifacts")

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import app.models  # noqa: F401
from app.core.db import Base, get_db
from app.main import app


@pytest.fixture()
def client():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    def override():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override
    with TestClient(app) as c:
        c.session_factory = Session
        yield c
    app.dependency_overrides.clear()


def register(client, email, org="Acme"):
    r = client.post("/api/v1/auth/register",
                    json={"email": email, "password": "correct-horse-battery", "org_name": org})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}
