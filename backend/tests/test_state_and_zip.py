import io
import zipfile

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.core.config import Settings
from app.core.db import Base
from app.models import Organization, Project, Scan, ScanStatus as S
from app.services.scan_state import InvalidTransition, fail_or_dead_letter, transition
from app.services.zip_validator import UnsafeArchive, validate_zip


@pytest.fixture()
def db():
    e = create_engine("sqlite://")
    Base.metadata.create_all(e)
    s = sessionmaker(bind=e, expire_on_commit=False)()
    org = Organization(name="o")
    s.add(org)
    s.flush()
    p = Project(org_id=org.id, name="p")
    s.add(p)
    s.flush()
    yield s, Scan(org_id=org.id, project_id=p.id)


def test_happy_path(db):
    s, scan = db
    s.add(scan)
    s.commit()
    for st in [S.QUEUED, S.PREPARING, S.ANALYZING, S.VERIFYING, S.CORRELATING,
               S.RISK_ASSESSMENT, S.POLICY_EVALUATION, S.COMPLETED]:
        transition(s, scan, st)
    assert scan.status == S.COMPLETED


def test_illegal_transition(db):
    s, scan = db
    s.add(scan)
    s.commit()
    with pytest.raises(InvalidTransition):
        transition(s, scan, S.COMPLETED)


def test_retry_then_dead_letter(db):
    s, scan = db
    s.add(scan)
    s.commit()
    transition(s, scan, S.QUEUED)
    for _ in range(3):
        fail_or_dead_letter(s, scan, "boom")
        if scan.status == S.DEAD_LETTER:
            break
        transition(s, scan, S.QUEUED)
    assert scan.status == S.DEAD_LETTER and scan.retries == 3


def _zip(tmp_path, entries):
    p = tmp_path / "t.zip"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in entries.items():
            z.writestr(n, d)
    return str(p)


def test_zip_ok(tmp_path):
    assert validate_zip(_zip(tmp_path, {"a/b.txt": b"hi"}), Settings())["files"] == 1


def test_zip_bomb_ratio(tmp_path):
    with pytest.raises(UnsafeArchive):
        validate_zip(_zip(tmp_path, {"bomb.txt": b"0" * 10_000_000}), Settings())


def test_zip_symlink(tmp_path):
    p = tmp_path / "s.zip"
    with zipfile.ZipFile(p, "w") as z:
        i = zipfile.ZipInfo("link")
        i.external_attr = (0o120777 << 16)
        z.writestr(i, "/etc/passwd")
    with pytest.raises(UnsafeArchive):
        validate_zip(str(p), Settings())
