import io
import zipfile

from tests.conftest import register


def make_zip(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in files.items():
            z.writestr(n, d)
    return buf.getvalue()


def test_register_login_me(client):
    register(client, "a@example.com")
    r = client.post("/api/v1/auth/login", json={"email": "a@example.com", "password": "correct-horse-battery"})
    assert r.status_code == 200
    h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert client.get("/api/v1/auth/me", headers=h).json()["role"] == "owner"


def test_bad_login_and_no_token(client):
    register(client, "a@example.com")
    r = client.post("/api/v1/auth/login", json={"email": "a@example.com", "password": "wrong-password-123"})
    assert r.status_code == 401
    assert client.get("/api/v1/projects").status_code == 401


def test_weak_password_rejected(client):
    r = client.post("/api/v1/auth/register", json={"email": "x@example.com", "password": "short", "org_name": "X"})
    assert r.status_code == 422


def test_tenant_isolation(client):
    a = register(client, "a@example.com", "OrgA")
    b = register(client, "b@example.com", "OrgB")
    pid = client.post("/api/v1/projects", json={"name": "secret"}, headers=a).json()["id"]
    assert client.get(f"/api/v1/projects/{pid}", headers=b).status_code == 404
    assert client.get("/api/v1/projects", headers=b).json() == []
    up = client.post(f"/api/v1/projects/{pid}/scans", headers=b,
                     files={"file": ("p.zip", make_zip({"a.py": b"x"}), "application/zip")})
    assert up.status_code == 404
    # cannot spoof another org via header
    org_a = client.get("/api/v1/auth/me", headers=a).json()["org_id"]
    assert client.get("/api/v1/projects", headers={**b, "X-Org-Id": org_a}).status_code == 403


def test_rbac(client):
    owner = register(client, "o@example.com")
    viewer = register(client, "v@example.com", "Other")
    org = client.get("/api/v1/auth/me", headers=owner).json()["org_id"]
    assert client.post("/api/v1/auth/members", json={"email": "v@example.com", "role": "viewer"},
                       headers=owner).status_code == 201
    vh = {**viewer, "X-Org-Id": org}
    assert client.get("/api/v1/projects", headers=vh).status_code == 200
    assert client.post("/api/v1/projects", json={"name": "n"}, headers=vh).status_code == 403
    assert client.post("/api/v1/auth/members", json={"email": "o@example.com", "role": "admin"},
                       headers=vh).status_code == 403


def test_upload_valid_zip_queues_scan(client):
    h = register(client, "a@example.com")
    pid = client.post("/api/v1/projects", json={"name": "p"}, headers=h).json()["id"]
    r = client.post(f"/api/v1/projects/{pid}/scans", headers=h,
                    files={"file": ("p.zip", make_zip({"src/app.py": b"print(1)"}), "application/zip")})
    assert r.status_code == 202, r.text
    body = r.json()
    assert body["status"] == "QUEUED" and len(body["source_sha256"]) == 64
    assert client.get(f"/api/v1/scans/{body['id']}", headers=h).status_code == 200


def test_upload_rejects_traversal_and_non_zip(client):
    h = register(client, "a@example.com")
    pid = client.post("/api/v1/projects", json={"name": "p"}, headers=h).json()["id"]
    evil = make_zip({"../../etc/passwd": b"x"})
    r = client.post(f"/api/v1/projects/{pid}/scans", headers=h, files={"file": ("e.zip", evil)})
    assert r.status_code == 400
    r = client.post(f"/api/v1/projects/{pid}/scans", headers=h, files={"file": ("e.zip", b"not a zip")})
    assert r.status_code == 400


def _seed_scan_with_findings(client, headers):
    import uuid
    from app.models import Finding, Scan, Severity
    me = client.get("/api/v1/auth/me", headers=headers).json()
    pid = client.post("/api/v1/projects", json={"name": "p"}, headers=headers).json()["id"]
    with client.session_factory() as db:
        scan = Scan(org_id=uuid.UUID(me["org_id"]), project_id=uuid.UUID(pid))
        db.add(scan)
        db.flush()
        for sev, cat, line in [(Severity.HIGH, "sast", 3), (Severity.LOW, "secret", 9)]:
            db.add(Finding(org_id=scan.org_id, scan_id=scan.id, tool="semgrep", rule_id=f"r{line}",
                           title="t", severity=sev, file_path="a.py", line=line, fingerprint=f"fp{line}",
                           raw={"category": cat, "references": [], "sources": ["semgrep"]}))
        db.commit()
        return str(scan.id)


def test_findings_summary_sarif_and_isolation(client):
    a = register(client, "a@example.com", "OrgA")
    b = register(client, "b@example.com", "OrgB")
    sid = _seed_scan_with_findings(client, a)

    assert len(client.get(f"/api/v1/scans/{sid}/findings", headers=a).json()) == 2
    only_high = client.get(f"/api/v1/scans/{sid}/findings?severity=high", headers=a).json()
    assert len(only_high) == 1 and only_high[0]["category"] == "sast"

    summ = client.get(f"/api/v1/scans/{sid}/summary", headers=a).json()
    assert summ["total"] == 2 and summ["by_severity"]["high"] == 1 and summ["by_category"]["secret"] == 1

    r = client.get(f"/api/v1/scans/{sid}/sarif", headers=a)
    assert r.status_code == 200 and r.json()["version"] == "2.1.0"
    assert len(r.json()["runs"][0]["results"]) == 2

    for path in ("findings", "summary", "sarif", "profile"):
        assert client.get(f"/api/v1/scans/{sid}/{path}", headers=b).status_code == 404


def test_policy_endpoints_default_override_and_rbac(client):
    a = register(client, "a@example.com", "OrgA")      # owner of OrgA
    v = register(client, "v@example.com", "OrgV")       # owner of their own org, then demoted below
    b = register(client, "b@example.com", "OrgB")

    d = client.get("/api/v1/policy", headers=a).json()
    assert d["is_default"] and d["rules"]["block_on"]["finding_severity_at_least"] == "critical"

    # add v to OrgA as a viewer; a viewer must not be able to change policy
    org_a = client.get("/api/v1/auth/me", headers=a).json()["org_id"]
    assert client.post("/api/v1/auth/members", json={"email": "v@example.com", "role": "viewer"},
                       headers=a).status_code == 201
    v_in_a = {**v, "X-Org-Id": org_a}
    assert client.put("/api/v1/policy", json={"block_on": {"finding_severity_at_least": "high"}},
                      headers=v_in_a).status_code == 403

    r = client.put("/api/v1/policy", json={"block_on": {"finding_severity_at_least": "high"}}, headers=a)
    assert r.status_code == 200 and r.json()["version"] == 1 and not r.json()["is_default"]
    again = client.get("/api/v1/policy", headers=a).json()
    assert again["rules"]["block_on"]["finding_severity_at_least"] == "high"

    # org isolation: OrgB still sees its own default policy, unaffected by OrgA's override
    assert client.get("/api/v1/policy", headers=b).json()["is_default"]


def test_scan_intelligence_endpoints_exist_and_are_isolated(client):
    a = register(client, "a@example.com", "OrgA")
    b = register(client, "b@example.com", "OrgB")
    sid = _seed_scan_with_findings(client, a)
    for path in ("attack-paths", "security-gaps", "evidence-chains", "policy"):
        r = client.get(f"/api/v1/scans/{sid}/{path}", headers=a)
        assert r.status_code == 200, (path, r.text)
        assert client.get(f"/api/v1/scans/{sid}/{path}", headers=b).status_code == 404
    assert client.get(f"/api/v1/scans/{sid}/policy", headers=a).json()["decision"] == "PENDING"


def test_phase6_endpoints_exist_and_are_isolated(client):
    a = register(client, "a@example.com", "OrgA")
    b = register(client, "b@example.com", "OrgB")
    sid = _seed_scan_with_findings(client, a)
    for path in ("priority", "investigations"):
        r = client.get(f"/api/v1/scans/{sid}/{path}", headers=a)
        assert r.status_code == 200, (path, r.text)
        assert r.json() == []  # no risk-assessment metadata on this hand-seeded scan yet
        assert client.get(f"/api/v1/scans/{sid}/{path}", headers=b).status_code == 404
