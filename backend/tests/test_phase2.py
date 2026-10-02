import json
import os
import zipfile
from types import SimpleNamespace

import pytest

from app.services.extractor import extract_zip
from app.services.planner import plan_analyzers
from app.services.prepare import prepare_scan
from app.services.profiler import profile_project
from app.services.sandbox import SandboxError, SandboxPolicy, build_docker_command
from app.services.zip_validator import UnsafeArchive

LIMITS = SimpleNamespace(max_zip_bytes=50_000_000, max_uncompressed_bytes=500_000_000,
                         max_zip_files=20_000, max_compression_ratio=100)


def make_zip(path, entries):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for n, d in entries.items():
            z.writestr(n, d)
    return str(path)


def write_tree(root, files):
    for rel, data in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(data)


# ---- extractor ----
def test_extract_ok_and_permissions(tmp_path):
    z = make_zip(tmp_path / "a.zip", {"src/app.py": "print(1)", "README.md": "hi"})
    stats = extract_zip(z, str(tmp_path / "out"), LIMITS)
    assert stats["files"] == 2
    assert oct(os.stat(tmp_path / "out" / "src" / "app.py").st_mode & 0o777) == "0o644"


def test_extract_rejects_traversal(tmp_path):
    z = make_zip(tmp_path / "e.zip", {"../evil.txt": "x"})
    with pytest.raises(UnsafeArchive):
        extract_zip(z, str(tmp_path / "out"), LIMITS)
    assert not (tmp_path / "evil.txt").exists()


def test_extract_rejects_duplicate_entries(tmp_path):
    p = tmp_path / "d.zip"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("a.txt", "one")
        z.writestr("a.txt", "two")
    with pytest.raises(UnsafeArchive):
        extract_zip(str(p), str(tmp_path / "out"), LIMITS)


# ---- profiler ----
def test_profile_web_app(tmp_path):
    write_tree(tmp_path, {
        "api/main.py": "from fastapi import FastAPI",
        "api/requirements.txt": "fastapi==0.110\nuvicorn\n# c\n",
        "web/package.json": json.dumps({"dependencies": {"next": "15", "react": "19"}}),
        "web/app/page.tsx": "export default 1",
        "Dockerfile": "FROM python:3.12",
        "docker-compose.yml": "services: {}",
        ".github/workflows/ci.yml": "on: push",
        "k8s/deploy.yaml": "apiVersion: apps/v1\nkind: Deployment\n",
        "infra/main.tf": "resource {}",
        ".env": "SECRET=1", ".env.example": "SECRET=",
        "openapi.yaml": "openapi: 3.0.0",
        "node_modules/x/index.js": "ignored",
    })
    p = profile_project(str(tmp_path))
    assert {"Python", "TypeScript", "Terraform"} <= set(p["languages"])
    assert "JavaScript" not in p["languages"]  # node_modules skipped
    assert {"fastapi", "Next.js", "React"} <= set(p["frameworks"])
    assert p["has_web_api"] and p["api_specs"] == ["openapi.yaml"]
    assert p["dependency_counts"] == {"pypi": 2, "npm": 2}
    assert p["containers"]["dockerfiles"] == ["Dockerfile"] and p["containers"]["compose"]
    assert p["iac"]["kubernetes"] == ["k8s/deploy.yaml"] and p["iac"]["terraform"] == ["infra/main.tf"]
    assert p["ci_cd"][0]["system"] == "github_actions"
    assert p["potential_secret_files"] == [".env"]


def test_profile_solidity_foundry(tmp_path):
    write_tree(tmp_path, {
        "foundry.toml": "[profile.default]",
        "src/Vault.sol": "pragma solidity ^0.8.20;\ncontract Vault {}",
        "test/Vault.t.sol": "pragma solidity >=0.8.0 <0.9.0;",
    })
    p = profile_project(str(tmp_path))
    sc = p["smart_contracts"]
    assert sc["frameworks"] == ["Foundry"] and len(sc["files"]) == 2
    assert "^0.8.20" in sc["pragmas"]
    names = {(a["analyzer"], a["tool"]) for a in plan_analyzers(p)}
    assert ("smart_contract", "slither") in names and ("dynamic_verification", "foundry+anvil") in names
    assert not any(a == "sast" for a, _ in names)  # no generic code langs -> no semgrep


def test_planner_runs_only_relevant(tmp_path):
    write_tree(tmp_path, {"notes.txt": "nothing here"})
    plan = plan_analyzers(profile_project(str(tmp_path)))
    assert [a["analyzer"] for a in plan] == ["secrets"]


def test_profiler_skips_symlinks(tmp_path):
    write_tree(tmp_path, {"a.py": "x"})
    os.symlink("/etc/passwd", tmp_path / "link.py")
    assert profile_project(str(tmp_path))["languages"]["Python"]["files"] == 1


# ---- prepare (end to end, no DB) ----
def test_prepare_scan_end_to_end_and_cleanup(tmp_path):
    settings = SimpleNamespace(artifact_dir=str(tmp_path / "art"), workspace_dir=str(tmp_path / "work"),
                               **vars(LIMITS))
    qdir = tmp_path / "art" / "quarantine" / "org"
    qdir.mkdir(parents=True)
    z = make_zip(qdir / "s.zip", {"main.py": "import flask", "requirements.txt": "flask\n"})
    res = prepare_scan(z, settings)
    assert res["profile"]["frameworks"] == ["flask"]
    assert {a["analyzer"] for a in res["analyzer_plan"]} >= {"secrets", "sast", "sca"}
    assert os.listdir(tmp_path / "work") == []  # workspace destroyed


def test_prepare_rejects_path_outside_quarantine(tmp_path):
    settings = SimpleNamespace(artifact_dir=str(tmp_path / "art"), workspace_dir=str(tmp_path / "w"),
                               **vars(LIMITS))
    (tmp_path / "art" / "quarantine").mkdir(parents=True)
    z = make_zip(tmp_path / "outside.zip", {"a": "b"})
    with pytest.raises(UnsafeArchive):
        prepare_scan(z, settings)


# ---- sandbox command builder ----
def test_sandbox_command_is_hardened(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    argv = build_docker_command(SandboxPolicy(image="sentinel/foundry:1"), str(ws), ["forge", "test"], "n1")
    joined = " ".join(argv)
    assert argv[argv.index("--network") + 1] == "none"
    for flag in ("--read-only", "--cap-drop", "no-new-privileges", "--pids-limit", "--memory"):
        assert flag in joined
    assert "--privileged" not in argv and "docker.sock" not in joined
    assert "dst=/workspace,readonly" in joined
    assert argv[-2:] == ["forge", "test"]


def test_sandbox_rejects_bad_inputs(tmp_path):
    pol = SandboxPolicy(image="img")
    with pytest.raises(SandboxError):
        build_docker_command(pol, "/var/run/docker.sock", ["x"], "n")
    with pytest.raises(SandboxError):
        build_docker_command(pol, "/tmp/a,dst=/etc", ["x"], "n")  # mount option injection
    with pytest.raises(SandboxError):
        build_docker_command(pol, "relative/path", ["x"], "n")
    with pytest.raises(SandboxError):
        build_docker_command(SandboxPolicy(image="--privileged"), str(tmp_path), ["x"], "n")
    with pytest.raises(SandboxError):
        build_docker_command(pol, str(tmp_path), [], "n")


def test_sandbox_allows_lookalike_paths(tmp_path):
    d = tmp_path / "processing-system"
    d.mkdir()
    build_docker_command(SandboxPolicy(image="img"), str(d), ["ls"], "n")  # must not be rejected
