import json
import os
from types import SimpleNamespace

from app.findings.adapters import PARSERS
from app.findings.dedup import dedup
from app.findings.detectors import run_all
from app.findings.sarif import to_sarif
from app.findings.schema import NormalizedFinding, norm_severity, rel_path
from app.services.analyze import run_analysis
from app.services.sandbox import SandboxResult

# Built at runtime so this test file itself doesn't trip secret scanners.
FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"
FAKE_GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"


def write_tree(root, files):
    for rel, data in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(data)


# ---------- normalization ----------
def test_severity_and_paths():
    assert norm_severity("ERROR") == "high" and norm_severity("WARNING") == "medium"
    assert norm_severity("moderate") == "medium" and norm_severity(None) == "medium"
    assert rel_path("/workspace/src/a.py") == "src/a.py"


def test_fingerprint_stable_and_low_confidence_is_suspected():
    a = NormalizedFinding("t", "r", "x", "high", file_path="/workspace/a.py", line=3).finalize()
    b = NormalizedFinding("t", "r", "y", "low", file_path="a.py", line=3).finalize()
    assert a.fingerprint == b.fingerprint
    c = NormalizedFinding("t", "r", "x", "high", confidence="low").finalize()
    assert c.evidence_level == "suspected"


# ---------- adapters ----------
def test_semgrep_adapter():
    data = {"results": [{"check_id": "python.eval", "path": "/workspace/app.py",
                         "start": {"line": 3}, "end": {"line": 4},
                         "extra": {"message": "eval is dangerous", "severity": "ERROR",
                                   "metadata": {"cwe": ["CWE-95: Eval Injection"], "confidence": "HIGH",
                                                "references": ["https://x"]}}}]}
    f = PARSERS["semgrep"](data)[0]
    assert (f.severity, f.file_path, f.line, f.end_line, f.cwe, f.category) == \
           ("high", "app.py", 3, 4, "CWE-95", "sast")


def test_bandit_adapter():
    data = {"results": [{"filename": "/workspace/a.py", "issue_severity": "HIGH", "issue_confidence": "MEDIUM",
                         "issue_text": "shell=True", "test_id": "B602", "test_name": "subprocess_popen",
                         "line_number": 5, "issue_cwe": {"id": 78}}]}
    f = PARSERS["bandit"](data)[0]
    assert f.rule_id == "B602" and f.cwe == "CWE-78" and f.severity == "high"


def test_gitleaks_adapter_never_keeps_secret():
    data = [{"RuleID": "aws-access-token", "Description": "AWS Access Token", "File": "/workspace/.env",
             "StartLine": 1, "EndLine": 1, "Secret": FAKE_AWS, "Match": "KEY=" + FAKE_AWS}]
    f = PARSERS["gitleaks"](data)[0]
    assert FAKE_AWS not in json.dumps(f.to_dict())
    assert f.category == "secret" and f.file_path == ".env"


def test_trivy_adapter_vulns_and_misconfig():
    data = {"Results": [
        {"Target": "requirements.txt", "Type": "pip", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2018-1000656", "PkgName": "flask", "InstalledVersion": "0.5",
             "FixedVersion": "0.12.3", "Severity": "HIGH", "Title": "DoS", "CweIDs": ["CWE-20"]}]},
        {"Target": "Dockerfile", "Type": "dockerfile", "Misconfigurations": [
            {"ID": "DS002", "Title": "Root user", "Severity": "HIGH", "Resolution": "Add USER",
             "CauseMetadata": {"StartLine": 1, "EndLine": 3}}]}]}
    fs = PARSERS["trivy"](data)
    v = next(f for f in fs if f.category == "sca")
    assert v.extra["package"] == "flask" and "Upgrade flask to 0.12.3" == v.remediation
    m = next(f for f in fs if f.category == "container")
    assert m.line == 1 and m.rule_id == "DS002"


def test_checkov_adapter_handles_list_and_null_severity():
    rep = {"results": {"failed_checks": [{"check_id": "CKV_AWS_20", "check_name": "S3 ACL",
                                           "file_path": "/main.tf", "file_line_range": [1, 9],
                                           "resource": "aws_s3_bucket.x", "severity": None}]}}
    f = PARSERS["checkov"]([rep, {"results": {"failed_checks": []}}])[0]
    assert f.severity == "medium" and f.category == "iac" and f.line == 1


def test_pipaudit_adapter():
    d = {"dependencies": [{"name": "flask", "version": "0.5", "vulns": [
        {"id": "PYSEC-1", "fix_versions": ["0.12.3"], "aliases": ["CVE-1"], "description": "bad"}]},
        {"name": "ok", "version": "1", "vulns": []}]}
    fs = PARSERS["pip-audit"](d)
    assert len(fs) == 1 and fs[0].extra["package"] == "flask"


def test_adapters_tolerate_garbage():
    for name, parse in PARSERS.items():
        assert parse({} if name != "gitleaks" else []) == []


# ---------- detectors ----------
def test_secret_detector_redacts_and_skips_placeholders(tmp_path):
    write_tree(tmp_path, {
        "config.py": f'AWS = "{FAKE_AWS}"\npassword = "changeme-changeme-changeme"\n',
        "ci.txt": f"token {FAKE_GH}\n",
        "k.pem": "-----BEGIN RSA PRIVATE KEY-----\nabc\n",
        ".env.example": f"KEY={FAKE_AWS}\n",
        "notes.md": "nothing here",
    })
    fs = [f for f in run_all(str(tmp_path)) if f.category == "secret"]
    ids = {(f.file_path, f.rule_id) for f in fs}
    assert ("config.py", "secret.aws-access-key-id") in ids
    assert ("ci.txt", "secret.github-token") in ids and ("k.pem", "secret.private-key") in ids
    assert not any(f.file_path == ".env.example" for f in fs)
    assert not any(f.rule_id == "secret.generic-credential" for f in fs)  # placeholder skipped
    blob = json.dumps([f.to_dict() for f in fs])
    assert FAKE_AWS not in blob and FAKE_GH not in blob


def test_dockerfile_detector(tmp_path):
    write_tree(tmp_path, {"Dockerfile": "FROM python:latest\nADD https://x.io/a.tgz /a\n"
                                        "RUN curl -s https://x.io/i.sh | sh\nCMD [\"x\"]\n",
                          "good/Dockerfile": "FROM python:3.12-slim\nUSER 10001\nCMD [\"x\"]\n"})
    rules = {(f.file_path, f.rule_id) for f in run_all(str(tmp_path)) if f.category == "container"}
    assert {("Dockerfile", "docker.unpinned-base-image"), ("Dockerfile", "docker.add-remote-url"),
            ("Dockerfile", "docker.curl-pipe-shell"), ("Dockerfile", "docker.runs-as-root")} <= rules
    assert not any(p == "good/Dockerfile" for p, _ in rules)


def test_workflow_detector(tmp_path):
    bad = ("on:\n  pull_request_target:\njobs:\n  b:\n    steps:\n"
           "      - uses: someorg/act@main\n      - uses: actions/checkout@" + "a" * 40 + "\n"
           "      - run: echo ${{ github.event.pull_request.title }}\n")
    good = "permissions:\n  contents: read\non: push\njobs: {}\n"
    write_tree(tmp_path, {".github/workflows/bad.yml": bad, ".github/workflows/good.yml": good})
    rules = [(f.file_path, f.rule_id) for f in run_all(str(tmp_path)) if f.category == "ci_cd"]
    r = {x for _, x in rules if _ == ".github/workflows/bad.yml"}
    assert {"gha.pull-request-target", "gha.unpinned-action", "gha.script-injection",
            "gha.missing-permissions"} <= r
    assert sum(1 for _, x in rules if x == "gha.unpinned-action") == 1  # SHA-pinned one is fine
    assert not any(p.endswith("good.yml") for p, _ in rules)


# ---------- dedup + SARIF ----------
def test_dedup_keeps_highest_and_sorts():
    a = NormalizedFinding("t", "r", "x", "low", file_path="a", line=1).finalize()
    b = NormalizedFinding("t", "r", "x", "high", file_path="a", line=1).finalize()
    b.fingerprint = a.fingerprint
    c = NormalizedFinding("t", "r2", "y", "critical", file_path="b", line=2).finalize()
    out = dedup([a, b, c])
    assert [f.severity for f in out] == ["critical", "high"]


def test_sarif_structure():
    f = NormalizedFinding("semgrep", "python.eval", "eval used", "high", category="sast",
                          file_path="app.py", line=3, end_line=4, cwe="CWE-95",
                          remediation="Avoid eval").finalize()
    s = to_sarif([f, f], run_properties={"scanId": "x"})
    assert s["version"] == "2.1.0" and len(s["runs"]) == 1
    run = s["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 1  # rules deduped
    r = run["results"][0]
    assert r["level"] == "error" and r["ruleId"] == "semgrep/python.eval"
    assert r["locations"][0]["physicalLocation"]["region"] == {"startLine": 3, "endLine": 4}
    assert r["partialFingerprints"]["defisentinel/v1"] == f.fingerprint
    assert run["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "8.0"
    json.dumps(s)


# ---------- orchestrator ----------
def _settings(enabled):
    return SimpleNamespace(sandbox_enabled=enabled, sandbox_image_prefix="d/", sandbox_image_tag="t",
                           engine_timeout_s=5)


PLAN = [{"analyzer": "secrets", "tool": "gitleaks"}, {"analyzer": "sast", "tool": "semgrep"},
        {"analyzer": "sca", "tool": "osv/trivy"}, {"analyzer": "container", "tool": "trivy"},
        {"analyzer": "api_review", "tool": "openapi/route-review"}, {"analyzer": "ci_cd", "tool": "workflow-review"}]


def test_analysis_skips_engines_when_sandbox_disabled(tmp_path):
    write_tree(tmp_path / "src", {"Dockerfile": "FROM python\n"})
    fs, st = run_analysis(str(tmp_path / "src"), str(tmp_path), PLAN, _settings(False))
    assert st["builtin"]["status"] == "ok" and fs  # builtin still produced findings
    assert st["semgrep"]["status"] == "skipped" and st["trivy"]["status"] == "skipped"
    assert st["openapi/route-review"]["status"] == "not_implemented"
    assert "workflow-review" not in st and list(st).count("trivy") == 1  # trivy deduped across plan entries


def test_analysis_with_fake_runner_isolates_failures(tmp_path):
    write_tree(tmp_path / "src", {"a.py": "x=1"})
    calls = []

    def fake_runner(policy, workspace, command, output_dir):
        calls.append(policy.image)
        if "semgrep" in policy.image:
            with open(os.path.join(output_dir, "semgrep.json"), "w") as f:
                json.dump({"results": [{"check_id": "r", "path": "/workspace/a.py", "start": {"line": 1},
                                        "end": {"line": 1}, "extra": {"message": "m", "severity": "WARNING"}}]}, f)
            return SandboxResult(1, "", "", False)          # non-zero exit with findings is normal
        if "trivy" in policy.image:
            return SandboxResult(0, "", "boom", False)      # no output file -> failed
        with open(os.path.join(output_dir, "gitleaks.json"), "w") as f:
            f.write("{not json")                            # unparseable -> failed
        return SandboxResult(0, "", "", False)

    fs, st = run_analysis(str(tmp_path / "src"), str(tmp_path), PLAN, _settings(True), runner=fake_runner)
    assert st["semgrep"] == {"status": "ok", "findings": 1}
    assert st["trivy"]["status"] == "failed" and "no output" in st["trivy"]["detail"]
    assert st["gitleaks"]["status"] == "failed" and "unparseable" in st["gitleaks"]["detail"]
    assert any(f.tool == "semgrep" for f in fs)
    assert "d/semgrep:t" in calls


def test_analysis_engine_exception_and_timeout(tmp_path):
    write_tree(tmp_path / "src", {"a.py": "x=1"})

    def boom(*a, **k):
        raise RuntimeError("docker unavailable")

    _, st = run_analysis(str(tmp_path / "src"), str(tmp_path), PLAN[:2], _settings(True), runner=boom)
    assert st["semgrep"]["status"] == "failed" and "docker unavailable" in st["semgrep"]["detail"]

    def slow(*a, **k):
        return SandboxResult(-1, "", "sandbox timeout", True)

    _, st = run_analysis(str(tmp_path / "src"), str(tmp_path), PLAN[:2], _settings(True), runner=slow)
    assert st["semgrep"]["detail"] == "timeout"


def test_analysis_rejects_oversized_or_symlinked_output(tmp_path):
    write_tree(tmp_path / "src", {"a.py": "x=1"})

    def symlinker(policy, workspace, command, output_dir):
        os.symlink("/etc/passwd", os.path.join(output_dir, "semgrep.json"))
        return SandboxResult(0, "", "", False)

    _, st = run_analysis(str(tmp_path / "src"), str(tmp_path), PLAN[1:2], _settings(True), runner=symlinker)
    assert st["semgrep"]["status"] == "failed" and "rejected" in st["semgrep"]["detail"]
