"""Security-gap engine: missing defense-in-depth controls, distinct from findings.
Gaps are DERIVED from the profile + analyzer/engine status, never from a single scanner alert."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class SecurityGap:
    id: str
    title: str
    severity: str
    detail: str
    recommendation: str
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _gap(id_, title, sev, detail, rec, **extra) -> SecurityGap:
    return SecurityGap(id_, title, sev, detail, rec, extra)


def find_security_gaps(profile: dict, engine_status: dict, findings: list) -> list[SecurityGap]:
    gaps: list[SecurityGap] = []

    if not profile.get("ci_cd"):
        gaps.append(_gap("gap.no-ci", "No CI/CD configuration detected", "medium",
                         "No GitHub Actions / GitLab CI / Jenkins / CircleCI config was found.",
                         "Add CI that runs tests and security scanning on every change."))
    if profile.get("manifests") and not any(
            engine_status.get(k, {}).get("status") == "ok" for k in ("trivy", "pip-audit")):
        gaps.append(_gap("gap.no-dependency-scanning", "Dependency scanning did not run for this project",
                         "medium", "Manifests were found but no SCA engine produced results for this scan.",
                         "Enable SCA scanning (Trivy/OSV) in CI so dependency risk is tracked continuously."))
    if not profile.get("potential_secret_files") and engine_status.get("gitleaks", {}).get("status") != "ok" \
            and engine_status.get("builtin", {}).get("status") != "ok":
        gaps.append(_gap("gap.no-secret-scanning", "No secret scanning evidence for this scan", "low",
                         "Neither the built-in detector nor Gitleaks produced a result.",
                         "Ensure secret scanning runs on every scan and commit."))
    if profile.get("has_web_api"):
        low_conf_authz = [f for f in findings if "auth" in (f.get("title", "") + f.get("rule_id", "")).lower()]
        if not low_conf_authz:
            gaps.append(_gap("gap.unverified-authorization", "No authorization checks were observed by static analysis",
                             "low", "A web API/framework was detected but no static findings reference "
                                    "authorization, which may mean it is missing OR simply not visible to SAST.",
                             "Manually confirm every route enforces authorization; static tools often miss this."))
    if profile.get("containers", {}).get("dockerfiles") and \
            not any(f.get("category") == "container" for f in findings):
        gaps.append(_gap("gap.container-scan-clean-or-skipped", "No container findings produced",
                         "info", "Dockerfiles exist but no container findings were recorded for this scan.",
                         "Confirm Trivy actually ran (see /summary engines) rather than assuming a clean image."))
    if profile.get("iac", {}) and any(profile["iac"].values()) and \
            engine_status.get("checkov", {}).get("status") != "ok":
        gaps.append(_gap("gap.iac-scan-not-run", "IaC files present but Checkov did not run",
                         "medium", "Terraform/Kubernetes/CloudFormation/Helm files were found.",
                         "Enable the IaC scanner or run Checkov in CI for these files."))
    sc = profile.get("smart_contracts", {})
    if sc.get("files") and "Foundry" not in sc.get("frameworks", []):
        gaps.append(_gap("gap.no-dynamic-verification", "Smart contracts present with no Foundry test setup",
                         "medium", "Static findings cannot be dynamically verified without Foundry.",
                         "Add a Foundry test suite so findings can be verified rather than left as suspected."))
    for key, status in engine_status.items():
        if status.get("status") == "failed":
            gaps.append(_gap(f"gap.engine-failed.{key}", f"Security engine '{key}' failed to run", "low",
                             status.get("detail", ""), "Investigate the engine failure; results may be incomplete."))
    return gaps
