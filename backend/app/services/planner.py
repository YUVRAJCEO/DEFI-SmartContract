"""Chooses which analyzers to run for a profile ("run only relevant analyzers")."""
from __future__ import annotations

CODE_LANGS = {"Python", "JavaScript", "TypeScript", "Go", "Java", "Kotlin", "Rust", "Ruby",
              "PHP", "C#", "C", "C++", "Swift"}


def plan_analyzers(profile: dict) -> list[dict]:
    plan: list[dict] = []

    def add(name: str, tool: str, reason: str) -> None:
        plan.append({"analyzer": name, "tool": tool, "reason": reason})

    add("secrets", "gitleaks", "always run on any uploaded project")
    langs = set(profile["languages"])
    if langs & CODE_LANGS:
        add("sast", "semgrep", f"source code detected: {', '.join(sorted(langs & CODE_LANGS))}")
    if "Python" in langs:
        add("sast", "bandit", "Python source detected")
    if profile["manifests"]:
        ecos = sorted({m["ecosystem"] for m in profile["manifests"]})
        add("sca", "osv/trivy", f"dependency manifests found: {', '.join(ecos)}")
    if profile["containers"]["dockerfiles"] or profile["containers"]["compose"]:
        add("container", "trivy", "Dockerfile / compose files found")
    iac = profile["iac"]
    if any(iac[k] for k in ("terraform", "kubernetes", "cloudformation", "helm")):
        add("iac", "checkov", "infrastructure-as-code files found")
    if profile["ci_cd"]:
        add("ci_cd", "workflow-review", "CI/CD configuration found")
    sc = profile["smart_contracts"]
    if sc["files"]:
        add("smart_contract", "slither", f"{len(sc['files'])} Solidity file(s)")
        if "Foundry" in sc["frameworks"]:
            add("dynamic_verification", "foundry+anvil", "Foundry project: tests can verify findings")
    if profile["has_web_api"]:
        add("api_review", "openapi/route-review", "web framework or API spec detected")
    if profile["potential_secret_files"]:
        add("secrets", "gitleaks", "secret-like files present: prioritize")
    return plan
