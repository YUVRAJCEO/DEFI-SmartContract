"""Project profiler: static detection of languages, ecosystems, frameworks, containers, IaC,
CI/CD, API specs and smart contracts. Reads files only; never executes anything.
"""
from __future__ import annotations

import json
import os
import re
from collections import defaultdict

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache",
             ".pytest_cache", ".next", "dist", "build", "target", "vendor"}
MAX_FILES = 50_000
MAX_READ = 1_000_000  # bytes read per file

LANG_EXT = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript",
    ".cjs": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".go": "Go", ".java": "Java",
    ".kt": "Kotlin", ".rs": "Rust", ".rb": "Ruby", ".php": "PHP", ".cs": "C#", ".sol": "Solidity",
    ".tf": "Terraform", ".c": "C", ".cpp": "C++", ".swift": "Swift",
}
MANIFESTS = {
    "package.json": "npm", "package-lock.json": "npm", "yarn.lock": "npm", "pnpm-lock.yaml": "npm",
    "pipfile": "pypi", "pyproject.toml": "pypi", "poetry.lock": "pypi", "setup.py": "pypi",
    "go.mod": "go", "pom.xml": "maven", "build.gradle": "maven", "build.gradle.kts": "maven",
    "cargo.toml": "cargo", "gemfile": "rubygems", "composer.json": "packagist",
}
PY_FRAMEWORKS = ["django", "flask", "fastapi", "tornado", "aiohttp", "starlette", "sanic"]
JS_FRAMEWORKS = {"express": "Express", "next": "Next.js", "react": "React", "vue": "Vue",
                 "@nestjs/core": "NestJS", "fastify": "Fastify", "koa": "Koa", "hardhat": "Hardhat",
                 "ethers": "ethers.js", "web3": "web3.js"}
WEB_FRAMEWORKS = {"django", "flask", "fastapi", "tornado", "aiohttp", "starlette", "sanic",
                  "Express", "Next.js", "NestJS", "Fastify", "Koa", "Spring Boot"}
SECRET_FILE_RE = re.compile(r"(^\.env(\..+)?$|\.pem$|\.key$|^id_(rsa|dsa|ecdsa|ed25519)$|\.p12$|\.pfx$)")
PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")


def _read(path: str) -> str:
    try:
        with open(path, "rb") as f:
            return f.read(MAX_READ).decode("utf-8", errors="replace")
    except OSError:
        return ""


def profile_project(root: str) -> dict:
    langs: dict[str, dict] = defaultdict(lambda: {"files": 0, "bytes": 0})
    manifests, frameworks = [], set()
    dep_count: dict[str, int] = defaultdict(int)
    dockerfiles, compose, terraform, k8s, cfn, helm = [], [], [], [], [], []
    ci, api_specs, secret_files, solidity_files = [], [], [], []
    pragmas: set[str] = set()
    solidity_frameworks: set[str] = set()
    scanned, truncated = 0, False

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS
                       and not os.path.islink(os.path.join(dirpath, d))]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            if os.path.islink(full):
                continue
            scanned += 1
            if scanned > MAX_FILES:
                truncated = True
                break
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            low, ext = fn.lower(), os.path.splitext(fn)[1].lower()
            try:
                size = os.path.getsize(full)
            except OSError:
                continue

            if ext in LANG_EXT:
                langs[LANG_EXT[ext]]["files"] += 1
                langs[LANG_EXT[ext]]["bytes"] += size
            if SECRET_FILE_RE.search(low) and not low.endswith((".example", ".sample", ".template")):
                secret_files.append(rel)

            eco = MANIFESTS.get(low) or ("pypi" if re.fullmatch(r"requirements.*\.txt", low) else None)
            if eco is None and ext == ".csproj":
                eco = "nuget"
            if eco:
                manifests.append({"path": rel, "ecosystem": eco})
                text = _read(full)
                if low == "package.json":
                    try:
                        pkg = json.loads(text)
                        deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
                        dep_count["npm"] += len(deps)
                        frameworks.update(JS_FRAMEWORKS[d] for d in deps if d in JS_FRAMEWORKS)
                        if "hardhat" in deps:
                            solidity_frameworks.add("Hardhat")
                    except (ValueError, AttributeError):
                        pass
                elif eco == "pypi":
                    lower = text.lower()
                    if low.startswith("requirements"):
                        dep_count["pypi"] += sum(1 for ln in text.splitlines()
                                                 if ln.strip() and not ln.lstrip().startswith(("#", "-")))
                    frameworks.update(f for f in PY_FRAMEWORKS
                                      if re.search(rf"(?<![\w-]){f}(?![\w-])", lower))
                elif low == "pom.xml" and "spring-boot" in text:
                    frameworks.add("Spring Boot")

            if low == "dockerfile" or low.startswith("dockerfile."):
                dockerfiles.append(rel)
            elif re.fullmatch(r"(docker-)?compose(\..+)?\.ya?ml", low):
                compose.append(rel)
            if ext == ".tf":
                terraform.append(rel)
            if low == "chart.yaml":
                helm.append(rel)
            if low in ("foundry.toml",):
                solidity_frameworks.add("Foundry")
            if low.startswith("hardhat.config."):
                solidity_frameworks.add("Hardhat")
            if low.startswith("truffle-config"):
                solidity_frameworks.add("Truffle")
            if re.fullmatch(r"(openapi|swagger)\.(ya?ml|json)", low):
                api_specs.append(rel)

            if ext in (".yml", ".yaml", ".json") and size <= 256_000:
                head = _read(full)[:4096]
                if ext != ".json" and re.search(r"^apiVersion:", head, re.M) and re.search(r"^kind:", head, re.M):
                    k8s.append(rel)
                if "AWSTemplateFormatVersion" in head:
                    cfn.append(rel)

            if rel.startswith(".github/workflows/") and ext in (".yml", ".yaml"):
                ci.append({"path": rel, "system": "github_actions"})
            elif low == ".gitlab-ci.yml":
                ci.append({"path": rel, "system": "gitlab_ci"})
            elif low == "jenkinsfile":
                ci.append({"path": rel, "system": "jenkins"})
            elif rel == ".circleci/config.yml":
                ci.append({"path": rel, "system": "circleci"})

            if ext == ".sol":
                if len(solidity_files) < 500:
                    solidity_files.append(rel)
                pragmas.update(m.strip() for m in PRAGMA_RE.findall(_read(full)))
        if truncated:
            break

    return {
        "languages": dict(sorted(langs.items(), key=lambda kv: -kv[1]["bytes"])),
        "manifests": manifests,
        "dependency_counts": dict(dep_count),
        "frameworks": sorted(frameworks),
        "has_web_api": bool(frameworks & WEB_FRAMEWORKS) or bool(api_specs),
        "api_specs": api_specs,
        "containers": {"dockerfiles": dockerfiles, "compose": compose},
        "iac": {"terraform": terraform, "kubernetes": k8s, "cloudformation": cfn, "helm": helm},
        "ci_cd": ci,
        "smart_contracts": {"files": solidity_files, "pragmas": sorted(pragmas),
                            "frameworks": sorted(solidity_frameworks)},
        "potential_secret_files": secret_files,
        "files_scanned": min(scanned, MAX_FILES),
        "truncated": truncated,
    }
