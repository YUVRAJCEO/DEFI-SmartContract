"""External engine registry: how to invoke each scanner inside the sandbox and parse its output.

Engines write JSON to /output (the only writable mount). Scanners exit non-zero when they find
issues, so success is judged by "output file exists and parses", not by the exit code.
Engines must run OFFLINE inside the sandbox: images must bundle rules / vulnerability DBs.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from app.findings.adapters import PARSERS


@dataclass(frozen=True)
class Engine:
    key: str
    command: list[str]
    output_file: str
    parser: Callable
    memory_mb: int = 1024


ENGINES: dict[str, Engine] = {
    "semgrep": Engine("semgrep", ["sh", "-c",
        "semgrep scan --config /opt/rules --metrics off --json --quiet /workspace > /output/semgrep.json"],
        "semgrep.json", PARSERS["semgrep"], 2048),
    "bandit": Engine("bandit", ["sh", "-c", "bandit -r /workspace -f json -q > /output/bandit.json"],
                     "bandit.json", PARSERS["bandit"]),
    "gitleaks": Engine("gitleaks", ["detect", "--no-git", "--source", "/workspace", "--redact",
                                    "--report-format", "json", "--report-path", "/output/gitleaks.json"],
                       "gitleaks.json", PARSERS["gitleaks"]),
    "trivy": Engine("trivy", ["fs", "--skip-db-update", "--offline-scan", "--scanners", "vuln,misconfig",
                              "--format", "json", "--output", "/output/trivy.json", "/workspace"],
                    "trivy.json", PARSERS["trivy"], 2048),
    # Slither needs a writable project copy (framework builds write artifacts) and pre-installed solc.
    "slither": Engine("slither", ["sh", "-c",
        "export HOME=/opt/solc-home; mkdir -p /output/proj && cp -r /workspace/. /output/proj/ && "
        "cd /output/proj && slither . --json /output/slither.json --exclude-optimization"],
        "slither.json", PARSERS["slither"], 2048),
    "checkov": Engine("checkov", ["sh", "-c",
        "checkov -d /workspace -o json --quiet --skip-download > /output/checkov.json"],
        "checkov.json", PARSERS["checkov"], 2048),
}

# plan tool name -> engine key ("builtin" runs in-process; None = planned for a later phase)
PLAN_TOOL_TO_ENGINE: dict[str, str | None] = {
    "semgrep": "semgrep", "bandit": "bandit", "gitleaks": "gitleaks",
    "osv/trivy": "trivy", "trivy": "trivy", "checkov": "checkov",
    "workflow-review": "builtin",
    "slither": "slither", "foundry+anvil": "verifier",  # verifier runs in the VERIFYING stage
    "openapi/route-review": None,
}
