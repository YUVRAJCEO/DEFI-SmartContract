"""Built-in secret detector (offline baseline; Gitleaks is the full engine).
The matched value is NEVER stored or logged, only rule, file and line."""
from __future__ import annotations

import re

from app.findings.detectors.base import iter_files, register
from app.findings.schema import NormalizedFinding

RULES = [
    ("aws-access-key-id", "AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("private-key", "Private key material", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY"), "high"),
    ("github-token", "GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "high"),
    ("slack-token", "Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "high"),
    ("generic-credential", "Hardcoded credential-like assignment",
     re.compile(r"(?i)\b(?:api[_-]?key|secret|passwd|password|token)\b\s*[:=]\s*['\"][A-Za-z0-9/+_\-]{16,}['\"]"),
     "low"),
]
PLACEHOLDER = re.compile(r"(?i)(example|changeme|your[_-]|placeholder|xxxx|<.+>|\$\{)")
REMEDIATION = ("Revoke and rotate the credential, remove it from source and git history, and load it "
               "from a secret manager or environment variable at runtime.")


@register("secrets")
def detect_secrets(root: str) -> list[NormalizedFinding]:
    out = []
    for rel, text in iter_files(root):
        if rel.endswith((".example", ".sample", ".template")):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if len(line) > 2000:
                continue
            for rid, title, rx, sev in RULES:
                m = rx.search(line)
                if not m:
                    continue
                if rid == "generic-credential" and PLACEHOLDER.search(m.group(0)):
                    continue
                out.append(NormalizedFinding(
                    tool="defisentinel", rule_id=f"secret.{rid}", title=f"Possible secret: {title}",
                    severity=sev, category="secret", file_path=rel, line=n, cwe="CWE-798",
                    confidence="high" if sev == "high" else "low", remediation=REMEDIATION,
                ).finalize())
                break
    return out
