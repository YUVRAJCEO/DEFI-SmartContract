"""GitHub Actions workflow checks (regex-based; no YAML parser dependency)."""
from __future__ import annotations

import re

from app.findings.detectors.base import iter_files, register
from app.findings.schema import NormalizedFinding

_USES = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
_SHA = re.compile(r"@[0-9a-f]{40}$")


def _f(rule, title, sev, path, line, fix, cwe="", conf="high"):
    return NormalizedFinding(tool="defisentinel", rule_id=f"gha.{rule}", title=title, severity=sev,
                             category="ci_cd", file_path=path, line=line, confidence=conf,
                             remediation=fix, cwe=cwe).finalize()


@register("github_workflows")
def detect_workflows(root: str) -> list[NormalizedFinding]:
    out = []
    for rel, text in iter_files(root):
        if not (rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml"))):
            continue
        lines = text.splitlines()
        for n, line in enumerate(lines, 1):
            if re.search(r"\bpull_request_target\b", line) and not line.lstrip().startswith("#"):
                out.append(_f("pull-request-target",
                              "pull_request_target runs with repo secrets; unsafe if it checks out PR code",
                              "medium", rel, n,
                              "Prefer pull_request, or never check out/execute untrusted PR code in this trigger.",
                              "CWE-829", conf="low"))
            if m := _USES.match(line):
                ref = m.group(1)
                if ref.startswith(("./", "docker://")) or _SHA.search(ref):
                    continue
                out.append(_f("unpinned-action", f"Action '{ref}' is not pinned to a commit SHA",
                              "low", rel, n, "Pin third-party actions to a full commit SHA.", "CWE-829"))
            if re.search(r"\$\{\{\s*github\.event\.(issue|pull_request|comment)\.[^}]*(title|body)", line) and \
                    not re.match(r"^\s*(-\s*)?(name|if):", line):
                out.append(_f("script-injection", "Untrusted event field interpolated into a shell step",
                              "high", rel, n, "Pass the value via an environment variable and quote it.", "CWE-94",
                              conf="medium"))
        if not re.search(r"^permissions:", text, re.M):
            out.append(_f("missing-permissions", "Workflow does not restrict GITHUB_TOKEN permissions",
                          "low", rel, 1, "Add a top-level 'permissions:' block with least privilege.", "CWE-250"))
    return out
