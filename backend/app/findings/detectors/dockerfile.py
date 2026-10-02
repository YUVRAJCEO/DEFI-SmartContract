from __future__ import annotations

import re

from app.findings.detectors.base import iter_files, register
from app.findings.schema import NormalizedFinding

_FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+\S+)?\s*$", re.I)
_USER = re.compile(r"^\s*USER\s+(\S+)", re.I)


def _f(rule, title, sev, path, line, fix, cwe=""):
    return NormalizedFinding(tool="defisentinel", rule_id=f"docker.{rule}", title=title, severity=sev,
                             category="container", file_path=path, line=line, confidence="high",
                             remediation=fix, cwe=cwe).finalize()


@register("dockerfile")
def detect_dockerfile(root: str) -> list[NormalizedFinding]:
    out = []
    for rel, text in iter_files(root):
        base = rel.rsplit("/", 1)[-1].lower()
        if not (base == "dockerfile" or base.startswith("dockerfile.")):
            continue
        last_user, last_from_line = None, 0
        for n, line in enumerate(text.splitlines(), 1):
            if m := _FROM.match(line):
                last_user, last_from_line = None, n
                img = m.group(1)
                if img.lower() != "scratch" and "@sha256:" not in img and (":" not in img or img.endswith(":latest")):
                    out.append(_f("unpinned-base-image", f"Base image '{img}' is not pinned to a version or digest",
                                  "medium", rel, n, "Pin the base image to a specific version tag or digest."))
            elif m := _USER.match(line):
                last_user = m.group(1)
            if re.match(r"^\s*ADD\s+https?://", line, re.I):
                out.append(_f("add-remote-url", "ADD fetches a remote URL without integrity verification",
                              "medium", rel, n, "Use COPY with a verified download (checksum) instead of ADD <url>.", "CWE-494"))
            if re.search(r"(curl|wget)[^|]*\|\s*(sudo\s+)?(ba)?sh\b", line):
                out.append(_f("curl-pipe-shell", "Remote script piped to a shell during build", "high", rel, n,
                              "Download, verify a checksum/signature, then execute.", "CWE-494"))
        if last_from_line and (last_user is None or last_user in ("root", "0")):
            out.append(_f("runs-as-root", "Container runs as root (no non-root USER in final stage)",
                          "medium", rel, last_from_line, "Add a non-root USER before the final CMD/ENTRYPOINT.", "CWE-250"))
    return out
