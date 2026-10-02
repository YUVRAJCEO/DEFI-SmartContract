"""Safe ZIP extraction. Static only: nothing extracted is ever executed.

Defense in depth: re-runs the full archive validation, then extracts with
 - byte counting on the *actual* decompressed stream (headers can lie),
 - exclusive file creation (duplicate entries cannot overwrite),
 - a resolved-path containment check per entry,
 - normalized permissions (no setuid/executable bits carried over).
"""
from __future__ import annotations

import os
import zipfile
from pathlib import PurePosixPath
from typing import Any

from app.services.zip_validator import UnsafeArchive, validate_zip

_CHUNK = 64 * 1024


def extract_zip(zip_path: str, dest: str, limits: Any) -> dict:
    validate_zip(zip_path, limits)
    os.makedirs(dest, mode=0o700, exist_ok=True)
    root = os.path.realpath(dest)
    total, files = 0, 0
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            rel = PurePosixPath(info.filename.replace("\\", "/"))
            target = os.path.realpath(os.path.join(root, *rel.parts))
            if os.path.commonpath([root, target]) != root:
                raise UnsafeArchive(f"path escapes workspace: {info.filename!r}")
            if info.is_dir():
                os.makedirs(target, mode=0o755, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), mode=0o755, exist_ok=True)
            try:
                out = open(target, "xb")
            except FileExistsError:
                raise UnsafeArchive(f"duplicate entry: {info.filename!r}")
            with out, zf.open(info) as src:
                while chunk := src.read(_CHUNK):
                    total += len(chunk)
                    if total > limits.max_uncompressed_bytes:
                        raise UnsafeArchive("uncompressed size limit exceeded during extraction")
                    out.write(chunk)
            os.chmod(target, 0o644)
            files += 1
    return {"files": files, "bytes": total}
