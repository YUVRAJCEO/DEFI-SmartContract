"""Defensive ZIP validation. Uploaded archives are treated as hostile.

Checks: size, entry count, total uncompressed size, compression ratio (zip bombs),
absolute/traversal paths, symlinks, encryption. Nothing is extracted here; extraction
happens later, inside the ephemeral sandbox (Phase 2).
"""
from __future__ import annotations

import os
import stat
import zipfile
from pathlib import PurePosixPath
from typing import Any


class UnsafeArchive(ValueError):
    pass


def validate_zip(path: str, s: Any) -> dict:
    if os.path.getsize(path) > s.max_zip_bytes:
        raise UnsafeArchive("archive too large")
    if not zipfile.is_zipfile(path):
        raise UnsafeArchive("not a valid ZIP file")

    total = 0
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
        if len(infos) > s.max_zip_files:
            raise UnsafeArchive("too many files")
        for i in infos:
            name = i.filename.replace("\\", "/")
            p = PurePosixPath(name)
            if p.is_absolute() or ".." in p.parts or (len(name) > 1 and name[1] == ":"):
                raise UnsafeArchive(f"unsafe path: {i.filename!r}")
            if "\x00" in name:
                raise UnsafeArchive("null byte in path")
            if stat.S_ISLNK(i.external_attr >> 16):
                raise UnsafeArchive(f"symlink not allowed: {i.filename!r}")
            if i.flag_bits & 0x1:
                raise UnsafeArchive("encrypted entries not allowed")
            total += i.file_size
            if total > s.max_uncompressed_bytes:
                raise UnsafeArchive("uncompressed size limit exceeded")
            if i.compress_size and i.file_size / i.compress_size > s.max_compression_ratio:
                raise UnsafeArchive(f"suspicious compression ratio: {i.filename!r}")
    return {"files": len(infos), "uncompressed_bytes": total}
