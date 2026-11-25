"""Safe project import. Uploaded code is stored, never executed here."""

from __future__ import annotations

import io
import os
import re
import shutil
import stat
import zipfile
from pathlib import Path

from redforge.config.settings import (
    MAX_ARCHIVE_FILES,
    MAX_COMPRESSION_RATIO,
    MAX_SINGLE_FILE_BYTES,
    MAX_UNCOMPRESSED_BYTES,
    MAX_UPLOAD_BYTES,
)

_UNSAFE_PART = re.compile(r"^(?:[A-Za-z]:)?$")


class ImportError_(ValueError):
    """A project archive or file failed a safety check."""


def _parts(name: str) -> list[str]:
    normalized = name.replace("\\", "/").strip()
    if not normalized or normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise ImportError_(f"Rejected absolute path in archive: {name!r}")
    parts = [part for part in normalized.split("/") if part not in {"", "."}]
    if any(part == ".." for part in parts):
        raise ImportError_(f"Rejected path traversal in archive: {name!r}")
    if any(_UNSAFE_PART.match(part) and ":" in part for part in parts):
        raise ImportError_(f"Rejected unsafe path segment: {name!r}")
    if any(len(part) > 180 or "\x00" in part for part in parts):
        raise ImportError_(f"Rejected unsafe path segment: {name!r}")
    return parts


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0o170000
    return mode == stat.S_IFLNK


def safe_extract_zip(blob: bytes, destination: Path) -> int:
    """Extract a zip into destination. Raises ImportError_ on slip or bomb checks."""
    if len(blob) > MAX_UPLOAD_BYTES:
        raise ImportError_("Upload exceeds the size limit")
    if len(blob) < 4 or blob[:2] != b"PK":
        raise ImportError_("File is not a ZIP archive")
    try:
        archive = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile as exc:
        raise ImportError_("ZIP archive is malformed") from exc
    infos = archive.infolist()
    if len(infos) > MAX_ARCHIVE_FILES:
        raise ImportError_(f"Archive has too many entries ({len(infos)})")
    total = 0
    file_count = 0
    planned: list[tuple[zipfile.ZipInfo, Path]] = []
    dest_root = destination.resolve()
    dest_root.mkdir(parents=True, exist_ok=True)
    for info in infos:
        if info.flag_bits & 0x1:
            raise ImportError_("Encrypted ZIP entries are not supported")
        if _is_symlink(info):
            raise ImportError_(f"Rejected symlink entry: {info.filename}")
        parts = _parts(info.filename)
        if not parts:
            continue
        target = dest_root.joinpath(*parts)
        if dest_root not in target.resolve().parents and target.resolve() != dest_root:
            raise ImportError_(f"Rejected escaping path: {info.filename}")
        if info.is_dir():
            continue
        if info.file_size > MAX_SINGLE_FILE_BYTES:
            raise ImportError_(f"Entry exceeds per-file limit: {info.filename}")
        total += info.file_size
        if total > MAX_UNCOMPRESSED_BYTES:
            raise ImportError_("Archive uncompressed size exceeds the limit")
        compressed = max(info.compress_size, 1)
        if info.file_size / compressed > MAX_COMPRESSION_RATIO and info.file_size > 1024 * 1024:
            raise ImportError_(f"Rejected suspicious compression ratio: {info.filename}")
        file_count += 1
        planned.append((info, target))
    if file_count == 0:
        raise ImportError_("Archive contains no files")
    if len(blob) > 0 and total / max(len(blob), 1) > MAX_COMPRESSION_RATIO and total > 1024 * 1024:
        raise ImportError_("Rejected archive bomb (overall compression ratio)")
    for info, target in planned:
        target.parent.mkdir(parents=True, exist_ok=True)
        written = 0
        with archive.open(info, "r") as source, open(target, "wb") as output:
            while True:
                chunk = source.read(64 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_SINGLE_FILE_BYTES or written > info.file_size + 1:
                    output.close()
                    target.unlink(missing_ok=True)
                    raise ImportError_(f"Entry expanded beyond its declared size: {info.filename}")
                output.write(chunk)
        os.chmod(target, 0o600)
    return file_count


def safe_write_file(destination_root: Path, relative: str, blob: bytes) -> Path:
    if len(blob) > MAX_SINGLE_FILE_BYTES:
        raise ImportError_("File exceeds the per-file limit")
    parts = _parts(relative or "upload.txt")
    target = destination_root.joinpath(*parts)
    root = destination_root.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    resolved = target.resolve() if target.exists() else target.parent.resolve() / target.name
    if root != resolved and root not in resolved.parents:
        raise ImportError_("Rejected escaping upload path")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(resolved, flags, 0o600)
    with os.fdopen(fd, "wb") as output:
        output.write(blob)
    return resolved


def copy_tree(source: Path, destination: Path) -> int:
    """Copy a trusted local example. Still refuses symlinks that escape."""
    count = 0
    root = source.resolve()
    for path in source.rglob("*"):
        if not path.is_file():
            continue
        if path.is_symlink():
            resolved = path.resolve()
            if root not in resolved.parents and resolved != root:
                raise ImportError_(f"Example symlink escapes the tree: {path}")
        relative = path.relative_to(source).as_posix()
        blob = path.read_bytes()
        if len(blob) > MAX_SINGLE_FILE_BYTES:
            raise ImportError_(f"Example file is too large: {relative}")
        safe_write_file(destination, relative, blob)
        count += 1
    if count == 0:
        raise ImportError_("Example project is empty")
    return count


def remove_tree(path: Path) -> None:
    if path.exists():
        shutil.rmtree(path)
