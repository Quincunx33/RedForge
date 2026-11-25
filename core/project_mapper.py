"""Build a project inventory from an extracted tree. Does not execute the tree."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from redforge.core.language_detector import detect, language_for
from redforge.core.route_detector import discover_routes
from redforge.core.textscan import is_probably_binary

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "vendor"}


@dataclass
class ProjectFile:
    path: str
    size: int
    language: str | None
    sha256: str | None
    binary: bool

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "size": self.size,
            "language": self.language,
            "sha256": self.sha256,
            "binary": self.binary,
        }


@dataclass
class Project:
    id: str
    name: str
    root: Path
    created: str
    files: list[ProjectFile] = field(default_factory=list)
    languages: dict = field(default_factory=dict)
    frameworks: list[str] = field(default_factory=list)
    manifests: list[dict] = field(default_factory=list)
    entrypoints: list[str] = field(default_factory=list)
    routes: list[dict] = field(default_factory=list)
    auth_components: list[str] = field(default_factory=list)
    databases: list[str] = field(default_factory=list)
    configs: list[str] = field(default_factory=list)
    kind: str = "unknown"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "created": self.created,
            "kind": self.kind,
            "languages": self.languages,
            "frameworks": self.frameworks,
            "manifests": self.manifests,
            "entrypoints": self.entrypoints,
            "routes": self.routes,
            "auth_components": self.auth_components,
            "databases": self.databases,
            "configs": self.configs,
            "file_count": len(self.files),
            "files": [item.to_dict() for item in self.files],
        }


def iter_files(root: Path) -> list[Path]:
    found: list[Path] = []
    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_symlink():
            continue
        if path.is_file():
            found.append(path)
    return found


def map_project(project_id: str, name: str, root: Path, created: str) -> Project:
    paths = iter_files(root)
    files: list[ProjectFile] = []
    for path in paths:
        rel = path.relative_to(root).as_posix()
        size = path.stat().st_size
        digest = None
        binary = False
        try:
            sample = path.read_bytes()[:16]
            binary = is_probably_binary(sample) or path.suffix.lower() in {
                ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip",
                ".woff", ".woff2", ".exe", ".dll", ".so", ".dylib", ".class", ".dex",
            }
            if size <= 2_000_000:
                digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            binary = True
        files.append(ProjectFile(rel, size, language_for(path), digest, binary))
    meta = detect(paths, root)
    routes = discover_routes(paths, root)
    return Project(
        id=project_id,
        name=name,
        root=root,
        created=created,
        files=files,
        languages=meta["languages"],
        frameworks=meta["frameworks"],
        manifests=meta["manifests"],
        entrypoints=meta["entrypoints"],
        routes=routes,
        auth_components=meta["auth_components"],
        databases=meta["databases"],
        configs=meta["configs"],
        kind=meta["kind"],
    )
