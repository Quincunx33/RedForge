"""JSON metadata, project trees, reports, and an append-only audit log."""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

from redforge.config.settings import AUDIT_LOG, PROJECTS, REPORTS, RETENTION_DAYS
from redforge.core.project_mapper import Project, map_project


class Store:
    def __init__(self) -> None:
        PROJECTS.mkdir(parents=True, exist_ok=True)
        REPORTS.mkdir(parents=True, exist_ok=True)
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)

    def new_project_dir(self, name: str) -> tuple[str, Path, str]:
        project_id = uuid.uuid4().hex[:12]
        root = PROJECTS / project_id / "tree"
        root.mkdir(parents=True)
        created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        return project_id, root, created

    def save(self, project: Project, findings: list, tests: list, limitations: list, tools: list) -> None:
        base = PROJECTS / project.id
        base.mkdir(parents=True, exist_ok=True)
        _write(base / "manifest.json", project.to_dict())
        _write(base / "findings.json", [item.to_dict() for item in findings])
        _write(base / "tests.json", [item.to_dict() for item in tests])
        _write(base / "meta.json", {"limitations": limitations, "tools": [item.to_dict() for item in tools]})

    def list_projects(self) -> list[dict]:
        rows = []
        if not PROJECTS.exists():
            return rows
        for path in sorted(PROJECTS.iterdir()):
            manifest = path / "manifest.json"
            if not manifest.is_file():
                continue
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            rows.append({
                "id": data.get("id"),
                "name": data.get("name"),
                "kind": data.get("kind"),
                "created": data.get("created"),
                "file_count": data.get("file_count"),
            })
        return rows

    def load(self, project_id: str) -> Project | None:
        if not _safe_id(project_id):
            return None
        base = PROJECTS / project_id
        manifest_path = base / "manifest.json"
        tree = base / "tree"
        if not manifest_path.is_file() or not tree.is_dir():
            return None
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        return map_project(project_id, data.get("name") or project_id, tree, data.get("created") or "")

    def load_findings_raw(self, project_id: str) -> list[dict]:
        path = PROJECTS / project_id / "findings.json"
        if not path.is_file():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        return data if isinstance(data, list) else []

    def save_report(self, project_id: str, session_id: str, phase: str, fmt: str, content: bytes) -> str:
        if not _safe_id(project_id):
            raise ValueError("Invalid project id")
        folder = REPORTS / project_id
        folder.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        filename = f"{stamp}-{phase}.{fmt}"
        path = folder / filename
        path.write_bytes(content)
        _write(folder / f"{filename}.owner", {"session": session_id})
        return filename

    def save_artifact(self, project_id: str, session_id: str, name: str, content_type: str, content: bytes) -> str:
        if not _safe_id(project_id):
            raise ValueError("Invalid project id")
        extension = {"image/png": "png"}.get(content_type)
        if extension is None:
            raise ValueError("Unsupported artifact content type")
        label = "".join(ch.lower() if ch.isalnum() else "-" for ch in name)[:32].strip("-") or "artifact"
        folder = REPORTS / project_id
        folder.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        filename = f"{stamp}-{uuid.uuid4().hex[:12]}-{label}.{extension}"
        (folder / filename).write_bytes(content)
        _write(folder / f"{filename}.owner", {"session": session_id})
        return filename

    def open_report(self, project_id: str, filename: str, session_id: str) -> tuple[bytes, str] | None:
        if not _safe_id(project_id) or not _safe_filename(filename):
            return None
        path = REPORTS / project_id / filename
        owner = REPORTS / project_id / f"{filename}.owner"
        if not path.is_file() or not owner.is_file():
            return None
        try:
            meta = json.loads(owner.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if meta.get("session") != session_id:
            return None
        kind = {
            "json": "application/json",
            "html": "text/html; charset=utf-8",
            "pdf": "application/pdf",
            "png": "image/png",
        }.get(path.suffix.lstrip("."), "application/octet-stream")
        return path.read_bytes(), kind

    def audit(self, session_id: str, action: str, detail: str) -> None:
        record = {
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "session": session_id[:8],
            "action": action[:80],
            "detail": detail[:300],
        }
        with AUDIT_LOG.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")

    def cleanup(self, max_age_days: int = RETENTION_DAYS) -> list[str]:
        removed = []
        cutoff = time.time() - max_age_days * 86400
        for root in (PROJECTS, REPORTS):
            if not root.exists():
                continue
            for path in root.iterdir():
                try:
                    if path.stat().st_mtime < cutoff:
                        if path.is_dir():
                            import shutil
                            shutil.rmtree(path)
                        else:
                            path.unlink()
                        removed.append(path.name)
                except OSError:
                    continue
        return removed


def _write(path: Path, payload) -> None:
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")


def _safe_id(value: str) -> bool:
    return bool(value) and len(value) <= 40 and all(ch.isalnum() or ch in "-_" for ch in value)


def _safe_filename(value: str) -> bool:
    return bool(value) and "/" not in value and "\\" not in value and ".." not in value and len(value) < 80
