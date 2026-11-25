"""Language, framework, manifest, and entrypoint detection. Heuristic, not a build."""

from __future__ import annotations

import json
import re
from pathlib import Path

EXTENSIONS = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".php": "php",
    ".phtml": "php",
    ".java": "java",
    ".kt": "kotlin",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".rb": "ruby",
    ".cs": "csharp",
    ".swift": "swift",
    ".html": "html",
    ".htm": "html",
    ".css": "css",
    ".scss": "css",
    ".vue": "javascript",
    ".xml": "xml",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".toml": "toml",
    ".ini": "ini",
    ".env": "env",
    ".sql": "sql",
    ".sh": "shell",
    ".bash": "shell",
    ".wasm": "wasm",
    ".tf": "terraform",
    ".gradle": "gradle",
    ".plist": "plist",
}

MANIFESTS = {
    "package.json": "npm",
    "package-lock.json": "npm",
    "pnpm-lock.yaml": "pnpm",
    "yarn.lock": "yarn",
    "requirements.txt": "pip",
    "pipfile": "pipenv",
    "pyproject.toml": "poetry-or-pep621",
    "poetry.lock": "poetry",
    "go.mod": "go",
    "go.sum": "go",
    "cargo.toml": "cargo",
    "cargo.lock": "cargo",
    "composer.json": "composer",
    "composer.lock": "composer",
    "pom.xml": "maven",
    "build.gradle": "gradle",
    "build.gradle.kts": "gradle",
    "gemfile": "rubygems",
    "gemfile.lock": "rubygems",
    "dockerfile": "docker",
    "docker-compose.yml": "docker-compose",
    "docker-compose.yaml": "docker-compose",
}

FRAMEWORK_HINTS = {
    "django": "django",
    "flask": "flask",
    "fastapi": "fastapi",
    "express": "express",
    "next": "next",
    "react": "react",
    "vue": "vue",
    "svelte": "svelte",
    "laravel": "laravel",
    "symfony": "symfony",
    "spring": "spring",
    "gin-gonic/gin": "gin",
    "echo": "echo",
    "actix-web": "actix",
    "axum": "axum",
    "rails": "rails",
}

ENTRY_NAMES = {
    "index.html", "index.htm", "main.py", "app.py", "wsgi.py", "asgi.py",
    "manage.py", "server.js", "index.js", "app.js", "main.js", "main.go",
    "main.rs", "index.php", "manage.php", "program.cs", "main.java",
}

AUTH_HINTS = (
    "passport", "django.contrib.auth", "oauth", "openid", "jwt", "session",
    "login", "signin", "authenticate", "authorization", "csrf",
)
DB_HINTS = {
    "psycopg": "postgresql",
    "postgres": "postgresql",
    "mysql": "mysql",
    "mysqli": "mysql",
    "sqlite": "sqlite",
    "mongodb": "mongodb",
    "mongoose": "mongodb",
    "pymongo": "mongodb",
    "redis": "redis",
    "sqlalchemy": "sqlalchemy",
    "prisma": "prisma",
}


def language_for(path: Path) -> str | None:
    name = path.name.lower()
    if name == "dockerfile":
        return "docker"
    if name.startswith(".env"):
        return "env"
    return EXTENSIONS.get(path.suffix.lower())


def detect(files: list[Path], root: Path) -> dict:
    languages: dict[str, int] = {}
    manifests: list[dict] = []
    entrypoints: list[str] = []
    frameworks: set[str] = set()
    auth: set[str] = set()
    databases: set[str] = set()
    configs: list[str] = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        lang = language_for(path)
        if lang:
            languages[lang] = languages.get(lang, 0) + 1
        lower = path.name.lower()
        if lower in MANIFESTS:
            manifests.append({"path": rel, "manager": MANIFESTS[lower]})
            _frameworks_from_manifest(path, frameworks)
        if lower in ENTRY_NAMES or path.name == "Dockerfile":
            entrypoints.append(rel)
        if lower.endswith((
            ".env", ".yml", ".yaml", ".ini", ".toml", ".conf",
        )) or lower in {"dockerfile", "docker-compose.yml", "docker-compose.yaml"}:
            configs.append(rel)
        if path.suffix.lower() in {".py", ".js", ".ts", ".php", ".go", ".json", ".toml", ".txt", ".yml", ".yaml"}:
            _scan_hints(path, auth, databases, frameworks)
    kind = _kind(languages, manifests)
    return {
        "languages": dict(sorted(languages.items(), key=lambda item: (-item[1], item[0]))),
        "manifests": manifests,
        "entrypoints": sorted(set(entrypoints)),
        "frameworks": sorted(frameworks),
        "auth_components": sorted(auth),
        "databases": sorted(databases),
        "configs": sorted(set(configs)),
        "kind": kind,
    }


def _kind(languages: dict[str, int], manifests: list[dict]) -> str:
    code_langs = {name for name in languages if name not in {"html", "css", "json", "yaml", "toml", "env", "markdown"}}
    server = code_langs & {"python", "php", "java", "go", "ruby", "csharp", "kotlin", "rust"}
    if server:
        return "server-application"
    if "javascript" in code_langs or "typescript" in code_langs:
        managers = {item["manager"] for item in manifests}
        if managers & {"npm", "pnpm", "yarn"} and "html" not in languages:
            return "node-application"
        return "web-frontend"
    if languages.keys() <= {"html", "css", "json", "markdown"} or set(languages) <= {"html", "css"}:
        return "static-website"
    if "html" in languages and not server:
        return "static-website"
    return "mixed-or-unknown"


def _frameworks_from_manifest(path: Path, frameworks: set[str]) -> None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")[:200_000]
    except OSError:
        return
    if path.name == "package.json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = {}
        deps = {}
        if isinstance(data, dict):
            for key in ("dependencies", "devDependencies"):
                block = data.get(key) or {}
                if isinstance(block, dict):
                    deps.update(block)
        for name in deps:
            hint = FRAMEWORK_HINTS.get(name.lower())
            if hint:
                frameworks.add(hint)
    else:
        lowered = text.lower()
        for needle, hint in FRAMEWORK_HINTS.items():
            if needle in lowered:
                frameworks.add(hint)


def _scan_hints(path: Path, auth: set[str], databases: set[str], frameworks: set[str]) -> None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")[:150_000].lower()
    except OSError:
        return
    for hint in AUTH_HINTS:
        if hint in text:
            auth.add(hint)
    for needle, name in DB_HINTS.items():
        if needle in text:
            databases.add(name)
    for needle, hint in FRAMEWORK_HINTS.items():
        if needle in text:
            frameworks.add(hint)
    if re.search(r"\bcreate\s+table\b", text):
        databases.add("sql")
