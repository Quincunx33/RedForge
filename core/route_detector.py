"""Best-effort route and endpoint inventory from source. Not a runtime crawl."""

from __future__ import annotations

import re
from pathlib import Path

from redforge.core.language_detector import language_for
from redforge.core.textscan import comment_mask, read_text

_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("python", "flask-or-fastapi", re.compile(
        r"@(?:app|router|bp|blueprint)\.(?:route|get|post|put|patch|delete|api_route)\(\s*['\"]([^'\"]+)['\"]",
        re.I,
    )),
    ("python", "django-path", re.compile(r"\b(?:path|re_path|url)\(\s*['\"]([^'\"]+)['\"]")),
    ("javascript", "express", re.compile(
        r"\b(?:app|router)\.(get|post|put|patch|delete|all|use)\(\s*['\"]([^'\"]+)['\"]",
        re.I,
    )),
    ("typescript", "express", re.compile(
        r"\b(?:app|router)\.(get|post|put|patch|delete|all|use)\(\s*['\"]([^'\"]+)['\"]",
        re.I,
    )),
    ("php", "file", re.compile(r".")),  # special-cased
    ("go", "net-http", re.compile(
        r"http\.HandleFunc\(\s*\"([^\"]+)\"|r\.(?:Get|Post|Put|Patch|Delete|Handle)\(\s*\"([^\"]+)\"",
    )),
    ("java", "spring", re.compile(
        r"@(?:Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*)?['\"]([^'\"]+)['\"]",
    )),
    ("html", "form", re.compile(r"<form\b[^>]*\baction\s*=\s*['\"]([^'\"]*)['\"][^>]*>", re.I)),
    ("html", "link", re.compile(r"<a\b[^>]*\bhref\s*=\s*['\"]([^'\"]+)['\"]", re.I)),
    ("javascript", "fetch", re.compile(r"\bfetch\(\s*['\"]([^'\"]+)['\"]")),
    ("html", "fetch", re.compile(r"\bfetch\(\s*['\"]([^'\"]+)['\"]")),
]


def discover_routes(files: list[Path], root: Path) -> list[dict]:
    found: list[dict] = []
    seen: set[tuple[str, str, int]] = set()
    for path in files:
        language = language_for(path) or ""
        text = read_text(path, 400_000)
        if text is None:
            continue
        masked = comment_mask(text, language if language != "html" else "html")
        rel = path.relative_to(root).as_posix()
        if language == "php":
            item = ("GET", "/" + rel, rel, 1, "php-file")
            if item[:3] not in {(row["method"], row["path"], row["file"]) for row in found}:
                found.append({
                    "method": "GET",
                    "path": "/" + rel,
                    "file": rel,
                    "line": 1,
                    "source": "php-file",
                })
        for lang, source, pattern in _PATTERNS:
            if lang not in {language, "html"} and not (lang == "html" and language == "html"):
                if lang != language:
                    continue
            if lang == "php":
                continue
            for match in pattern.finditer(masked if language != "html" else text):
                groups = [group for group in match.groups() if group]
                if not groups:
                    continue
                if source == "express" and len(match.groups()) >= 2:
                    method = (match.group(1) or "USE").upper()
                    route = match.group(2)
                else:
                    method = "GET"
                    route = groups[-1]
                if source == "form":
                    method = _form_method(match.group(0))
                if not route or route.startswith(("mailto:", "javascript:", "#")):
                    continue
                if len(route) > 180:
                    continue
                line = text.count("\n", 0, match.start()) + 1
                key = (method, route, rel, line)
                if key in seen:
                    continue
                seen.add(key)
                found.append({
                    "method": method,
                    "path": route,
                    "file": rel,
                    "line": line,
                    "source": source,
                })
        if language == "html":
            for match in re.finditer(r"<form\b([^>]*)>", text, re.I):
                attrs = match.group(1)
                action = re.search(r"action\s*=\s*['\"]([^'\"]*)['\"]", attrs, re.I)
                method_match = re.search(r"method\s*=\s*['\"]([^'\"]+)['\"]", attrs, re.I)
                route = action.group(1) if action else ""
                method = (method_match.group(1) if method_match else "GET").upper()
                if route.startswith(("javascript:", "mailto:")):
                    continue
                line = text.count("\n", 0, match.start()) + 1
                key = (method, route or "(self)", rel, line)
                if key in seen:
                    continue
                seen.add(key)
                # The generic form pattern may already have added this.
                if not any(row["file"] == rel and row["line"] == line and row["source"] == "form" for row in found):
                    found.append({
                        "method": method,
                        "path": route or "(current document)",
                        "file": rel,
                        "line": line,
                        "source": "form",
                    })
    return found[:500]


def _form_method(tag: str) -> str:
    match = re.search(r"method\s*=\s*['\"]([^'\"]+)['\"]", tag, re.I)
    return (match.group(1) if match else "GET").upper()
