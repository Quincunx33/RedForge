"""Inventory manifests and optionally query OSV. Never claims a package is clean if it was not queried."""

from __future__ import annotations

import json
import re
import shutil
import urllib.error
import urllib.request
from pathlib import Path

from redforge.core.vulnerability import Finding, TestRecord, ToolRun, make_finding
from redforge.engines.base import Engine, EngineContext, EngineResult

_EXACT = re.compile(r"^(?:==|@)?v?(\d+\.\d+\.\d+)$")
_REQ = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*([=<>!~]=+.+)?\s*(?:#.*)?$")
_ECOSYSTEM = {
    "npm": "npm",
    "pip": "PyPI",
    "go": "Go",
    "cargo": "crates.io",
    "composer": "Packagist",
    "maven": "Maven",
    "rubygems": "RubyGems",
}


class DependencyEngine(Engine):
    name = "dependencies"
    category = "dependencies"

    def __init__(self, opener=None) -> None:
        self.opener = opener or urllib.request.urlopen

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        root = Path(ctx.project.root).resolve()
        packages = []
        manifests = list(ctx.project.manifests)
        ctx.emit_event("FILES_DISCOVERED", {"engine": self.name, "files_total": len(manifests)})
        for index, manifest in enumerate(manifests):
            if not ctx.checkpoint():
                result.limitations.append("Dependency inventory cancelled before every manifest was read")
                break
            relative = str(manifest.get("path", ""))
            candidate = (root / relative).resolve()
            try:
                candidate.relative_to(root)
            except ValueError:
                ctx.emit_event("FILE_SKIPPED", {
                    "engine": self.name, "path": relative,
                    "reason": "manifest path resolved outside the project root",
                })
                continue
            current = collect_packages(root, [manifest])
            packages.extend(current)
            ctx.emit_event("FILE_OPENED", {
                "engine": self.name, "path": relative,
                "language": manifest.get("manager", "manifest"),
                "files_completed": index, "files_total": len(manifests),
                "files_remaining": len(manifests) - index,
            })
            ctx.emit_event("DEPENDENCY_MANIFEST_INSPECTED", {
                "path": relative, "manager": manifest.get("manager", "unknown"),
                "declarations_found": len(current),
                "files_completed": index + 1, "files_total": len(manifests),
            })
            for package in current:
                ctx.emit_event("DEPENDENCY_INSPECTED", {
                    "path": relative, "manager": package.get("manager"),
                    "ecosystem": package.get("ecosystem"), "package": package.get("name"),
                    "version": package.get("version"),
                    "version_status": "exact" if package.get("version") else "unpinned_or_ranged",
                })
        result.tests.append(TestRecord(
            "dependency-inventory",
            "executed",
            f"Inventoried {len(packages)} dependency declaration(s).",
            "dependencies",
        ))
        pinned = [item for item in packages if item["version"]]
        unpinned = [item for item in packages if not item["version"]]
        if unpinned:
            result.limitations.append(
                f"{len(unpinned)} dependency declaration(s) have no exact version and were not queried: "
                + ", ".join(sorted({item['name'] for item in unpinned})[:12])
            )
            result.tests.append(TestRecord(
                "dependency-unpinned",
                "not_tested",
                "Unpinned or ranged versions were inventoried only. No claim is made about their vulnerability status.",
                "dependencies",
            ))
        if not pinned:
            result.tests.append(TestRecord(
                "osv",
                "not_applicable" if not packages else "not_tested",
                "No exact versions were available to query." if packages else "No dependency manifests were found.",
                "dependencies",
            ))
            result.tools.append(ToolRun("osv-api", None, "not_run", "Nothing to query"))
            _note_external(result)
            return result
        if not ctx.checkpoint():
            result.limitations.append("Dependency vulnerability lookup cancelled before sending the OSV request")
            result.tests.append(TestRecord("osv", "not_tested", "Lookup cancelled before request.", "dependencies"))
            return result
        ctx.emit_event("EXTERNAL_SERVICE_REQUEST", {
            "service": "OSV", "operation": "batch package version lookup",
            "package_count": min(len(pinned), 40), "request_body_emitted": False,
        })
        queried, vulns, error = query_osv(pinned[:40], self.opener)
        if error:
            ctx.emit_event("EXTERNAL_SERVICE_RESULT", {"service": "OSV", "status": "unavailable"})
            result.limitations.append(error)
            result.tests.append(TestRecord("osv", "not_tested", error, "dependencies"))
            result.tools.append(ToolRun("osv-api", "v1", "unavailable", error))
        else:
            ctx.emit_event("EXTERNAL_SERVICE_RESULT", {
                "service": "OSV", "status": "completed", "versions_queried": queried,
                "vulnerable_versions": len(vulns),
            })
            result.tools.append(ToolRun("osv-api", "v1", "completed", f"Queried {queried} pinned package version(s)."))
            result.tests.append(TestRecord(
                "osv",
                "executed",
                f"OSV returned {len(vulns)} vulnerable package version(s) out of {queried} queried. "
                "Reachability inside this project was not tested.",
                "dependencies",
            ))
            for item in vulns:
                ctx.emit_event("RULE_EXECUTED", {
                    "engine": self.name, "path": item["file"],
                    "rule_id": "DEP-OSV-001", "outcome": "advisory_match",
                    "package": item["name"], "version": item["version"],
                    "advisory_count": item["count"],
                })
                result.findings.append(_vuln_finding(item))
        if len(pinned) > 40:
            result.limitations.append("OSV queries were capped at 40 pinned versions.")
        _note_external(result)
        return result


def collect_packages(root: Path, manifests: list[dict]) -> list[dict]:
    found: list[dict] = []
    for manifest in manifests:
        path = root / manifest["path"]
        manager = manifest["manager"]
        if manager == "npm" and path.name == "package.json":
            found.extend(_npm(path, manifest["path"]))
        elif manager == "pip" and path.name == "requirements.txt":
            found.extend(_requirements(path, manifest["path"]))
        elif manager == "go" and path.name == "go.mod":
            found.extend(_gomod(path, manifest["path"]))
        elif manager == "cargo" and path.name == "Cargo.toml":
            found.extend(_cargo(path, manifest["path"]))
        elif manager == "composer" and path.name == "composer.json":
            found.extend(_composer(path, manifest["path"]))
    return found


def _exact(spec: str) -> str | None:
    spec = spec.strip().lstrip("^~>=<!")
    # Reject ranges. Accept only a bare major.minor.patch.
    if re.fullmatch(r"v?\d+\.\d+\.\d+", spec):
        return spec.lstrip("v")
    return None


def _npm(path: Path, rel: str) -> list[dict]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    items = []
    for key in ("dependencies", "devDependencies"):
        block = data.get(key) or {}
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            if not isinstance(spec, str):
                continue
            items.append({"name": name, "version": _exact(spec), "ecosystem": "npm", "file": rel, "manager": "npm"})
    return items


def _requirements(path: Path, rel: str) -> list[dict]:
    items = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return items
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue
        match = _REQ.match(stripped)
        if not match:
            continue
        name = match.group(1)
        spec = match.group(2) or ""
        version = None
        pinned = re.fullmatch(r"==\s*(\d+\.\d+(?:\.\d+)?)", spec.strip())
        if pinned:
            version = pinned.group(1)
            if version.count(".") == 1:
                version = None
        items.append({"name": name, "version": version, "ecosystem": "PyPI", "file": rel, "manager": "pip"})
    return items


def _gomod(path: Path, rel: str) -> list[dict]:
    items = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return items
    for match in re.finditer(r"^\s*([A-Za-z0-9_./\-]+)\s+v(\d+\.\d+\.\d+)\b", text, re.M):
        items.append({
            "name": match.group(1),
            "version": match.group(2),
            "ecosystem": "Go",
            "file": rel,
            "manager": "go",
        })
    return items


def _cargo(path: Path, rel: str) -> list[dict]:
    items = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return items
    in_deps = False
    for line in text.splitlines():
        if line.strip().startswith("["):
            section = line.strip().strip("[]").lower()
            in_deps = section in {"dependencies", "dev-dependencies"}
            continue
        if not in_deps or "=" not in line:
            continue
        name, spec = line.split("=", 1)
        version = _exact(spec.strip().strip('"').strip("'"))
        items.append({"name": name.strip(), "version": version, "ecosystem": "crates.io", "file": rel, "manager": "cargo"})
    return items


def _composer(path: Path, rel: str) -> list[dict]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    items = []
    require = data.get("require") or {}
    if isinstance(require, dict):
        for name, spec in require.items():
            if name == "php" or not isinstance(spec, str):
                continue
            items.append({"name": name, "version": _exact(spec), "ecosystem": "Packagist", "file": rel, "manager": "composer"})
    return items


def query_osv(packages: list[dict], opener) -> tuple[int, list[dict], str | None]:
    queries = [
        {"version": item["version"], "package": {"name": item["name"], "ecosystem": item["ecosystem"]}}
        for item in packages
    ]
    payload = json.dumps({"queries": queries}).encode("utf-8")
    request = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with opener(request, timeout=8) as response:
            body = response.read(2_000_000)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, [], f"OSV API was not reachable ({exc.__class__.__name__}). Known-vulnerability lookup did not run."
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        return 0, [], "OSV API returned a response that was not JSON. Lookup did not complete."
    results = parsed.get("results") if isinstance(parsed, dict) else None
    if not isinstance(results, list):
        return 0, [], "OSV API response did not contain a results list. Lookup did not complete."
    vulns = []
    for item, result in zip(packages, results):
        entries = result.get("vulns") if isinstance(result, dict) else None
        if not entries:
            continue
        ids = []
        summary = ""
        score = None
        for entry in entries[:8]:
            if not isinstance(entry, dict):
                continue
            if entry.get("id"):
                ids.append(str(entry["id"]))
            if not summary and entry.get("summary"):
                summary = str(entry["summary"])[:240]
            score = score if score is not None else _score(entry)
        vulns.append({**item, "ids": ids, "summary": summary, "score": score, "count": len(entries)})
    return len(packages), vulns, None


def _score(entry: dict) -> float | None:
    severity = entry.get("severity")
    if not isinstance(severity, list):
        return None
    for item in severity:
        if not isinstance(item, dict):
            continue
        raw = item.get("score")
        try:
            value = float(raw)
        except (TypeError, ValueError):
            continue
        if 0 <= value <= 10:
            return value
    return None


def _vuln_finding(item: dict) -> Finding:
    score = item.get("score")
    if isinstance(score, float) and score >= 9:
        severity = "critical"
    elif isinstance(score, float) and score >= 7:
        severity = "high"
    elif isinstance(score, float) and score >= 4:
        severity = "medium"
    else:
        severity = "medium"
    ids = ", ".join(item["ids"][:6]) or "OSV entry"
    return make_finding(
        title=f"Known vulnerability in {item['name']} {item['version']}",
        severity=severity,
        cwe="CWE-1395",
        cvss=score,
        cvss_vector=None,
        file=item["file"],
        line=None,
        evidence=f"{item['ecosystem']}:{item['name']}@{item['version']} — {ids}",
        explanation=(
            f"OSV reports {item['count']} advisory(ies) for this declared version. "
            + (item["summary"] or "No summary was included.")
            + " This does not prove the vulnerable code path is reachable."
        ),
        impact="A vulnerable dependency can be exploitable if the affected function is reachable.",
        confidence="medium",
        remediation="Upgrade to a version that OSV no longer reports, then re-query. Confirm reachability before treating it as exploited.",
        status="potential",
        engine="dependencies",
        phase="source",
        rule_id="DEP-OSV-001",
        verification="source_only",
    )


def _note_external(result: EngineResult) -> None:
    for tool, args in (
        ("osv-scanner", "not installed — the OSV API was used instead when reachable"),
        ("trivy", "not installed — filesystem CVE scan was not run"),
        ("npm", "audit was not invoked; network package audits are not assumed"),
    ):
        path = shutil.which(tool) if tool != "npm" else shutil.which("npm")
        if tool == "npm":
            # We intentionally do not run npm audit. Record that.
            result.tools.append(ToolRun("npm-audit", None, "not_run", "npm audit was not executed."))
            continue
        if path:
            result.tools.append(ToolRun(tool, None, "not_run", f"Found at {path} but not invoked by this engine."))
        else:
            result.tools.append(ToolRun(tool, None, "unavailable", args))
