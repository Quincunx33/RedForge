"""Optional local scanners. A tool that is not installed is reported as unavailable."""

from __future__ import annotations

import json
import shutil
import subprocess

from redforge.core.vulnerability import ToolRun

TOOLS = (
    ("bandit", ["bandit", "-q", "-f", "json", "-r"], "python"),
    ("semgrep", ["semgrep", "--quiet", "--json", "--timeout", "20", "--config", "p/default"], "any"),
    ("gitleaks", ["gitleaks", "detect", "--no-git", "--report-format", "json", "--report-path", "-"], "any"),
    ("ruff", ["ruff", "check", "--select", "S", "--output-format", "json"], "python"),
    ("trivy", ["trivy", "fs", "--quiet", "--format", "json", "--scanners", "vuln,secret,misconfig"], "any"),
    ("osv-scanner", ["osv-scanner", "--format", "json"], "any"),
)


def installed() -> list[ToolRun]:
    runs = []
    for name, _argv, _kind in TOOLS:
        path = shutil.which(name)
        if path:
            version = _version(name)
            runs.append(ToolRun(name, version, "present", f"Installed at {path}. Not run until a scan asks for it."))
        else:
            runs.append(ToolRun(name, None, "unavailable", f"{name} is not installed."))
    return runs


def run_available(root: str, languages: dict) -> list[ToolRun]:
    """Run installed tools. Failures stay failures. Missing tools stay unavailable."""
    results = []
    for name, argv, kind in TOOLS:
        path = shutil.which(name)
        if not path:
            results.append(ToolRun(name, None, "unavailable", f"{name} is not installed. This scan did not use it."))
            continue
        if kind == "python" and "python" not in languages:
            results.append(ToolRun(name, _version(name), "not_applicable", "No Python files in the project."))
            continue
        version = _version(name)
        try:
            completed = subprocess.run(
                [*argv, root],
                cwd=root,
                capture_output=True,
                timeout=25,
                check=False,
                text=True,
            )
        except subprocess.TimeoutExpired:
            results.append(ToolRun(name, version, "failed", "Timed out after 25s. Results from this tool were not used."))
            continue
        except OSError as exc:
            results.append(ToolRun(name, version, "failed", f"Could not start: {exc.__class__.__name__}"))
            continue
        stdout = (completed.stdout or "")[:200_000]
        if completed.returncode not in {0, 1}:
            detail = (completed.stderr or stdout or "non-zero exit")[:300]
            results.append(ToolRun(name, version, "failed", f"Exit {completed.returncode}. {detail}"))
            continue
        count = _count_json(stdout)
        detail = f"Exit {completed.returncode}. Parsed finding count: {count if count is not None else 'not parsed'}."
        results.append(ToolRun(name, version, "completed", detail))
    return results


def _version(name: str) -> str | None:
    flag = "version" if name == "gitleaks" else "--version"
    try:
        completed = subprocess.run([name, flag], capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (completed.stdout or completed.stderr or "").strip().splitlines()
    return text[0][:80] if text else None


def _count_json(blob: str) -> int | None:
    blob = blob.strip()
    if not blob or blob[0] not in "[{":
        return None
    try:
        data = json.loads(blob)
    except json.JSONDecodeError:
        return None
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        for key in ("results", "vulnerabilities", "findings", "Results"):
            value = data.get(key)
            if isinstance(value, list):
                return len(value)
    return None
