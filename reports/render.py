"""Evidence reports. Untested work is listed as untested."""

from __future__ import annotations

import html
import json
from collections import Counter

from redforge import __version__
from redforge.core.vulnerability import severity_rank


def build_model(workspace, phase: str) -> dict:
    project = workspace.project
    findings = list(workspace.findings)
    if phase == "source":
        findings = [item for item in findings if item.phase == "source"]
    elif phase == "runtime":
        findings = [item for item in findings if item.phase == "runtime"]
    counts = Counter(item.severity for item in findings)
    return {
        "product": "RedForge",
        "version": __version__,
        "phase": phase,
        "mode": workspace.mode,
        "project": None if project is None else {
            "id": project.id,
            "name": project.name,
            "kind": project.kind,
            "created": project.created,
            "languages": project.languages,
            "frameworks": project.frameworks,
            "manifests": project.manifests,
            "entrypoints": project.entrypoints,
            "routes": project.routes[:200],
            "auth_components": project.auth_components,
            "databases": project.databases,
            "file_count": len(project.files),
        },
        "deployment": None if workspace.deployment is None else workspace.deployment.to_dict(),
        "summary": {name: counts.get(name, 0) for name in ("critical", "high", "medium", "low", "informational")},
        "findings": [item.to_dict() for item in sorted(findings, key=lambda item: (severity_rank(item.severity), item.file, item.line or 0))],
        "tests": [item.to_dict() for item in workspace.tests],
        "limitations": list(dict.fromkeys(workspace.limitations)),
        "tools": [item.to_dict() for item in workspace.tools],
        "authorization": {
            "mode": workspace.mode,
            "live_target_authorized": workspace.authorized,
            "note": "Active and lab tests run only against a target RedForge deployed.",
        },
    }


def render_json(model: dict) -> bytes:
    return json.dumps(model, indent=2, default=str).encode("utf-8")


def render_html(model: dict) -> bytes:
    project = model.get("project") or {}
    rows = []
    for finding in model["findings"]:
        rows.append(
            "<tr>"
            f"<td>{_esc(finding['severity'])}</td>"
            f"<td>{_esc(finding['status'])}</td>"
            f"<td>{_esc(finding['id'])}</td>"
            f"<td>{_esc(finding['title'])}</td>"
            f"<td>{_esc(finding.get('cwe') or '')}</td>"
            f"<td>{_esc(finding.get('file') or '')}:{_esc(finding.get('line') or '')}</td>"
            f"<td>{_esc(finding.get('verification') or '')}</td>"
            "</tr>"
            "<tr class='detail'><td colspan='7'>"
            f"<p>{_esc(finding.get('explanation') or '')}</p>"
            f"<p class='ev'>{_esc(finding.get('evidence') or '')}</p>"
            f"<p>Impact. {_esc(finding.get('impact') or '')}</p>"
            f"<p>Remediation. {_esc(finding.get('remediation') or '')}</p>"
            f"<p>Confidence {_esc(finding.get('confidence') or '')}. "
            f"CVSS {_esc(finding.get('cvss') if finding.get('cvss') is not None else 'withheld')}.</p>"
            "</td></tr>"
        )
    tests = "".join(
        f"<li><strong>{_esc(item['status'])}</strong> {_esc(item['name'])} — {_esc(item['detail'])}</li>"
        for item in model["tests"]
    ) or "<li>No tests recorded.</li>"
    limits = "".join(f"<li>{_esc(item)}</li>" for item in model["limitations"]) or "<li>None recorded.</li>"
    tools = "".join(
        f"<li>{_esc(item['name'])} — {_esc(item['status'])}. {_esc(item['detail'])}</li>"
        for item in model["tools"]
    ) or "<li>No tool records.</li>"
    summary = model["summary"]
    body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>RedForge report</title>
<style>
  :root {{ color-scheme: dark; }}
  body {{ margin: 0; background: #0c0e11; color: #e6e1d6; font: 15px/1.5 "IBM Plex Sans", "Segoe UI", sans-serif; }}
  main {{ max-width: 980px; margin: 0 auto; padding: 32px 20px 64px; }}
  h1 {{ font-weight: 500; letter-spacing: 0.08em; font-size: 22px; margin: 0 0 8px; }}
  h2 {{ font-size: 16px; font-weight: 500; margin: 28px 0 8px; color: #e0a045; }}
  p.lead {{ color: #8d887c; margin-top: 0; }}
  .counts {{ display: flex; gap: 12px; flex-wrap: wrap; }}
  .counts span {{ border: 1px solid #2a261f; padding: 6px 10px; }}
  table {{ width: 100%; border-collapse: collapse; font-family: "IBM Plex Mono", ui-monospace, monospace; font-size: 12px; }}
  th, td {{ text-align: left; vertical-align: top; border-bottom: 1px solid #24221c; padding: 6px 8px; }}
  tr.detail td {{ color: #c9c2b2; background: #12151a; }}
  .ev {{ color: #3ddec0; white-space: pre-wrap; }}
  ul {{ padding-left: 18px; }}
</style>
</head>
<body>
<main>
  <h1>REDFORGE</h1>
  <p class="lead">Phase {_esc(model['phase'])} · version {_esc(model['version'])} · mode {_esc(model['mode'])}</p>
  <h2>Project</h2>
  <p>{_esc(project.get('name') or 'No project')} · {_esc(project.get('kind') or '')} · {_esc(project.get('file_count') or 0)} files</p>
  <p>Languages {_esc(project.get('languages') or {{}})}. Frameworks {_esc(project.get('frameworks') or [])}.</p>
  <h2>Summary</h2>
  <div class="counts">
    <span>critical {summary['critical']}</span>
    <span>high {summary['high']}</span>
    <span>medium {summary['medium']}</span>
    <span>low {summary['low']}</span>
    <span>informational {summary['informational']}</span>
  </div>
  <h2>Findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>Status</th><th>ID</th><th>Title</th><th>CWE</th><th>Location</th><th>Verification</th></tr></thead>
    <tbody>{''.join(rows) or '<tr><td colspan="7">No findings in this phase.</td></tr>'}</tbody>
  </table>
  <h2>Tests</h2>
  <ul>{tests}</ul>
  <h2>Limitations</h2>
  <ul>{limits}</ul>
  <h2>Tools</h2>
  <ul>{tools}</ul>
  <h2>Authorization</h2>
  <p>{_esc(model['authorization']['note'])} Live target authorized: {_esc(model['authorization']['live_target_authorized'])}.</p>
</main>
</body>
</html>
"""
    return body.encode("utf-8")


def render_pdf(model: dict) -> bytes:
    lines = [
        "RedForge report",
        f"Phase {model['phase']}  version {model['version']}  mode {model['mode']}",
        "",
    ]
    project = model.get("project") or {}
    lines.append(f"Project {project.get('name') or '-'}  kind {project.get('kind') or '-'}")
    lines.append(
        "Counts "
        + " ".join(f"{key}={value}" for key, value in model["summary"].items())
    )
    lines.append("")
    lines.append("Findings")
    if not model["findings"]:
        lines.append("None in this phase.")
    for finding in model["findings"]:
        lines.append(
            f"{finding['severity']} {finding['status']} {finding['id']} {finding['title']}"
        )
        lines.append(f"  {finding.get('file')}:{finding.get('line') or '-'} {finding.get('cwe') or ''}")
        lines.append("  " + _ascii(finding.get("explanation") or ""))
        lines.append("  evidence " + _ascii(finding.get("evidence") or ""))
        lines.append("  fix " + _ascii(finding.get("remediation") or ""))
        lines.append("")
    lines.append("Tests")
    for item in model["tests"]:
        lines.append(f"{item['status']} {item['name']} {_ascii(item['detail'])}")
    lines.append("")
    lines.append("Limitations")
    for item in model["limitations"] or ["None recorded."]:
        lines.append(_ascii(item))
    lines.append("")
    lines.append("Tools")
    for item in model["tools"]:
        lines.append(f"{item['name']} {item['status']} {_ascii(item['detail'])}")
    return _pdf(lines)


def _esc(value) -> str:
    return html.escape(str(value))


def _ascii(value: str) -> str:
    return value.encode("latin-1", "replace").decode("latin-1")


def _pdf(lines: list[str]) -> bytes:
    wrapped: list[str] = []
    for line in lines:
        text = _ascii(line).replace("\\", "/").replace("(", "[").replace(")", "]")
        while len(text) > 92:
            wrapped.append(text[:92])
            text = text[92:]
        wrapped.append(text)
    page_size = 48
    pages = [wrapped[index:index + page_size] for index in range(0, len(wrapped), page_size)] or [[]]
    objects: list[bytes] = []

    def add(blob: bytes) -> int:
        objects.append(blob)
        return len(objects)

    font_id = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    content_ids = []
    for page in pages:
        commands = ["BT", "/F1 10 Tf", "14 TL", "48 780 Td"]
        for line in page:
            commands.append("(" + line + ") '")
        commands.append("ET")
        stream = "\n".join(commands).encode("latin-1", "replace")
        content_ids.append(add(b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"\nendstream"))
    page_ids = []
    for content_id in content_ids:
        page_ids.append(add(
            b"<< /Type /Page /Parent PAGES 0 R /Resources << /Font << /F1 "
            + str(font_id).encode("ascii")
            + b" 0 R >> >> /MediaBox [0 0 612 792] /Contents "
            + str(content_id).encode("ascii")
            + b" 0 R >>"
        ))
    kids = " ".join(f"{pid} 0 R" for pid in page_ids).encode("ascii")
    pages_id = add(b"<< /Type /Pages /Count " + str(len(page_ids)).encode("ascii") + b" /Kids [" + kids + b"] >>")
    # Fix parent references now that the pages object id is known.
    for index, page_id in enumerate(page_ids):
        objects[page_id - 1] = objects[page_id - 1].replace(b"/Parent PAGES 0 R", b"/Parent " + str(pages_id).encode("ascii") + b" 0 R")
    catalog_id = add(b"<< /Type /Catalog /Pages " + str(pages_id).encode("ascii") + b" 0 R >>")
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for number, blob in enumerate(objects, start=1):
        offsets.append(len(out))
        out.extend(f"{number} 0 obj\n".encode("ascii"))
        out.extend(blob)
        out.extend(b"\nendobj\n")
    xref = len(out)
    out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    out.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\nstartxref\n{xref}\n%%EOF".encode("ascii")
    )
    return bytes(out)
