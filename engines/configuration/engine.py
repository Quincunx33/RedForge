"""Review config, Docker, Kubernetes, and header-related source. File content only."""

from __future__ import annotations

import os
import re
import stat

from redforge.config.settings import MAX_SCAN_TEXT_BYTES
from redforge.core.textscan import line_number, read_text
from redforge.core.vulnerability import TestRecord, ToolRun, make_finding
from redforge.engines.base import Engine, EngineContext, EngineResult

_RULES = [
    ("CFG-DOCKER-ROOT", re.compile(r"(?im)^USER\s+root\b"), "Dockerfile", "Container runs as root",
     "medium", "CWE-250", "A Dockerfile sets USER root.",
     "A process compromise starts with root inside the container.",
     "Create a non-root user and set USER to it."),
    ("CFG-DOCKER-PRIV", re.compile(r"(?i)privileged\s*:\s*true|--privileged"), "any", "Privileged container requested",
     "high", "CWE-250", "The deployment file requests a privileged container.",
     "The container can reach host devices and bypass many isolation controls.",
     "Remove privileged mode and grant only the capabilities you measured."),
    ("CFG-K8S-HOST", re.compile(r"(?i)hostNetwork\s*:\s*true|hostPID\s*:\s*true|hostPath\s*:"), "any",
     "Host namespace or hostPath mount",
     "high", "CWE-668", "A Kubernetes manifest shares a host namespace or mounts a host path.",
     "The workload can see host processes or host files.",
     "Use the cluster network and a volume that is not a host path."),
    ("CFG-CORS-STAR", re.compile(r"(?i)access-control-allow-origin['\"]?\s*[:=]\s*['\"]\*['\"]"), "any",
     "Wildcard CORS origin in configuration",
     "medium", "CWE-942", "A configuration sets Access-Control-Allow-Origin to *.",
     "Any website can read the response if the browser allows it.",
     "List specific origins. Do not pair a wildcard with credentialed responses."),
    ("CFG-DEBUG", re.compile(r"(?i)\bDEBUG\s*[:=]\s*(?:true|1|yes)\b"), "any", "Debug flag enabled in configuration",
     "low", "CWE-489", "A configuration sets a debug flag true.",
     "Debug traces can leak internals if this file is the one that is deployed.",
     "Disable debug in deployed configuration."),
    ("CFG-SECRET-KEY", re.compile(r"(?i)secret[_-]?key\s*[:=]\s*['\"]?(?:secret|changeme|dev|change-me|please-change)['\"]?"),
     "any", "Default secret key",
     "high", "CWE-798", "A secret key is set to a known default.",
     "Sessions or signatures can be forged if this value is what the app loads.",
     "Generate a long random key and store it outside the repository."),
    ("CFG-FIREBASE", re.compile(r'(?i)"(?:read|write)"\s*:\s*(?:true|"true")'), "any",
     "Firebase-style rule allows open read or write",
     "high", "CWE-732", "A rules file contains a true read or write rule. Context may limit it to a path.",
     "If the match block is broad, clients can read or write that data.",
     "Require authentication and constrain the path."),
    ("CFG-TLS-OFF", re.compile(r"(?i)tls\s*[:=]\s*false|ssl\s*[:=]\s*false|allowInsecure\s*[:=]\s*true"), "any",
     "TLS disabled in configuration",
     "medium", "CWE-319", "A configuration turns TLS or SSL off or allows insecure transport.",
     "Traffic can be read or changed on the network.",
     "Require TLS for anything that leaves the host."),
    ("CFG-BIND", re.compile(r"(?i)(?:bind|listen)\s*[:=]\s*['\"]?0\.0\.0\.0"), "any",
     "Service bind on all interfaces",
     "low", "CWE-668", "A configuration listens on 0.0.0.0.",
     "The service is reachable from every interface of the host it runs on.",
     "Bind to the interface you intend, and firewall the rest."),
]


class ConfigurationEngine(Engine):
    name = "configuration"
    category = "configuration"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        paths = ctx.project.files
        interesting = [
            item for item in paths
            if item.language in {"yaml", "toml", "env", "ini", "docker", "json", "terraform"}
            or item.path.rsplit("/", 1)[-1].lower() in {
                "dockerfile", "docker-compose.yml", "docker-compose.yaml", ".env",
                "nginx.conf", "firebase.json",
            }
            or item.path.endswith((".rules", ".conf", ".env"))
            or "k8s" in item.path or "kubernetes" in item.path
        ]
        if not interesting:
            # Still look at a missing header policy once.
            result.tests.append(TestRecord(
                "configuration",
                "executed",
                "No Docker, environment, or infrastructure config files were identified.",
                "configuration",
            ))
        scanned = 0
        for index, item in enumerate(interesting):
            if ctx.stopped():
                result.limitations.append("Configuration audit cancelled")
                break
            text = read_text(ctx.project.root / item.path, MAX_SCAN_TEXT_BYTES)
            if text is None:
                continue
            scanned += 1
            name = item.path.rsplit("/", 1)[-1]
            for rule_id, pattern, where, title, severity, cwe, explanation, impact, remediation in _RULES:
                if where == "Dockerfile" and name.lower() != "dockerfile":
                    continue
                for match in pattern.finditer(text):
                    line = line_number(text, match.start())
                    result.findings.append(make_finding(
                        title=title,
                        severity=severity,
                        cwe=cwe,
                        file=item.path,
                        line=line,
                        evidence=_safe_line(text, line),
                        explanation=explanation,
                        impact=impact,
                        confidence="medium" if severity != "high" else "high",
                        remediation=remediation,
                        status="confirmed" if severity in {"high", "critical"} else "potential",
                        engine="configuration",
                        phase="source",
                        rule_id=rule_id,
                        verification="source_only",
                    ))
            mode = _mode(ctx.project.root / item.path)
            if mode is not None and mode & stat.S_IWOTH:
                result.findings.append(make_finding(
                    title="World-writable configuration file",
                    severity="medium",
                    cwe="CWE-732",
                    file=item.path,
                    line=None,
                    evidence=f"mode {oct(mode)}",
                    explanation="The file mode allows other local users to write it.",
                    impact="A local user can change configuration the application trusts.",
                    confidence="high",
                    remediation="Remove other-write permission.",
                    status="confirmed",
                    engine="configuration",
                    phase="source",
                    rule_id="CFG-PERM-001",
                    verification="source_only",
                    cvss_vector="CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:H/A:N",
                ))
        has_csp = False
        for item in ctx.project.files:
            if item.binary:
                continue
            text = read_text(ctx.project.root / item.path, 200_000)
            if text and "content-security-policy" in text.lower():
                has_csp = True
                break
        if not has_csp and any(item.language == "html" for item in ctx.project.files):
            result.findings.append(make_finding(
                title="No Content-Security-Policy found in source",
                severity="low",
                cwe="CWE-1021",
                file=ctx.project.entrypoints[0] if ctx.project.entrypoints else ctx.project.files[0].path,
                line=None,
                evidence="No content-security-policy string in scanned text files.",
                explanation="Neither a CSP header configuration nor a CSP meta tag was found. A header may still be set by a server this scan did not see.",
                impact="Without a CSP, injected markup has fewer browser-side restrictions, including framing.",
                confidence="medium",
                remediation="Set Content-Security-Policy, including frame-ancestors, on the deployed response.",
                status="potential",
                engine="configuration",
                phase="source",
                rule_id="CFG-CSP-001",
                verification="source_only",
            ))
        result.tests.append(TestRecord(
            "configuration",
            "executed",
            f"Reviewed {scanned} configuration file(s). Permissions were read with stat where the filesystem allowed it.",
            "configuration",
        ))
        result.tools.append(ToolRun("redforge-config", "0.9.0", "completed", "Built-in configuration review."))
        return result


def _safe_line(text: str, line: int) -> str:
    rows = text.splitlines()
    if line < 1 or line > len(rows):
        return ""
    raw = rows[line - 1].strip()
    raw = re.sub(r"(?i)(password|secret|token)\s*[:=]\s*\S+", r"\1=[REDACTED]", raw)
    return raw[:240]


def _mode(path) -> int | None:
    try:
        return stat.S_IMODE(os.stat(path, follow_symlinks=False).st_mode)
    except OSError:
        return None
