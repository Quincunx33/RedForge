"""Detect credential material and redact it in evidence. Presence is not live abuse."""

from __future__ import annotations

import math
import re
from collections import Counter

from redforge.config.settings import MAX_SCAN_TEXT_BYTES
from redforge.core.textscan import line_number, read_text
from redforge.core.vulnerability import ToolRun, make_finding, redact_text, snippet
from redforge.engines.base import Engine, EngineContext, EngineResult

_RULES = [
    ("SEC-AWS-001", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "AWS access key id", "high", "CWE-798",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    ("SEC-GITHUB-001", re.compile(r"\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b"), "GitHub token", "high", "CWE-798",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    ("SEC-SLACK-001", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})"), "Slack token", "high", "CWE-798",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    ("SEC-GOOGLE-001", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), "Google API key", "medium", "CWE-798", None),
    ("SEC-STRIPE-001", re.compile(r"\b(sk_live_[0-9A-Za-z]{16,})\b"), "Stripe live secret key", "critical", "CWE-798",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    ("SEC-PEM-001", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private key block", "critical", "CWE-798",
     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"),
    ("SEC-JWT-001", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"), "JWT-shaped token", "medium", "CWE-798", None),
]

_ASSIGN = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret)\b\s*[:=]\s*['\"]([^'\"]{6,})['\"]"
)
_PLACEHOLDERS = {
    "password", "secret", "changeme", "change-me", "example", "placeholder",
    "your-password", "your_password", "test", "testing", "xxx", "todo", "redacted",
}
_EXAMPLE_KEYS = {"AKIAIOSFODNN7EXAMPLE"}
_TOKEN_PLACEHOLDER_MARKERS = ("example", "placeholder", "dummy", "fake", "changeme", "change-me", "change_me", "redacted")
_SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "poetry.lock"}


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


class SecretsEngine(Engine):
    name = "secrets"
    category = "secrets"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        hits = 0
        files_total = len(ctx.project.files)
        ctx.emit_event("FILES_DISCOVERED", {"engine": self.name, "files_total": files_total})
        for index, item in enumerate(ctx.project.files):
            if not ctx.checkpoint():
                result.limitations.append("Secret scan cancelled")
                break
            if item.binary or item.path.split("/")[-1] in _SKIP_NAMES:
                ctx.emit_event("FILE_SKIPPED", {
                    "engine": self.name, "path": item.path,
                    "reason": "binary or dependency lockfile excluded",
                    "files_completed": index + 1, "files_total": files_total,
                })
                continue
            if ctx.progress:
                ctx.progress(int((index / max(len(ctx.project.files), 1)) * 100), f"secrets {item.path}")
            text = read_text(ctx.project.root / item.path, MAX_SCAN_TEXT_BYTES)
            if not text:
                ctx.emit_event("FILE_SKIPPED", {
                    "engine": self.name, "path": item.path,
                    "reason": "unreadable, empty, or oversized text file",
                    "files_completed": index + 1, "files_total": files_total,
                })
                continue
            language = item.language or "unknown"
            ctx.emit_event("FILE_OPENED", {
                "engine": self.name, "path": item.path, "language": language,
                "files_completed": index, "files_total": files_total,
                "files_remaining": files_total - index,
            })
            ctx.emit_event("FILE_ANALYSIS_STARTED", {
                "engine": self.name, "path": item.path,
                "analysis_scope": "credential pattern and assignment scan",
                "line_count": len(text.splitlines()),
            })
            ctx.emit_code_range(item.path, language, text, analysis_scope="credential_pattern_scan")
            for rule_id, pattern, title, severity, cwe, vector in _RULES:
                count = 0
                for match in pattern.finditer(text):
                    count += 1
                    token = match.group(1) if match.lastindex else match.group(0)
                    line = line_number(text, match.start())
                    status = "confirmed"
                    confidence = "high"
                    this_severity = severity
                    explanation = f"A {title} pattern is present in the file. The value is redacted. It was not checked with the provider."
                    placeholder_marker = next(
                        (marker for marker in _TOKEN_PLACEHOLDER_MARKERS if marker in token.lower()),
                        None,
                    )
                    if token in _EXAMPLE_KEYS:
                        this_severity = "informational"
                        confidence = "high"
                        status = "potential"
                        explanation = (
                            "This matches the public AWS documentation example key "
                            "AKIAIOSFODNN7EXAMPLE. It is not a live credential, and it still should not ship as if it were one."
                        )
                        vector = None
                    elif placeholder_marker:
                        this_severity = "informational"
                        confidence = "high"
                        status = "potential"
                        explanation = (
                            f"This token-shaped value contains the explicit placeholder marker '{placeholder_marker}'. "
                            "The value is redacted and was not checked with the provider."
                        )
                        vector = None
                    hits += 1
                    ctx.emit_event("SECRET_PATTERN_MATCH", {
                        "path": item.path, "line": line, "rule_id": rule_id,
                        "finding_title": title, "value_emitted": False,
                    })
                    result.findings.append(make_finding(
                        title=title,
                        severity=this_severity,
                        cwe=cwe,
                        cvss_vector=vector,
                        file=item.path,
                        line=line,
                        evidence=redact_text(snippet(text, line)),
                        explanation=explanation,
                        impact="Anyone with the repository can reuse a live credential. This scan does not prove the credential is accepted by a service.",
                        confidence=confidence,
                        remediation="Remove the secret, rotate it if it was ever real, and load it from an environment or a secret store.",
                        status=status,
                        engine="secrets",
                        phase="source",
                        rule_id=rule_id,
                        verification="source_only",
                    ))
                ctx.emit_event("RULE_EXECUTED", {
                    "engine": self.name, "path": item.path, "rule_id": rule_id,
                    "outcome": "completed", "match_count": count,
                    "value_emitted": False,
                })
            assignment_count = 0
            for match in _ASSIGN.finditer(text):
                assignment_count += 1
                value = match.group(2)
                line = line_number(text, match.start())
                placeholder = value.strip().lower() in _PLACEHOLDERS or value.lower().startswith("your-")
                entropy = _entropy(value)
                if placeholder:
                    severity, confidence, status = "informational", "medium", "potential"
                    title = "Placeholder credential assignment"
                    explanation = "The assignment uses a well-known placeholder value. It is not evidence of a live secret."
                elif entropy >= 3.2 and len(value) >= 12:
                    severity, confidence, status = "medium", "medium", "potential"
                    title = "Hardcoded credential assignment"
                    explanation = "A credential-like name is assigned a literal. Entropy suggests it is not a short placeholder. It was not authenticated."
                else:
                    severity, confidence, status = "low", "low", "potential"
                    title = "Possible hardcoded credential"
                    explanation = "A credential-like name is assigned a literal. It may be sample data."
                hits += 1
                ctx.emit_event("SECRET_PATTERN_MATCH", {
                    "path": item.path, "line": line, "rule_id": "SEC-ASSIGN-001",
                    "finding_title": title, "value_emitted": False,
                })
                result.findings.append(make_finding(
                    title=title,
                    severity=severity,
                    cwe="CWE-798",
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" if severity == "medium" else None,
                    file=item.path,
                    line=line,
                    evidence=redact_text(snippet(text, line)),
                    explanation=explanation,
                    impact="Hardcoded credentials are copied into every checkout and build log.",
                    confidence=confidence,
                    remediation="Remove the literal. Use an environment variable or a secret manager.",
                    status=status,
                    engine="secrets",
                    phase="source",
                    rule_id="SEC-ASSIGN-001" if not placeholder else "SEC-PLACEHOLDER-001",
                    verification="source_only",
                ))
            ctx.emit_event("RULE_EXECUTED", {
                "engine": self.name, "path": item.path,
                "rule_id": "SEC-ASSIGN-001", "outcome": "completed",
                "match_count": assignment_count, "value_emitted": False,
            })
            ctx.emit_event("FILE_ANALYSIS_COMPLETED", {
                "engine": self.name, "path": item.path,
                "files_completed": index + 1, "files_total": files_total,
                "files_remaining": files_total - index - 1,
            })
        result.tests.append(_record(
            "executed" if not ctx.stopped() else "not_tested",
            f"Secret patterns inspected. {hits} match(es). Values were redacted. No provider was contacted to see if a token is live.",
        ))
        result.tools.append(ToolRun("redforge-secrets", "0.9.0", "completed", "Built-in patterns. Gitleaks was not required."))
        return result


def _record(status: str, detail: str):
    from redforge.core.vulnerability import TestRecord
    return TestRecord("secrets", status, detail, "secrets")
