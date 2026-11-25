"""Find database connection strings and weak config. Never connect to the database."""

from __future__ import annotations

import re

from redforge.config.settings import MAX_SCAN_TEXT_BYTES
from redforge.core.textscan import line_number, read_text
from redforge.core.vulnerability import TestRecord, make_finding, redact_text
from redforge.engines.base import Engine, EngineContext, EngineResult

_URL = re.compile(r"(?i)\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|sqlite)://[^\s'\"<>]+")
_EMBEDDED_PASSWORD = re.compile(r"(?i)://[^/\s:@]+:([^@\s/]+)@")


class DatabaseEngine(Engine):
    name = "database"
    category = "database"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        result.tests.append(TestRecord(
            "database-connect",
            "not_tested",
            "No database connection was opened. Authentication, permissions, and injection were not tested against a live server.",
            "database",
        ))
        if not ctx.project.databases:
            result.tests.append(TestRecord(
                "database-inventory",
                "not_applicable",
                "No database library or SQL text was identified.",
                "database",
            ))
            return result
        result.tests.append(TestRecord(
            "database-inventory",
            "executed",
            "Declared integrations: " + ", ".join(ctx.project.databases),
            "database",
        ))
        for item in ctx.project.files:
            if item.binary:
                continue
            text = read_text(ctx.project.root / item.path, MAX_SCAN_TEXT_BYTES)
            if not text:
                continue
            for match in _URL.finditer(text):
                line = line_number(text, match.start())
                secret = _EMBEDDED_PASSWORD.search(match.group(0))
                if secret and secret.group(1) not in {"", "password", "secret"}:
                    result.findings.append(make_finding(
                        title="Database URL contains a password",
                        severity="high",
                        cwe="CWE-798",
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        file=item.path,
                        line=line,
                        evidence=redact_text(text.splitlines()[line - 1].strip())[:220],
                        explanation="A database URL includes userinfo. The password text was redacted. The database was not contacted.",
                        impact="The credential travels with the source tree.",
                        confidence="high",
                        remediation="Put the password in a secret store and use a URL without it in source.",
                        status="confirmed",
                        engine="database",
                        phase="source",
                        rule_id="DB-URL-001",
                        verification="source_only",
                    ))
            if re.search(r"(?i)redis[\s\S]{0,80}protected-mode\s+no", text):
                result.findings.append(make_finding(
                    title="Redis protected mode disabled",
                    severity="high",
                    cwe="CWE-306",
                    file=item.path,
                    line=None,
                    evidence="protected-mode no",
                    explanation="A Redis configuration turns protected mode off.",
                    impact="If the port is reachable, callers may use the instance without a password.",
                    confidence="medium",
                    remediation="Turn protected mode on and set a password, or bind Redis to a private interface.",
                    status="potential",
                    engine="database",
                    phase="source",
                    rule_id="DB-REDIS-001",
                    verification="source_only",
                ))
        return result
