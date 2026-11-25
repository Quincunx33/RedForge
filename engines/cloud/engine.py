"""Source review of cloud policy files. No cloud account is contacted."""

from __future__ import annotations

import re

from redforge.config.settings import MAX_SCAN_TEXT_BYTES
from redforge.core.textscan import line_number, read_text
from redforge.core.vulnerability import TestRecord, make_finding
from redforge.engines.base import Engine, EngineContext, EngineResult

_RULES = [
    ("CLOUD-IAM-STAR", re.compile(r'"Action"\s*:\s*"\*"|"Action"\s*:\s*\[\s*"\*"\s*\]'),
     "IAM action wildcard", "high", "CWE-732"),
    ("CLOUD-PUBLIC-ACL", re.compile(r"public-read|allUsers|allAuthenticatedUsers"),
     "Public storage principal or ACL", "high", "CWE-284"),
    ("CLOUD-OPEN-PRINCIPAL", re.compile(r'"Principal"\s*:\s*"\*"|"Principal"\s*:\s*\{\s*"AWS"\s*:\s*"\*"'),
     "Wildcard principal", "high", "CWE-284"),
]


class CloudEngine(Engine):
    name = "cloud"
    category = "cloud"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        candidates = [
            item for item in ctx.project.files
            if item.language in {"json", "yaml", "terraform"}
            or item.path.endswith((".tf", ".template"))
        ]
        if not candidates:
            result.tests.append(TestRecord(
                "cloud",
                "not_applicable",
                "No Terraform, JSON, or YAML policy files were selected. No cloud API was called.",
                "cloud",
            ))
            return result
        checked = 0
        for item in candidates:
            text = read_text(ctx.project.root / item.path, MAX_SCAN_TEXT_BYTES)
            if not text:
                continue
            if not re.search(r"(?i)aws|google|azure|iam|bucket|firebase", text):
                continue
            checked += 1
            for rule_id, pattern, title, severity, cwe in _RULES:
                match = pattern.search(text)
                if not match:
                    continue
                line = line_number(text, match.start())
                result.findings.append(make_finding(
                    title=title,
                    severity=severity,
                    cwe=cwe,
                    file=item.path,
                    line=line,
                    evidence=text.splitlines()[line - 1].strip()[:200],
                    explanation="The policy text matches an overly broad cloud permission. The cloud account was not queried, so this is the file as uploaded.",
                    impact="If this policy is the one attached, more callers than intended can use the resource.",
                    confidence="medium",
                    remediation="Replace wildcards with specific actions and principals.",
                    status="potential",
                    engine="cloud",
                    phase="source",
                    rule_id=rule_id,
                    verification="source_only",
                ))
        result.tests.append(TestRecord(
            "cloud",
            "executed" if checked else "not_applicable",
            f"Reviewed {checked} cloud-like file(s). No AWS, Google, or Azure API was contacted.",
            "cloud",
        ))
        result.limitations.append("Cloud provider APIs were not queried. Findings are limited to uploaded policy text.")
        return result
