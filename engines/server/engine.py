"""Review uploaded sshd, sudoers, and Windows policy snippets. The host is not probed."""

from __future__ import annotations

import re

from redforge.core.textscan import line_number, read_text
from redforge.core.vulnerability import TestRecord, make_finding
from redforge.engines.base import Engine, EngineContext, EngineResult


class ServerEngine(Engine):
    name = "server"
    category = "server"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        names = {"sshd_config", "sudoers", "passwd", "shadow"}
        files = [item for item in ctx.project.files if item.path.rsplit("/", 1)[-1].lower() in names]
        if not files:
            result.tests.append(TestRecord(
                "server-config",
                "not_applicable",
                "No sshd_config, sudoers, or passwd file was uploaded. The assessment host was not inspected.",
                "server",
            ))
            return result
        for item in files:
            text = read_text(ctx.project.root / item.path, 400_000) or ""
            if "PermitRootLogin yes" in text:
                line = line_number(text, text.index("PermitRootLogin yes"))
                result.findings.append(make_finding(
                    title="SSH permits root login",
                    severity="high",
                    cwe="CWE-250",
                    file=item.path,
                    line=line,
                    evidence="PermitRootLogin yes",
                    explanation="The uploaded sshd_config allows root login. This host's sshd was not read.",
                    impact="A guessed or stolen root password is enough for a remote shell if this file is what sshd loads.",
                    confidence="high",
                    remediation="Set PermitRootLogin no and use a personal account with a key.",
                    status="confirmed",
                    engine="server",
                    phase="source",
                    rule_id="SRV-SSH-001",
                    verification="source_only",
                ))
            if re.search(r"(?im)^[^#\n]*NOPASSWD\s*:", text):
                result.findings.append(make_finding(
                    title="sudoers NOPASSWD rule",
                    severity="medium",
                    cwe="CWE-250",
                    file=item.path,
                    line=None,
                    evidence="NOPASSWD",
                    explanation="A sudoers snippet grants NOPASSWD. Scope depends on the rule, which should be read in full.",
                    impact="The listed account can run the listed command without a password.",
                    confidence="medium",
                    remediation="Remove NOPASSWD unless the command is a fixed, non-shell binary.",
                    status="potential",
                    engine="server",
                    phase="source",
                    rule_id="SRV-SUDO-001",
                    verification="source_only",
                ))
        result.tests.append(TestRecord("server-config", "executed", f"Reviewed {len(files)} uploaded host file(s).", "server"))
        result.tests.append(TestRecord(
            "host-probe",
            "not_tested",
            "The operating system running RedForge was not assessed.",
            "server",
        ))
        return result
