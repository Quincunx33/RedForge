"""Auth review. Password guessing, enumeration, and reset abuse are out of policy."""

from __future__ import annotations

from redforge.core.vulnerability import TestRecord, make_finding
from redforge.engines.base import Engine, EngineContext, EngineResult


class AuthenticationEngine(Engine):
    name = "authentication"
    category = "auth"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        auth_files = [route for route in ctx.project.routes if "login" in route["path"].lower() or "auth" in route["path"].lower()]
        ctx.emit_event("AUTH_SIGNAL_INVENTORY", {
            "components": list(ctx.project.auth_components[:12]),
            "auth_route_count": len(auth_files),
            "routes": [{"path": route["path"], "file": route["file"], "line": route["line"]} for route in auth_files[:12]],
            "scope_note": "Project inventory only; route enforcement, roles, and authorization behavior were not tested.",
        })
        ctx.emit_event("AUTH_ENFORCEMENT_NOT_TESTED", {
            "reason": "No authenticated test session or source-level authorization proof is available in this engine.",
        })
        if ctx.project.auth_components or auth_files:
            result.findings.append(make_finding(
                title="Authentication components were identified",
                severity="informational",
                cwe=None,
                file=auth_files[0]["file"] if auth_files else (ctx.project.entrypoints[0] if ctx.project.entrypoints else "(project)"),
                line=auth_files[0]["line"] if auth_files else None,
                evidence=", ".join(ctx.project.auth_components[:8]) or "login or auth route",
                explanation="The inventory found authentication-related code or routes. That is context, not a vulnerability.",
                impact="None by itself.",
                confidence="medium",
                remediation="Review session flags, reset flow, and authorization on each sensitive route.",
                status="not_applicable",
                engine="authentication",
                phase="source",
                rule_id="AUTH-INV-001",
                verification="source_only",
            ))
        result.tests.append(TestRecord(
            "password-guessing",
            "not_tested",
            "Password guessing and account enumeration are out of policy for this console.",
            "auth",
        ))
        result.tests.append(TestRecord(
            "mfa",
            "not_tested",
            "MFA was not assessed. No test account and no identity provider were configured.",
            "auth",
        ))
        result.tests.append(TestRecord(
            "password-reset",
            "not_tested",
            "Password reset was not exercised. Doing so needs a mailbox the operator controls.",
            "auth",
        ))
        result.tests.append(TestRecord(
            "session-fixation",
            "not_tested",
            "Session fixation was not tested. It needs a running authenticated session, which this console does not create.",
            "auth",
        ))
        if ctx.deployment is None:
            result.limitations.append("Authentication runtime checks were not run because nothing is deployed.")
        return result
