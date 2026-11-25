"""REST, GraphQL, and SOAP leads. Authorization attacks are not guessed."""

from __future__ import annotations

from redforge.core.vulnerability import TestRecord, make_finding
from redforge.engines.base import Engine, EngineContext, EngineResult
from redforge.engines.web.engine import _Client


class ApiEngine(Engine):
    name = "api"
    category = "api"
    phase = "runtime"

    def __init__(self, active: bool = False) -> None:
        self.active = active

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        routes = [
            route for route in ctx.project.routes
            if "/api" in route["path"] or "graphql" in route["path"].lower() or route["path"].endswith(".wsdl")
        ]
        result.tests.append(TestRecord(
            "api-inventory",
            "executed",
            f"Source inventory lists {len(routes)} API-like route(s) out of {len(ctx.project.routes)}.",
            "api",
        ))
        for route in routes:
            if "graphql" in route["path"].lower():
                result.findings.append(make_finding(
                    title="GraphQL endpoint declared in source",
                    severity="informational",
                    cwe=None,
                    file=route["file"],
                    line=route["line"],
                    evidence=f"{route['method']} {route['path']}",
                    explanation="A GraphQL route is present. Introspection and authorization were not tested from this indicator alone.",
                    impact="An exposed schema helps an attacker map queries. That was not demonstrated here.",
                    confidence="high",
                    remediation="Disable introspection in production and authorize every resolver.",
                    status="potential",
                    engine="api",
                    phase="source",
                    rule_id="API-GQL-001",
                    verification="source_only",
                ))
        result.tests.append(TestRecord(
            "bola",
            "not_tested",
            "Broken object level authorization was not tested. No authorized object identifiers were supplied.",
            "api",
        ))
        result.tests.append(TestRecord(
            "mass-assignment",
            "not_tested",
            "Mass assignment was not exercised against a live handler. See source findings if a request body is copied wholesale.",
            "api",
        ))
        deploy = ctx.deployment
        if deploy is None or not getattr(deploy, "base_url", None):
            result.tests.append(TestRecord(
                "api-live",
                "not_tested",
                "No deployment is running, so live API responses were not collected.",
                "api",
            ))
            return result
        if not self.active:
            result.tests.append(TestRecord(
                "api-live",
                "executed",
                "Passive mode does not send malformed API bodies. Route comparison is recorded only.",
                "api",
            ))
            return result
        client = _Client(deploy.base_url, ctx)
        for path in ("/api", "/graphql", "/swagger.json", "/openapi.json"):
            response = client.get(path)
            if response is None:
                continue
            result.tests.append(TestRecord(
                f"api-get-{path}",
                "executed",
                f"GET {path} returned {response['status']}.",
                "api",
            ))
            if response["status"] == 200 and "traceback" in response["body"].lower():
                result.findings.append(make_finding(
                    title="API response includes a traceback",
                    severity="medium",
                    cwe="CWE-209",
                    file=path,
                    line=None,
                    evidence="Response body contained the word traceback. Body was not stored in full.",
                    explanation="A live API response exposed a traceback word.",
                    impact="Stack traces reveal internal paths and libraries.",
                    confidence="medium",
                    remediation="Return a generic error id to clients and log the detail on the server.",
                    status="confirmed",
                    engine="api",
                    phase="runtime",
                    rule_id="API-ERROR-001",
                    verification="runtime_confirmed",
                ))
        return result
