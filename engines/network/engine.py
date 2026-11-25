"""No host sweep. The only in-scope port is the one RedForge opened for the target."""

from __future__ import annotations

import socket
import ssl

from redforge.core.vulnerability import TestRecord, make_finding
from redforge.engines.base import Engine, EngineContext, EngineResult


class NetworkEngine(Engine):
    name = "network"
    category = "network"
    phase = "runtime"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        result.tests.append(TestRecord(
            "port-sweep",
            "not_tested",
            "Host-wide port discovery is disabled. Scanning the assessment host or other networks is out of scope.",
            "network",
        ))
        result.tests.append(TestRecord(
            "service-fingerprint",
            "not_applicable",
            "Service version banners were not collected from arbitrary ports.",
            "network",
        ))
        deploy = ctx.deployment
        if deploy is None:
            result.tests.append(TestRecord(
                "deployment-port",
                "not_tested",
                "No deployment port is open.",
                "network",
            ))
            result.limitations.append("Network checks had no isolated target.")
            return result
        host, port = deploy.host, deploy.port
        try:
            with socket.create_connection((host, port), timeout=2) as sock:
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                banner = sock.recv(200)
        except OSError as exc:
            result.tests.append(TestRecord("deployment-port", "failed", f"Could not connect: {exc.__class__.__name__}", "network"))
            return result
        result.tests.append(TestRecord(
            "deployment-port",
            "executed",
            f"Connected to the isolated port {port}. Banner bytes: {len(banner)}.",
            "network",
        ))
        if deploy.scheme != "https":
            result.findings.append(make_finding(
                title="Isolated deployment speaks plaintext HTTP",
                severity="informational",
                cwe="CWE-319",
                file="(deployment)",
                line=None,
                evidence=f"{deploy.scheme}://{host}:{port}",
                explanation="The static isolation adapter binds HTTP on loopback. That is expected for this adapter and is not a certificate test.",
                impact="Anything that is not loopback-local would see the traffic. This bind is loopback-only.",
                confidence="high",
                remediation="Terminate TLS at a proxy when the target is exposed beyond loopback. Do not treat this loopback bind as a production TLS result.",
                status="confirmed",
                engine="network",
                phase="runtime",
                rule_id="NET-HTTP-001",
                verification="runtime_confirmed",
            ))
        result.tests.append(TestRecord(
            "tls",
            "not_applicable",
            "The isolated adapter does not terminate TLS. Certificate and protocol checks were not performed.",
            "network",
        ))
        _ = ssl
        return result
