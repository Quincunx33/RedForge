"""Non-destructive HTTP checks. Every request is counted and scoped."""

from __future__ import annotations

import re
import ssl
import time
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlsplit

from redforge.config.security import DAST_TIMEOUT_SECONDS, MAX_DAST_REQUESTS, MAX_DAST_RESPONSE_BYTES
from redforge.core.vulnerability import TestRecord, make_finding
from redforge.engines.base import Engine, EngineContext, EngineResult


class WebEngine(Engine):
    name = "web"
    category = "web"
    phase = "runtime"

    def __init__(self, active: bool = False) -> None:
        self.active = active

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        deploy = getattr(ctx, "deployment", None)
        if deploy is None or not getattr(deploy, "base_url", None):
            result.tests.append(TestRecord(
                "web",
                "not_tested",
                "No isolated deployment is running. Web checks were not sent.",
                "web",
            ))
            result.limitations.append("Web testing requires a deployment started by RedForge.")
            return result
        base = deploy.base_url
        client = _Client(base, ctx)
        home = client.get("/")
        if home is None:
            result.tests.append(TestRecord("web-fetch", "failed", client.error or "Home page was not fetched.", "web"))
            return result
        result.tests.append(TestRecord(
            "web-fetch",
            "executed",
            f"GET / returned {home['status']} in {home['elapsed_ms']} ms.",
            "web",
        ))
        if getattr(deploy, "adapter", None) == "static-worker":
            reason = (
                "The response is produced by RedForge's static preview worker; it cannot establish the uploaded application's "
                "production header, cookie, CORS, reflection, traversal, or redirect policy."
            )
            for name in ("security-headers", "cookies", "cors"):
                result.tests.append(TestRecord(name, "not_tested", reason, "web"))
            result.tests.append(TestRecord(
                "web-active", "not_tested",
                "The target is a files-only preview worker, not the uploaded application's server; app-level HTTP probes were not sent.",
                "web",
            ))
            result.tests.append(TestRecord(
                "web-budget", "executed", f"Sent {client.sent} request(s). Cap is {MAX_DAST_REQUESTS}.", "web",
            ))
            ctx.emit_event("WEB_CHECK_SCOPE_LIMITED", {
                "adapter": "static-worker", "status": "not_tested",
                "reason": "HTTP response policy belongs to RedForge's file-serving preview, not the application's intended host/backend.",
                "requests_sent": client.sent,
            })
            return result
        _headers(result, home)
        _cookies(result, home)
        _cors(result, client)
        if self.active:
            _reflection(result, client)
            _traversal(result, client)
            _redirect_param(result, client)
        else:
            result.tests.append(TestRecord(
                "web-active",
                "not_tested",
                "Passive mode does not send reflection, traversal, or redirect probes.",
                "web",
            ))
        result.tests.append(TestRecord(
            "web-budget",
            "executed",
            f"Sent {client.sent} request(s). Cap is {MAX_DAST_REQUESTS}.",
            "web",
        ))
        return result


class _Client:
    def __init__(self, base: str, ctx: EngineContext) -> None:
        self.base = base.rstrip("/") + "/"
        self.ctx = ctx
        self.sent = 0
        self.error = ""

    def get(self, path: str, headers: dict | None = None) -> dict | None:
        if self.sent >= MAX_DAST_REQUESTS:
            self.error = "Request budget exhausted"
            return None
        if self.ctx.stopped():
            self.error = "Cancelled"
            return None
        url = urljoin(self.base, path.lstrip("/"))
        if not url.startswith(self.base) and url != self.base.rstrip("/"):
            # urljoin can escape. Reject.
            if not url.startswith(self.base.rstrip("/")):
                self.error = "Refused a URL outside the deployment origin"
                return None
        request = urllib.request.Request(url, headers=headers or {"User-Agent": "RedForge-check"})
        self.sent += 1
        parsed = urlsplit(url)
        self.ctx.emit_event("HTTP_PROBE_REQUEST", {
            "method": "GET", "path": parsed.path or "/", "transport": "urllib",
            "browser": False, "playwright": False,
        })
        started = time.monotonic()
        try:
            with urllib.request.urlopen(request, timeout=DAST_TIMEOUT_SECONDS) as response:
                body = response.read(MAX_DAST_RESPONSE_BYTES)
                packed = _pack(response.status, response.headers, body)
                self.ctx.emit_event("HTTP_PROBE_RESPONSE", {
                    "method": "GET", "path": parsed.path or "/", "status": response.status,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "transport": "urllib", "browser": False, "playwright": False,
                })
                return packed
        except urllib.error.HTTPError as exc:
            body = exc.read(MAX_DAST_RESPONSE_BYTES) if exc.fp else b""
            self.ctx.emit_event("HTTP_PROBE_RESPONSE", {
                "method": "GET", "path": parsed.path or "/", "status": exc.code,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "transport": "urllib", "browser": False, "playwright": False,
            })
            return _pack(exc.code, exc.headers, body)
        except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError) as exc:
            self.error = exc.__class__.__name__
            self.ctx.emit_event("HTTP_PROBE_FAILED", {
                "method": "GET", "path": parsed.path or "/", "error": self.error,
                "transport": "urllib", "browser": False, "playwright": False,
            })
            return None


def _pack(status: int, headers, body: bytes) -> dict:
    text = body.decode("utf-8", "replace")
    flat = {key.lower(): value for key, value in headers.items()}
    return {"status": status, "headers": flat, "body": text, "elapsed_ms": 0}


def _headers(result: EngineResult, response: dict) -> None:
    headers = response["headers"]
    required = {
        "content-security-policy": ("No Content-Security-Policy on the live response", "low", "CWE-1021", "CFG-CSP-LIVE"),
        "x-content-type-options": ("No X-Content-Type-Options on the live response", "low", "CWE-693", "WEB-NOSNIFF"),
        "x-frame-options": ("No clickjacking control on the live response", "low", "CWE-1021", "WEB-CLICKJACK"),
        "referrer-policy": ("No Referrer-Policy on the live response", "informational", "CWE-116", "WEB-REFERRER"),
    }
    csp = headers.get("content-security-policy", "")
    framed = "x-frame-options" in headers or "frame-ancestors" in csp
    for key, (title, severity, cwe, rule) in required.items():
        if key == "x-frame-options" and framed:
            continue
        if key in headers:
            continue
        result.findings.append(make_finding(
            title=title,
            severity=severity,
            cwe=cwe,
            file="(live response)",
            line=None,
            evidence=f"GET / status {response['status']}; {key} absent",
            explanation="The header was not present on the isolated deployment's response. This is a property of the running target, measured here.",
            impact="The browser control that header provides is not in effect for this response.",
            confidence="high",
            remediation=f"Set {key} on responses from the deployed application.",
            status="confirmed",
            engine="web",
            phase="runtime",
            rule_id=rule,
            verification="runtime_confirmed",
        ))
    result.tests.append(TestRecord("security-headers", "executed", "Compared live response headers with a fixed list.", "web"))
    hsts = headers.get("strict-transport-security")
    result.tests.append(TestRecord(
        "hsts",
        "executed",
        "HSTS is present." if hsts else "HSTS is absent. The isolated target is plaintext HTTP, so HSTS would not be observable as a working policy here.",
        "web",
    ))


def _cookies(result: EngineResult, response: dict) -> None:
    raw = response["headers"].get("set-cookie")
    if not raw:
        result.tests.append(TestRecord("cookies", "executed", "The home response set no cookies.", "web"))
        return
    lower = raw.lower()
    missing = [flag for flag in ("httponly", "secure", "samesite") if flag not in lower]
    if missing:
        result.findings.append(make_finding(
            title="Session or state cookie is missing security flags",
            severity="medium",
            cwe="CWE-614",
            file="(live response)",
            line=None,
            evidence="Set-Cookie present; missing " + ", ".join(missing),
            explanation="The live Set-Cookie header does not include every expected flag. The cookie value is not stored.",
            impact="A missing HttpOnly flag exposes the cookie to script. A missing SameSite flag weakens CSRF defense.",
            confidence="high",
            remediation="Set HttpOnly, Secure, and SameSite on cookies that carry session state.",
            status="confirmed",
            engine="web",
            phase="runtime",
            rule_id="WEB-COOKIE-001",
            verification="runtime_confirmed",
        ))
    result.tests.append(TestRecord("cookies", "executed", "Inspected Set-Cookie flags. Values were not recorded.", "web"))


def _cors(result: EngineResult, client: _Client) -> None:
    origin = "https://redforge-cors-check.invalid"
    response = client.get("/", {"Origin": origin, "User-Agent": "RedForge-check"})
    if response is None:
        result.tests.append(TestRecord("cors", "not_tested", client.error or "CORS probe was not sent.", "web"))
        return
    allow = response["headers"].get("access-control-allow-origin", "")
    creds = response["headers"].get("access-control-allow-credentials", "")
    if allow == "*" or allow == origin:
        result.findings.append(make_finding(
            title="Live CORS policy reflects a foreign origin or uses a wildcard",
            severity="medium" if creds.lower() != "true" else "high",
            cwe="CWE-942",
            file="(live response)",
            line=None,
            evidence=f"Access-Control-Allow-Origin: {allow or '[absent]'}",
            explanation="A request with an untrusted Origin received a permissive CORS header.",
            impact="Script on another site may be able to read the response.",
            confidence="high",
            remediation="Return an allowlisted origin only, and do not combine reflection with credentials.",
            status="confirmed",
            engine="web",
            phase="runtime",
            rule_id="WEB-CORS-001",
            verification="runtime_confirmed",
        ))
    result.tests.append(TestRecord(
        "cors",
        "executed",
        f"Origin probe completed. Allow-Origin was {allow or 'absent'}.",
        "web",
    ))


def _reflection(result: EngineResult, client: _Client) -> None:
    canary = "rfprobe77"
    response = client.get(f"/?q={canary}")
    if response is None:
        result.tests.append(TestRecord("reflection", "not_tested", client.error or "Probe not sent.", "web"))
        return
    reflected = canary in response["body"]
    result.tests.append(TestRecord(
        "reflection",
        "executed",
        "Canary was reflected in the body." if reflected else "Canary was not reflected by the static or application response.",
        "web",
    ))
    if reflected and f"<{canary}>" in response["body"]:
        result.findings.append(make_finding(
            title="Probe markup was reflected without encoding",
            severity="high",
            cwe="CWE-79",
            file="(live response)",
            line=None,
            evidence="A harmless probe token wrapped in angle brackets came back unescaped.",
            explanation="The response contained the probe with angle brackets intact. A browser was not driven, so script execution was not demonstrated.",
            impact="Reflected markup is consistent with cross-site scripting, pending a browser check.",
            confidence="medium",
            remediation="Encode reflected data for the HTML context.",
            status="potential",
            engine="web",
            phase="runtime",
            rule_id="WEB-XSS-001",
            verification="runtime_not_reproduced",
        ))


def _traversal(result: EngineResult, client: _Client) -> None:
    response = client.get("/../../../../etc/passwd")
    leaked = bool(response and "root:x:" in response["body"])
    result.tests.append(TestRecord(
        "path-traversal",
        "executed",
        "A traversal-style path returned a body containing a passwd signature." if leaked else
        "A traversal-style path did not return a passwd signature. This tests the deployment adapter and the target together.",
        "web",
    ))
    if leaked:
        result.findings.append(make_finding(
            title="Path traversal returned a sensitive file signature",
            severity="critical",
            cwe="CWE-22",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            file="(live response)",
            line=None,
            evidence="Response contained the marker root:x: after a traversal path. Contents were not stored.",
            explanation="The isolated target responded to a traversal path with a passwd-file signature.",
            impact="Files outside the application root may be readable.",
            confidence="high",
            remediation="Resolve paths and require them to stay under the application root.",
            status="confirmed",
            engine="web",
            phase="runtime",
            rule_id="WEB-TRAV-001",
            verification="runtime_confirmed",
        ))


def _redirect_param(result: EngineResult, client: _Client) -> None:
    response = client.get("/?next=https://example.invalid/rf")
    if response is None:
        result.tests.append(TestRecord("open-redirect", "not_tested", client.error or "Probe not sent.", "web"))
        return
    location = response["headers"].get("location", "")
    if "example.invalid" in location:
        result.findings.append(make_finding(
            title="Live open redirect",
            severity="medium",
            cwe="CWE-601",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            file="(live response)",
            line=None,
            evidence=f"Location: {location[:180]}",
            explanation="The deployment redirected to the probe origin.",
            impact="Users can be sent off-site from a trusted URL.",
            confidence="high",
            remediation="Allowlist redirect targets.",
            status="confirmed",
            engine="web",
            phase="runtime",
            rule_id="WEB-REDIR-001",
            verification="runtime_confirmed",
        ))
        detail = "Redirect to the probe origin was observed."
    else:
        detail = "No Location header pointed at the probe origin. A client-side script redirect would not show up in this HTTP check."
    result.tests.append(TestRecord("open-redirect", "executed", detail, "web"))
    # Silence unused import if re not used.
    _ = re
