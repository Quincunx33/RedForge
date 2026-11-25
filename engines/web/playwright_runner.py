"""Passive Playwright inspection of RedForge's loopback static preview only.

The uploaded server-side project is never launched. The browser is restricted to
its exact loopback origin; external HTTP(S) is aborted and WebSocket/EventSource
are disabled. Forms are inventoried but never filled or submitted.
"""

from __future__ import annotations

import ipaddress
import os
import shutil
import urllib.parse

from redforge.core.vulnerability import TestRecord, ToolRun
from redforge.engines.base import Engine, EngineContext, EngineResult


class PlaywrightEngine(Engine):
    name = "playwright"
    category = "browser"
    phase = "runtime"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        deployment = getattr(ctx, "deployment", None)
        base_url = getattr(deployment, "base_url", None) if deployment else None
        if not base_url:
            ctx.emit_event("BROWSER_UNAVAILABLE", {
                "status": "not_run", "reason": "No RedForge deployment URL is active.",
            })
            result.tests.append(TestRecord(
                "playwright-browser", "not_tested", "No isolated deployment is running.", "browser",
            ))
            result.tools.append(ToolRun("playwright", None, "not_run", "No deployment target"))
            return result

        parsed = urllib.parse.urlsplit(base_url)
        try:
            address = ipaddress.ip_address(parsed.hostname or "")
        except ValueError:
            address = None
        if parsed.scheme != "http" or address is None or not address.is_loopback or parsed.username or parsed.password:
            ctx.emit_event("BROWSER_UNAVAILABLE", {
                "status": "refused", "reason": "Browser runner only accepts a credential-free HTTP loopback IP target.",
            })
            result.tests.append(TestRecord(
                "playwright-browser", "not_tested", "Refused a non-loopback or non-HTTP target.", "browser",
            ))
            result.limitations.append("Playwright is restricted to the temporary loopback preview.")
            result.tools.append(ToolRun("playwright", None, "not_run", "Target failed loopback safety check"))
            return result

        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            ctx.emit_event("BROWSER_UNAVAILABLE", {
                "status": "unavailable", "reason": "The Playwright Python package is not installed.",
                "playwright_launched": False,
            })
            result.tests.append(TestRecord(
                "playwright-browser", "not_tested", "Playwright package is not installed; no browser activity occurred.", "browser",
            ))
            result.limitations.append("Browser/DOM/form/cookie/screenshot checks were not run because Playwright is unavailable.")
            result.tools.append(ToolRun("playwright", None, "unavailable", "Install requirements and a Chromium browser"))
            return result

        if os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0:
            ctx.emit_event("BROWSER_UNAVAILABLE", {
                "status": "refused", "reason": "Refusing to launch Chromium as root because its process sandbox would be disabled.",
                "playwright_launched": False,
            })
            result.tests.append(TestRecord(
                "playwright-browser", "not_tested", "Root launch refused to preserve Chromium sandboxing.", "browser",
            ))
            result.limitations.append("Run the console as a non-root user to enable its sandboxed browser inspector.")
            result.tools.append(ToolRun("playwright", None, "not_run", "Root launch refused"))
            return result

        executable = os.environ.get("REDFORGE_CHROMIUM_EXECUTABLE") or shutil.which("chromium") or shutil.which("chromium-browser")
        origin = f"{parsed.scheme}://{parsed.netloc}"
        target_path = parsed.path or "/"
        request_count = 0
        response_status = None
        browser = None
        context = None
        page = None
        ctx.emit_event("BROWSER_LAUNCHING", {
            "engine": "playwright", "headless": True,
            "executable": "system Chromium" if executable else "Playwright-managed Chromium",
            "sandbox_required": True, "target_scope": "loopback-only",
        })
        try:
            with sync_playwright() as playwright:
                launch_options = {"headless": True, "timeout": 8000}
                if executable:
                    launch_options["executable_path"] = executable
                browser = playwright.chromium.launch(**launch_options)
                context = browser.new_context(
                    accept_downloads=False,
                    service_workers="block",
                    ignore_https_errors=False,
                    java_script_enabled=True,
                    bypass_csp=False,
                    viewport={"width": 1280, "height": 800},
                )
                context.add_init_script("""
                    (() => {
                      const blocked = function() { throw new DOMException('Disabled by RedForge isolated browser policy', 'SecurityError'); };
                      try { Object.defineProperty(window, 'WebSocket', {value: blocked, configurable: false}); } catch (_) {}
                      try { Object.defineProperty(window, 'EventSource', {value: blocked, configurable: false}); } catch (_) {}
                      try { window.open = () => null; } catch (_) {}
                    })();
                """)
                page = context.new_page()

                def route_request(route):
                    url = route.request.url
                    request_url = urllib.parse.urlsplit(url)
                    same_origin = f"{request_url.scheme}://{request_url.netloc}" == origin
                    if request_url.scheme in {"http", "https"} and same_origin:
                        route.continue_()
                    else:
                        ctx.emit_event("NETWORK_REQUEST_BLOCKED", {
                            "path": request_url.path or "/", "reason": "outside exact loopback preview origin",
                            "transport": "playwright", "browser": True,
                        })
                        route.abort()

                page.route("**/*", route_request)

                def on_request(request):
                    nonlocal request_count
                    request_count += 1
                    request_url = urllib.parse.urlsplit(request.url)
                    ctx.emit_event("NETWORK_REQUEST", {
                        "method": request.method,
                        "path": request_url.path or "/",
                        "resource_type": request.resource_type,
                        "navigation": request.is_navigation_request(),
                        "transport": "playwright", "browser": True,
                        "query_and_headers_emitted": False,
                    })

                def on_response(response):
                    request_url = urllib.parse.urlsplit(response.url)
                    if f"{request_url.scheme}://{request_url.netloc}" != origin:
                        return
                    ctx.emit_event("API_RESPONSE" if request_url.path.startswith(("/api/", "/graphql")) else "BROWSER_RESPONSE", {
                        "method": response.request.method,
                        "path": request_url.path or "/",
                        "status": response.status,
                        "content_type": response.headers.get("content-type", "")[:120],
                        "transport": "playwright", "browser": True,
                    })

                def on_request_failed(request):
                    request_url = urllib.parse.urlsplit(request.url)
                    ctx.emit_event("NETWORK_REQUEST_FAILED", {
                        "path": request_url.path or "/",
                        "failure": (request.failure or "request failed")[:120],
                        "transport": "playwright", "browser": True,
                    })

                page.on("request", on_request)
                page.on("response", on_response)
                page.on("requestfailed", on_request_failed)
                if not ctx.checkpoint():
                    raise RuntimeError("cancelled before browser navigation")
                response = page.goto(base_url, wait_until="domcontentloaded", timeout=8000)
                response_status = response.status if response else None
                if response is None:
                    raise RuntimeError("navigation completed without a main-document response")
                ctx.emit_event("BROWSER_NAVIGATED", {
                    "path": target_path, "status": response.status,
                    "title": page.title()[:160], "transport": "playwright",
                    "browser": True, "target_scope": "loopback-only",
                })

                dom = page.evaluate("""() => ({
                  title: document.title || '',
                  links: Array.from(document.querySelectorAll('a[href]'))
                    .filter(a => { try { return new URL(a.href).origin === location.origin; } catch (_) { return false; } })
                    .map(a => new URL(a.href).pathname).slice(0, 40),
                  forms: Array.from(document.forms).map(form => ({
                    method: (form.method || 'get').toUpperCase(),
                    action_path: (() => { try { return new URL(form.action).pathname; } catch (_) { return ''; } })(),
                    controls: form.querySelectorAll('input,select,textarea,button').length
                  })).slice(0, 40),
                  input_count: document.querySelectorAll('input,select,textarea').length,
                  script_count: document.scripts.length,
                  image_count: document.images.length,
                  anchor_count: document.querySelectorAll('a[href]').length,
                  element_count: document.querySelectorAll('*').length
                })""")
                ctx.emit_event("PAGE_DISCOVERED", {
                    "path": target_path,
                    "same_origin_links": dom["links"],
                    "link_count": len(dom["links"]),
                    "transport": "playwright", "browser": True,
                })
                ctx.emit_event("DOM_INSPECTED", {
                    "path": target_path,
                    "element_count": dom["element_count"],
                    "input_count": dom["input_count"],
                    "script_count": dom["script_count"],
                    "image_count": dom["image_count"],
                    "anchor_count": dom["anchor_count"],
                    "form_count": len(dom["forms"]),
                    "transport": "playwright", "browser": True,
                })
                for form in dom["forms"]:
                    ctx.emit_event("FORM_INSPECTED", {
                        "path": target_path, "method": form["method"],
                        "action_path": form["action_path"], "control_count": form["controls"],
                        "field_values_emitted": False,
                    })
                if dom["forms"]:
                    ctx.emit_event("FORM_INTERACTION_SKIPPED", {
                        "form_count": len(dom["forms"]),
                        "reason": "Passive inspection never fills or submits project forms.",
                    })

                cookies = context.cookies([origin])
                ctx.emit_event("COOKIE_INSPECTION", {
                    "cookie_count": len(cookies),
                    "cookies": [{
                        "name": cookie.get("name", "")[:100],
                        "http_only": bool(cookie.get("httpOnly")),
                        "secure": bool(cookie.get("secure")),
                        "same_site": cookie.get("sameSite"),
                    } for cookie in cookies[:40]],
                    "values_emitted": False,
                    "transport": "playwright", "browser": True,
                })
                headers = response.headers
                checks = {
                    "content-security-policy": bool(headers.get("content-security-policy")),
                    "x-content-type-options": bool(headers.get("x-content-type-options")),
                    "referrer-policy": bool(headers.get("referrer-policy")),
                    "x-frame-options_or_csp_frame_ancestors": bool(
                        headers.get("x-frame-options") or "frame-ancestors" in headers.get("content-security-policy", "").lower()
                    ),
                }
                for control, present in checks.items():
                    ctx.emit_event("SECURITY_CHECK", {
                        "check": control, "result": "present" if present else "absent",
                        "source": "actual Playwright main-document response headers",
                        "path": target_path,
                    })
                screenshot = page.screenshot(full_page=False, animations="disabled", timeout=5000)
                screenshot_url = ctx.save_artifact("playwright-screenshot", "image/png", screenshot)
                ctx.emit_event("SCREENSHOT_CAPTURED", {
                    "path": target_path, "bytes": len(screenshot),
                    "viewport": {"width": 1280, "height": 800},
                    "stored": screenshot_url is not None,
                    "url": screenshot_url,
                    "note": "Session-private screenshot artifact." if screenshot_url else "Screenshot bytes were discarded because no artifact store is configured.",
                })
                ctx.emit_event("TEST_COMPLETED", {
                    "test": "playwright-passive-browser-inspection",
                    "status": "completed", "requests": request_count,
                    "main_document_status": response_status,
                    "forms_submitted": 0,
                })
                result.tests.append(TestRecord(
                    "playwright-browser", "executed",
                    f"Headless browser inspected the loopback page; {request_count} request(s), {len(dom['forms'])} form(s) inventoried, no form submissions.",
                    "browser",
                ))
                result.tools.append(ToolRun("playwright", getattr(playwright, "__version__", None), "completed", "Sandboxed passive Chromium DOM inspection"))
                result.limitations.append("Playwright executed uploaded client-side page scripts in Chromium; server-side project code was not started. External HTTP(S), WebSocket, EventSource, popups, downloads, and form submission were blocked or disabled.")
        except Exception as exc:
            ctx.emit_event("BROWSER_UNAVAILABLE", {
                "status": "launch_or_inspection_failed",
                "reason": exc.__class__.__name__, "playwright_launched": browser is not None,
            })
            result.tests.append(TestRecord(
                "playwright-browser", "failed" if browser is not None else "not_tested",
                f"Browser inspection did not complete ({exc.__class__.__name__}); no success is claimed.", "browser",
            ))
            result.tools.append(ToolRun("playwright", None, "failed" if browser is not None else "unavailable", exc.__class__.__name__))
            if browser is None:
                result.limitations.append("Playwright browser could not be launched; install a compatible Chromium runtime and run RedForge as a non-root user.")
        finally:
            try:
                if context is not None:
                    context.close()
            except Exception:
                pass
            try:
                if browser is not None:
                    browser.close()
            except Exception:
                pass
            if browser is not None:
                ctx.emit_event("BROWSER_CLOSED", {"transport": "playwright", "browser": True})
        return result
