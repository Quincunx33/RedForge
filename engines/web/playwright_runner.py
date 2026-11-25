"""Passive Playwright inspection of RedForge's loopback static preview only.

The uploaded server-side project is never launched. The browser is restricted to
its exact loopback origin; external HTTP(S) is aborted and only same-origin GET
requests are allowed. Forms are inventoried but never filled or submitted.
"""

from __future__ import annotations

import ipaddress
import os
import shutil
import urllib.parse

from redforge.core.vulnerability import TestRecord, ToolRun
from redforge.engines.base import Engine, EngineContext, EngineResult


# Fixed ceilings keep a page with a large link graph or request storm bounded.
_MAX_PAGES = 6
_MAX_LINKS_PER_PAGE = 24
_MAX_ALLOWED_REQUESTS = 80
_NAVIGATION_TIMEOUT_MS = 6000
_MAX_EMITTED_ITEMS = 40


def _origin(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _same_origin(url: str, origin: str) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url)
        return parsed.scheme in {"http", "https"} and _origin(url) == origin
    except (TypeError, ValueError):
        return False


def _discovery_url(candidate: str, current_url: str, origin: str) -> str | None:
    """Resolve a DOM-discovered link and retain only its same-origin path."""
    try:
        absolute = urllib.parse.urljoin(current_url, candidate)
        parsed = urllib.parse.urlsplit(absolute)
        if not _same_origin(absolute, origin):
            return None
        # Discovery is path-only: don't propagate query parameters or fragments.
        return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", "", ""))
    except (TypeError, ValueError):
        return None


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
        if (parsed.scheme != "http" or address is None or not address.is_loopback
                or parsed.username or parsed.password):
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
        origin = _origin(base_url)
        target_path = parsed.path or "/"
        request_count = 0
        allowed_request_count = 0
        console_error_count = 0
        response_status = None
        browser = None
        context = None
        page = None
        observed_pages: list[str] = []
        observed_page_paths: set[str] = set()
        cancelled = False
        ctx.emit_event("BROWSER_LAUNCHING", {
            "engine": "playwright", "headless": True,
            "executable": "system Chromium" if executable else "Playwright-managed Chromium",
            "sandbox_required": True, "target_scope": "loopback-only",
            "max_pages": _MAX_PAGES, "max_allowed_requests": _MAX_ALLOWED_REQUESTS,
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
                      try {
                        const stopSubmit = event => { event.preventDefault(); event.stopImmediatePropagation(); };
                        document.addEventListener('submit', stopSubmit, true);
                        HTMLFormElement.prototype.submit = blocked;
                        HTMLFormElement.prototype.requestSubmit = blocked;
                      } catch (_) {}
                    })();
                """)
                page = context.new_page()
                page.set_default_timeout(2000)

                def route_request(route):
                    nonlocal allowed_request_count
                    request = route.request
                    request_url = urllib.parse.urlsplit(request.url)
                    is_local = _same_origin(request.url, origin)
                    if not is_local:
                        ctx.emit_event("NETWORK_REQUEST_BLOCKED", {
                            "path": request_url.path or "/", "reason": "outside exact loopback preview origin",
                            "transport": "playwright", "browser": True,
                        })
                        route.abort()
                        return
                    if request.method.upper() != "GET":
                        ctx.emit_event("NETWORK_REQUEST_BLOCKED", {
                            "path": request_url.path or "/", "reason": "only same-origin GET requests are permitted",
                            "method": request.method.upper(), "transport": "playwright", "browser": True,
                        })
                        route.abort()
                        return
                    if allowed_request_count >= _MAX_ALLOWED_REQUESTS:
                        ctx.emit_event("NETWORK_REQUEST_BLOCKED", {
                            "path": request_url.path or "/", "reason": "same-origin request budget exhausted",
                            "transport": "playwright", "browser": True,
                        })
                        route.abort()
                        return
                    allowed_request_count += 1
                    route.continue_()

                page.route("**/*", route_request)

                def on_request(request):
                    nonlocal request_count
                    request_count += 1
                    request_url = urllib.parse.urlsplit(request.url)
                    same_origin = _same_origin(request.url, origin)
                    path = request_url.path or "/"
                    ctx.emit_event("NETWORK_REQUEST", {
                        "method": request.method.upper(), "path": path,
                        "resource_type": request.resource_type,
                        "navigation": request.is_navigation_request(),
                        "transport": "playwright", "browser": True,
                        "same_origin": same_origin, "query_and_headers_emitted": False,
                    })
                    if (same_origin and request.method.upper() == "GET"
                            and request.resource_type in {"fetch", "xhr"}):
                        ctx.emit_event("API_REQUEST_OBSERVED", {
                            "method": "GET", "path": path,
                            "resource_type": request.resource_type,
                            "evidence": "actual same-origin browser fetch/XHR request",
                            "transport": "playwright", "browser": True,
                        })

                def on_response(response):
                    request = response.request
                    if not _same_origin(response.url, origin):
                        return
                    request_url = urllib.parse.urlsplit(response.url)
                    is_api_transport = request.resource_type in {"fetch", "xhr"}
                    response_data = {
                        "method": request.method.upper(), "path": request_url.path or "/",
                        "status": response.status,
                        "content_type": response.headers.get("content-type", "")[:120],
                        "evidence": "actual same-origin browser fetch/XHR response" if is_api_transport else "actual same-origin browser response",
                        "transport": "playwright", "browser": True,
                    }
                    ctx.emit_event("API_RESPONSE_OBSERVED" if is_api_transport else "BROWSER_RESPONSE", response_data)
                    if is_api_transport:
                        # Retain the established event name, now based only on observed XHR/fetch.
                        ctx.emit_event("API_RESPONSE", response_data)

                def on_request_failed(request):
                    request_url = urllib.parse.urlsplit(request.url)
                    ctx.emit_event("NETWORK_REQUEST_FAILED", {
                        "path": request_url.path or "/",
                        "failure": (request.failure or "request failed")[:120],
                        "transport": "playwright", "browser": True,
                    })

                def on_console(message):
                    nonlocal console_error_count
                    if message.type == "error":
                        console_error_count += 1
                        location = message.location or {}
                        location_url = urllib.parse.urlsplit(location.get("url", ""))
                        ctx.emit_event("BROWSER_CONSOLE_ERROR", {
                            "error_number": console_error_count,
                            "source_path": location_url.path[:200],
                            "line": location.get("lineNumber"),
                            "column": location.get("columnNumber"),
                            "message_text_emitted": False,
                            "source": "actual Playwright console event",
                            "transport": "playwright", "browser": True,
                        })

                page.on("request", on_request)
                page.on("response", on_response)
                page.on("requestfailed", on_request_failed)
                page.on("console", on_console)

                if not ctx.checkpoint():
                    raise RuntimeError("cancelled before browser navigation")
                response = page.goto(base_url, wait_until="domcontentloaded", timeout=_NAVIGATION_TIMEOUT_MS)
                response_status = response.status if response else None
                if response is None:
                    raise RuntimeError("navigation completed without a main-document response")

                pending = [page.url]
                enqueued: set[str] = set()
                while pending and len(observed_pages) < _MAX_PAGES:
                    if not ctx.checkpoint():
                        cancelled = True
                        break
                    current_url = pending.pop(0)
                    current_parts = urllib.parse.urlsplit(current_url)
                    current_path = current_parts.path or "/"
                    # Ignore duplicate path variants and never traverse query/fragment variants.
                    normalized_url = urllib.parse.urlunsplit((current_parts.scheme, current_parts.netloc, current_path, "", ""))
                    if normalized_url in observed_page_paths:
                        continue
                    if not _same_origin(normalized_url, origin):
                        continue
                    if normalized_url != page.url:
                        try:
                            response = page.goto(normalized_url, wait_until="domcontentloaded", timeout=_NAVIGATION_TIMEOUT_MS)
                        except Exception as exc:
                            ctx.emit_event("PAGE_DISCOVERY_FAILED", {
                                "path": current_path, "reason": exc.__class__.__name__,
                                "source": "actual Playwright navigation", "transport": "playwright",
                            })
                            continue
                        if response is None:
                            ctx.emit_event("PAGE_DISCOVERY_FAILED", {
                                "path": current_path, "reason": "navigation completed without a response",
                                "source": "actual Playwright navigation", "transport": "playwright",
                            })
                            continue
                    # A same-origin redirect can change the route actually inspected.
                    actual_parts = urllib.parse.urlsplit(page.url)
                    actual_path = actual_parts.path or "/"
                    actual_url = urllib.parse.urlunsplit((actual_parts.scheme, actual_parts.netloc, actual_path, "", ""))
                    if not _same_origin(actual_url, origin) or actual_url in observed_page_paths:
                        continue
                    if not ctx.checkpoint():
                        cancelled = True
                        break

                    observed_page_paths.add(actual_url)
                    current_path = actual_path
                    observed_pages.append(current_path)
                    if len(observed_pages) == 1:
                        response_status = response.status if response else response_status
                    ctx.emit_event("BROWSER_NAVIGATED", {
                        "path": current_path, "status": response.status if response else None,
                        "title": page.title()[:160], "transport": "playwright",
                        "browser": True, "target_scope": "loopback-only",
                    })
                    dom = page.evaluate("""() => ({
                      links: Array.from(document.querySelectorAll('a[href]'))
                        .filter(a => { try { return new URL(a.href).origin === location.origin; } catch (_) { return false; } })
                        .map(a => new URL(a.href).pathname).slice(0, 24),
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
                    links: list[str] = []
                    for candidate in dom["links"][:_MAX_LINKS_PER_PAGE]:
                        discovered = _discovery_url(candidate, normalized_url, origin)
                        if discovered and discovered not in observed_page_paths and discovered not in enqueued:
                            enqueued.add(discovered)
                            links.append(urllib.parse.urlsplit(discovered).path or "/")
                            if len(pending) + len(observed_pages) >= _MAX_PAGES:
                                break
                            pending.append(discovered)
                    ctx.emit_event("PAGE_DISCOVERED", {
                        "path": current_path, "same_origin_links": links,
                        "link_count": len(links), "pages_seen": len(observed_pages),
                        "page_limit": _MAX_PAGES, "transport": "playwright", "browser": True,
                    })
                    ctx.emit_event("DOM_INSPECTED", {
                        "path": current_path,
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
                            "path": current_path, "method": form["method"],
                            "action_path": form["action_path"], "control_count": form["controls"],
                            "field_values_emitted": False,
                        })
                    if dom["forms"]:
                        ctx.emit_event("FORM_INTERACTION_SKIPPED", {
                            "form_count": len(dom["forms"]),
                            "reason": "Passive inspection never fills or submits project forms.",
                        })

                    if not ctx.checkpoint():
                        cancelled = True
                        break
                    # Names and counts only: no local/session storage values are accessed.
                    storage = page.evaluate("""() => {
                      const keys = storage => {
                        const names = [];
                        for (let i = 0; i < storage.length && i < 40; i++) {
                          const name = storage.key(i);
                          if (name !== null) names.push(name);
                        }
                        return {count: storage.length, names};
                      };
                      const snapshot = name => {
                        try { return {available: true, ...keys(window[name])}; }
                        catch (_) { return {available: false, count: 0, names: []}; }
                      };
                      return {local_storage: snapshot('localStorage'), session_storage: snapshot('sessionStorage')};
                    }""")
                    ctx.emit_event("STORAGE_INSPECTION", {
                        "path": current_path,
                        "local_storage": storage["local_storage"],
                        "session_storage": storage["session_storage"],
                        "values_emitted": False, "values_read": False,
                        "transport": "playwright", "browser": True,
                    })

                    if response is not None:
                        headers = response.headers
                        csp = headers.get("content-security-policy", "")
                        header_observations = {
                            "content-security-policy": bool(csp),
                            "x-content-type-options": bool(headers.get("x-content-type-options")),
                            "referrer-policy": bool(headers.get("referrer-policy")),
                            "strict-transport-security": bool(headers.get("strict-transport-security")),
                            "permissions-policy": bool(headers.get("permissions-policy")),
                            "x-frame-options_or_csp_frame_ancestors": bool(
                                headers.get("x-frame-options") or "frame-ancestors" in csp.lower()
                            ),
                        }
                        for control, present in header_observations.items():
                            ctx.emit_event("SECURITY_HEADER_OBSERVED", {
                                "header": control, "result": "present" if present else "absent",
                                "source": "actual Playwright temporary-preview response headers; not production hosting policy",
                                "path": current_path,
                            })
                            ctx.emit_event("SECURITY_CHECK", {
                                "check": control, "result": "present" if present else "absent",
                                "source": "actual Playwright temporary-preview response headers; not production hosting policy",
                                "path": current_path,
                            })
                cookies = context.cookies([origin])
                ctx.emit_event("COOKIE_INSPECTION", {
                    "cookie_count": len(cookies),
                    "cookies": [{
                        "name": cookie.get("name", "")[:100],
                        "http_only": bool(cookie.get("httpOnly")),
                        "secure": bool(cookie.get("secure")),
                        "same_site": cookie.get("sameSite"),
                        "path": cookie.get("path", "")[:160],
                        "has_expiry": bool(cookie.get("expires", -1) > 0),
                    } for cookie in cookies[:_MAX_EMITTED_ITEMS]],
                    "values_emitted": False,
                    "transport": "playwright", "browser": True,
                })

                if not cancelled and observed_pages and not ctx.checkpoint():
                    cancelled = True
                if not cancelled and observed_pages:
                    screenshot = page.screenshot(full_page=False, animations="disabled", timeout=5000)
                    screenshot_url = ctx.save_artifact("playwright-screenshot", "image/png", screenshot)
                    ctx.emit_event("SCREENSHOT_CAPTURED", {
                        "path": urllib.parse.urlsplit(page.url).path or "/", "bytes": len(screenshot),
                        "viewport": {"width": 1280, "height": 800},
                        "stored": screenshot_url is not None,
                        "url": screenshot_url,
                        "note": "Session-private screenshot artifact." if screenshot_url else "Screenshot bytes were discarded because no artifact store is configured.",
                    })

                if cancelled:
                    ctx.emit_event("BROWSER_INSPECTION_CANCELLED", {
                        "pages_inspected": len(observed_pages), "requests_observed": request_count,
                        "reason": "cancellation checkpoint", "transport": "playwright",
                    })
                    result.tests.append(TestRecord(
                        "playwright-browser", "not_tested",
                        f"Inspection cancelled after {len(observed_pages)} page(s); no complete success is claimed.", "browser",
                    ))
                    result.tools.append(ToolRun("playwright", getattr(playwright, "__version__", None), "cancelled", "Passive inspection cancelled"))
                else:
                    ctx.emit_event("TEST_COMPLETED", {
                        "test": "playwright-passive-browser-inspection",
                        "status": "completed", "requests": request_count,
                        "pages_inspected": len(observed_pages),
                        "main_document_status": response_status,
                        "forms_submitted": 0, "unsafe_methods_allowed": 0,
                    })
                    result.tests.append(TestRecord(
                        "playwright-browser", "executed",
                        f"Headless browser inspected {len(observed_pages)} loopback page(s); {request_count} request(s), forms inventoried without submission.",
                        "browser",
                    ))
                    result.tools.append(ToolRun("playwright", getattr(playwright, "__version__", None), "completed", "Sandboxed passive Chromium DOM inspection"))
                result.limitations.append("Playwright executed uploaded client-side page scripts in Chromium; server-side project code was not started. Only same-origin GET requests were permitted; external origins, non-GET requests, WebSocket, EventSource, popups, downloads, and form submission were blocked or disabled.")
                result.limitations.append(f"Page discovery was capped at {_MAX_PAGES} pages and same-origin requests at {_MAX_ALLOWED_REQUESTS}; observations reflect only actual Playwright execution.")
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
