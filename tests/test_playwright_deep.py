"""Focused safety and observation tests for the passive Playwright engine."""

from __future__ import annotations

import importlib.util
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from redforge.deployment.lifecycle import start_static, stop_pid
from redforge.engines.base import EngineContext
from redforge.engines.web.playwright_runner import (
    PlaywrightEngine,
    _discovery_url,
    _same_origin,
)


class PlaywrightDeepTests(unittest.TestCase):
    def test_discovery_resolves_only_same_origin_paths_and_drops_query(self) -> None:
        origin = "http://127.0.0.1:4567"
        current = origin + "/dir/index.html"
        self.assertEqual(_discovery_url("../next.html?token=private#part", current, origin),
                         origin + "/next.html")
        self.assertEqual(_discovery_url("/", current, origin), origin + "/")
        self.assertIsNone(_discovery_url("https://outside.invalid/page", current, origin))
        self.assertIsNone(_discovery_url("//outside.invalid/page", current, origin))
        self.assertIsNone(_discovery_url("javascript:alert(1)", current, origin))
        self.assertTrue(_same_origin(origin + "/safe", origin))
        self.assertFalse(_same_origin("http://127.0.0.1:4568/safe", origin))

    def test_non_loopback_target_is_refused_before_browser_launch(self) -> None:
        for url in (
            "https://127.0.0.1:4567/",
            "http://localhost:4567/",
            "http://192.0.2.1:4567/",
            "http://user:password@127.0.0.1:4567/",
        ):
            with self.subTest(url=url):
                events: list[tuple[str, dict]] = []
                ctx = EngineContext(
                    project=object(),
                    deployment=SimpleNamespace(base_url=url),
                    event_callback=lambda kind, data: events.append((kind, data)),
                )
                result = PlaywrightEngine().run(ctx)
                self.assertEqual(result.tests[0].status, "not_tested")
                self.assertNotIn("BROWSER_LAUNCHING", [kind for kind, _ in events])
                refused = next(data for kind, data in events if kind == "BROWSER_UNAVAILABLE")
                self.assertEqual(refused["status"], "refused")

    @unittest.skipUnless(importlib.util.find_spec("playwright") is not None,
                         "Playwright Python package is unavailable")
    @unittest.skipIf(os.name == "nt" or not hasattr(os, "geteuid"),
                     "root sandbox guard applies to POSIX")
    def test_root_identity_is_refused_without_attempting_browser_launch(self) -> None:
        events: list[tuple[str, dict]] = []
        ctx = EngineContext(
            project=object(),
            deployment=SimpleNamespace(base_url="http://127.0.0.1:4567/"),
            event_callback=lambda kind, data: events.append((kind, data)),
        )
        with patch("redforge.engines.web.playwright_runner.os.geteuid", return_value=0):
            result = PlaywrightEngine().run(ctx)
        self.assertEqual(result.tests[0].status, "not_tested")
        self.assertNotIn("BROWSER_LAUNCHING", [kind for kind, _ in events])
        refused = next(data for kind, data in events if kind == "BROWSER_UNAVAILABLE")
        self.assertEqual(refused["status"], "refused")
        self.assertFalse(refused["playwright_launched"])

    @unittest.skipUnless(
        importlib.util.find_spec("playwright") is not None
        and (shutil.which("chromium") or shutil.which("chromium-browser")),
        "Playwright Python package or system Chromium is unavailable",
    )
    @unittest.skipIf(os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0,
                     "the runner correctly refuses to launch Chromium as root")
    def test_real_loopback_fixture_reports_only_observed_passive_details(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "index.html").write_text("""<!doctype html>
<title>safe fixture</title>
<form action="/mutate" method="post"><input name="q"><button>send</button></form>
<a href="/next.html?discard=this">next</a>
<img src="https://outside.invalid/pixel.png">
<script>
  localStorage.setItem('local-key', 'LOCAL_STORAGE_SECRET_VALUE');
  sessionStorage.setItem('session-key', 'SESSION_STORAGE_SECRET_VALUE');
  console.error('fixture console error');
  fetch('/api/data.json').then(response => response.json());
</script>
""", encoding="utf-8")
            (root / "next.html").write_text(
                "<!doctype html><title>second page</title><p>same-origin route</p>",
                encoding="utf-8",
            )
            with (root / "index.html").open("a", encoding="utf-8") as fixture:
                for route_number in range(8):
                    fixture.write(f'<a href="/route-{route_number}.html">route</a>\n')
            for route_number in range(8):
                (root / f"route-{route_number}.html").write_text(
                    f"<!doctype html><title>route {route_number}</title>", encoding="utf-8",
                )
            (root / "api").mkdir()
            (root / "api" / "data.json").write_text('{"status":"ok"}', encoding="utf-8")

            deployment = start_static(root)
            self.addCleanup(lambda: stop_pid(deployment.pid))
            events: list[tuple[str, dict]] = []
            result = PlaywrightEngine().run(EngineContext(
                project=object(),
                deployment=deployment,
                event_callback=lambda kind, data: events.append((kind, data)),
            ))

        # This integration test uses the actual installed browser, not a fake launch.
        self.assertTrue(result.tests)
        self.assertEqual(result.tests[0].status, "executed", [event for event in events if event[0] == "BROWSER_UNAVAILABLE"])
        kinds = [kind for kind, _ in events]
        self.assertIn("BROWSER_NAVIGATED", kinds)
        self.assertIn("API_REQUEST_OBSERVED", kinds)
        self.assertIn("API_RESPONSE_OBSERVED", kinds)
        self.assertIn("BROWSER_CONSOLE_ERROR", kinds)
        self.assertIn("STORAGE_INSPECTION", kinds)
        self.assertIn("SECURITY_HEADER_OBSERVED", kinds)
        self.assertIn("COOKIE_INSPECTION", kinds)
        self.assertIn("FORM_INTERACTION_SKIPPED", kinds)
        self.assertIn("NETWORK_REQUEST_BLOCKED", kinds)

        navigations = [data["path"] for kind, data in events if kind == "BROWSER_NAVIGATED"]
        self.assertEqual(len(navigations), 6, "route traversal must stop at its fixed page cap")
        self.assertIn("/", navigations)
        self.assertIn("/next.html", navigations)
        api_requests = [data for kind, data in events if kind == "API_REQUEST_OBSERVED"]
        self.assertTrue(any(item["path"] == "/api/data.json" for item in api_requests))
        self.assertTrue(all(item["evidence"].startswith("actual same-origin") for item in api_requests))
        unsafe_requests = [
            data for kind, data in events
            if kind == "NETWORK_REQUEST" and data["method"] not in {"GET"}
        ]
        self.assertEqual(unsafe_requests, [])

        storage_events = [data for kind, data in events if kind == "STORAGE_INSPECTION"]
        self.assertTrue(storage_events)
        self.assertTrue(any("local-key" in data["local_storage"]["names"] for data in storage_events))
        self.assertTrue(any("session-key" in data["session_storage"]["names"] for data in storage_events))
        self.assertTrue(all(data["values_read"] is False for data in storage_events))
        self.assertTrue(all(data["values_emitted"] is False for data in storage_events))
        console_events = [data for kind, data in events if kind == "BROWSER_CONSOLE_ERROR"]
        self.assertTrue(console_events)
        self.assertTrue(all(data["message_text_emitted"] is False for data in console_events))
        serialized_events = repr(events)
        self.assertNotIn("LOCAL_STORAGE_SECRET_VALUE", serialized_events)
        self.assertNotIn("SESSION_STORAGE_SECRET_VALUE", serialized_events)
        self.assertNotIn("discard=this", serialized_events)
        self.assertNotIn("outside.invalid", serialized_events)


if __name__ == "__main__":
    unittest.main()
