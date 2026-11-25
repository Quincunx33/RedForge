"""Real Chromium checks for RedForge's responsive terminal and Inspector."""
from __future__ import annotations

import functools
import http.server
import importlib.util
import os
import shutil
import threading
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "frontend"
VIEWPORTS = (
    (375, 812), (430, 932), (768, 1024),
    (1024, 768), (1440, 900), (1920, 1080),
)


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        return


@unittest.skipUnless(
    importlib.util.find_spec("playwright") is not None
    and (shutil.which("chromium") or shutil.which("chromium-browser")),
    "Playwright Python package or system Chromium is unavailable",
)
@unittest.skipIf(os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0,
                 "Chromium must not be launched as root")
class TerminalViewportTests(unittest.TestCase):
    def test_inspector_and_terminal_at_requested_viewports(self) -> None:
        from playwright.sync_api import sync_playwright

        handler = functools.partial(_QuietHandler, directory=str(FRONTEND))
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(
                headless=True,
                executable_path=shutil.which("chromium") or shutil.which("chromium-browser"),
                args=["--disable-dev-shm-usage"],
            )
            try:
                page = browser.new_page(viewport={"width": VIEWPORTS[0][0], "height": VIEWPORTS[0][1]})
                page_errors: list[str] = []
                page.on("pageerror", lambda exc: page_errors.append(str(exc)))
                page.goto(f"http://127.0.0.1:{server.server_port}/", wait_until="domcontentloaded")
                page.locator("#line").wait_for(state="visible")
                page.locator(".xterm-screen").wait_for(state="visible")

                for width, height in VIEWPORTS:
                    with self.subTest(viewport=(width, height)):
                        page.set_viewport_size({"width": width, "height": height})
                        page.wait_for_timeout(80)
                        base = page.evaluate("""() => {
                          const rect = selector => {
                            const e = document.querySelector(selector);
                            const r = e.getBoundingClientRect();
                            return {x:r.x, y:r.y, width:r.width, height:r.height, right:r.right, bottom:r.bottom};
                          };
                          return {
                            width: innerWidth, height: innerHeight,
                            documentWidth: document.documentElement.scrollWidth,
                            bodyWidth: document.body.scrollWidth,
                            shell: rect('.shell'), screen: rect('#screen'), terminal: rect('.xterm-screen'),
                            prompt: rect('#prompt'), input: rect('#line'), run: rect('#prompt button'),
                            rows: document.querySelectorAll('.xterm-rows > div').length,
                            tabs: Array.from(document.querySelectorAll('[role=tab]')).map(tab => tab.textContent.trim())
                          };
                        }""")
                        self.assertLessEqual(base["documentWidth"], width, f"document overflow: {base}")
                        self.assertLessEqual(base["bodyWidth"], width, f"body overflow: {base}")
                        self.assertGreater(base["screen"]["width"], 0, f"terminal screen collapsed: {base}")
                        self.assertGreater(base["terminal"]["width"], 0, f"xterm screen collapsed: {base}")
                        self.assertGreater(base["terminal"]["height"], 0, f"xterm height is zero: {base}")
                        self.assertEqual(len(base["tabs"]), 5)
                        self.assertGreater(base["rows"], 0)

                        page.locator("#inspector-toggle").click()
                        inspector = page.locator("#inspector")
                        self.assertTrue(inspector.is_visible())
                        splitter = page.locator("#inspector-splitter")
                        if width > 1000:
                            self.assertTrue(splitter.is_visible())
                            before = float(splitter.get_attribute("aria-valuenow"))
                            splitter.focus()
                            page.keyboard.press("ArrowLeft")
                            after_key = float(splitter.get_attribute("aria-valuenow"))
                            self.assertGreater(after_key, before)
                            split_box = splitter.bounding_box()
                            page.mouse.move(split_box["x"] + split_box["width"] / 2, split_box["y"] + split_box["height"] / 2)
                            page.mouse.down()
                            page.mouse.move(split_box["x"] - 40, split_box["y"] + split_box["height"] / 2, steps=4)
                            page.mouse.up()
                            self.assertGreater(float(splitter.get_attribute("aria-valuenow")), after_key)
                        else:
                            self.assertFalse(splitter.is_visible())
                        for tab_name, panel_id in (
                            ("Live Logs", "panel-live"),
                            ("Source Preview", "panel-source"),
                            ("Analysis Trace", "panel-analysis"),
                            ("Playwright Browser Activity", "panel-browser"),
                            ("Findings", "panel-findings"),
                        ):
                            tab = page.get_by_role("tab", name=tab_name, exact=True)
                            tab.click()
                            self.assertEqual(tab.get_attribute("aria-selected"), "true")
                            self.assertFalse(page.locator("#" + panel_id).evaluate("node => node.hidden"))
                            self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), width)
                        page.locator("#inspector-close").click()
                        self.assertFalse(inspector.is_visible())
                        self.assertTrue(page.locator("#line").is_visible())
                        self.assertTrue(page.locator("#prompt button").is_visible())

                        # Simulate the visual viewport shrinking when a mobile keyboard opens.
                        if width <= 430:
                            page.locator("#line").focus()
                            page.set_viewport_size({"width": width, "height": height - 260})
                            page.wait_for_timeout(100)
                            viewport = page.evaluate("""() => {
                              const shell = document.querySelector('.shell').getBoundingClientRect();
                              const prompt = document.querySelector('#prompt').getBoundingClientRect();
                              return {h:innerHeight, shellBottom:shell.bottom,
                                promptBottom:prompt.bottom, rows:document.querySelectorAll('.xterm-rows > div').length};
                            }""")
                            self.assertLessEqual(viewport["shellBottom"], viewport["h"] + 2, viewport)
                            self.assertLessEqual(viewport["promptBottom"], viewport["h"] + 2, viewport)
                            self.assertGreater(viewport["rows"], 0, viewport)

                self.assertEqual(page_errors, [], f"browser JavaScript errors: {page_errors}")
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
