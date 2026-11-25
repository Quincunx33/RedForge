"""Static asset-hook checks for RedForge's responsive terminal UI."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
HTML = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
CSS = (ROOT / "frontend" / "assets" / "terminal.css").read_text(encoding="utf-8")
JS = (ROOT / "frontend" / "assets" / "terminal.js").read_text(encoding="utf-8")


class ResponsiveAssetTests(unittest.TestCase):
    def test_changed_terminal_assets_are_cache_busted(self):
        self.assertRegex(HTML, r'/assets/terminal\.css\?v=\d+')
        self.assertRegex(HTML, r'/assets/terminal\.js\?v=\d+')
        css_version = re.search(r'/assets/terminal\.css\?v=(\d+)', HTML).group(1)
        js_version = re.search(r'/assets/terminal\.js\?v=(\d+)', HTML).group(1)
        self.assertEqual(css_version, js_version)

    def test_document_and_terminal_contain_horizontal_overflow(self):
        self.assertIn("html, body { width: 100%; overflow: hidden", CSS)
        self.assertIn(".workspace .screen, .screen { min-width: 0; max-width: 100%; overflow: hidden; }", CSS)
        self.assertIn(".inspector-panel { overflow-x: hidden; }", CSS)
        self.assertIn(".source-lines { max-width: 100%; overflow-x: auto", CSS)

    def test_mobile_inspector_is_a_full_height_overlay(self):
        self.assertIn("@media (max-width: 800px)", CSS)
        mobile_rule = re.search(r"@media \(max-width: 800px\) \{([\s\S]*)\n\}\n\n@media \(prefers-reduced-motion", CSS)
        self.assertIsNotNone(mobile_rule)
        mobile_css = mobile_rule.group(1)
        self.assertIn(".inspector {", mobile_css)
        self.assertIn("position: fixed;", mobile_css)
        self.assertIn("height: var(--visual-viewport-height, 100dvh);", mobile_css)
        self.assertIn("width: 100%;", mobile_css)

    def test_touch_targets_and_safe_area_hooks_exist(self):
        self.assertIn("min-height: 44px;", CSS)
        self.assertIn("env(safe-area-inset-top)", CSS)
        self.assertIn("env(safe-area-inset-bottom)", CSS)
        self.assertIn("env(safe-area-inset-left)", CSS)
        self.assertIn("env(safe-area-inset-right)", CSS)

    def test_visual_viewport_resize_and_scroll_preservation_hooks_exist(self):
        self.assertIn("window.visualViewport.addEventListener(\"resize\", syncVisualViewport", JS)
        self.assertIn("window.visualViewport.addEventListener(\"scroll\", syncVisualViewport", JS)
        self.assertIn('setProperty("--visual-viewport-height"', JS)
        self.assertIn("new ResizeObserver(refitTerminal)", JS)
        self.assertIn("fit.fit()", JS)
        self.assertIn("term.scrollToLine(Math.min(previousViewportY", JS)
        self.assertIn("term.scrollToBottom()", JS)

    def test_live_logs_use_actual_terminal_lines_and_bound_history(self):
        self.assertIn('live: document.getElementById("panel-live")', JS)
        self.assertIn("function appendLiveLog(text, stamp)", JS)
        self.assertIn("appendLiveLog(clean, stamp)", JS)
        self.assertIn("MAX_PANEL_EVENTS", JS)
        self.assertIn("payload.textContent = text", JS)

    def test_new_playwright_events_route_to_browser_activity(self):
        for event_type in (
            "API_REQUEST_OBSERVED", "API_RESPONSE_OBSERVED", "BROWSER_CONSOLE_ERROR",
            "STORAGE_INSPECTION", "SECURITY_HEADER_OBSERVED", "PAGE_DISCOVERY_FAILED",
            "BROWSER_INSPECTION_CANCELLED",
        ):
            self.assertIn('"' + event_type + '"', JS)

    def test_desktop_inspector_splitter_is_accessible_and_resizable(self):
        self.assertIn('id="inspector-splitter"', HTML)
        self.assertIn('role="separator"', HTML)
        self.assertIn('aria-valuemin="25"', HTML)
        self.assertIn('aria-valuemax="65"', HTML)
        self.assertIn("inspector-splitter", CSS)
        self.assertIn("setPointerCapture", JS)
        self.assertIn('event.key === "ArrowLeft"', JS)
        self.assertIn('event.key === "ArrowRight"', JS)


if __name__ == "__main__":
    unittest.main()
