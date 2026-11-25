"""Safety and honesty checks for import, analysis, deployment, and dispatch."""

from __future__ import annotations

import io
import json
import shutil
import threading
import tempfile
import unittest
import urllib.request
import zipfile
from pathlib import Path
from unittest.mock import patch

from redforge.core.assessment import run_engines
from redforge.core.project_loader import ImportError_, copy_tree, safe_extract_zip
from redforge.core.project_mapper import map_project
from redforge.core.textscan import comment_mask
from redforge.core.vulnerability import cvss_base
from redforge.deployment.base import Deployment
from redforge.deployment.isolation import probe
from redforge.deployment.lifecycle import start_static, stop_pid
from redforge.deployment.limbo import deploy
from redforge.engines.base import EngineContext
from redforge.engines.dependencies.engine import query_osv
from redforge.engines.sast.engine import _patterns
from redforge.engines.sast.python_ast import analyze_python
from redforge.backend.dispatcher.commands import Dispatcher
from redforge.backend.communication.hub import LiveSocket
from redforge.engines.web.playwright_runner import PlaywrightEngine
from redforge.backend.sessions.admission import ActiveSessionGate
from redforge.backend.sessions.state import Workspace
from redforge.main import _login_button
from redforge.storage.store import Store


ROOT = Path(__file__).resolve().parents[1]


class Socket:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.ops: list[dict] = []

    def line(self, text: str, tone: str = "bone") -> None:
        self.lines.append(text)

    def send(self, payload: dict) -> None:
        self.ops.append(payload)

    def status(self, workspace) -> None:
        return None

    def progress(self, percent: int, label: str) -> None:
        return None


class Tasks:
    def submit(self, fn, *args):
        fn(*args)


class RedForgeTests(unittest.TestCase):
    def test_greeting_is_one_concise_ready_line(self) -> None:
        socket = Socket()
        dispatcher = Dispatcher(Workspace("session"), socket, _Store(), Tasks())
        dispatcher.greet()
        self.assertEqual(len(socket.lines), 1)
        self.assertIn("RedForge", socket.lines[0])
        self.assertIn("help or import", socket.lines[0])

    def test_uploaded_static_auto_test_stops_temporary_worker(self) -> None:
        project = self._map("harbor")
        workspace = Workspace("session")
        workspace.project = project
        workspace.phase = "awaiting-approval"
        socket = Socket()
        dispatcher = Dispatcher(workspace, socket, _Store(), Tasks())
        deployment = Deployment(
            adapter="static-worker",
            status="running",
            base_url="http://127.0.0.1:54321/",
            host="127.0.0.1",
            port=54321,
            pid=321,
        )
        with (
            patch("redforge.backend.dispatcher.commands.deploy_project", return_value=deployment),
            patch("redforge.backend.dispatcher.commands.stop_pid") as stop_pid_mock,
            patch.object(Dispatcher, "cmd_pentest") as passive_test_mock,
        ):
            dispatcher._auto_temporary_live_test(project)
        passive_test_mock.assert_called_once_with(["--passive"])
        stop_pid_mock.assert_called_once_with(321)
        self.assertEqual(deployment.status, "stopped")
        self.assertTrue(any("Temporary URL disabled" in line for line in socket.lines))

    def test_uploaded_static_auto_test_stops_worker_if_live_test_raises(self) -> None:
        project = self._map("harbor")
        workspace = Workspace("session")
        workspace.project = project
        workspace.phase = "awaiting-approval"
        socket = Socket()
        dispatcher = Dispatcher(workspace, socket, _Store(), Tasks())
        deployment = Deployment(
            adapter="static-worker",
            status="running",
            base_url="http://127.0.0.1:54321/",
            host="127.0.0.1",
            port=54321,
            pid=321,
        )
        with (
            patch("redforge.backend.dispatcher.commands.deploy_project", return_value=deployment),
            patch("redforge.backend.dispatcher.commands.stop_pid") as stop_pid_mock,
            patch.object(Dispatcher, "cmd_pentest", side_effect=RuntimeError("simulated test failure")),
        ):
            dispatcher._auto_temporary_live_test(project)
        stop_pid_mock.assert_called_once_with(321)
        self.assertEqual(deployment.status, "stopped")
        self.assertTrue(any("Temporary URL disabled" in line for line in socket.lines))

    def test_auto_live_test_does_not_deploy_server_projects(self) -> None:
        project = self._map("ledger")
        project.kind = "server-application"
        workspace = Workspace("session")
        workspace.project = project
        socket = Socket()
        dispatcher = Dispatcher(workspace, socket, _Store(), Tasks())
        with patch("redforge.backend.dispatcher.commands.deploy_project") as deploy_mock:
            dispatcher._auto_temporary_live_test(project)
        deploy_mock.assert_not_called()
        self.assertTrue(any("needs a server runtime" in line for line in socket.lines))

    def test_adopting_project_stops_previous_temporary_worker(self) -> None:
        project = self._map("ledger")
        workspace = Workspace("session")
        old_deployment = Deployment(
            adapter="static-worker",
            status="running",
            base_url="http://127.0.0.1:54321/",
            host="127.0.0.1",
            port=54321,
            pid=321,
        )
        workspace.deployment = old_deployment
        dispatcher = Dispatcher(workspace, Socket(), _Store(), Tasks())
        with patch("redforge.backend.dispatcher.commands.stop_pid") as stop_pid_mock:
            dispatcher._adopt(project)
        stop_pid_mock.assert_called_once_with(321)
        self.assertEqual(old_deployment.status, "stopped")

    def test_optional_login_link_accepts_only_local_or_https_urls(self) -> None:
        with patch("redforge.main.LOGIN_URL", ""):
            self.assertEqual(_login_button(), "")
        with patch("redforge.main.LOGIN_URL", "/login"):
            self.assertIn('href="/login"', _login_button())
        with patch("redforge.main.LOGIN_URL", "https://accounts.example.test/sign-in"):
            self.assertIn("https://accounts.example.test/sign-in", _login_button())
        for unsafe in ("javascript:alert(1)", "//evil.example/login", r"/\\evil.example/login", "http://accounts.example.test"):
            with self.subTest(url=unsafe), patch("redforge.main.LOGIN_URL", unsafe):
                self.assertEqual(_login_button(), "")

    def test_active_session_gate_caps_and_releases_sessions(self) -> None:
        gate = ActiveSessionGate(capacity=2)
        self.assertTrue(gate.acquire("session-a"))
        self.assertTrue(gate.acquire("session-b"))
        self.assertEqual(gate.active_count, 2)
        self.assertFalse(gate.acquire("session-c"))

        # Multiple tabs under one cookie count as one active user session.
        self.assertTrue(gate.acquire("session-a"))
        self.assertEqual(gate.active_count, 2)
        gate.release("session-a")
        self.assertFalse(gate.acquire("session-c"))
        gate.release("session-a")
        self.assertTrue(gate.acquire("session-c"))
        self.assertEqual(gate.active_count, 2)

    def test_active_session_gate_rejects_invalid_capacity(self) -> None:
        with self.assertRaises(ValueError):
            ActiveSessionGate(capacity=0)

    def test_cvss_known_vector(self) -> None:
        self.assertEqual(cvss_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertIsNone(cvss_base("not-a-vector"))

    def test_zip_slip_and_bomb(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            dest = Path(temp) / "out"
            slip = io.BytesIO()
            with zipfile.ZipFile(slip, "w") as archive:
                archive.writestr("../evil.txt", "no")
            with self.assertRaises(ImportError_):
                safe_extract_zip(slip.getvalue(), dest)
            bomb = io.BytesIO()
            with zipfile.ZipFile(bomb, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("zeros.bin", b"\0" * (2 * 1024 * 1024))
            with self.assertRaises(ImportError_):
                safe_extract_zip(bomb.getvalue(), dest)

    def test_python_ast_finds_sinks_and_ignores_constant_sql(self) -> None:
        source = (ROOT / "examples" / "ledger" / "app.py").read_text(encoding="utf-8")
        findings = analyze_python("app.py", source)
        rules = {item.rule_id for item in findings}
        self.assertIn("PY-SQLI-001", rules)
        self.assertIn("PY-CMD-001", rules)
        self.assertIn("PY-CMD-002", rules)
        self.assertIn("PY-DESER-001", rules)
        self.assertIn("PY-DESER-002", rules)
        sqli = next(item for item in findings if item.rule_id == "PY-SQLI-001")
        self.assertEqual(sqli.status, "potential")
        self.assertEqual(sqli.cvss, 9.8)
        self.assertNotIn("PY-SQLI-001", {item.rule_id for item in findings if item.line and "SELECT 1" in item.evidence})

    def test_ssrf_taint_requires_request_context_for_url_and_path_names(self) -> None:
        helper = "def fetch(path):\n    request = urllib.request.Request(path)\n    urllib.request.urlopen(request)\n"
        self.assertNotIn("PY-SSRF-001", {item.rule_id for item in analyze_python("helper.py", helper)})
        route = "@app.get('/fetch')\ndef fetch(url):\n    requests.get(url)\n"
        self.assertIn("PY-SSRF-001", {item.rule_id for item in analyze_python("route.py", route)})
        request_route = "def fetch(request):\n    requests.get(request.args.get('url'))\n"
        self.assertIn("PY-SSRF-001", {item.rule_id for item in analyze_python("route.py", request_route)})

    def test_inner_html_empty_clear_is_not_an_xss_finding(self) -> None:
        safe = 'complete.innerHTML = "";'
        dynamic = "complete.innerHTML = userInput;"
        self.assertFalse(_patterns("terminal.js", safe, comment_mask(safe, "javascript"), "javascript"))
        findings = _patterns("terminal.js", dynamic, comment_mask(dynamic, "javascript"), "javascript")
        self.assertTrue(any(item.rule_id == "JS-XSS-001" for item in findings))

    def test_constant_html_and_argv_spawn_are_not_injection_findings(self) -> None:
        safe_html = 'element.innerHTML = "<strong>Ready</strong>";'
        self.assertNotIn("JS-XSS-001", {
            item.rule_id for item in _patterns("app.js", safe_html, comment_mask(safe_html, "javascript"), "javascript")
        })
        safe_spawn = 'child_process.spawn("git", ["status"]);'
        self.assertNotIn("JS-CMD-001", {
            item.rule_id for item in _patterns("app.js", safe_spawn, comment_mask(safe_spawn, "javascript"), "javascript")
        })
        shell_exec = 'child_process.exec("git status");'
        self.assertIn("JS-CMD-001", {
            item.rule_id for item in _patterns("app.js", shell_exec, comment_mask(shell_exec, "javascript"), "javascript")
        })

    def test_benign_java_database_setup_is_not_sql_injection(self) -> None:
        safe = "Statement statement = connection.createStatement();"
        self.assertNotIn("JAVA-SQLI-001", {
            item.rule_id for item in _patterns("Db.java", safe, comment_mask(safe, "java"), "java")
        })
        dynamic = 'statement.executeQuery("SELECT * FROM users WHERE id = " + id);'
        self.assertIn("JAVA-SQLI-001", {
            item.rule_id for item in _patterns("Db.java", dynamic, comment_mask(dynamic, "java"), "java")
        })

    def test_parameterized_named_python_query_is_not_sql_injection(self) -> None:
        safe = (
            "def lookup(request):\n"
            '    user_id = request.args.get("id")\n'
            '    query = "SELECT * FROM users WHERE id = ?"\n'
            "    cursor.execute(query, (user_id,))\n"
        )
        self.assertNotIn("PY-SQLI-001", {item.rule_id for item in analyze_python("app.py", safe)})
        unsafe = (
            "def lookup(request):\n"
            '    user_id = request.args.get("id")\n'
            '    query = "SELECT * FROM users WHERE id = " + user_id\n'
            "    cursor.execute(query)\n"
        )
        self.assertIn("PY-SQLI-001", {item.rule_id for item in analyze_python("app.py", unsafe)})

    def test_safe_yaml_loader_and_escaped_php_output_are_not_flagged(self) -> None:
        safe_yaml = "yaml.load(data, Loader=yaml.SafeLoader)"
        self.assertNotIn("PY-DESER-002", {
            item.rule_id for item in _patterns("app.py", safe_yaml, comment_mask(safe_yaml, "python"), "python")
        })
        escaped_php = 'echo htmlspecialchars($_GET["q"], ENT_QUOTES, "UTF-8");'
        self.assertNotIn("PHP-XSS-001", {
            item.rule_id for item in _patterns("index.php", escaped_php, comment_mask(escaped_php, "php"), "php")
        })

    def test_xxe_signature_does_not_match_its_catalog(self) -> None:
        catalog = '"pattern": re.compile(r"resolve_entities\\s*=\\s*True|DTD_LOAD|LIBXML_NOENT|DocumentBuilderFactory"),'
        findings = _patterns(
            "redforge/engines/sast/patterns.py",
            catalog,
            comment_mask(catalog, "python"),
            "python",
        )
        self.assertNotIn("XXE-001", {item.rule_id for item in findings})
        vulnerable = "parser = etree.XMLParser(resolve_entities=True)"
        findings = _patterns("app.py", vulnerable, comment_mask(vulnerable, "python"), "python")
        self.assertIn("XXE-001", {item.rule_id for item in findings})

    def test_secret_evidence_is_redacted(self) -> None:
        project = self._map("ledger")
        result = run_engines(["secrets"], EngineContext(project=project))
        github = [item for item in result.findings if item.rule_id == "SEC-GITHUB-001"]
        self.assertTrue(github)
        self.assertNotIn("FAKEKEYNOTREAL", github[0].evidence)
        self.assertIn("REDACTED", github[0].evidence)
        self.assertEqual(github[0].severity, "informational")
        self.assertEqual(github[0].status, "potential")
        self.assertIn("placeholder marker", github[0].explanation)
        example = [item for item in result.findings if item.rule_id == "SEC-AWS-001"]
        self.assertEqual(example[0].severity, "informational")

    def test_secret_scanner_keeps_unmarked_token_high(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "token.txt").write_text("ghp_" + "A" * 36, encoding="utf-8")
            project = map_project("testtoken", "token", root, "now")
            result = run_engines(["secrets"], EngineContext(project=project))
        token = next(item for item in result.findings if item.rule_id == "SEC-GITHUB-001")
        self.assertEqual(token.severity, "high")
        self.assertEqual(token.status, "confirmed")

    def test_osv_failure_is_not_a_clean_bill(self) -> None:
        def opener(request, timeout=8):
            raise urllib.error.URLError("down")

        count, vulns, error = query_osv(
            [{"name": "lodash", "version": "4.17.20", "ecosystem": "npm"}],
            opener,
        )
        self.assertEqual(count, 0)
        self.assertEqual(vulns, [])
        self.assertIn("not reachable", error or "")

    def test_dispatcher_does_not_shell_out(self) -> None:
        socket = Socket()
        workspace = Workspace("session")
        marker = Path(tempfile.gettempdir()) / "redforge-shell-marker"
        if marker.exists():
            marker.unlink()
        dispatcher = Dispatcher(workspace, socket, _Store(), Tasks())
        dispatcher.execute("status; rm -rf /")
        self.assertTrue(any("Unknown command" in line for line in socket.lines))
        self.assertFalse(marker.exists())

    def test_server_project_is_not_executed(self) -> None:
        project = self._map("ledger")
        deployment = deploy(project)
        self.assertEqual(deployment.status, "refused")
        self.assertIsNone(deployment.pid)
        self.assertIn("not", deployment.detail.lower())

    def test_static_worker_contains_paths(self) -> None:
        if not probe()["static_worker"]:
            self.skipTest("static worker disabled")
        project = self._map("harbor")
        deployment = start_static(project.root)
        self.addCleanup(lambda: stop_pid(deployment.pid))
        base = deployment.base_url
        home = urllib.request.urlopen(base, timeout=3)
        body = home.read().decode("utf-8")
        self.assertIn("Harborline", body)
        self.assertNotIn("content-security-policy", "\n".join(f"{k}: {v}" for k, v in home.headers.items()).lower())
        try:
            urllib.request.urlopen(base + "../../etc/passwd", timeout=3)
            leaked = True
        except urllib.error.HTTPError as exc:
            leaked = b"root:x:" in exc.read()
        self.assertFalse(leaked)

    def test_full_source_audit_records_limits(self) -> None:
        project = self._map("ledger")
        result = run_engines(
            ["sast", "secrets", "dependencies", "configuration", "wireless"],
            EngineContext(project=project),
            external=False,
        )
        rules = {item.rule_id for item in result.findings}
        self.assertIn("PY-SQLI-001", rules)
        self.assertIn("PHP-XSS-001", rules)
        self.assertIn("JS-XSS-001", rules)
        self.assertIn("CFG-DOCKER-ROOT", rules)
        self.assertTrue(any(test.name == "wireless" and test.status == "not_tested" for test in result.tests))
        self.assertTrue(any(tool.name == "osv-api" for tool in result.tools))

    def test_structured_source_events_are_real_and_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = (
                'API_KEY = "sk_live_1234567890abcdefghijkl"\n'
                '@app.get("/items")\n'
                "def items(request):\n"
                "    value = request.args.get('q')\n"
                "    clean = html.escape(value)\n"
                "    query = 'SELECT ' + value\n"
                "    db.execute(query)\n"
            )
            (root / "app.py").write_text(source, encoding="utf-8")
            project = map_project("trace", "trace", root, "now")
            events: list[tuple[str, dict]] = []
            result = run_engines(
                ["sast"],
                EngineContext(project=project, event_callback=lambda kind, data: events.append((kind, data))),
            )
            kinds = [kind for kind, _ in events]
            self.assertIn("FILE_OPENED", kinds)
            self.assertIn("CODE_RANGE_INSPECTED", kinds)
            self.assertIn("FUNCTION_DISCOVERED", kinds)
            self.assertIn("CALL_GRAPH_TRAVERSAL", kinds)
            self.assertIn("AUTH_SIGNAL_INSPECTED", kinds)
            self.assertIn("TAINT_SOURCE_IDENTIFIED", kinds)
            self.assertIn("TAINT_PROPAGATED", kinds)
            self.assertIn("SANITIZER_CANDIDATE", kinds)
            self.assertIn("DATABASE_QUERY_ANALYZED", kinds)
            self.assertIn("RULE_EXECUTED", kinds)
            self.assertTrue(any(item.rule_id == "PY-SQLI-001" for item in result.findings))
            self.assertNotIn("sk_live_1234567890abcdefghijkl", repr(events))
            self.assertTrue(any(
                data.get("finding_lines")
                for kind, data in events if kind == "CODE_RANGE_INSPECTED"
            ))

    def test_websocket_event_schema_and_redaction(self) -> None:
        class Recorder:
            def __init__(self) -> None:
                self.messages: list[str] = []

            def send(self, value: str) -> None:
                self.messages.append(value)

        transport = Recorder()
        socket = LiveSocket(transport)
        socket.event("CODE_RANGE_INSPECTED", {
            "path": "app.js",
            "lines": [{"line": 1, "text": 'TOKEN="sk_live_1234567890abcdefghijkl"'}],
        })
        message = json.loads(transport.messages[0])
        self.assertEqual(message["op"], "event")
        self.assertEqual(message["version"], 1)
        self.assertEqual(message["sequence"], 1)
        self.assertNotIn("sk_live_1234567890abcdefghijkl", transport.messages[0])
        self.assertIn("REDACTED", transport.messages[0])

    def test_pause_checkpoint_resumes_and_cancel_wakes(self) -> None:
        pause = threading.Event()
        cancel = threading.Event()
        pause.set()
        ctx = EngineContext(project=object(), cancel=cancel, pause=pause)
        finished: list[bool] = []
        worker = threading.Thread(target=lambda: finished.append(ctx.checkpoint()))
        worker.start()
        worker.join(0.12)
        self.assertTrue(worker.is_alive())
        pause.clear()
        worker.join(1)
        self.assertEqual(finished, [True])
        pause.set()
        cancel.set()
        self.assertFalse(ctx.checkpoint())

    def test_screenshot_artifact_is_png_and_private_to_its_session(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            with patch("redforge.storage.store.REPORTS", Path(temp)):
                store = Store()
                filename = store.save_artifact(
                    "project123", "session-owner", "playwright-screenshot", "image/png",
                    b"\x89PNG\r\n\x1a\nfixture",
                )
                found = store.open_report("project123", filename, "session-owner")
                self.assertEqual(found, (b"\x89PNG\r\n\x1a\nfixture", "image/png"))
                self.assertIsNone(store.open_report("project123", filename, "other-session"))

    @unittest.skipUnless(
        shutil.which("chromium") or shutil.which("chromium-browser"),
        "system Chromium is unavailable",
    )
    def test_playwright_inspects_loopback_and_blocks_external_requests(self) -> None:
        try:
            import playwright.sync_api  # noqa: F401
        except ImportError:
            self.skipTest("Playwright Python package is unavailable")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "index.html").write_text(
                '<!doctype html><title>safe fixture</title>'
                '<form action="/submit"><input name="q"><button>send</button></form>'
                '<img src="https://external.invalid/pixel">',
                encoding="utf-8",
            )
            project = map_project("browser", "browser", root, "now")
            deployment = start_static(root)
            self.addCleanup(lambda: stop_pid(deployment.pid))
            events: list[tuple[str, dict]] = []
            artifacts: dict[str, tuple[str, bytes]] = {}

            def save_artifact(name: str, content_type: str, content: bytes) -> str:
                artifacts[name] = (content_type, content)
                return "/api/reports/browser/screenshot.png"

            result = PlaywrightEngine().run(EngineContext(
                project=project,
                deployment=deployment,
                event_callback=lambda kind, data: events.append((kind, data)),
                artifact_callback=save_artifact,
            ))
            kinds = [kind for kind, _ in events]
            self.assertEqual(result.tests[0].status, "executed")
            self.assertIn("BROWSER_NAVIGATED", kinds)
            self.assertIn("DOM_INSPECTED", kinds)
            self.assertIn("FORM_INTERACTION_SKIPPED", kinds)
            self.assertIn("NETWORK_REQUEST_BLOCKED", kinds)
            self.assertIn("SCREENSHOT_CAPTURED", kinds)
            screenshot_event = next(data for kind, data in events if kind == "SCREENSHOT_CAPTURED")
            self.assertTrue(screenshot_event["stored"])
            self.assertEqual(screenshot_event["url"], "/api/reports/browser/screenshot.png")
            self.assertTrue(artifacts["playwright-screenshot"][1].startswith(b"\x89PNG\r\n\x1a\n"))
            completed = next(data for kind, data in events if kind == "TEST_COMPLETED")
            self.assertEqual(completed["forms_submitted"], 0)

    def _map(self, name: str):
        temp = tempfile.mkdtemp()
        self.addCleanup(lambda: shutil.rmtree(temp, ignore_errors=True))
        root = Path(temp) / "tree"
        root.mkdir()
        source = ROOT / "examples" / ("harbor-static" if name == "harbor" else "ledger")
        copy_tree(source, root)
        return map_project("test" + name, name, root, "now")


class _Store:
    def audit(self, session_id: str, action: str, detail: str) -> None:
        return None

    def save(self, *args) -> None:
        return None


if __name__ == "__main__":
    unittest.main()
