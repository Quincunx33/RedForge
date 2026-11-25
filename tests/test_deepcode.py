"""Focused tests for the separate Python-only DeepCode engine."""
from __future__ import annotations

import shutil
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from redforge.backend.sessions.state import Workspace
from redforge.core.assessment import run_engines
from redforge.core.project_mapper import map_project
from redforge.core.vulnerability import TestRecord
from redforge.engines.base import EngineContext, EngineResult

try:
    from redforge.backend.dispatcher.commands import Dispatcher
except ModuleNotFoundError as exc:
    if exc.name != "limbo":
        raise
    # Dispatcher only reads limbo.__version__ in the version command; tests here
    # exercise audit routing, so stand in for that absent declared dependency.
    sys.modules["limbo"] = types.SimpleNamespace(__version__="test-unavailable")
    from redforge.backend.dispatcher.commands import Dispatcher


class _Socket:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.events: list[tuple[str, dict]] = []

    def line(self, text: str, tone: str = "bone") -> None:
        self.lines.append(text)

    def send(self, payload: dict) -> None:
        return None

    def status(self, workspace) -> None:
        return None

    def progress(self, percent: int, label: str) -> None:
        return None

    def event(self, event_type: str, data: dict) -> None:
        self.events.append((event_type, data))


class _Store:
    def save(self, *args) -> None:
        return None


class _Tasks:
    pass


class DeepCodeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.mkdtemp(prefix="redforge-deepcode-")
        self.addCleanup(lambda: shutil.rmtree(self.temp, ignore_errors=True))
        self.root = Path(self.temp)

    def _write_project(self, files: dict[str, str]):
        for name, content in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return map_project("deepcode-test", "deepcode-test", self.root, "now")

    def _run(self, project):
        events: list[tuple[str, dict]] = []
        result = run_engines(
            ["deepcode"], EngineContext(
                project=project,
                event_callback=lambda kind, data: events.append((kind, data)),
            ),
        )
        return result, events

    def test_ast_inventory_and_import_resolved_cross_file_taint(self) -> None:
        project = self._write_project({
            "app.py": (
                "from query import run_query\n"
                "@app.get('/search')\n"
                "def search(request):\n"
                "    term = request.args.get('q')\n"
                "    if request.user.is_authenticated:\n"
                "        run_query(term)\n"
            ),
            "query.py": (
                "class Store:\n"
                "    pass\n"
                "def run_query(value):\n"
                "    query = 'SELECT * FROM records WHERE name=' + value\n"
                "    db.execute(query)\n"
            ),
        })
        result, events = self._run(project)
        kinds = [kind for kind, _ in events]
        self.assertIn("CLASS_DISCOVERED", kinds)
        self.assertIn("FUNCTION_DISCOVERED", kinds)
        self.assertIn("DEEPCODE_FILE_PARSED", kinds)
        self.assertIn("DEEPCODE_ROUTE_SYNTAX", kinds)
        self.assertIn("DEEPCODE_AUTH_SYNTAX", kinds)
        auth_signal = next(data for kind, data in events if kind == "DEEPCODE_AUTH_SYNTAX" and data["function"] == "search")
        self.assertEqual(auth_signal["signal"], "common_auth_syntax_present")
        self.assertTrue(auth_signal["guard_syntax"])
        self.assertIn("DEEPCODE_CALL_EDGE", kinds)
        self.assertIn("DEEPCODE_TAINT_SOURCE", kinds)
        self.assertIn("DEEPCODE_TAINT_FLOW", kinds)
        cross_edges = [data for kind, data in events if kind == "DEEPCODE_CALL_EDGE" and data["target_expression"] == "run_query"]
        self.assertEqual(cross_edges[0]["resolution"], "resolved")
        self.assertTrue(cross_edges[0]["callee_key"].endswith("query.py::run_query"))
        flows = [data for kind, data in events if kind == "DEEPCODE_TAINT_FLOW"]
        self.assertTrue(any(flow["source_path"] == "app.py" and flow["path"] == "query.py" for flow in flows))
        findings = [item for item in result.findings if item.engine == "deepcode"]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "DC-PY-TAINT-SQL-001")
        self.assertEqual(findings[0].file, "query.py")
        self.assertEqual(findings[0].confidence, "medium")
        self.assertIn("app.py:", findings[0].evidence)
        self.assertEqual(findings[0].status, "potential")

    def test_bound_values_in_cross_file_query_are_not_sql_injection(self) -> None:
        project = self._write_project({
            "app.py": (
                "from query import find_user\n"
                "@app.get('/user')\n"
                "def lookup(request):\n"
                "    user_id = request.args.get('id')\n"
                "    return find_user(user_id)\n"
            ),
            "query.py": (
                "def find_user(user_id):\n"
                '    db.execute("SELECT * FROM users WHERE id = ?", (user_id,))\n'
            ),
        })
        result, events = self._run(project)
        self.assertFalse(any(item.rule_id == "DC-PY-TAINT-SQL-001" for item in result.findings))
        self.assertFalse(any(kind == "DEEPCODE_TAINT_FLOW" and data["category"] == "sql" for kind, data in events))

    def test_bound_method_call_propagates_to_the_correct_formal_parameter(self) -> None:
        project = self._write_project({
            "service.py": (
                "class Service:\n"
                "    def run(self, value):\n"
                "        db.execute(value)\n"
                "    def handle(self, request):\n"
                "        self.run(request.args.get('q'))\n"
            ),
        })
        result, events = self._run(project)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].rule_id, "DC-PY-TAINT-SQL-001")
        edge = next(data for kind, data in events if kind == "DEEPCODE_CALL_EDGE" and data["target_expression"] == "self.run")
        self.assertEqual(edge["resolution"], "resolved")
        flow = next(data for kind, data in events if kind == "DEEPCODE_TAINT_FLOW")
        self.assertEqual(flow["function"], "Service.run")

    def test_only_cross_function_flows_become_findings_and_indicators_are_evidenced(self) -> None:
        project = self._write_project({
            "app.py": (
                "def local(request):\n"
                "    value = request.args.get('value')\n"
                "    db.execute('SELECT ' + value)\n"
                "    subprocess.run(value, shell=True)\n"
                "    open(value)\n"
                "    pickle.loads(value)\n"
            ),
        })
        result, events = self._run(project)
        self.assertEqual(result.findings, [])  # baseline same-function SAST leads are not repeated
        indicators = [data for kind, data in events if kind == "DEEPCODE_SECURITY_INDICATOR"]
        categories = {item["category"] for item in indicators}
        self.assertTrue({"sql", "command", "file_path", "deserialization"}.issubset(categories))
        self.assertTrue(all(item["line"] and item["evidence"] and item["confidence"] for item in indicators))
        local_flows = [data for kind, data in events if kind == "DEEPCODE_TAINT_FLOW"]
        self.assertTrue({"sql", "command", "file_path", "deserialization"}.issubset({item["category"] for item in local_flows}))

    def test_unambiguous_imports_only_and_ambiguous_call_has_explicit_note(self) -> None:
        project = self._write_project({
            "ambiguous.py": (
                "def duplicate(value):\n    return value\n"
                "def duplicate(value):\n    return value\n"
                "def caller():\n    return duplicate('x')\n"
            ),
        })
        _, events = self._run(project)
        edges = [data for kind, data in events if kind == "DEEPCODE_CALL_EDGE" and data["target_expression"] == "duplicate"]
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0]["resolution"], "ambiguous")
        self.assertGreaterEqual(len(edges[0]["candidates"]), 2)
        self.assertIn("intentionally unresolved", edges[0]["resolution_note"])

    def test_unsupported_languages_and_parse_failures_are_explicit(self) -> None:
        project = self._write_project({
            "broken.py": "def broken(:\n    pass\n",
            "client.js": "function handler(req) { return req.body; }\n",
        })
        result, events = self._run(project)
        unsupported = [data for kind, data in events if kind == "DEEPCODE_LANGUAGE_UNSUPPORTED"]
        self.assertEqual(unsupported[0]["language"], "javascript")
        self.assertEqual(unsupported[0]["status"], "not_analyzed")
        self.assertTrue(any(kind == "DEEPCODE_PARSE_FAILED" for kind, _ in events))
        self.assertTrue(any("did not parse" in item for item in result.limitations))
        self.assertTrue(any("could not parse broken.py" in item for item in result.limitations))
        self.assertFalse(result.findings)

    def test_non_python_project_is_marked_not_applicable(self) -> None:
        project = self._write_project({"site.js": "const value = 1;\n"})
        result, events = self._run(project)
        self.assertFalse(result.findings)
        self.assertEqual(result.tests[0].status, "not_applicable")
        self.assertTrue(any(kind == "DEEPCODE_LANGUAGE_UNSUPPORTED" for kind, _ in events))

    def test_cancellation_during_taint_walk_preserves_partial_evidence_as_not_tested(self) -> None:
        project = self._write_project({
            "app.py": (
                "def handler(request):\n"
                "    value = request.args.get('q')\n"
                "    db.execute(value)\n"
            ),
        })
        cancelled = threading.Event()
        events: list[tuple[str, dict]] = []

        def observe(kind: str, data: dict) -> None:
            events.append((kind, data))
            if kind == "DEEPCODE_TAINT_SOURCE":
                cancelled.set()

        from redforge.engines.deepcode.engine import DeepCodeEngine
        result = DeepCodeEngine().run(EngineContext(
            project=project, cancel=cancelled, event_callback=observe,
        ))
        self.assertEqual(result.tests[-1].status, "not_tested")
        self.assertTrue(any(kind == "DEEPCODE_TAINT_SOURCE" for kind, _ in events))
        self.assertTrue(any(kind == "DEEPCODE_ANALYSIS_CANCELLED" for kind, _ in events))
        self.assertTrue(any("partial" in item.lower() for item in result.limitations))

    def test_dispatcher_supports_deepcode_flag_and_full_audit_includes_it(self) -> None:
        project = self._write_project({"app.py": "def view():\n    return 1\n"})
        workspace = Workspace("session")
        workspace.project = project
        socket = _Socket()
        dispatcher = Dispatcher(workspace, socket, _Store(), _Tasks())
        empty = EngineResult(tests=[TestRecord("stub", "executed", "not a scan", "deepcode")])
        with patch("redforge.backend.dispatcher.commands.run_engines", return_value=empty) as run:
            dispatcher.cmd_audit(["--deepcode"])
            self.assertEqual(run.call_args.args[0], ["deepcode"])
            self.assertFalse(run.call_args.kwargs["external"])
            dispatcher.cmd_audit(["--full"])
            self.assertIn("deepcode", run.call_args.args[0])
            self.assertTrue(run.call_args.kwargs["external"])


if __name__ == "__main__":
    unittest.main()
