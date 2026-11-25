"""Deployment honesty matrix: supported static files run; server apps do not."""
from __future__ import annotations

import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from redforge.core.project_loader import safe_extract_zip
from redforge.core.project_mapper import map_project
from redforge.deployment import isolation
from redforge.deployment.lifecycle import stop_pid
from redforge.deployment.limbo import deploy
from redforge.engines.base import EngineContext
from redforge.engines.web.engine import WebEngine


class DeploymentMatrixTests(unittest.TestCase):
    def test_html_only_project_uses_static_worker(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "index.html").write_text("<!doctype html><title>Static</title>", encoding="utf-8")
            project = map_project("html", "html-only", root, "now")
            deployment = deploy(project)
            self.addCleanup(lambda: stop_pid(deployment.pid) if deployment.pid else None)
            self.assertEqual(project.kind, "static-website")
            self.assertEqual(deployment.status, "running")
            self.assertEqual(deployment.adapter, "static-worker")
            self.assertTrue(deployment.base_url.startswith("http://127.0.0.1:"))

    def test_frontend_zip_extracts_and_uses_static_worker(self) -> None:
        archive_bytes = io.BytesIO()
        with zipfile.ZipFile(archive_bytes, "w") as archive:
            archive.writestr("site/index.html", "<!doctype html><script src='app.js'></script>")
            archive.writestr("site/app.js", "document.title = 'frontend only';")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "extracted"
            safe_extract_zip(archive_bytes.getvalue(), root)
            project = map_project("zip", "frontend-zip", root / "site", "now")
            deployment = deploy(project)
            self.addCleanup(lambda: stop_pid(deployment.pid) if deployment.pid else None)
            self.assertEqual(project.kind, "web-frontend")
            self.assertEqual(deployment.status, "running")
            self.assertEqual(deployment.adapter, "static-worker")

    def test_python_backend_is_refused_without_runtime(self) -> None:
        self._assert_backend_refused({
            "app.py": "from flask import Flask\napp = Flask(__name__)\n",
            "requirements.txt": "flask==3.0.0\n",
        }, "server-application")

    def test_node_full_stack_is_refused_without_runtime(self) -> None:
        self._assert_backend_refused({
            "package.json": '{"scripts":{"start":"node server.js"},"dependencies":{"express":"4.18.2"}}',
            "server.js": "require('express')()\n",
        }, "node-application")

    def test_database_required_server_is_refused_without_runtime(self) -> None:
        self._assert_backend_refused({
            "app.py": "import sqlite3\ndb = sqlite3.connect('users.db')\n",
            "schema.sql": "CREATE TABLE users (id INTEGER PRIMARY KEY);\n",
        }, "server-application", expected_database="sqlite")

    def test_installed_container_does_not_claim_supported_dynamic_execution(self) -> None:
        def locate(name: str) -> str | None:
            return "/usr/bin/docker" if name == "docker" else None

        with patch("redforge.deployment.isolation.shutil.which", side_effect=locate):
            capabilities = isolation.probe()
        self.assertTrue(capabilities["container_runtime_available"])
        self.assertFalse(capabilities["dynamic_execution"])
        self.assertIsNone(capabilities["server_adapter"])
        self.assertIn("no isolated server-application adapter", capabilities["detail"])

    def test_static_preview_header_observations_are_not_confirmed_app_findings(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "index.html").write_text("<!doctype html><title>Preview</title>", encoding="utf-8")
            project = map_project("preview", "preview", root, "now")
            deployment = deploy(project)
            self.addCleanup(lambda: stop_pid(deployment.pid) if deployment.pid else None)
            events: list[tuple[str, dict]] = []
            result = WebEngine().run(EngineContext(
                project=project,
                deployment=deployment,
                event_callback=lambda kind, data: events.append((kind, data)),
            ))
        self.assertFalse(result.findings)
        tests = {item.name: item.status for item in result.tests}
        self.assertEqual(tests["web-fetch"], "executed")
        self.assertEqual(tests["security-headers"], "not_tested")
        self.assertEqual(tests["cookies"], "not_tested")
        self.assertEqual(tests["cors"], "not_tested")
        self.assertIn("WEB_CHECK_SCOPE_LIMITED", [kind for kind, _ in events])

    def _assert_backend_refused(
        self, files: dict[str, str], expected_kind: str, expected_database: str | None = None,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            marker = root / "executed.marker"
            for relative, content in files.items():
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            project = map_project("backend", "backend-fixture", root, "now")
            self.assertEqual(project.kind, expected_kind)
            if expected_database:
                self.assertIn(expected_database, project.databases)
            unavailable = {
                "docker": None, "podman": None, "bubblewrap": None,
                "dynamic_execution": False, "static_worker": True,
                "network_namespace": False,
                "detail": "No container runtime (docker, podman) is available. Uploaded server-side project code will not be started.",
            }
            with patch("redforge.deployment.limbo.probe", return_value=unavailable):
                deployment = deploy(project)
            self.assertEqual(deployment.status, "refused")
            self.assertEqual(deployment.adapter, "refused")
            self.assertIsNone(deployment.pid)
            self.assertIsNone(deployment.base_url)
            self.assertIn("Deployment did not start", deployment.detail)
            self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
