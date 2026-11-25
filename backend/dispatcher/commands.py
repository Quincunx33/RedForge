"""Map terminal lines to fixed operations."""

from __future__ import annotations

import shlex
import threading

from redforge import __version__
from redforge.config.security import (
    ACTIVE_CATEGORIES,
    LAB_CATEGORIES,
    PASSIVE_CATEGORIES,
)
from redforge.config.settings import EXAMPLES
from redforge.core.assessment import correlate, run_engines, run_live
from redforge.core.project_loader import ImportError_, copy_tree, remove_tree, safe_extract_zip, safe_write_file
from redforge.core.project_mapper import map_project
from redforge.core.vulnerability import Finding, severity_rank
from redforge.deployment.isolation import probe
from redforge.deployment.lifecycle import resources, stop_pid
from redforge.deployment.limbo import deploy as deploy_project
from redforge.engines.base import EngineContext
from redforge.backend.auth.gate import AuthorizationError, authorize, require_active
from redforge.backend.communication.hub import severity_tone
from redforge.reports.render import build_model, render_html, render_json, render_pdf

import limbo

HELP = """
commands
  help                         this list
  version                      product and framework versions
  status                       session, project, deployment
  limitations                  what this process will not claim
  tools                        external scanners and whether they ran
  demo load <harbor|ledger>    import a local example and map it
  import                       open the file picker (zip, file, or folder)
  project list                 projects stored on disk
  project use <id>             load a stored project
  project info                 inventory for the current project
  project files                file tree
  project routes               source route inventory
  audit --full                 source audit, every local engine
  audit --sast                 static analysis only
  audit --secrets              secret patterns only
  audit --dependencies         manifests and OSV when reachable
  audit --configuration        config, docker, kubernetes files
  findings                     sorted findings, hiding not_applicable
  findings --severity <level>  one severity
  findings --details <id>      one finding
  findings --mark <id> <status>
  mode <passive|active|lab>    testing mode
  authorize I_AUTHORIZE_THIS_TARGET
  deploy --limbo               isolated deploy, or a refusal
  deploy status
  deploy stop
  pentest --passive
  pentest --active
  pentest --category <name>
  report --phase <source|runtime|final> --format <json|html|pdf>
  sessions
  cleanup
  clear
  cancel
  exit

Active and lab tests run only against a target this console deployed.
There is no shell behind this prompt.
""".strip()


class Dispatcher:
    def __init__(self, workspace, socket, store, tasks) -> None:
        self.workspace = workspace
        self.socket = socket
        self.store = store
        self.tasks = tasks

    def _save_inspection_artifact(self, name: str, content_type: str, content: bytes) -> str | None:
        project = self.workspace.project
        if project is None:
            return None
        filename = self.store.save_artifact(
            project.id, self.workspace.session_id, name, content_type, content,
        )
        return f"/api/reports/{project.id}/{filename}"

    def greet(self) -> None:
        caps = probe()
        self.socket.line("RedForge " + __version__, "amber")
        self.socket.line("authorized assessment console", "dim")
        self.socket.line("")
        self.socket.line("phase 1   source audit", "bone")
        self.socket.line("phase 2   isolated deploy, then live tests", "bone")
        self.socket.line("")
        self.socket.line(caps["detail"], "dim")
        self.socket.line("transport websocket", "dim")
        self.socket.line("")
        self.socket.line("type help", "amber")
        self.socket.status(self.workspace)
        self.socket.send({"op": "prompt"})

    def submit(self, line: str) -> None:
        with self.workspace.lock:
            if self.workspace.job:
                self.socket.line("A job is running. Type cancel, or wait.", "high")
                self.socket.send({"op": "prompt"})
                return
            self.workspace.job = "queued"
        try:
            self.tasks.submit(self.execute, line)
        except RuntimeError:
            self.workspace.job = None
            self.socket.line("Job capacity is full. Wait or cancel.", "high")
            self.socket.send({"op": "prompt"})

    def execute(self, line: str) -> None:
        text = line.strip()
        if not text:
            self.socket.send({"op": "prompt"})
            return
        try:
            parts = shlex.split(text)
        except ValueError:
            self.socket.line("Could not parse that line. Quotes must be closed.", "high")
            self.socket.send({"op": "prompt"})
            return
        verb = parts[0].lower()
        self.store.audit(self.workspace.session_id, verb, text)
        try:
            handler = {
                "help": self.cmd_help,
                "version": self.cmd_version,
                "status": self.cmd_status,
                "limitations": self.cmd_limitations,
                "tools": self.cmd_tools,
                "demo": self.cmd_demo,
                "import": self.cmd_import,
                "project": self.cmd_project,
                "audit": self.cmd_audit,
                "findings": self.cmd_findings,
                "mode": self.cmd_mode,
                "authorize": self.cmd_authorize,
                "deploy": self.cmd_deploy,
                "pentest": self.cmd_pentest,
                "report": self.cmd_report,
                "sessions": self.cmd_sessions,
                "cleanup": self.cmd_cleanup,
                "clear": self.cmd_clear,
                "cancel": self.cmd_cancel,
                "exit": self.cmd_exit,
                "redforge": self.cmd_help,
            }.get(verb)
            if handler is None:
                self.socket.line(f"Unknown command '{verb}'. This prompt does not run shell commands.", "high")
            else:
                handler(parts[1:])
        except AuthorizationError as exc:
            self.socket.line(str(exc), "high")
        except Exception as exc:
            self.socket.line(f"Command failed: {exc.__class__.__name__}: {exc}", "crit")
        finally:
            self._idle()
            self.socket.status(self.workspace)
            self.socket.send({"op": "prompt"})

    def cmd_help(self, args: list[str]) -> None:
        for line in HELP.splitlines():
            self.socket.line(line, "dim" if not line.startswith("  ") else "bone")

    def cmd_version(self, args: list[str]) -> None:
        self.socket.line(f"RedForge {__version__}", "amber")
        self.socket.line(f"Limbo {limbo.__version__}", "bone")
        self.socket.line("backend limbo. no second web framework.", "dim")

    def cmd_status(self, args: list[str]) -> None:
        project = self.workspace.project
        deploy = self.workspace.deployment
        self.socket.line(f"session {self.workspace.session_id[:8]}", "dim")
        self.socket.line(f"mode {self.workspace.mode}   authorized {str(self.workspace.authorized).lower()}", "bone")
        self.socket.line(f"phase {self.workspace.phase}", "bone")
        if project is None:
            self.socket.line("project none", "dim")
        else:
            self.socket.line(f"project {project.name}  {project.id}  {project.kind}  {len(project.files)} files", "ok")
        if deploy is None:
            self.socket.line("deploy none", "dim")
        else:
            rss = resources(deploy.pid)
            self.socket.line(
                f"deploy {deploy.status}  {deploy.adapter}  {deploy.base_url or '-'}",
                "ok" if deploy.status == "running" else "high",
            )
            if rss:
                self.socket.line(f"worker rss_kb {rss.get('rss_kb')}  running {rss.get('running')}", "dim")
            if deploy.detail:
                self.socket.line(deploy.detail, "dim")
        counts = self.workspace.counts()
        self.socket.line(
            "findings "
            + "  ".join(f"{key} {value}" for key, value in counts.items()),
            "bone",
        )

    def cmd_limitations(self, args: list[str]) -> None:
        caps = probe()
        self.socket.line(caps["detail"], "dim")
        self.socket.line("External targets are refused. Scope is the isolated deployment only.", "dim")
        self.socket.line("Credential guessing, denial of service, and exploit chains are not implemented.", "dim")
        for item in self.workspace.limitations:
            self.socket.line(item, "med")
        if not self.workspace.limitations:
            self.socket.line("No scan limitations recorded yet.", "dim")

    def cmd_tools(self, args: list[str]) -> None:
        if not self.workspace.tools:
            from redforge.engines.external import installed
            for tool in installed():
                tone = "ok" if tool.status == "present" else "dim"
                self.socket.line(f"{tool.name:16} {tool.status:14} {tool.detail}", tone)
            return
        for tool in self.workspace.tools:
            tone = "ok" if tool.status in {"completed", "present"} else "dim"
            if tool.status in {"failed", "unavailable"}:
                tone = "med"
            version = f" {tool.version}" if tool.version else ""
            self.socket.line(f"{tool.name}{version}  {tool.status}  {tool.detail}", tone)

    def cmd_import(self, args: list[str]) -> None:
        self.socket.line("Choose a zip, files, or a folder. Nothing is executed on import.", "amber")
        self.socket.send({"op": "import"})

    def cmd_demo(self, args: list[str]) -> None:
        if len(args) < 2 or args[0] != "load" or args[1] not in {"harbor", "ledger"}:
            self.socket.line("Usage: demo load harbor    or    demo load ledger", "high")
            return
        self._busy("import")
        try:
            source = EXAMPLES / ("harbor-static" if args[1] == "harbor" else "ledger")
            if not source.is_dir():
                self.socket.line("Example files are missing from this build.", "crit")
                return
            project_id, root, created = self.store.new_project_dir(args[1])
            try:
                count = copy_tree(source, root)
            except ImportError_ as exc:
                remove_tree(root.parent)
                self.socket.line(str(exc), "crit")
                return
            project = map_project(project_id, args[1], root, created)
            self._adopt(project)
            self.socket.line(f"Imported {count} files as {project.id} ({project.kind}).", "ok")
            self._print_inventory(project)
            self.socket.line("Source audit has not run. Next: audit --full", "amber")
        finally:
            self._idle()

    def ingest(self, name: str, blobs: list[tuple[str, bytes]]) -> None:
        """Called from the upload handler, on a background thread."""
        self._busy("import")
        try:
            project_id, root, created = self.store.new_project_dir(name)
            try:
                if len(blobs) == 1 and blobs[0][0].lower().endswith(".zip"):
                    count = safe_extract_zip(blobs[0][1], root)
                else:
                    count = 0
                    for relative, blob in blobs:
                        safe_write_file(root, relative, blob)
                        count += 1
            except ImportError_ as exc:
                remove_tree(root.parent)
                self.socket.line(str(exc), "crit")
                return
            except ValueError as exc:
                remove_tree(root.parent)
                self.socket.line(str(exc), "crit")
                return
            project = map_project(project_id, name, root, created)
            self._adopt(project)
            self.socket.line(f"Imported {count} file(s) as {project.id} ({project.kind}).", "ok")
            self._print_inventory(project)
            self.socket.line("Starting automatic source audit. Server-side project code will not be started.", "amber")
            try:
                self.cmd_audit(["--full"])
                self.cmd_findings([])
                self._auto_temporary_live_test(project)
            except Exception as exc:
                self.socket.line(f"Automatic full source audit failed: {exc}", "crit")
        finally:
            self._idle()
            self.socket.status(self.workspace)
            self.socket.send({"op": "prompt"})

    def cmd_project(self, args: list[str]) -> None:
        if not args:
            self.socket.line("Usage: project info | files | routes | list | use <id>", "high")
            return
        action = args[0]
        if action == "list":
            rows = self.store.list_projects()
            if not rows:
                self.socket.line("No stored projects.", "dim")
                return
            for row in rows:
                self.socket.line(
                    f"{row['id']}  {row['name']}  {row['kind']}  {row['file_count']} files",
                    "bone",
                )
            return
        if action == "use":
            if len(args) < 2:
                self.socket.line("Usage: project use <id>", "high")
                return
            project = self.store.load(args[1])
            if project is None:
                self.socket.line("No project with that id.", "high")
                return
            self._stop_deploy()
            self._adopt(project)
            raw = self.store.load_findings_raw(project.id)
            self.workspace.findings = [_finding(item) for item in raw]
            self.socket.line(f"Loaded {project.name} ({len(self.workspace.findings)} stored findings).", "ok")
            return
        project = self._need_project()
        if project is None:
            return
        if action == "info":
            self._print_inventory(project)
        elif action == "files":
            self._tree(project)
        elif action == "routes":
            if not project.routes:
                self.socket.line("No routes were identified in source.", "dim")
                return
            for route in project.routes[:80]:
                self.socket.line(
                    f"{route['method']:6} {route['path']}  {route['file']}:{route['line']}  {route['source']}",
                    "bone",
                )
        else:
            self.socket.line("Unknown project command.", "high")

    def cmd_audit(self, args: list[str]) -> None:
        project = self._need_project()
        if project is None:
            return
        flags = set(args)
        if not flags or "--full" in flags:
            names = [
                "sast", "secrets", "dependencies", "configuration",
                "mobile", "cloud", "binary", "database", "server", "wireless",
            ]
            external = True
        else:
            external = False
            names = []
            for flag, name in (
                ("--sast", "sast"),
                ("--secrets", "secrets"),
                ("--dependencies", "dependencies"),
                ("--configuration", "configuration"),
            ):
                if flag in flags:
                    names.append(name)
        if not names:
            self.socket.line("Usage: audit --full | --sast | --secrets | --dependencies | --configuration", "high")
            return
        if self.workspace.phase == "approved":
            pass
        self._busy("audit")
        self.workspace.phase = "source-audit"
        self.workspace.cancel.clear()
        self.workspace.pause.clear()
        self.socket.line("Source audit started. This phase parses source only; server-side project code is not started.", "amber")
        ctx = EngineContext(
            project=project,
            mode=self.workspace.mode,
            cancel=self.workspace.cancel,
            progress=lambda pct, label: self.socket.progress(pct, label),
            pause=self.workspace.pause,
            event_callback=self.socket.event,
            artifact_callback=self._save_inspection_artifact,
        )
        result = run_engines(names, ctx, external=external)
        self._merge(result, replace=True)
        self.workspace.phase = "awaiting-approval"
        self.store.save(project, self.workspace.findings, self.workspace.tests, self.workspace.limitations, self.workspace.tools)
        self.socket.progress(100, "audit complete")
        self.socket.line(self._count_line(), "ok")
        self.socket.line("Deployment is locked until you accept this source audit.", "amber")
        self.socket.line("Read findings, then: deploy --limbo", "dim")

    def cmd_findings(self, args: list[str]) -> None:
        severity = None
        details = None
        mark = None
        index = 0
        while index < len(args):
            token = args[index]
            if token == "--severity" and index + 1 < len(args):
                severity = args[index + 1].lower()
                index += 2
                continue
            if token == "--details" and index + 1 < len(args):
                details = args[index + 1].upper()
                index += 2
                continue
            if token == "--mark" and index + 2 < len(args):
                mark = (args[index + 1].upper(), args[index + 2].lower())
                index += 3
                continue
            self.socket.line(f"Unknown findings option {token}", "high")
            return
        if mark:
            self._mark(*mark)
            return
        rows = [
            item for item in self.workspace.findings
            if item.status != "not_applicable"
        ]
        if severity:
            rows = [item for item in rows if item.severity == severity]
        if details:
            rows = [item for item in rows if item.id.upper() == details or item.id.upper().endswith(details)]
            if not rows:
                self.socket.line("No finding with that id.", "high")
                return
        if not rows:
            self.socket.line("No findings in this view.", "dim")
            return
        rows.sort(key=lambda item: (severity_rank(item.severity), item.file, item.line or 0))
        if details:
            for item in rows:
                self._print_finding(item)
            return
        example_count = sum(self._is_example_path(item.file) for item in rows)
        status_counts = {
            status: sum(item.status == status for item in rows)
            for status in ("potential", "confirmed", "not_tested")
        }
        self.socket.line(
            f"scope · {example_count} example/test findings · {len(rows) - example_count} other source findings; none are hidden",
            "dim",
        )
        self.socket.line(
            "review · "
            + " · ".join(f"{status_counts[key]} {key}" for key in ("potential", "confirmed", "not_tested"))
            + "; source-only findings are not runtime proof",
            "dim",
        )
        self.socket.line(f"{'SEV':<14} {'STATUS':<12} {'ID':<12} TITLE", "dim")
        for item in rows[:200]:
            self.socket.line(
                f"{item.severity:<14} {item.status:<12} {item.id:<12} {item.title}",
                severity_tone(item.severity),
            )
        if len(rows) > 200:
            self.socket.line(f"{len(rows) - 200} more not shown.", "dim")

    def cmd_mode(self, args: list[str]) -> None:
        if len(args) != 1 or args[0] not in {"passive", "active", "lab"}:
            self.socket.line("Usage: mode passive | active | lab", "high")
            return
        self.workspace.mode = args[0]
        if args[0] == "passive":
            self.workspace.authorized = False
        self.socket.line(f"Mode is {args[0]}.", "ok")
        if args[0] == "lab":
            self.socket.line("Lab mode still cannot run exploit chains in this build.", "dim")

    def cmd_authorize(self, args: list[str]) -> None:
        phrase = " ".join(args).strip()
        authorize(self.workspace, phrase)
        self.socket.line("Target authorized. Scope is the isolated deployment only.", "ok")

    def cmd_deploy(self, args: list[str]) -> None:
        if not args:
            self.socket.line("Usage: deploy --limbo | deploy status | deploy stop", "high")
            return
        if args[0] == "status":
            self.cmd_status([])
            return
        if args[0] == "stop":
            self._stop_deploy()
            self.socket.line("Deployment stopped.", "ok")
            return
        if args[0] != "--limbo":
            self.socket.line("Only deploy --limbo is available.", "high")
            return
        project = self._need_project()
        if project is None:
            return
        if self.workspace.phase not in {"awaiting-approval", "approved", "runtime"}:
            self.socket.line("Run audit --full before deployment. Source review is required first.", "high")
            return
        if not self.workspace.findings and self.workspace.phase != "awaiting-approval":
            self.socket.line("No source audit is on record.", "high")
            return
        self._stop_deploy()
        self.workspace.phase = "approved"
        self.socket.line("Deployment requested through the Limbo adapter.", "amber")
        deployment = deploy_project(project)
        self.workspace.deployment = deployment
        self.workspace.authorized = False
        if deployment.status != "running":
            self.socket.line(deployment.detail, "high")
            self.workspace.phase = "awaiting-approval"
            return
        self.workspace.phase = "deployed"
        self.socket.line(f"Deployed {deployment.base_url}", "ok")
        self.socket.line(deployment.detail, "dim")
        self.socket.line("The target is not opened in your browser. Live checks run from this console.", "dim")
        self.socket.line("Passive checks: pentest --passive", "amber")

    def cmd_pentest(self, args: list[str]) -> None:
        if not args:
            self.socket.line("Usage: pentest --passive | --active | --category <name>", "high")
            return
        active = False
        kind = "passive"
        categories = list(PASSIVE_CATEGORIES)
        if "--active" in args:
            active = True
            kind = "active"
            categories = list(ACTIVE_CATEGORIES)
            require_active(self.workspace, "active")
        if "--passive" in args:
            kind = "passive"
            active = False
            categories = list(PASSIVE_CATEGORIES)
        if "--category" in args:
            index = args.index("--category")
            if index + 1 >= len(args):
                self.socket.line("Name a category.", "high")
                return
            name = args[index + 1]
            allowed = set(LAB_CATEGORIES)
            if name not in allowed:
                self.socket.line("Unknown category. See help.", "high")
                return
            if name in {"mobile", "cloud", "binary", "database", "server", "wireless", "runtime"}:
                require_active(self.workspace, "lab" if self.workspace.mode == "lab" else "active")
                if self.workspace.mode != "lab" and name in {"wireless", "runtime"}:
                    require_active(self.workspace, "lab")
            categories = [name]
        if self.workspace.deployment is None or self.workspace.deployment.status != "running":
            if not (len(categories) == 1 and categories[0] in {"mobile", "cloud", "binary", "database", "server", "wireless"}):
                self.socket.line("Deploy a target before live tests.", "high")
                return
        self._busy("pentest")
        self.workspace.phase = "runtime"
        self.workspace.cancel.clear()
        self.workspace.pause.clear()
        self.socket.line(f"Live testing ({kind}) started. Request budget is fixed.", "amber")
        ctx = EngineContext(
            project=self.workspace.project,
            mode=self.workspace.mode,
            cancel=self.workspace.cancel,
            progress=lambda pct, label: self.socket.progress(pct, label),
            deployment=self.workspace.deployment if self.workspace.deployment and self.workspace.deployment.status == "running" else None,
            pause=self.workspace.pause,
            event_callback=self.socket.event,
            artifact_callback=self._save_inspection_artifact,
        )
        result = run_live(categories, ctx, active=active)
        # Correlation sees both source and the new runtime findings.
        combined = list(self.workspace.findings) + list(result.findings)
        linked = correlate(ctx, combined)
        result.findings.extend(linked.findings)
        result.tests.extend(linked.tests)
        result.limitations.extend(linked.limitations)
        self._merge(result, replace=False)
        if self.workspace.project is not None:
            self.store.save(
                self.workspace.project,
                self.workspace.findings,
                self.workspace.tests,
                self.workspace.limitations,
                self.workspace.tools,
            )
        self.socket.progress(100, "pentest complete")
        self.socket.line(self._count_line(), "ok")

    def cmd_report(self, args: list[str]) -> None:
        phase = "final"
        fmt = "html"
        index = 0
        while index < len(args):
            if args[index] == "--phase" and index + 1 < len(args):
                phase = args[index + 1]
                index += 2
                continue
            if args[index] == "--format" and index + 1 < len(args):
                fmt = args[index + 1]
                index += 2
                continue
            self.socket.line(f"Unknown report option {args[index]}", "high")
            return
        if phase not in {"source", "runtime", "final"} or fmt not in {"json", "html", "pdf"}:
            self.socket.line("Usage: report --phase source|runtime|final --format json|html|pdf", "high")
            return
        if self.workspace.project is None:
            self.socket.line("Import a project before writing a report.", "high")
            return
        model = build_model(self.workspace, "final" if phase == "final" else phase)
        if phase == "final" and not any(item.phase == "runtime" for item in self.workspace.findings):
            model["limitations"] = list(model["limitations"]) + [
                "Runtime testing has not produced findings. Final report source results stand alone."
            ]
        if not any(test.category == "web" and test.status == "executed" for test in self.workspace.tests):
            if phase in {"runtime", "final"}:
                model["limitations"] = list(dict.fromkeys(list(model["limitations"]) + [
                    "A live web test has not been recorded for this session."
                ]))
        payload = {"json": render_json, "html": render_html, "pdf": render_pdf}[fmt](model)
        filename = self.store.save_report(
            self.workspace.project.id,
            self.workspace.session_id,
            phase,
            fmt,
            payload,
        )
        url = f"/api/reports/{self.workspace.project.id}/{filename}"
        self.socket.line(f"Report written ({fmt}, phase {phase}).", "ok")
        self.socket.send({"op": "report", "url": url, "format": fmt})

    def cmd_sessions(self, args: list[str]) -> None:
        self.socket.line(f"This session {self.workspace.session_id[:8]}", "bone")
        self.socket.line("Other sessions are not listed. Their projects stay private to that cookie.", "dim")

    def cmd_cleanup(self, args: list[str]) -> None:
        self._stop_deploy()
        removed = self.store.cleanup()
        self.socket.line(
            f"Stopped the deployment. Removed {len(removed)} expired store entries.",
            "ok",
        )

    def cmd_clear(self, args: list[str]) -> None:
        self.socket.send({"op": "clear"})

    def cmd_cancel(self, args: list[str]) -> None:
        self.workspace.cancel.set()
        self.socket.line("Cancel requested. The current engine stops between files.", "amber")

    def cmd_exit(self, args: list[str]) -> None:
        self._stop_deploy()
        self.socket.line("Session deployment stopped. The console can be reloaded.", "dim")
        self.socket.send({"op": "bye"})

    def _need_project(self):
        if self.workspace.project is None:
            self.socket.line("No project. Use demo load harbor, or import a zip.", "high")
            return None
        return self.workspace.project

    def _adopt(self, project) -> None:
        self._stop_deploy()
        self.workspace.project = project
        self.workspace.findings = []
        self.workspace.tests = []
        self.workspace.limitations = [
            "Imported file modes are stored as 0600. Archive permission bits were not trusted."
        ]
        self.workspace.tools = []
        self.workspace.authorized = False
        self.workspace.phase = "imported"
        self.store.save(project, [], [], self.workspace.limitations, [])

    def _print_inventory(self, project) -> None:
        language_items = sorted(project.languages.items(), key=lambda item: (-item[1], item[0]))
        languages = ", ".join(f"{name} {count}" for name, count in language_items[:3]) or "none"
        if len(language_items) > 3:
            languages += f" (+{len(language_items) - 3} more)"
        self.socket.line(
            f"Project summary · {project.kind} · {len(project.files)} files",
            "bone",
        )
        self.socket.line(f"Languages · {languages}", "bone")
        self.socket.line(
            f"Detected · {len(project.frameworks)} frameworks · {len(project.manifests)} manifests · {len(project.entrypoints)} entry points",
            "bone",
        )
        self.socket.line(
            f"Source signals · {len(project.routes)} routes · {len(project.auth_components)} auth terms · {len(project.databases)} database types",
            "bone",
        )
        self.socket.line("Details: project info · project files · project routes", "dim")

    def _tree(self, project) -> None:
        paths = sorted(item.path for item in project.files)
        shown = paths[:120]
        for path in shown:
            self.socket.line(path, "bone")
        if len(paths) > len(shown):
            self.socket.line(f"{len(paths) - len(shown)} more files.", "dim")

    def _merge(self, result, replace: bool) -> None:
        if replace:
            self.workspace.findings = []
            self.workspace.tests = []
            self.workspace.tools = []
        existing = set() if replace else {item.id for item in self.workspace.findings}
        for finding in result.findings:
            if finding.id in self.workspace.false_positives:
                finding.status = "false_positive"
                finding.verification = "user_marked"
            if finding.id in existing:
                continue
            existing.add(finding.id)
            self.workspace.findings.append(finding)
        self.workspace.tests.extend(result.tests)
        self.workspace.limitations.extend(result.limitations)
        self.workspace.tools.extend(result.tools)

    def _mark(self, finding_id: str, status: str) -> None:
        allowed = {"false_positive", "potential", "confirmed", "not_tested"}
        if status not in allowed:
            self.socket.line("Status must be false_positive, potential, confirmed, or not_tested.", "high")
            return
        matches = [item for item in self.workspace.findings if item.id.upper() == finding_id]
        if not matches:
            self.socket.line("No finding with that id.", "high")
            return
        for item in matches:
            item.status = status
            item.verification = "user_marked"
            if status == "false_positive":
                self.workspace.false_positives.add(item.id)
            else:
                self.workspace.false_positives.discard(item.id)
        self.socket.line(f"Marked {matches[0].id} as {status}. This does not change the evidence text.", "ok")
        if self.workspace.project is not None:
            self.store.save(
                self.workspace.project,
                self.workspace.findings,
                self.workspace.tests,
                self.workspace.limitations,
                self.workspace.tools,
            )

    def _print_finding(self, item: Finding) -> None:
        self.socket.line(f"{item.id}  {item.severity}  {item.status}  {item.confidence}", severity_tone(item.severity))
        self.socket.line(item.title, "bone")
        self.socket.line(f"{item.file}:{item.line or '-'}  {item.cwe or 'no CWE'}  {item.rule_id}", "dim")
        if item.cvss is None:
            self.socket.line("CVSS withheld. Reachability or a defensible vector was not established.", "dim")
        else:
            self.socket.line(f"CVSS {item.cvss}  {item.cvss_vector or ''}", "dim")
        self.socket.line(item.explanation, "bone")
        if item.evidence:
            self.socket.line("evidence  " + item.evidence, "ok")
        self.socket.line("impact  " + item.impact, "bone")
        self.socket.line("fix  " + item.remediation, "amber")
        self.socket.line(f"verification {item.verification}  phase {item.phase}", "dim")

    def _count_line(self) -> str:
        counts = self.workspace.counts()
        return "findings " + "  ".join(f"{key} {value}" for key, value in counts.items())

    @staticmethod
    def _is_example_path(path: str) -> bool:
        example_dirs = {"example", "examples", "demo", "demos", "test", "tests", "fixture", "fixtures", "sample", "samples"}
        return any(part.lower() in example_dirs for part in path.replace("\\", "/").split("/"))

    def _busy(self, name: str) -> None:
        self.workspace.job = name

    def _idle(self) -> None:
        self.workspace.job = None

    def _stop_deploy(self) -> None:
        deployment = self.workspace.deployment
        if deployment and deployment.pid:
            stop_pid(deployment.pid)
            deployment.status = "stopped"
            deployment.detail = "Stopped by operator."

    def _auto_temporary_live_test(self, project) -> None:
        """Run passive checks against an ephemeral loopback-only static preview."""
        if self.workspace.cancel.is_set():
            self.socket.line("Automatic live test cancelled with the source audit; no temporary URL was started.", "dim")
            return
        if project.kind not in {"static-website", "web-frontend"}:
            self.socket.line(
                "Automatic live test skipped. This upload needs a server runtime; its code was not started.",
                "dim",
            )
            return

        started = False
        try:
            self.socket.line("Creating a temporary loopback-only URL for passive live checks.", "amber")
            self.cmd_deploy(["--limbo"])
            deployment = self.workspace.deployment
            if deployment is None or deployment.status != "running":
                self.socket.line("Automatic live test skipped because no safe temporary target started.", "dim")
                return
            started = True
            self.socket.line(
                f"Temporary test URL · {deployment.base_url} · backend-only, not a public browser link.",
                "dim",
            )
            self.socket.line(
                "Attempting passive Playwright inspection: client-side code may run in sandboxed Chromium; off-origin HTTP(S) is blocked, WebSocket/EventSource and form submission are disabled. Server-side project code remains stopped; this is not an OS egress firewall.",
                "amber",
            )
            self.cmd_pentest(["--passive"])
            self.socket.line("Automatic passive live checks complete.", "ok")
        except Exception as exc:
            self.socket.line(f"Automatic temporary live test failed: {exc.__class__.__name__}.", "med")
        finally:
            if started:
                self._stop_deploy()
                self.socket.line("Temporary URL disabled; loopback worker stopped.", "ok")


# Imported by the upload route so a job can be started without the command thread.
_socket_lock = threading.Lock()
