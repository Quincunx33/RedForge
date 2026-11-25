"""DeepCode: bounded Python AST inventory and conservative direct-call taint analysis.

Uploaded source is parsed as data only. This engine does not import or execute project code.
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from redforge.config.settings import MAX_SCAN_TEXT_BYTES
from redforge.core.language_detector import language_for
from redforge.core.textscan import read_text
from redforge.core.vulnerability import TestRecord, make_finding, redact_text, snippet
from redforge.engines.base import Engine, EngineContext, EngineResult

_REQUEST_DATA = {"args", "form", "values", "json", "data", "GET", "POST", "COOKIES", "headers", "body", "query_params", "path_params"}
_ROUTE_DECORATORS = {"route", "get", "post", "put", "patch", "delete", "api_route", "options", "head"}
_AUTH_NAMES = {
    "login_required", "auth_required", "requires_auth", "permission_required",
    "roles_required", "role_required", "jwt_required", "authorized", "require_auth",
    "authenticated", "loginrequired",
}
_AUTH_GUARDS = {
    "is_authenticated", "is_staff", "is_superuser", "is_anonymous", "has_perm",
    "has_perms", "has_permission", "check_permission", "authorize", "authorized",
    "authenticate", "verify_token", "require_auth",
}
_INDICATORS = {
    "sql": {"execute", "executemany", "executescript", "raw"},
    "command": {"system", "popen", "run", "call", "check_output", "check_call", "getoutput", "getstatusoutput"},
    "file_path": {"open", "read_text", "write_text", "read_bytes", "write_bytes", "send_file", "send_from_directory"},
    "deserialization": {"loads", "load", "unsafe_load", "full_load"},
}
_SINKS = {
    "sql": {"execute", "executemany", "executescript", "raw"},
    "command": {"system", "popen", "run", "call", "check_output", "check_call", "getoutput", "getstatusoutput"},
    "file_path": {"open", "read_text", "write_text", "read_bytes", "write_bytes", "send_file", "send_from_directory"},
    "deserialization": {"load", "loads", "unsafe_load", "full_load"},
}
_DB_RECEIVERS = {"db", "database", "conn", "connection", "cursor", "cur", "session", "engine", "client"}


@dataclass(frozen=True)
class SourceRef:
    path: str
    line: int
    kind: str
    via: tuple[str, ...] = ()


@dataclass
class FunctionInfo:
    path: str
    name: str
    qualified_name: str
    node: ast.FunctionDef | ast.AsyncFunctionDef
    class_name: str | None = None

    @property
    def key(self) -> str:
        return f"{self.path}::{self.qualified_name}"

    @property
    def parameters(self) -> list[str]:
        args = self.node.args
        return [arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs]


@dataclass
class ClassInfo:
    path: str
    name: str
    qualified_name: str
    node: ast.ClassDef


@dataclass
class FileUnit:
    path: str
    source: str
    tree: ast.Module
    functions: list[FunctionInfo] = field(default_factory=list)
    classes: list[ClassInfo] = field(default_factory=list)
    imports: dict[str, str] = field(default_factory=dict)
    module_aliases: dict[str, str] = field(default_factory=dict)


class _DefinitionVisitor(ast.NodeVisitor):
    def __init__(self, unit: FileUnit, emit) -> None:
        self.unit = unit
        self.emit = emit
        self.scopes: list[str] = []
        self.classes: list[str] = []

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        qualified = ".".join(self.scopes + [node.name])
        self.unit.classes.append(ClassInfo(self.unit.path, node.name, qualified, node))
        self.emit("CLASS_DISCOVERED", {
            "path": self.unit.path, "class": node.name, "qualified_name": qualified,
            "line": node.lineno, "end_line": getattr(node, "end_lineno", node.lineno),
            "confidence": "high", "parser": "python-stdlib-ast",
        })
        self.scopes.append(node.name)
        self.classes.append(node.name)
        self.generic_visit(node)
        self.classes.pop()
        self.scopes.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._function(node)

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        qualified = ".".join(self.scopes + [node.name])
        info = FunctionInfo(self.unit.path, node.name, qualified, node, ".".join(self.classes) if self.classes else None)
        self.unit.functions.append(info)
        self.emit("FUNCTION_DISCOVERED", {
            "path": self.unit.path, "function": node.name, "qualified_name": qualified,
            "line": node.lineno, "end_line": getattr(node, "end_lineno", node.lineno),
            "async": isinstance(node, ast.AsyncFunctionDef), "parameters": info.parameters,
            "confidence": "high", "parser": "python-stdlib-ast",
        })
        self.scopes.append(node.name)
        self.generic_visit(node)
        self.scopes.pop()


class DeepCodeEngine(Engine):
    name = "deepcode"
    category = "deepcode"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        files = list(getattr(ctx.project, "files", []))
        python_items = [item for item in files if (item.language or language_for(Path(item.path))) == "python"]
        unsupported: dict[str, int] = {}
        for item in files:
            language = item.language or language_for(Path(item.path))
            if language and language != "python" and not item.binary:
                unsupported[language] = unsupported.get(language, 0) + 1
        for language, count in sorted(unsupported.items()):
            detail = f"DeepCode did not parse {count} {language} file(s): no {language} parser is implemented; only Python stdlib AST is supported."
            result.limitations.append(detail)
            ctx.emit_event("DEEPCODE_LANGUAGE_UNSUPPORTED", {
                "engine": self.name, "language": language, "files": count,
                "status": "not_analyzed", "reason": "no language-specific parser implemented",
            })
        if not python_items:
            detail = "DeepCode Python AST analysis not applicable: no recognized Python files were present."
            result.limitations.append(detail)
            result.tests.append(TestRecord("deepcode-python-ast", "not_applicable", detail, "deepcode"))
            return result

        units: dict[str, FileUnit] = {}
        parse_failures = 0
        for index, item in enumerate(python_items):
            if not ctx.checkpoint():
                result.limitations.append("DeepCode cancelled before all Python files were analyzed.")
                ctx.emit_event("DEEPCODE_ANALYSIS_CANCELLED", {
                    "stage": "file_parse", "files_parsed": len(units),
                    "files_total": len(python_items), "status": "partial_not_tested",
                })
                break
            path = str(item.path)
            if item.binary or item.size > MAX_SCAN_TEXT_BYTES:
                result.limitations.append(f"DeepCode skipped {path}: binary or over the {MAX_SCAN_TEXT_BYTES}-byte Python source limit.")
                ctx.emit_event("DEEPCODE_FILE_SKIPPED", {
                    "path": path, "reason": "binary or over configured source size limit",
                    "size": item.size, "limit": MAX_SCAN_TEXT_BYTES,
                })
                continue
            try:
                root = Path(ctx.project.root).resolve(strict=True)
                source_path = (root / path).resolve(strict=True)
                source_path.relative_to(root)
            except (OSError, RuntimeError, ValueError):
                result.limitations.append(f"DeepCode rejected {path}: source is missing or escapes the project root.")
                ctx.emit_event("DEEPCODE_FILE_SKIPPED", {"path": path, "reason": "missing or outside project root"})
                continue
            source = read_text(source_path, MAX_SCAN_TEXT_BYTES)
            if source is None:
                result.limitations.append(f"DeepCode could not read Python source {path}; it was not analyzed.")
                ctx.emit_event("DEEPCODE_FILE_SKIPPED", {"path": path, "reason": "unreadable or unsupported text encoding"})
                continue
            try:
                tree = ast.parse(source, filename=path)
            except (SyntaxError, ValueError) as exc:
                parse_failures += 1
                line = getattr(exc, "lineno", None)
                message = f"DeepCode could not parse {path} as Python AST; this file was not analyzed beyond syntax parsing."
                result.limitations.append(message)
                ctx.emit_event("DEEPCODE_PARSE_FAILED", {
                    "path": path, "line": line, "error": exc.__class__.__name__,
                    "evidence": snippet(source, line), "status": "not_analyzed",
                })
                continue
            unit = FileUnit(path, source, tree)
            units[path] = unit
            _collect_imports(unit)
            _DefinitionVisitor(unit, ctx.emit_event).visit(tree)
            ctx.emit_event("DEEPCODE_FILE_PARSED", {
                "engine": self.name, "path": path, "language": "python",
                "parser": "python-stdlib-ast", "line_count": len(source.splitlines()),
                "classes": len(unit.classes), "functions": len(unit.functions),
                "file_index": index + 1, "files_total": len(python_items),
            })
            ctx.emit_code_range(path, "python", source, analysis_scope="deepcode_python_ast")

        if units:
            functions = {info.key: info for unit in units.values() for info in unit.functions}
            class_index = {f"{unit.path}::{cls.qualified_name}": cls for unit in units.values() for cls in unit.classes}
            complete = _emit_call_graph(units, functions, class_index, ctx)
            if complete:
                complete = _emit_syntax_signals(units, ctx)
            if complete:
                findings, complete = _trace_taint(units, functions, ctx)
                result.findings.extend(findings)
            if complete:
                result.tests.append(TestRecord(
                    "deepcode-python-ast", "executed",
                    f"Parsed {len(units)} Python file(s) with stdlib AST; inventoried "
                    f"{sum(len(u.classes) for u in units.values())} class(es) and "
                    f"{sum(len(u.functions) for u in units.values())} function(s). "
                    "Direct-call resolution and simple taint propagation are conservative and syntax-only.",
                    "deepcode",
                ))
            else:
                detail = "DeepCode paused or cancelled during interprocedural analysis; emitted evidence/findings are partial and no complete result is claimed."
                result.limitations.append(detail)
                result.tests.append(TestRecord("deepcode-python-ast", "not_tested", detail, "deepcode"))
        elif not parse_failures:
            result.tests.append(TestRecord("deepcode-python-ast", "not_tested", "No Python source file could be read and analyzed.", "deepcode"))
        else:
            result.tests.append(TestRecord(
                "deepcode-python-ast", "not_tested",
                f"Python AST analysis did not complete: {parse_failures} Python file(s) failed parsing and no other file was analyzable.",
                "deepcode",
            ))
        return result


def _module_name(path: str) -> str:
    parts = list(Path(path).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _collect_imports(unit: FileUnit) -> None:
    package = _module_name(unit.path).split(".")[:-1]
    for node in ast.walk(unit.tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                target = alias.name if alias.asname else alias.name.split(".")[0]
                unit.module_aliases[local] = target
        elif isinstance(node, ast.ImportFrom):
            module_parts = list(package)
            if node.level:
                trim = max(node.level - 1, 0)
                module_parts = module_parts[:max(0, len(module_parts) - trim)]
            if node.module:
                module_parts.extend(node.module.split("."))
            module = ".".join(part for part in module_parts if part)
            for alias in node.names:
                if alias.name == "*":
                    continue
                unit.imports[alias.asname or alias.name] = f"{module}.{alias.name}" if module else alias.name


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _resolve_call(unit: FileUnit, caller: FunctionInfo, call: ast.Call,
                  functions: dict[str, FunctionInfo], classes: dict[str, ClassInfo]) -> tuple[str | None, list[str], str]:
    target = _dotted(call.func)
    if not target:
        return None, [], "dynamic or computed call target is not statically resolvable"
    candidates: list[str] = []
    if isinstance(call.func, ast.Name):
        local = [info.key for info in unit.functions if info.name == target and
                 (info.qualified_name.rsplit(".", 1)[0] if "." in info.qualified_name else "") ==
                 (caller.qualified_name.rsplit(".", 1)[0] if "." in caller.qualified_name else "")]
        if not local:
            local = [info.key for info in unit.functions if info.name == target and "." not in info.qualified_name]
        candidates = local
        if not candidates and target in unit.imports:
            imported = unit.imports[target]
            module, _, symbol = imported.rpartition(".")
            candidates = [info.key for info in functions.values()
                          if info.name == symbol and _module_name(info.path) == module]
    elif isinstance(call.func, ast.Attribute):
        parts = target.split(".")
        if parts[0] in {"self", "cls"} and caller.class_name and len(parts) == 2:
            candidates = [info.key for info in unit.functions if info.name == parts[1] and info.class_name == caller.class_name]
        elif parts[0] in unit.module_aliases and len(parts) >= 2:
            module = ".".join([unit.module_aliases[parts[0]], *parts[1:-1]])
            candidates = [info.key for info in functions.values() if info.name == parts[-1] and _module_name(info.path) == module]
    if len(candidates) == 1:
        return candidates[0], candidates, "unique local definition or explicit project import"
    if len(candidates) > 1:
        return None, candidates, "multiple static candidates; edge intentionally unresolved"
    return None, [], "no local or explicit project-import definition; external/dynamic call not resolved"


def _emit_call_graph(units: dict[str, FileUnit], functions: dict[str, FunctionInfo], classes: dict[str, ClassInfo], ctx: EngineContext) -> bool:
    for unit in units.values():
        for caller in unit.functions:
            if not ctx.checkpoint():
                ctx.emit_event("DEEPCODE_ANALYSIS_CANCELLED", {
                    "stage": "call_graph", "functions_processed": caller.qualified_name,
                    "status": "partial_not_tested",
                })
                return False
            for call in _calls_owned_by(caller.node):
                if not ctx.checkpoint():
                    ctx.emit_event("DEEPCODE_ANALYSIS_CANCELLED", {
                        "stage": "call_graph", "functions_processed": caller.qualified_name,
                        "status": "partial_not_tested",
                    })
                    return False
                target, candidates, reason = _resolve_call(unit, caller, call, functions, classes)
                line = getattr(call, "lineno", None)
                ctx.emit_event("DEEPCODE_CALL_EDGE", {
                    "path": caller.path, "caller": caller.qualified_name,
                    "caller_key": caller.key, "target_expression": _dotted(call.func),
                    "line": line, "resolution": "resolved" if target else ("ambiguous" if candidates else "unresolved"),
                    "callee_key": target, "candidates": candidates[:12], "resolution_note": reason,
                    "confidence": "high" if target else "low",
                })
    return True


def _calls_owned_by(root: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.Call]:
    found: list[ast.Call] = []
    class Visitor(ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            if node is root:
                for child in node.body:
                    self.visit(child)
        def visit_AsyncFunctionDef(self, node):
            if node is root:
                for child in node.body:
                    self.visit(child)
        def visit_Lambda(self, node):
            return
        def visit_Call(self, node):
            found.append(node)
            self.generic_visit(node)
    Visitor().visit(root)
    return found


def _emit_syntax_signals(units: dict[str, FileUnit], ctx: EngineContext) -> bool:
    for unit in units.values():
        for info in unit.functions:
            if not ctx.checkpoint():
                ctx.emit_event("DEEPCODE_ANALYSIS_CANCELLED", {
                    "stage": "syntax_signals", "path": info.path,
                    "status": "partial_not_tested",
                })
                return False
            decorators = [_dotted(item.func if isinstance(item, ast.Call) else item) for item in info.node.decorator_list]
            routes = [value for value in decorators if value.split(".")[-1].lower() in _ROUTE_DECORATORS]
            auth = [value for value in decorators if value.split(".")[-1].lower() in _AUTH_NAMES]
            guards = _auth_guard_syntax(info.node)
            if routes:
                ctx.emit_event("DEEPCODE_ROUTE_SYNTAX", {
                    "path": info.path, "function": info.qualified_name, "line": info.node.lineno,
                    "decorators": routes[:8], "confidence": "medium",
                    "evidence": snippet(unit.source, info.node.lineno),
                    "scope_note": "Decorator syntax was observed; routing/runtime behavior was not verified.",
                })
            if routes or auth or guards:
                ctx.emit_event("DEEPCODE_AUTH_SYNTAX", {
                    "path": info.path, "function": info.qualified_name, "line": info.node.lineno,
                    "route_decorators": routes[:8], "auth_decorators": auth[:8], "guard_syntax": guards[:12],
                    "signal": "common_auth_syntax_present" if auth or guards else "no_common_auth_syntax_seen",
                    "confidence": "medium" if auth or guards else "low",
                    "evidence": snippet(unit.source, info.node.lineno),
                    "scope_note": "Syntax inventory only; it neither proves enforcement nor proves missing authorization.",
                })
        for node in ast.walk(unit.tree):
            if not ctx.checkpoint():
                ctx.emit_event("DEEPCODE_ANALYSIS_CANCELLED", {
                    "stage": "syntax_signals", "path": unit.path,
                    "status": "partial_not_tested",
                })
                return False
            if not isinstance(node, ast.Call):
                continue
            dotted = _dotted(node.func)
            leaf = dotted.split(".")[-1]
            category = _indicator_category(dotted, leaf)
            if category:
                line = getattr(node, "lineno", None)
                ctx.emit_event("DEEPCODE_SECURITY_INDICATOR", {
                    "path": unit.path, "line": line, "category": category,
                    "call": dotted, "confidence": "medium" if category == "deserialization" else "low",
                    "evidence": snippet(unit.source, line),
                    "note": "AST call-shape indicator only; data flow, exploitability, and runtime behavior are not established.",
                })
    return True


def _auth_guard_syntax(root: ast.FunctionDef | ast.AsyncFunctionDef) -> list[dict]:
    found: list[dict] = []

    class Visitor(ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            if node is root:
                for child in node.body:
                    self.visit(child)

        def visit_AsyncFunctionDef(self, node):
            if node is root:
                for child in node.body:
                    self.visit(child)

        def visit_Lambda(self, node):
            return

        def visit_Call(self, node):
            target = _dotted(node.func)
            if target.split(".")[-1].lower() in _AUTH_GUARDS:
                found.append({"expression": target, "line": getattr(node, "lineno", None)})
            self.generic_visit(node)

        def visit_Attribute(self, node):
            if node.attr.lower() in _AUTH_GUARDS:
                found.append({"expression": _dotted(node), "line": getattr(node, "lineno", None)})
            self.generic_visit(node)

    Visitor().visit(root)
    unique: dict[tuple[str, int | None], dict] = {}
    for item in found:
        unique.setdefault((item["expression"], item["line"]), item)
    return list(unique.values())[:12]


def _indicator_category(dotted: str, leaf: str) -> str | None:
    if leaf in _INDICATORS["deserialization"] and any(token in dotted.lower() for token in ("pickle.", "yaml.", "marshal.", "dill.", "shelve.")):
        return "deserialization"
    if leaf in _INDICATORS["command"] and (dotted.startswith("os.") or dotted.startswith("subprocess.")):
        return "command"
    if leaf in _INDICATORS["file_path"] and (dotted in {"open", "Path.open", "pathlib.Path", "send_file", "send_from_directory"} or dotted.startswith(("os.", "pathlib."))):
        return "file_path"
    if leaf in _INDICATORS["sql"]:
        return "sql"
    return None


def _request_source(node: ast.AST) -> bool:
    dotted = _dotted(node)
    parts = dotted.split(".")
    if len(parts) < 2 or parts[0] not in {"request", "req"}:
        return False
    return any(part in _REQUEST_DATA for part in parts[1:])


def _source_kind(call: ast.Call) -> str | None:
    dotted = _dotted(call.func)
    if dotted in {"input", "builtins.input", "raw_input"}:
        return "interactive_input"
    if _request_source(call.func):
        return "request_data"
    return None


def _taint_sink(call: ast.Call) -> str | None:
    dotted = _dotted(call.func)
    leaf = dotted.split(".")[-1]
    if leaf in _SINKS["deserialization"] and any(token in dotted.lower() for token in ("pickle.", "yaml.", "marshal.", "dill.", "shelve.")):
        return "deserialization"
    if leaf in _SINKS["command"] and (dotted.startswith("os.") or dotted.startswith("subprocess.")):
        return "command"
    if leaf in _SINKS["file_path"] and (dotted in {"open", "Path.open", "pathlib.Path", "send_file", "send_from_directory"} or dotted.startswith(("os.", "pathlib."))):
        return "file_path"
    receiver = dotted.rpartition(".")[0].split(".")[-1].lower()
    if leaf in _SINKS["sql"] and (leaf in {"raw", "executescript"} or receiver in _DB_RECEIVERS):
        return "sql"
    return None


def _uses_bound_sql_values(call: ast.Call, info: FunctionInfo) -> bool:
    """Recognize a known placeholder query whose values are passed separately."""
    if not call.args:
        return False
    has_values = len(call.args) >= 2 or any(
        keyword.arg in {"params", "parameters", "values"} for keyword in call.keywords
    )
    if not has_values:
        return False

    query = call.args[0]
    template = query.value if isinstance(query, ast.Constant) and isinstance(query.value, str) else None
    if template is None and isinstance(query, ast.Name):
        assignments = []
        for statement in info.node.body:
            value = None
            targets = []
            if isinstance(statement, ast.Assign):
                targets, value = statement.targets, statement.value
            elif isinstance(statement, ast.AnnAssign):
                targets, value = [statement.target], statement.value
            elif isinstance(statement, ast.AugAssign):
                targets = [statement.target]
            if any(isinstance(target, ast.Name) and target.id == query.id for target in targets):
                assignments.append(value)
        if len(assignments) == 1 and isinstance(assignments[0], ast.Constant) and isinstance(assignments[0].value, str):
            template = assignments[0].value

    return bool(template and re.search(r"(?:\?|%s|\$\d+|:[A-Za-z_]\w*)", template))


def _trace_taint(units: dict[str, FileUnit], functions: dict[str, FunctionInfo], ctx: EngineContext) -> tuple[list, bool]:
    # Each function parameter is tainted only when an observed source-derived actual
    # argument reaches it through an unambiguous direct project call.
    incoming: dict[str, dict[int, SourceRef]] = {key: {} for key in functions}
    processed: dict[str, dict[int, SourceRef]] = {key: {} for key in functions}
    queue: list[str] = []
    queued: set[str] = set()
    for key in functions:
        queue.append(key)
        queued.add(key)
    findings: dict[tuple[str, str, int, str], object] = {}
    indicator_seen: set[tuple[str, int, str]] = set()
    steps = 0
    max_steps = max(1000, len(functions) * 100)
    while queue and steps < max_steps:
        if not ctx.checkpoint():
            ctx.emit_event("DEEPCODE_ANALYSIS_CANCELLED", {
                "stage": "taint_worklist", "steps": steps,
                "remaining_functions": len(queue), "status": "partial_not_tested",
            })
            return list(findings.values()), False
        steps += 1
        key = queue.pop(0)
        queued.discard(key)
        info = functions[key]
        unit = units[info.path]
        prior = processed[key]
        delta = {index: ref for index, ref in incoming[key].items() if prior.get(index) != ref}
        if not delta and prior:
            continue
        processed[key] = dict(incoming[key])
        parameter_refs = {name: incoming[key][i] for i, name in enumerate(info.parameters) if i in incoming[key]}
        flow = _FunctionFlow(unit, info, functions, parameter_refs, ctx)
        function_complete = flow.run()
        for target_key, arg_refs, call_line, call_text in flow.transfers:
            if not ctx.checkpoint():
                function_complete = False
                break
            target = functions.get(target_key)
            if not target:
                continue
            changed = False
            for parameter_index, reference in arg_refs.items():
                if parameter_index >= len(target.parameters):
                    continue
                old = incoming[target_key].get(parameter_index)
                propagated = SourceRef(reference.path, reference.line, reference.kind,
                                       (reference.via + (f"{info.path}:{call_line} -> {target.key}",))[-8:])
                if old is None:
                    incoming[target_key][parameter_index] = propagated
                    changed = True
            if changed and target_key not in queued:
                queue.append(target_key)
                queued.add(target_key)
        for category, ref, sink_call, line in flow.sinks:
            if not ctx.checkpoint():
                function_complete = False
                break
            identity = (category, unit.path, line, info.key)
            rule_id = {
                "sql": "DC-PY-TAINT-SQL-001", "command": "DC-PY-TAINT-CMD-001",
                "file_path": "DC-PY-TAINT-PATH-001", "deserialization": "DC-PY-TAINT-DESER-001",
            }[category]
            titles = {
                "sql": "Request-derived data reaches a SQL execution call",
                "command": "Request-derived data reaches an OS command call",
                "file_path": "Request-derived data reaches a file-path operation",
                "deserialization": "Request-derived data reaches a deserialization call",
            }
            safe_evidence = redact_text(snippet(unit.source, line))
            trace = [f"source {ref.path}:{ref.line} ({ref.kind})", *ref.via, f"sink {unit.path}:{line} ({sink_call})"]
            # Same-function traces are observable analysis events, but baseline SAST
            # already reports those patterns. DeepCode findings add only supported
            # interprocedural flows rather than duplicating those SAST results.
            if ref.via and identity not in findings:
                findings[identity] = make_finding(
                title=titles[category], severity="high" if category in {"sql", "command", "deserialization"} else "medium",
                cwe={"sql": "CWE-89", "command": "CWE-78", "file_path": "CWE-22", "deserialization": "CWE-502"}[category],
                file=unit.path, line=line,
                evidence=f"{safe_evidence} | supported simple taint path: " + " -> ".join(trace),
                explanation="A recognized request/input source was propagated through simple assignments and unambiguous direct Python calls to this syntactic sink. This is a static potential, not runtime proof; implicit flows, complex containers, reflection, aliases, and sanitization semantics are not modeled.",
                impact="If the source is attacker-controlled and reaches the operation without an effective context-appropriate control, the corresponding injection or unsafe-file/deserialization behavior may be possible.",
                    confidence="medium", remediation="Validate and constrain untrusted input; use parameterized SQL, fixed command arguments, confined server-generated paths, or a safe data-only serialization format as appropriate.",
                    status="potential", engine="deepcode", phase="source", rule_id=rule_id, verification="source_only",
                )
            ctx.emit_event("DEEPCODE_TAINT_FLOW", {
                "path": unit.path, "function": info.qualified_name, "source_path": ref.path,
                "source_line": ref.line, "source_kind": ref.kind, "sink": sink_call,
                "sink_line": line, "category": category, "call_path": list(ref.via),
                "resolution": "unambiguous direct calls only", "confidence": "medium",
                "evidence": f"{ref.path}:{ref.line} -> {unit.path}:{line}: {redact_text(snippet(unit.source, line))}",
            })
        if not function_complete:
            ctx.emit_event("DEEPCODE_ANALYSIS_CANCELLED", {
                "stage": "taint_function", "path": info.path,
                "function": info.qualified_name, "status": "partial_not_tested",
            })
            return list(findings.values()), False
    if queue:
        ctx.emit_event("DEEPCODE_ANALYSIS_LIMIT", {"reason": "interprocedural worklist bound reached", "remaining_functions": len(queue)})
        return list(findings.values()), False
    return list(findings.values()), True


class _FunctionFlow:
    def __init__(self, unit: FileUnit, info: FunctionInfo, functions: dict[str, FunctionInfo], parameter_refs: dict[str, SourceRef], ctx: EngineContext) -> None:
        self.unit, self.info, self.functions, self.ctx = unit, info, functions, ctx
        self.variables = dict(parameter_refs)
        self.transfers: list[tuple[str, dict[int, SourceRef], int, str]] = []
        self.sinks: list[tuple[str, SourceRef, str, int]] = []
        self.cancelled = False

    def run(self) -> bool:
        self._statements(self.info.node.body)
        return not self.cancelled

    def _statements(self, nodes: list[ast.stmt]) -> None:
        for node in nodes:
            if self.cancelled or not self.ctx.checkpoint():
                self.cancelled = True
                return
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(node, ast.Assign):
                refs = self._expression(node.value)
                for target in node.targets:
                    self._assign(target, refs)
            elif isinstance(node, ast.AnnAssign):
                refs = self._expression(node.value) if node.value else {}
                self._assign(node.target, refs)
            elif isinstance(node, ast.AugAssign):
                refs = self._expression(node.value)
                refs = _merge_refs(refs, self._expression(node.target))
                self._assign(node.target, refs)
            elif isinstance(node, (ast.If, ast.While)):
                self._expression(node.test)
                before = dict(self.variables)
                self._statements(node.body)
                left = dict(self.variables)
                self.variables = dict(before)
                self._statements(node.orelse)
                self.variables = _merge_variable_maps(left, self.variables)
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                refs = self._expression(node.iter)
                self._assign(node.target, refs)
                before = dict(self.variables)
                self._statements(node.body)
                self._statements(node.orelse)
                self.variables = _merge_variable_maps(before, self.variables)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    refs = self._expression(item.context_expr)
                    if item.optional_vars:
                        self._assign(item.optional_vars, refs)
                self._statements(node.body)
            elif isinstance(node, ast.Try):
                before = dict(self.variables)
                self._statements(node.body)
                branches = [dict(self.variables)]
                for handler in node.handlers:
                    self.variables = dict(before)
                    self._statements(handler.body)
                    branches.append(dict(self.variables))
                self.variables = dict(before)
                self._statements(node.orelse)
                branches.append(dict(self.variables))
                self.variables = _merge_many_maps(branches)
                self._statements(node.finalbody)
            elif isinstance(node, (ast.Return, ast.Expr, ast.Assert, ast.Raise)):
                value = getattr(node, "value", None)
                if value is not None:
                    self._expression(value)
                test = getattr(node, "test", None)
                if test is not None:
                    self._expression(test)
            else:
                # Visit expressions in statements we do not model for assignment. Their
                # calls can still be observed, but unknown constructs do not create taint.
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        self._expression(child)

    def _assign(self, target: ast.AST, refs: dict[tuple[str, int, str], SourceRef]) -> None:
        if isinstance(target, ast.Name):
            if refs:
                self.variables[target.id] = next(iter(refs.values()))
                ref = self.variables[target.id]
                self.ctx.emit_event("DEEPCODE_TAINT_PROPAGATED", {
                    "path": self.unit.path, "function": self.info.qualified_name,
                    "variable": target.id, "line": getattr(target, "lineno", None),
                    "source_path": ref.path, "source_line": ref.line, "confidence": "medium",
                    "reason": "name-based value propagation through a simple assignment",
                })
            else:
                self.variables.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for child in target.elts:
                self._assign(child, refs)

    def _expression(self, node: ast.AST | None) -> dict[tuple[str, int, str], SourceRef]:
        if node is None:
            return {}
        if self.cancelled or not self.ctx.checkpoint():
            self.cancelled = True
            return {}
        if isinstance(node, ast.Name):
            ref = self.variables.get(node.id)
            return {_ref_key(ref): ref} if ref else {}
        if isinstance(node, ast.Attribute):
            if _request_source(node):
                ref = SourceRef(self.unit.path, getattr(node, "lineno", 1), "request_data")
                self.ctx.emit_event("DEEPCODE_TAINT_SOURCE", {
                    "path": self.unit.path, "line": ref.line, "function": self.info.qualified_name,
                    "source_kind": ref.kind, "expression": _dotted(node), "confidence": "medium",
                })
                return {_ref_key(ref): ref}
            return self._expression(node.value)
        if isinstance(node, ast.Call):
            refs: dict[tuple[str, int, str], SourceRef] = {}
            for child in ast.iter_child_nodes(node):
                refs = _merge_refs(refs, self._expression(child))
            source_kind = _source_kind(node)
            if source_kind:
                ref = SourceRef(self.unit.path, getattr(node, "lineno", 1), source_kind)
                refs[_ref_key(ref)] = ref
                self.ctx.emit_event("DEEPCODE_TAINT_SOURCE", {
                    "path": self.unit.path, "line": ref.line, "function": self.info.qualified_name,
                    "source_kind": source_kind, "expression": _dotted(node.func), "confidence": "medium",
                })
            category = _taint_sink(node)
            sink_refs: dict[tuple[str, int, str], SourceRef] = {}
            for arg in node.args:
                sink_refs = _merge_refs(sink_refs, self._expression_shallow(arg))
            for keyword in node.keywords:
                sink_refs = _merge_refs(sink_refs, self._expression_shallow(keyword.value))
            if category and sink_refs and not (
                category == "sql" and _uses_bound_sql_values(node, self.info)
            ):
                line = getattr(node, "lineno", 1)
                ref = next(iter(sink_refs.values()))
                self.sinks.append((category, ref, _dotted(node.func), line))
            target, candidates, reason = _resolve_call(self.unit, self.info, node, self.functions, {})
            if target and target in self.functions:
                params = self.functions[target].parameters
                call_target = _dotted(node.func)
                implicit_receiver = 1 if call_target.startswith(("self.", "cls.")) else 0
                args_refs: dict[int, SourceRef] = {}
                for index, arg in enumerate(node.args):
                    parameter_index = index + implicit_receiver
                    if parameter_index < len(params):
                        actual = self._expression_shallow(arg)
                        if actual:
                            args_refs[parameter_index] = next(iter(actual.values()))
                for keyword in node.keywords:
                    if keyword.arg in params:
                        index = params.index(keyword.arg)
                        actual = self._expression_shallow(keyword.value)
                        if actual:
                            args_refs[index] = next(iter(actual.values()))
                if args_refs:
                    self.transfers.append((target, args_refs, getattr(node, "lineno", 1), _dotted(node.func)))
            return refs
        refs: dict[tuple[str, int, str], SourceRef] = {}
        for child in ast.iter_child_nodes(node):
            refs = _merge_refs(refs, self._expression(child))
        return refs

    def _expression_shallow(self, node: ast.AST) -> dict[tuple[str, int, str], SourceRef]:
        # Same supported value operations, with ordinary call handling disabled only
        # in the sense that nested calls still get inspected for real source/sink sites.
        return self._expression(node)


def _ref_key(ref: SourceRef) -> tuple[str, int, str]:
    return ref.path, ref.line, ref.kind


def _merge_refs(*maps: dict[tuple[str, int, str], SourceRef]) -> dict[tuple[str, int, str], SourceRef]:
    merged: dict[tuple[str, int, str], SourceRef] = {}
    for item in maps:
        merged.update(item)
    return merged


def _merge_variable_maps(left: dict[str, SourceRef], right: dict[str, SourceRef]) -> dict[str, SourceRef]:
    return {name: left.get(name) or right[name] for name in left.keys() | right.keys() if name in left or name in right}


def _merge_many_maps(items: list[dict[str, SourceRef]]) -> dict[str, SourceRef]:
    result: dict[str, SourceRef] = {}
    for item in items:
        result = _merge_variable_maps(result, item)
    return result
