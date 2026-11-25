"""Language-aware Python SAST using the stdlib AST. Not a regex pass."""

from __future__ import annotations

import ast

from redforge.core.vulnerability import Finding, make_finding, snippet

_SQL_METHODS = {"execute", "executemany", "executescript", "raw"}
_SUBPROCESS = {"run", "call", "Popen", "check_output", "check_call", "getoutput", "getstatusoutput"}
_YAML_LOAD = {"load", "unsafe_load", "full_load"}
_REQUEST_MARKERS = ("request.", "request")


def analyze_python(path: str, source: str, emit=None) -> list[Finding]:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        if emit:
            emit("PYTHON_PARSE_FAILED", {"path": path, "line": exc.lineno})
        return [make_finding(
            title="Python file could not be parsed",
            severity="informational",
            cwe=None,
            file=path,
            line=exc.lineno,
            evidence=snippet(source, exc.lineno),
            explanation="The AST parser rejected this file, so Python-aware checks did not run on it.",
            impact="Issues in this file may have been missed.",
            confidence="high",
            remediation="Fix the syntax error and re-run the source audit.",
            status="not_tested",
            engine="sast",
            phase="source",
            rule_id="PY-PARSE-001",
            verification="not_tested",
        )]
    findings: list[Finding] = []
    functions = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    if emit:
        emit("PYTHON_AST_PARSED", {"path": path, "function_count": len(functions)})
        for function in functions:
            emit("FUNCTION_DISCOVERED", {
                "path": path,
                "function": function.name,
                "line": function.lineno,
                "end_line": getattr(function, "end_lineno", function.lineno),
                "async": isinstance(function, ast.AsyncFunctionDef),
            })
        _emit_call_graph(path, functions, emit)
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            findings.extend(_scan_block(path, source, node, emit=emit))
        else:
            findings.extend(_scan_block(path, source, node, module_level=True, emit=emit))
    if emit:
        emit("RULE_EXECUTED", {
            "path": path,
            "rule_id": "PY-AST-CALL-SINK-ANALYSIS",
            "outcome": "completed",
            "call_nodes_analyzed": sum(isinstance(node, ast.Call) for node in ast.walk(tree)),
            "engine": "python_ast",
        })
    unique: dict[str, Finding] = {}
    for finding in findings:
        unique.setdefault(finding.id, finding)
    return list(unique.values())


def _emit_call_graph(path: str, functions: list[ast.AST], emit) -> None:
    known = {node.name: node for node in functions}
    roots = []
    edges: dict[str, set[str]] = {name: set() for name in known}
    for function in functions:
        decorators = [
            _dotted(item.func if isinstance(item, ast.Call) else item)
            for item in function.decorator_list
        ]
        is_route = any(item.split(".")[-1] in {"route", "get", "post", "put", "patch", "delete"} for item in decorators)
        if is_route:
            roots.append(function.name)
            auth_names = {
                "login_required", "auth_required", "requires_auth", "permission_required",
                "roles_required", "jwt_required", "authorized", "require_auth",
            }
            auth = [item for item in decorators if item.split(".")[-1].lower() in auth_names]
            emit("AUTH_SIGNAL_INSPECTED", {
                "path": path,
                "function": function.name,
                "line": function.lineno,
                "signal": "common_auth_decorator_present" if auth else "no_common_auth_decorator_seen",
                "decorators": decorators[:8],
                "scope_note": "Syntax inventory only; it does not prove authorization is enforced or missing.",
            })
        for call in _owned_calls(function):
            target = _dotted(call.func)
            if target in known:
                edges[function.name].add(target)
                emit("CALL_GRAPH_EDGE", {
                    "path": path,
                    "caller": function.name,
                    "callee": target,
                    "line": getattr(call, "lineno", None),
                    "resolution": "direct local function-name match",
                })
    seen: set[str] = set()
    queue = list(dict.fromkeys(roots))
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        seen.add(name)
        emit("CALL_GRAPH_TRAVERSAL", {
            "path": path,
            "function": name,
            "root": name in roots,
            "reachable_local_calls": sorted(edges.get(name, set())),
            "resolution": "static direct-call reachability from discovered route decorators",
        })
        queue.extend(sorted(edges.get(name, set()) - seen))


def _owned_calls(function: ast.AST) -> list[ast.Call]:
    class Visitor(ast.NodeVisitor):
        def __init__(self, root):
            self.root = root
            self.calls = []

        def visit_FunctionDef(self, node):
            if node is self.root:
                self.generic_visit(node)

        def visit_AsyncFunctionDef(self, node):
            if node is self.root:
                self.generic_visit(node)

        def visit_Call(self, node):
            self.calls.append(node)
            self.generic_visit(node)

    visitor = Visitor(function)
    visitor.visit(function)
    return visitor.calls


def _scan_block(path: str, source: str, node: ast.AST, module_level: bool = False, emit=None) -> list[Finding]:
    dynamic: set[str] = set()
    tainted: set[str] = set()
    nodes = node.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else [node]
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        route_decorators = {"route", "get", "post", "put", "patch", "delete"}
        is_route_handler = any(
            _dotted(decorator.func if isinstance(decorator, ast.Call) else decorator).split(".")[-1]
            in route_decorators
            for decorator in node.decorator_list
        )
        for arg in list(node.args.args) + list(node.args.kwonlyargs):
            if arg.arg in {"request", "req", "user_input", "filename", "cmd", "query"} or (
                is_route_handler and arg.arg in {"url", "path"}
            ):
                tainted.add(arg.arg)
                dynamic.add(arg.arg)
                if emit:
                    emit("TAINT_SOURCE_IDENTIFIED", {
                        "path": path,
                        "variable": arg.arg,
                        "line": getattr(arg, "lineno", getattr(node, "lineno", None)),
                        "source_kind": "request-like function argument",
                        "function": getattr(node, "name", "module"),
                    })
    return _scan_nodes(path, source, nodes, dynamic, tainted, emit=emit)


def _scan_nodes(path: str, source: str, nodes: list[ast.AST], dynamic: set[str], tainted: set[str] | None = None, emit=None) -> list[Finding]:
    tainted = tainted if tainted is not None else set()
    findings: list[Finding] = []
    for node in nodes:
        for child in ast.walk(node):
            if isinstance(child, ast.Assign):
                dyn = _dynamic(child.value, dynamic)
                taint = _tainted(child.value, tainted)
                if emit and taint:
                    for source_node in _taint_sources(child.value):
                        emit("TAINT_SOURCE_IDENTIFIED", {
                            "path": path,
                            "line": getattr(source_node, "lineno", getattr(child, "lineno", None)),
                            "source_kind": "input() or request-derived expression",
                            "expression": _dotted(source_node.func) if isinstance(source_node, ast.Call) else _dotted(source_node),
                        })
                for target in child.targets:
                    if isinstance(target, ast.Name):
                        if dyn:
                            dynamic.add(target.id)
                        else:
                            dynamic.discard(target.id)
                        if taint:
                            tainted.add(target.id)
                            if emit:
                                emit("TAINT_PROPAGATED", {
                                    "path": path,
                                    "variable": target.id,
                                    "line": getattr(child, "lineno", None),
                                    "reason": "right-hand expression contains a tracked source",
                                })
                        elif not dyn:
                            tainted.discard(target.id)
            elif isinstance(child, ast.AnnAssign) and isinstance(child.target, ast.Name) and child.value is not None:
                if _dynamic(child.value, dynamic):
                    dynamic.add(child.target.id)
                if _tainted(child.value, tainted):
                    tainted.add(child.target.id)
                    if emit:
                        emit("TAINT_PROPAGATED", {
                            "path": path,
                            "variable": child.target.id,
                            "line": getattr(child, "lineno", None),
                            "reason": "annotated assignment contains a tracked source",
                        })
            elif isinstance(child, ast.Call):
                func = _dotted(child.func)
                leaf = func.split(".")[-1]
                if emit and _is_sanitizer_candidate(func, leaf):
                    emit("SANITIZER_CANDIDATE", {
                        "path": path,
                        "line": getattr(child, "lineno", None),
                        "call": func,
                        "note": "Name-based candidate only; sanitizer behavior and taint removal were not verified.",
                    })
                findings.extend(_call(path, source, child, dynamic, tainted, emit=emit))
    return findings


def _dynamic(node: ast.AST, dynamic: set[str]) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod, ast.BitOr)):
        return True
    if isinstance(node, ast.Name) and node.id in dynamic:
        return True
    if isinstance(node, ast.Call):
        func = _dotted(node.func)
        if func.endswith(".format") or func in {"eval", "exec"}:
            return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(_dynamic(item, dynamic) for item in node.elts)
    return False


def _tainted(node: ast.AST, tainted: set[str]) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in tainted:
            return True
        if isinstance(child, ast.Attribute):
            dotted = _dotted(child)
            if dotted == "request" or dotted.startswith("request.") or dotted.split(".")[0] in tainted:
                return True
        if isinstance(child, ast.Call):
            func = _dotted(child.func)
            if func in {"input", "raw_input"} or func.startswith("request."):
                return True
    return False


def _taint_sources(node: ast.AST) -> list[ast.AST]:
    found = []
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            func = _dotted(child.func)
            if func in {"input", "raw_input"} or func.startswith("request."):
                found.append(child)
    return found


def _is_sanitizer_candidate(func: str, leaf: str) -> bool:
    candidates = {
        "escape", "html.escape", "markupsafe.escape", "bleach.clean",
        "shlex.quote", "urllib.parse.quote", "quote", "sanitize", "sanitize_html",
    }
    return func in candidates or (leaf == "clean" and func.startswith("bleach."))


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _kw_const(node: ast.Call, name: str):
    for keyword in node.keywords:
        if keyword.arg == name and isinstance(keyword.value, ast.Constant):
            return keyword.value.value
    return None


def _call(path: str, source: str, node: ast.Call, dynamic: set[str], tainted: set[str], emit=None) -> list[Finding]:
    func = _dotted(node.func)
    leaf = func.split(".")[-1] if func else ""
    base = func.split(".")[0] if func else ""
    arg0 = node.args[0] if node.args else None
    findings: list[Finding] = []

    def add(**kwargs) -> None:
        reach_vector = kwargs.pop("reach_vector", None)
        reach = any(_tainted(arg, tainted) for arg in node.args) or any(
            _tainted(keyword.value, tainted) for keyword in node.keywords
        )
        if kwargs.get("cvss_vector") is None and reach and reach_vector:
            kwargs["cvss_vector"] = reach_vector
        if reach:
            kwargs["confidence"] = "high"
        line = getattr(node, "lineno", None)
        finding = make_finding(
            file=path,
            line=line,
            evidence=snippet(source, line),
            engine="sast",
            phase="source",
            verification="source_only",
            **kwargs,
        )
        findings.append(finding)
        if emit:
            emit("RULE_EXECUTED", {
                "path": path,
                "line": line,
                "rule_id": finding.rule_id,
                "outcome": "finding_created",
                "engine": "python_ast",
            })

    if leaf in _SQL_METHODS and "." in func:
        unsafe = _sql_unsafe(node, dynamic, tainted)
        tainted_sql = arg0 is not None and (_tainted(arg0, tainted) or (
                isinstance(arg0, ast.Name) and arg0.id in tainted
            ))
        if emit:
            emit("DATABASE_QUERY_ANALYZED", {
                "path": path,
                "line": getattr(node, "lineno", None),
                "call": func,
                "parameter_argument_present": len(node.args) > 1 or bool(node.keywords),
                "tainted_query": bool(tainted_sql),
                "dynamic_query": bool(arg0 is not None and _dynamic(arg0, dynamic)),
                "result": "dynamic_or_unknown_query" if unsafe else "literal_or_parameterized_query",
                "query_text_emitted": False,
            })
            emit("RULE_EXECUTED", {
                "path": path, "line": getattr(node, "lineno", None),
                "rule_id": "PY-SQLI-001",
                "outcome": "potential_match" if unsafe else "no_dynamic_query_signal",
                "engine": "python_ast",
            })
        if unsafe:
            add(
                title="Possible SQL injection in a database call",
                severity="high" if tainted_sql or (arg0 is not None and _dynamic(arg0, dynamic)) else "medium",
                cwe="CWE-89",
                reach_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                explanation=(
                    "A database execute-style call receives a non-literal query. "
                    "Parameterized placeholders with a separate values argument were not identified."
                ),
                impact="An attacker who controls the query text may read or change data.",
                confidence="high" if tainted_sql else "medium",
                remediation="Use parameter placeholders and pass values separately. Do not build SQL with f-strings or concatenation.",
                status="potential",
                rule_id="PY-SQLI-001",
            )
    if func in {"os.system", "os.popen"} or func.endswith(".system") and base == "os":
        add(
            title="Command execution via os.system or os.popen",
            severity="high",
            cwe="CWE-78",
            reach_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            explanation="os.system and os.popen pass a string through the shell.",
            impact="If any part of the string is attacker-controlled, the host command runs attacker code.",
            confidence="medium",
            remediation="Use subprocess with a argument list and shell=False, and an allowlist of commands.",
            status="potential",
            rule_id="PY-CMD-001",
        )
    if (base in {"subprocess", "os"} or func.startswith("subprocess.")) and leaf in _SUBPROCESS:
        if _kw_const(node, "shell") is True or (node.args and isinstance(node.args[-1], ast.Constant) and node.args[-1].value is True and leaf == "Popen"):
            add(
                title="subprocess call with shell=True",
                severity="high",
                cwe="CWE-78",
                reach_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                explanation="shell=True was set on a subprocess call.",
                impact="Shell metacharacters in the command string can become command injection.",
                confidence="high",
                remediation="Pass an argument list and leave shell at its default of False.",
                status="potential",
                rule_id="PY-CMD-002",
            )
    if func in {"eval", "exec"} or leaf in {"eval", "exec"} and base in {"builtins", ""}:
        if func in {"eval", "exec"}:
            literal = isinstance(arg0, ast.Constant) and isinstance(arg0.value, str)
            add(
                title="Use of eval or exec",
                severity="high" if not literal else "medium",
                cwe="CWE-95",
                reach_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                explanation="eval or exec interprets a string as code.",
                impact="Untrusted strings become arbitrary code execution.",
                confidence="high" if not literal else "medium",
                remediation="Remove eval and exec. Use a restricted parser for the data you actually need.",
                status="potential",
                rule_id="PY-EVAL-001",
            )
    if func in {"pickle.loads", "pickle.load", "marshal.loads", "dill.loads"} or leaf in {"loads", "load"} and base in {"pickle", "marshal", "dill"}:
        if base in {"pickle", "marshal", "dill"} or func.startswith(("pickle.", "marshal.", "dill.")):
            add(
                title="Insecure deserialization",
                severity="high",
                cwe="CWE-502",
                reach_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                explanation=f"{func or leaf} can instantiate objects from a serialized stream.",
                impact="Untrusted pickle or marshal data can execute code during load.",
                confidence="high",
                remediation="Do not unpickle untrusted data. Use a schema-checked format such as JSON.",
                status="potential",
                rule_id="PY-DESER-001",
            )
    if base == "yaml" and leaf in _YAML_LOAD:
        loader = None
        for keyword in node.keywords:
            if keyword.arg == "Loader":
                loader = _dotted(keyword.value)
        if loader is None or "Safe" not in loader and "safe" not in loader:
            add(
                title="YAML load without a safe loader",
                severity="high",
                cwe="CWE-502",
                reach_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                explanation="yaml.load can construct arbitrary objects when a safe loader is not fixed.",
                impact="Untrusted YAML may execute code on parse, depending on the installed PyYAML version.",
                confidence="medium",
                remediation="Call yaml.safe_load, or pass Loader=yaml.SafeLoader explicitly.",
                status="potential",
                rule_id="PY-DESER-002",
            )
    if func in {"render_template_string", "jinja2.Template"} or leaf == "from_string" or func.endswith("render_template_string"):
        add(
            title="Server-side template constructed from a string",
            severity="high",
            cwe="CWE-1336",
            reach_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            explanation="A template is built from a string rather than a fixed template file.",
            impact="If the string includes user input, template injection can reach the server.",
            confidence="medium",
            remediation="Render fixed templates and pass user data as context values, not template source.",
            status="potential",
            rule_id="PY-SSTI-001",
        )
    if leaf in {"get", "post", "put", "patch", "delete", "request", "urlopen"} and (
        base in {"requests", "httpx", "urllib"} or func.startswith(("requests.", "httpx.", "urllib.request."))
    ):
        if _kw_const(node, "verify") is False:
            add(
                title="TLS verification disabled on an HTTP client",
                severity="medium",
                cwe="CWE-295",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N",
                explanation="verify=False was passed to an HTTP client.",
                impact="The client will accept a forged certificate.",
                confidence="high",
                remediation="Leave certificate verification on. Pin or install the expected certificate instead of disabling checks.",
                status="confirmed",
                rule_id="PY-TLS-001",
            )
        elif arg0 is not None and _tainted(arg0, tainted):
            add(
                title="HTTP request URL may be attacker-controlled",
                severity="high",
                cwe="CWE-918",
                reach_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
                explanation="A request URL flows from a request-derived value.",
                impact="The server may be turned into a request proxy toward internal or external hosts.",
                confidence="medium",
                remediation="Allowlist destinations and block link-local and metadata addresses.",
                status="potential",
                rule_id="PY-SSRF-001",
            )
    if func in {"flask.redirect", "redirect"} or leaf == "redirect":
        if arg0 is not None and (_tainted(arg0, tainted) or _dynamic(arg0, dynamic)):
            add(
                title="Redirect target is not a fixed location",
                severity="medium",
                cwe="CWE-601",
                reach_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                explanation="redirect() receives a dynamic value.",
                impact="Users can be sent to an attacker-controlled site if the value is not checked.",
                confidence="medium",
                remediation="Accept only relative paths or an allowlisted origin.",
                status="potential",
                rule_id="PY-REDIR-001",
            )
    if leaf in {"md5", "sha1"} and base == "hashlib":
        add(
            title="Weak hash function (MD5 or SHA1)",
            severity="low",
            cwe="CWE-327",
            cvss_vector=None,
            explanation="hashlib.md5 or hashlib.sha1 is used. Context may be non-security, so this is a lead, not proof of a broken password store.",
            impact="If this hash protects passwords or signatures, it is not collision-resistant enough.",
            confidence="low",
            remediation="Use hashlib.sha256 or a password hash such as hashlib.scrypt / pbkdf2 for credentials. Keep MD5 only for non-security checksums.",
            status="potential",
            rule_id="PY-CRYPTO-001",
        )
    if func == "random.random" or (base == "random" and leaf in {"random", "randint", "randrange", "choice"}):
        # Only flag when the result is assigned to a security-looking name. Handled on Assign above is hard.
        pass
    if _kw_const(node, "debug") is True and leaf in {"run", "Flask"}:
        add(
            title="Debug mode enabled in a server start call",
            severity="medium",
            cwe="CWE-489",
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            explanation="debug=True was passed into a development server entrypoint.",
            impact="Interactive debuggers can expose code and, on some frameworks, a console.",
            confidence="high",
            remediation="Disable debug in any shared or deployed configuration.",
            status="confirmed",
            rule_id="PY-DEBUG-001",
        )
    if isinstance(node.func, ast.Attribute) and node.func.attr in {"save", "write"} and arg0 is not None and _tainted(arg0, tainted):
        add(
            title="File write path derived from request data",
            severity="high",
            cwe="CWE-22",
            reach_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            explanation="A save or write call uses a request-derived path or filename.",
            impact="Path traversal or an unexpected overwrite may be possible.",
            confidence="medium",
            remediation="Strip directories, generate the stored name, and confine writes to a root directory.",
            status="potential",
            rule_id="PY-PATH-001",
        )
    if func in {"Markup", "markupsafe.Markup"} or leaf == "safe" or func.endswith("|safe"):
        if func in {"Markup", "markupsafe.Markup"}:
            add(
                title="HTML marked as safe",
                severity="medium",
                cwe="CWE-79",
                reach_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                explanation="Markup() tells the template engine not to escape this value.",
                impact="If the value contains user input, the page has a cross-site scripting sink.",
                confidence="low",
                remediation="Escape untrusted data. Mark only constants you generated yourself.",
                status="potential",
                rule_id="PY-XSS-001",
            )
    return findings


def _sql_unsafe(node: ast.Call, dynamic: set[str], tainted: set[str]) -> bool:
    if not node.args:
        return False
    first = node.args[0]
    has_bound_values = len(node.args) >= 2 or any(
        keyword.arg in {"params", "parameters", "values"} for keyword in node.keywords
    )
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        if len(node.args) >= 2 or node.keywords:
            return False
        return False
    if isinstance(first, ast.Name) and first.id not in dynamic and first.id not in tainted:
        # A separate values argument is the common DB-API parameter-binding form.
        # Dynamic/tainted names were excluded above and remain reportable.
        if has_bound_values:
            return False
        # Unknown query names without bind values remain review leads.
        return True
    if isinstance(first, ast.JoinedStr) or isinstance(first, ast.BinOp):
        return True
    if isinstance(first, ast.Name) and (first.id in dynamic or first.id in tainted):
        return True
    if isinstance(first, ast.Call):
        return True
    return False
