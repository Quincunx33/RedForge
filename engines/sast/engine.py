"""SAST engine: Python AST plus comment-aware patterns for other languages."""

from __future__ import annotations

import re

from redforge.config.settings import MAX_SCAN_TEXT_BYTES
from redforge.core.language_detector import language_for
from redforge.core.textscan import comment_mask, line_number, read_text
from redforge.core.vulnerability import make_finding, snippet
from redforge.engines.base import Engine, EngineContext, EngineResult
from redforge.engines.sast.patterns import RULES
from redforge.engines.sast.python_ast import analyze_python


class SastEngine(Engine):
    name = "sast"
    category = "sast"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        files = list(ctx.project.files)
        if not files:
            result.tests.append(_test("sast", "not_applicable", "No text files to analyze"))
            return result
        scanned = 0
        skipped = 0
        ctx.emit_event("FILES_DISCOVERED", {"engine": self.name, "files_total": len(files)})
        for index, item in enumerate(files):
            if not ctx.checkpoint():
                result.limitations.append("SAST cancelled before every file was read")
                break
            if ctx.progress:
                ctx.progress(int((index / max(len(files), 1)) * 100), f"sast {item.path}")
            if item.binary:
                skipped += 1
                ctx.emit_event("FILE_SKIPPED", {
                    "engine": self.name, "path": item.path, "reason": "binary file excluded",
                    "files_completed": index + 1, "files_total": len(files),
                })
                continue
            path = ctx.project.root / item.path
            text = read_text(path, MAX_SCAN_TEXT_BYTES)
            if text is None:
                skipped += 1
                ctx.emit_event("FILE_SKIPPED", {
                    "engine": self.name, "path": item.path,
                    "reason": "unreadable, oversized, or binary text sample",
                    "files_completed": index + 1, "files_total": len(files),
                })
                continue
            language = item.language or language_for(path) or ""
            if _minified(text):
                skipped += 1
                result.limitations.append(f"Skipped minified file {item.path}")
                ctx.emit_event("FILE_SKIPPED", {
                    "engine": self.name, "path": item.path, "language": language,
                    "reason": "minified source excluded", "files_completed": index + 1,
                    "files_total": len(files),
                })
                continue
            scanned += 1
            ctx.emit_event("FILE_OPENED", {
                "engine": self.name, "path": item.path, "language": language or "unknown",
                "files_completed": index, "files_total": len(files), "files_remaining": len(files) - index,
            })
            ctx.emit_event("FILE_ANALYSIS_STARTED", {
                "engine": self.name, "path": item.path, "language": language or "unknown",
                "analysis_scope": "whole-file AST and/or comment-aware pattern passes",
                "line_count": len(text.splitlines()),
            })
            ctx.emit_code_range(item.path, language, text, analysis_scope="whole_file")
            file_findings = []
            if language == "python":
                file_findings.extend(analyze_python(item.path, text, emit=ctx.emit_event))
            masked = comment_mask(text, language or "javascript")
            file_findings.extend(_patterns(item.path, text, masked, language, emit=ctx.emit_event))
            result.findings.extend(file_findings)
            for finding in file_findings[:12]:
                if finding.line:
                    ctx.emit_code_range(
                        item.path, language, text, focus_line=finding.line,
                        finding_lines=[finding.line], analysis_scope="finding_context",
                    )
            ctx.emit_event("FILE_ANALYSIS_COMPLETED", {
                "engine": self.name, "path": item.path,
                "findings": len(file_findings), "files_completed": index + 1,
                "files_total": len(files), "files_remaining": len(files) - index - 1,
            })
        result.tests.append(_test(
            "sast",
            "executed",
            f"Scanned {scanned} text files. Skipped {skipped} binary, oversized, or minified files.",
        ))
        result.tools.append(_builtin())
        return result


def _patterns(path: str, text: str, masked: str, language: str, emit=None) -> list:
    findings = []
    lines = text.splitlines()
    masked_lines = masked.splitlines()
    for rule in RULES:
        if language not in rule["languages"]:
            continue
        pattern = rule["pattern"]
        if emit:
            emit("RULE_EXECUTED", {
                "engine": "sast-patterns", "path": path, "rule_id": rule["id"],
                "outcome": "started", "analysis_range_start": 1,
                "analysis_range_end": len(lines), "analysis_scope": "whole-file regex matcher",
            })
        match_count = 0
        for match in pattern.finditer(masked):
            match_count += 1
            line = line_number(text, match.start())
            window = rule.get("window", 1)
            block = "\n".join(lines[max(0, line - 1):line - 1 + window])
            masked_line = masked_lines[line - 1] if line <= len(masked_lines) else ""
            if rule["id"] == "JS-XSS-001" and _constant_inner_html_assignment(masked_line):
                continue
            # Rule signatures are data, not parser configuration; avoid self-matches in the catalog.
            normalized_path = path.replace("\\", "/")
            if (
                rule["id"] == "XXE-001"
                and normalized_path.endswith("/engines/sast/patterns.py")
                and '"pattern"' in block
                and "re.compile" in block
            ):
                continue
            absent = rule.get("absent")
            if absent and absent.search(block):
                continue
            confidence = rule["confidence"]
            boost = rule.get("boost") or ()
            if boost and any(token in block for token in boost):
                confidence = "high"
            # Location assignment of a string literal is too noisy.
            if rule["id"] == "JS-REDIR-001" and confidence != "high":
                continue
            if rule["id"] == "JS-CMD-001" and "child_process" not in block and "execSync" not in block and "exec(" not in block:
                continue
            findings.append(make_finding(
                title=rule["title"],
                severity=rule["severity"],
                cwe=rule["cwe"],
                file=path,
                line=line,
                evidence=snippet(text, line),
                explanation=rule["explanation"],
                impact=rule["impact"],
                confidence=confidence,
                remediation=rule["remediation"],
                status=rule.get("status", "potential"),
                engine="sast",
                phase="source",
                rule_id=rule["id"],
                verification="source_only",
            ))
        if emit:
            emit("RULE_EXECUTED", {
                "engine": "sast-patterns", "path": path, "rule_id": rule["id"],
                "outcome": "completed", "match_count": match_count,
                "analysis_range_start": 1, "analysis_range_end": len(lines),
                "analysis_scope": "whole-file regex matcher",
            })
    return findings


_JS_STRING_LITERAL = re.compile(r'''(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)\s*;?\s*$''')


def _constant_inner_html_assignment(line: str) -> bool:
    assignment = re.search(r"\.innerHTML\s*=\s*(.*)$", line)
    if not assignment:
        return False
    expression = assignment.group(1).strip()
    if not _JS_STRING_LITERAL.fullmatch(expression):
        return False
    # A template literal with interpolation is dynamic even though it is quoted.
    return not (expression.startswith("`") and "${" in expression)


def _minified(text: str) -> bool:
    lines = text.splitlines() or [""]
    if len(lines) <= 3 and len(text) > 2000:
        return True
    return False


def _test(name: str, status: str, detail: str):
    from redforge.core.vulnerability import TestRecord
    return TestRecord(name, status, detail, "sast")


def _builtin():
    from redforge.core.vulnerability import ToolRun
    return ToolRun("redforge-sast", "0.9.0", "completed", "Python AST and comment-aware patterns. No Semgrep ruleset was bundled.")
