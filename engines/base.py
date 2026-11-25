"""Common engine interface. New checks implement this and stay independent."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from redforge.core.vulnerability import Finding, TestRecord, ToolRun, redact_text


@dataclass
class EngineContext:
    project: object
    mode: str = "passive"
    cancel: object | None = None
    progress: object | None = None
    deployment: object | None = None
    pause: object | None = None
    event_callback: Callable[[str, dict], None] | None = None
    artifact_callback: Callable[[str, str, bytes], str | None] | None = None

    def stopped(self) -> bool:
        event = self.cancel
        return bool(event is not None and getattr(event, "is_set", lambda: False)())

    def checkpoint(self) -> bool:
        """Pause only at explicit engine checkpoints; return false on cancellation."""
        pause = self.pause
        while pause is not None and getattr(pause, "is_set", lambda: False)():
            if self.stopped():
                return False
            time.sleep(0.05)
        return not self.stopped()

    def emit_event(self, event_type: str, data: dict | None = None, **fields) -> None:
        if self.event_callback is None:
            return
        payload = dict(data or {})
        payload.update(fields)
        self.event_callback(event_type, payload)

    def save_artifact(self, name: str, content_type: str, content: bytes) -> str | None:
        """Store a scan artifact through the caller's session-authorized sink."""
        if self.artifact_callback is None:
            return None
        return self.artifact_callback(name, content_type, content)

    def emit_code_range(
        self,
        path: str,
        language: str,
        source: str,
        *,
        focus_line: int | None = None,
        finding_lines: list[int] | None = None,
        analysis_scope: str = "whole_file",
    ) -> None:
        """Emit a bounded, redacted excerpt only for a confined project file."""
        try:
            root = Path(getattr(self.project, "root", "")).resolve(strict=True)
            candidate = (root / path).resolve(strict=True)
            candidate.relative_to(root)
        except (OSError, RuntimeError, ValueError):
            return
        rows = source.splitlines()
        total = len(rows)
        if not total:
            return
        center = focus_line if focus_line and 1 <= focus_line <= total else 1
        start = max(1, center - 12)
        end = min(total, start + 24)
        start = max(1, end - 24)
        excerpt = [
            {"line": number, "text": redact_text(rows[number - 1])[:360]}
            for number in range(start, end + 1)
        ]
        self.emit_event(
            "CODE_RANGE_INSPECTED",
            path=path,
            language=language or "unknown",
            start_line=start,
            end_line=end,
            current_line=focus_line if focus_line and 1 <= focus_line <= total else None,
            finding_lines=[line for line in (finding_lines or []) if 1 <= line <= total][:16],
            lines=excerpt,
            total_lines=total,
            analysis_range_start=1,
            analysis_range_end=total,
            analysis_scope=analysis_scope,
            truncated=total > len(excerpt),
            redacted=True,
        )


@dataclass
class EngineResult:
    findings: list[Finding] = field(default_factory=list)
    tests: list[TestRecord] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    tools: list[ToolRun] = field(default_factory=list)


class Engine:
    name = "engine"
    category = "general"
    phase = "source"

    def available(self) -> tuple[bool, str]:
        return True, "built-in"

    def run(self, ctx: EngineContext) -> EngineResult:
        raise NotImplementedError
