"""Serialize WebSocket writes. One receiver thread, many job threads."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone

from redforge.core.vulnerability import redact_text


class LiveSocket:
    def __init__(self, websocket) -> None:
        self.websocket = websocket
        self.lock = threading.Lock()
        self.event_lock = threading.Lock()
        self.event_sequence = 0
        self.alive = True

    def send(self, payload: dict) -> None:
        if not self.alive:
            return
        try:
            encoded = json.dumps(payload, default=str)
            with self.lock:
                self.websocket.send(encoded)
        except (OSError, RuntimeError, ValueError, TypeError):
            self.alive = False

    def line(self, text: str, tone: str = "bone") -> None:
        self.send({"op": "line", "text": paint(text, tone)})

    def progress(self, percent: int, label: str) -> None:
        self.send({"op": "progress", "percent": max(0, min(100, percent)), "label": label})

    def event(self, event_type: str, data: dict | None = None) -> None:
        """Send one versioned event; source is redacted before serialization."""
        with self.event_lock:
            self.event_sequence += 1
            sequence = self.event_sequence
            safe_data = _safe_event_value(data or {})
            self.send({
                "op": "event",
                "version": 1,
                "sequence": sequence,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "type": str(event_type)[:80],
                "data": safe_data,
            })

    def status(self, workspace) -> None:
        project = workspace.project
        deploy = workspace.deployment
        self.send({
            "op": "status",
            "phase": workspace.phase,
            "mode": workspace.mode,
            "project": None if project is None else project.name,
            "project_id": None if project is None else project.id,
            "deploy": None if deploy is None else deploy.status,
            "authorized": workspace.authorized,
            "job": workspace.job,
            "counts": workspace.counts(),
        })


TONES = {
    "bone": "\x1b[38;2;230;225;214m",
    "dim": "\x1b[38;2;141;136;124m",
    "amber": "\x1b[38;2;224;160;69m",
    "ok": "\x1b[38;2;61;222;192m",
    "crit": "\x1b[38;2;226;109;109m",
    "high": "\x1b[38;2;224;138;60m",
    "med": "\x1b[38;2;212;177;90m",
    "low": "\x1b[38;2;125;154;146m",
    "info": "\x1b[38;2;154;167;178m",
}


def _safe_event_value(value, depth: int = 0):
    if depth > 6:
        return "[truncated]"
    if isinstance(value, str):
        return redact_text(value)[:1200]
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return value
    if isinstance(value, dict):
        return {
            str(key)[:80]: _safe_event_value(item, depth + 1)
            for key, item in list(value.items())[:100]
        }
    if isinstance(value, (list, tuple)):
        return [_safe_event_value(item, depth + 1) for item in list(value)[:100]]
    return redact_text(str(value))[:1200]


def paint(text: str, tone: str) -> str:
    color = TONES.get(tone, TONES["bone"])
    return color + text + "\x1b[0m"


def severity_tone(severity: str) -> str:
    return {
        "critical": "crit",
        "high": "high",
        "medium": "med",
        "low": "low",
        "informational": "info",
    }.get(severity, "bone")
