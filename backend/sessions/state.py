"""Process-local session workspaces. Project files are the durable copy."""

from __future__ import annotations

import threading
import time

from redforge.core.vulnerability import Finding


class Workspace:
    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        self.lock = threading.RLock()
        self.project = None
        self.findings: list[Finding] = []
        self.tests = []
        self.limitations: list[str] = []
        self.tools = []
        self.false_positives: set[str] = set()
        self.deployment = None
        self.mode = "passive"
        self.authorized = False
        self.job: str | None = None
        self.cancel = threading.Event()
        self.pause = threading.Event()
        self.created = time.time()
        self.phase = "idle"

    def counts(self) -> dict:
        totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
        for finding in self.findings:
            if finding.status == "not_applicable":
                continue
            if finding.severity in totals:
                totals[finding.severity] += 1
        return totals


class Registry:
    def __init__(self) -> None:
        self._items: dict[str, Workspace] = {}
        self._lock = threading.Lock()

    def get(self, session_id: str) -> Workspace:
        with self._lock:
            workspace = self._items.get(session_id)
            if workspace is None:
                workspace = Workspace(session_id)
                self._items[session_id] = workspace
            return workspace

    def discard(self, session_id: str) -> None:
        with self._lock:
            self._items.pop(session_id, None)

    def count(self) -> int:
        with self._lock:
            return len(self._items)
