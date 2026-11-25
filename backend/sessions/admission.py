"""Bounded admission for active browser console sessions."""
from __future__ import annotations

import threading


class ActiveSessionGate:
    """Limit concurrently connected browser sessions without evicting active users."""

    def __init__(self, capacity: int = 20) -> None:
        if not isinstance(capacity, int) or isinstance(capacity, bool) or capacity < 1:
            raise ValueError("capacity must be a positive integer")
        self.capacity = capacity
        self._active: dict[str, int] = {}
        self._lock = threading.Lock()

    def acquire(self, session_id: str) -> bool:
        if not isinstance(session_id, str) or not session_id:
            return False
        with self._lock:
            if session_id in self._active:
                self._active[session_id] += 1
                return True
            if len(self._active) >= self.capacity:
                return False
            self._active[session_id] = 1
            return True

    def release(self, session_id: str) -> None:
        with self._lock:
            count = self._active.get(session_id, 0)
            if count <= 1:
                self._active.pop(session_id, None)
            else:
                self._active[session_id] = count - 1

    @property
    def active_count(self) -> int:
        with self._lock:
            return len(self._active)
