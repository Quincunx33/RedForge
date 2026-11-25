"""Deployment record shared by adapters."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Deployment:
    adapter: str
    status: str
    base_url: str | None = None
    host: str = "127.0.0.1"
    port: int | None = None
    scheme: str = "http"
    pid: int | None = None
    root: str | None = None
    started: float | None = None
    detail: str = ""
    resources: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "adapter": self.adapter,
            "status": self.status,
            "base_url": self.base_url,
            "host": self.host,
            "port": self.port,
            "scheme": self.scheme,
            "pid": self.pid,
            "started": self.started,
            "detail": self.detail,
            "resources": self.resources,
        }
