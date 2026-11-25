"""Loopback static file worker.

Serves only files under --root. Does not execute project code, list directories,
or follow a path that escapes the root. This process is the isolation boundary
for static targets when no container runtime exists.
"""

from __future__ import annotations

import argparse
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit


def _safe_file(root: Path, target: str) -> Path | None:
    split = urlsplit(target)
    raw = unquote(split.path)
    if "\x00" in raw or "\\" in raw:
        return None
    parts = []
    for part in raw.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            return None
        parts.append(part)
    candidate = root.joinpath(*parts) if parts else root / "index.html"
    try:
        if candidate.is_dir():
            candidate = candidate / "index.html"
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if not resolved.is_file():
        return None
    if os.path.islink(candidate) or os.path.islink(resolved):
        # A symlink is acceptable only when its target is still inside root.
        pass
    root_resolved = root.resolve()
    if resolved != root_resolved and root_resolved not in resolved.parents:
        return None
    return resolved


class _Handler(BaseHTTPRequestHandler):
    root: Path = Path(".")
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        self._serve(head=False)

    def do_HEAD(self) -> None:  # noqa: N802
        self._serve(head=True)

    def _serve(self, head: bool) -> None:
        path = _safe_file(self.root, self.path)
        if path is None:
            body = b"Not found"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if not head:
                self.wfile.write(body)
            return
        data = path.read_bytes()
        kind = _type(path)
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if not head:
            self.wfile.write(data)

    def log_message(self, fmt: str, *args) -> None:
        return


def _type(path: Path) -> str:
    suffix = path.suffix.lower()
    return {
        ".html": "text/html; charset=utf-8",
        ".htm": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".js": "text/javascript; charset=utf-8",
        ".svg": "image/svg+xml",
        ".json": "application/json",
        ".png": "image/png",
        ".txt": "text/plain; charset=utf-8",
    }.get(suffix, "application/octet-stream")


def serve(root: Path, ready: Path | None) -> None:
    _limit()
    root = root.resolve()
    _Handler.root = root
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    port = server.server_address[1]
    if ready is not None:
        ready.write_text(f"{port}\n{os.getpid()}\n", encoding="utf-8")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _limit() -> None:
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
        resource.setrlimit(resource.RLIMIT_NOFILE, (128, 128))
    except (ImportError, OSError, ValueError):
        return


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", required=True)
    parser.add_argument("--ready", required=False)
    args = parser.parse_args(argv)
    serve(Path(args.root), Path(args.ready) if args.ready else None)


if __name__ == "__main__":
    main(sys.argv[1:])
