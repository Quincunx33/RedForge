"""Start and stop the static worker. Dynamic apps are not started here."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from redforge.config.security import DEPLOYMENT_MAX_SECONDS
from redforge.config.settings import TMP
from redforge.deployment.base import Deployment

_PROCESS_LOCK = threading.Lock()
_PROCESSES: dict[int, subprocess.Popen] = {}


class LifecycleError(RuntimeError):
    pass


def start_static(root: Path) -> Deployment:
    if not (root / "index.html").is_file() and not any(root.rglob("*.html")):
        raise LifecycleError("Static adapter needs an HTML file. None was found.")
    TMP.mkdir(parents=True, exist_ok=True)
    ready = TMP / f"ready-{os.getpid()}-{time.time_ns()}.txt"
    if ready.exists():
        ready.unlink()
    process = subprocess.Popen(
        [sys.executable, "-m", "redforge.deployment.static_worker", "--root", str(root), "--ready", str(ready)],
        cwd=str(Path(__file__).resolve().parents[2]),
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with _PROCESS_LOCK:
        _PROCESSES[process.pid] = process
    deadline = time.time() + 8
    port = None
    while time.time() < deadline:
        if process.poll() is not None:
            stop_pid(process.pid)
            raise LifecycleError(f"Static worker exited early with status {process.returncode}")
        if ready.exists():
            text = ready.read_text(encoding="utf-8").strip().splitlines()
            if text and text[0].isdigit():
                port = int(text[0])
                break
        time.sleep(0.05)
    if port is None:
        stop_pid(process.pid)
        raise LifecycleError("Static worker did not report a port")
    return Deployment(
        adapter="static-worker",
        status="running",
        base_url=f"http://127.0.0.1:{port}/",
        host="127.0.0.1",
        port=port,
        scheme="http",
        pid=process.pid,
        root=str(root),
        started=time.time(),
        detail=(
            "Serving files only; server-side project code is not started. A separate passive Playwright stage may execute client-side assets in sandboxed Chromium; off-origin HTTP(S) is blocked at the browser layer, not by a system egress firewall. "
            f"The worker is loopback-only and will be stopped after {DEPLOYMENT_MAX_SECONDS} seconds."
        ),
    )


def stop_pid(pid: int | None) -> None:
    if not pid:
        return
    with _PROCESS_LOCK:
        process = _PROCESSES.pop(pid, None)
    if process is not None:
        try:
            os.killpg(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            try:
                os.kill(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                try:
                    os.kill(pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            process.wait()
        return
    try:
        os.killpg(pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            return
    time.sleep(0.2)
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            return


def resources(pid: int | None) -> dict:
    if not pid:
        return {}
    status = Path(f"/proc/{pid}/status")
    try:
        text = status.read_text(encoding="utf-8")
    except OSError:
        return {"pid": pid, "running": False}
    rss = None
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                rss = int(parts[1])
    return {"pid": pid, "running": True, "rss_kb": rss}
