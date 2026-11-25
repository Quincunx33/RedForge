"""RedForge HTTP entrypoint. Limbo is the only web framework."""

from __future__ import annotations

import json
import logging
import secrets
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
PARENT = ROOT.parent
if str(PARENT) not in sys.path:
    sys.path.insert(0, str(PARENT))

from limbo import Limbo, csrf_protect, rate_limit, session_middleware
from limbo.http import Response
from limbo.sessions import SessionStore

from redforge.config.settings import (
    CSRF_COOKIE,
    CSRF_HEADER,
    DATA,
    HOST,
    LOGIN_URL,
    MAX_ACTIVE_SESSIONS,
    MAX_UPLOAD_BYTES,
    PORT,
    SESSION_COOKIE,
)
from redforge.backend.communication.hub import LiveSocket
from redforge.backend.dispatcher.commands import Dispatcher
from redforge.backend.sessions.admission import ActiveSessionGate
from redforge.backend.sessions.state import Registry
from redforge.storage.store import Store

log = logging.getLogger("redforge")
CSP = (
    "default-src 'self'; "
    "script-src 'self' https://grok.com; "
    "style-src 'self' 'unsafe-inline'; "
    "connect-src 'self' ws: wss:; "
    "img-src 'self' data: https://grok.com; "
    "font-src 'self'; "
    "base-uri 'none'; "
    "form-action 'self'"
)
STORE = Store()
SESSIONS = SessionStore(max_age=60 * 60 * 12, max_sessions=500)
ACTIVE_SESSIONS = ActiveSessionGate(MAX_ACTIVE_SESSIONS)
REGISTRY = Registry()
INDEX = (ROOT / "frontend" / "index.html").read_text(encoding="utf-8")
CSRF_SECRET = secrets.token_urlsafe(48)


def _console_headers(request, next_handler):
    response = next_handler(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Content-Security-Policy", CSP)
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    return response


def create_app() -> Limbo:
    DATA.mkdir(parents=True, exist_ok=True)
    app = Limbo(
        name="RedForge",
        max_body_bytes=MAX_UPLOAD_BYTES,
        max_upload_file_bytes=MAX_UPLOAD_BYTES,
        max_upload_files=400,
        max_form_fields=800,
    )
    app.middleware(_console_headers)
    app.middleware(rate_limit(capacity=120, refill_rate=4))
    app.middleware(session_middleware(SESSIONS, cookie_name=SESSION_COOKIE, secure=False, same_site="Lax"))
    app.middleware(csrf_protect(CSRF_SECRET, cookie_name=CSRF_COOKIE, header_name=CSRF_HEADER, secure=False, same_site="Lax"))
    app.static("/assets", ROOT / "frontend" / "assets", cache_control="no-store")

    @app.get("/")
    def index(request):
        request.session["console"] = True
        token = getattr(request, "csrf_token", "")
        page = INDEX.replace("__CSRF__", _escape(token)).replace(
            "__LOGIN_BUTTON__", _login_button()
        )
        response = Limbo.html(page)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/health")
    def health(request):
        return {"ok": True, "service": "redforge"}

    @app.post("/api/import")
    def upload(request):
        session_id = getattr(request.session, "session_id", None)
        if not session_id:
            request.session["console"] = True
            session_id = request.session.session_id
        workspace = REGISTRY.get(session_id)
        socket = getattr(workspace, "socket", None)
        if socket is None or not socket.alive:
            return Response.json({"error": "Open the console before uploading."}, 409)
        uploads = []
        files = request.files.get("files") or request.files.get("file") or []
        if not files:
            return Response.json({"error": "No file was uploaded."}, 400)
        for item in files:
            relative = item.filename or "upload.bin"
            try:
                blob = item.open().read(MAX_UPLOAD_BYTES + 1)
            except OSError:
                return Response.json({"error": "Could not read the upload."}, 400)
            if len(blob) > MAX_UPLOAD_BYTES:
                return Response.json({"error": "Upload exceeds the size limit."}, 413)
            uploads.append((relative, blob))
        name = request.form_value("name") or uploads[0][0].split("/")[0] or "project"
        name = "".join(ch for ch in name if ch.isalnum() or ch in "-_." )[:40] or "project"
        dispatcher = Dispatcher(workspace, socket, STORE, app.background_tasks)
        try:
            app.background_tasks.submit(dispatcher.ingest, name, uploads)
        except RuntimeError:
            return Response.json({"error": "Too many background jobs."}, 429)
        return {"accepted": True, "files": len(uploads)}

    @app.get("/api/reports/{project_id}/{filename}")
    def report(request):
        session_id = getattr(request.session, "session_id", None)
        if not session_id:
            return Response.text("No session", 401)
        found = STORE.open_report(
            request.path_params["project_id"],
            request.path_params["filename"],
            session_id,
        )
        if found is None:
            return Response.text("Report not found", 404)
        body, kind = found
        return Response(body, 200, {"Content-Type": kind, "Cache-Control": "no-store"})

    @app.exception_handler(Exception)
    def on_error(error):
        log.exception("request failed")
        return Response.text("Internal error", 500)

    @app.websocket("/ws", idle_timeout=None, max_message_bytes=256 * 1024)
    def terminal(request, websocket):
        session_id = _session_id(request)
        if session_id is None:
            websocket.send(json.dumps({"op": "line", "text": "Reload the console so a session cookie exists."}))
            websocket.close(1008, "No session")
            return
        if not ACTIVE_SESSIONS.acquire(session_id):
            websocket.send(json.dumps({
                "op": "line",
                "text": f"RedForge is at capacity ({MAX_ACTIVE_SESSIONS} active sessions). Please wait; the console will retry automatically.",
            }))
            websocket.close(1013, "RedForge is at session capacity")
            return
        socket = None
        try:
            workspace = REGISTRY.get(session_id)
            socket = LiveSocket(websocket)
            workspace.socket = socket
            dispatcher = Dispatcher(workspace, socket, STORE, app.background_tasks)
            dispatcher.greet()
            while socket.alive:
                incoming = websocket.receive()
                if incoming is None:
                    break
                if not isinstance(incoming, str):
                    continue
                try:
                    message = json.loads(incoming)
                except json.JSONDecodeError:
                    socket.line("Ignored a message that was not JSON.", "high")
                    continue
                op = message.get("op")
                if op == "ping":
                    socket.send({"op": "pong"})
                    continue
                if op == "cancel":
                    workspace.cancel.set()
                    workspace.pause.clear()
                    socket.event("SCAN_CANCEL_REQUESTED", {"phase": workspace.phase})
                    socket.line("Cancel requested.", "amber")
                    continue
                if op == "pause":
                    if workspace.job:
                        workspace.pause.set()
                        socket.event("SCAN_PAUSE_REQUESTED", {"phase": workspace.phase})
                        socket.line("Pause requested; the engine will pause at its next safe checkpoint.", "amber")
                    else:
                        socket.line("No scan is running to pause.", "dim")
                    continue
                if op == "resume":
                    workspace.pause.clear()
                    socket.event("SCAN_RESUMED", {"phase": workspace.phase})
                    socket.line("Scan resumed.", "ok")
                    continue
                if op == "command":
                    line = str(message.get("line") or "")
                    if line.strip() == "cancel":
                        workspace.cancel.set()
                        workspace.pause.clear()
                        socket.event("SCAN_CANCEL_REQUESTED", {"phase": workspace.phase})
                        socket.line("Cancel requested.", "amber")
                        socket.send({"op": "prompt"})
                        continue
                    if workspace.job:
                        socket.line("A job is running. Type cancel, or wait.", "high")
                        socket.send({"op": "prompt"})
                        continue
                    dispatcher.submit(line)
                    continue
                socket.line("Unknown client message.", "dim")
        finally:
            if socket is not None:
                socket.alive = False
            ACTIVE_SESSIONS.release(session_id)

    return app


def _session_id(request) -> str | None:
    cookie = request.cookies.get(SESSION_COOKIE)
    if not SessionStore.valid_id(cookie):
        return None
    if SESSIONS.load(cookie) is None:
        return None
    return cookie


def _escape(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#x27;")
    )


def _login_button() -> str:
    """Render the optional host login link only for a safe configured URL."""
    value = LOGIN_URL
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
    except ValueError:
        return ""
    local_path = value.startswith("/") and not value.startswith("//") and not parsed.scheme and "\\" not in value
    https_url = parsed.scheme == "https" and bool(hostname) and not parsed.username and not parsed.password
    if not value or not (local_path or https_url) or any(ord(ch) < 32 for ch in value):
        return ""
    return f'<a class="login-button" href="{_escape(value)}">login</a>'


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    app = create_app()
    app.run(host=HOST, port=PORT, request_timeout=120)


if __name__ == "__main__":
    main()
