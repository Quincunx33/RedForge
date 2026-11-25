# Architecture

RedForge is a Limbo application. Limbo provides routing, multipart uploads, static files, signed CSRF cookies, in-memory sessions, background tasks, and WebSockets. RedForge does not add a second web framework.

The browser is a terminal. Commands are parsed with `shlex` and dispatched to fixed methods. Nothing from the prompt is passed to a shell.

Phase one reads an extracted project tree. Baseline Python SAST uses the standard-library AST; other supported baseline rules use comment-masked patterns. DeepCode is a separate Python-only standard-library AST engine: it inventories classes/functions, emits conservative resolved/unresolved local call edges, observes common route/auth syntax, and propagates recognized request/input sources through simple assignments and unambiguous direct calls to a limited set of SQL, command, file-path, and deserialization sinks. It reports supported cross-function flows as static potentials, not runtime proof. DeepCode does not model implicit flows, complex containers, reflection, broad aliasing, or sanitizer semantics. Non-Python languages are explicitly recorded as not parsed by DeepCode. Secrets are redacted before findings/events are serialized. Dependency versions are queried against the OSV API only when the version is exact; a failed query is recorded as not completed.

During source audit, the terminal logs each path as SAST and secret scanning read it. These are
file names only; source contents and secret values are not echoed into progress logs.

After a successful upload source audit, static-site projects are briefly served by the loopback
worker and receive passive live checks automatically. The worker is stopped in a `finally` cleanup
after the checks; it is never a public browser URL. If the project needs a server runtime, RedForge
does not start its code and skips the automatic live-test phase.

Phase two starts a separate loopback process that serves static files and does not import the project. Server-side projects are refused when Docker or Podman is absent. Live checks send a small fixed budget of requests to that loopback port only.

Static projects also receive passive inspection in headless Playwright/Chromium, when the package
and browser runtime are installed and RedForge is running as a non-root user. Uploaded server-side
code is never started; client-side page scripts do run in Chromium. Requests are routed only to the
exact loopback origin, while external HTTP(S), WebSocket, EventSource, popups, downloads and form
submission are blocked or disabled. Forms are inventoried, not filled or submitted. If the browser
cannot safely launch, its result is recorded as unavailable/not tested rather than as a pass.

The backend's fixed `HTTP_PROBE_*` checks and actual browser `NETWORK_REQUEST`/`API_RESPONSE`
events use distinct event types and labels. Security-header presence, cookie attributes, and CORS
observed on the static preview describe RedForge's preview worker/response, not an uploaded
application backend; those checks are marked `not_tested` and cannot create confirmed app findings.
Structured WebSocket events use schema version 1,
monotonic per-connection sequence numbers and UTC timestamps. Source excerpts are bounded,
path-confined and redacted before serialization; uploaded text is rendered as escaped text nodes.
Screenshot PNGs are stored as session-owned artifacts and displayed from the existing session-
protected report route; they are not embedded in the WebSocket event payload.

This is not an iframe preview or an active exploit workflow: natural client-side page behavior is
observed, but form submission and source-derived DOM sink payload injection are not performed.

DeepCode checks cancellation cooperatively during its analysis phases, call-graph work and
interprocedural taint traversal; partial evidence may remain visible, but interrupted analysis is
recorded as `not_tested`. The desktop Inspector divider supports pointer dragging and keyboard
resizing; tablet and mobile use responsive overlay layouts instead.

Reports are JSON, HTML, or a small PDF. Each one lists findings, the tests that ran, and the tests that did not.

The browser console admits at most 20 distinct active session cookies at a time. Set
`REDFORGE_MAX_ACTIVE_SESSIONS` to a positive integer to change the limit. When full, existing
sessions stay connected; new consoles receive a capacity notice and retry automatically. This
gate is process-local and counts active WebSocket consoles, not idle cookies or static page views;
run one application worker unless the gate and Limbo's session store are replaced with shared,
atomic backends.

Guest access remains enabled. The optional `login` link is hidden unless `REDFORGE_LOGIN_URL` is
set to a same-origin path (for example `/login`) or an HTTPS URL for the host-provided login
system. RedForge does not implement authentication itself; the host must enforce access to
protected routes and user-owned data.
