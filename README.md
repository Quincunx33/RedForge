# RedForge

RedForge is a Limbo-based security assessment terminal for authorized project reviews. It streams structured source-analysis events, bounded/redacted code previews, findings, and passive browser activity to a responsive Live Inspector. DeepCode parses Python with the standard-library AST; other languages are explicitly marked unsupported by DeepCode rather than claimed as parsed.

## Run locally

The repository is the Python package directory. Run commands from its parent directory so Python can import the package as `redforge`:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r redforge/requirements.txt
python -m playwright install chromium
PYTHONPATH="$PWD" REDFORGE_PORT=8080 python -m redforge
```

The service listens on port 8080 by default. Set `REDFORGE_PORT` to the port expected by your host or reverse proxy. Run the service as a non-root account for Playwright/Chromium checks.

## Tests

From the same parent directory:

```sh
PYTHONPATH="$PWD" python -m unittest discover -s redforge/tests -v
```

## Safety boundaries

Uploaded server-side project code is not started. Static files may be served by a separate loopback worker. When available, passive Playwright may execute client-side page scripts in headless Chromium; off-origin HTTP(S) requests are blocked at the browser layer, WebSocket/EventSource and downloads/popups are disabled, and forms are inventoried but never submitted. This is not an OS-level network-egress sandbox; apply VPS firewall/egress controls as an additional boundary. If Playwright/Chromium cannot launch, browser checks are reported as unavailable/not tested, not as passing.

The Inspector has Live Logs, Source Preview, Analysis Trace, Playwright Browser Activity, and Findings tabs. Source and browser entries are emitted by actual engines over Limbo WebSockets, displayed as escaped text, and bounded in memory; secret-like values are redacted before events are sent. Pause, resume, and cancel controls act on the current assessment job; DeepCode checks cancellation cooperatively and records partial results as `not_tested`. The desktop Inspector divider supports mouse/pointer and keyboard resizing, while tablet/mobile use responsive overlays. The Python DeepCode engine inventories functions/classes, resolves conservative local calls, and traces a limited set of request/input data to SQL, command, file-path, and deserialization calls; it does not model complex containers, implicit flows, reflection, or sanitizer semantics.

On this build, static HTML/frontend uploads can receive automatic passive loopback checks. Python, Node.js, PHP, and other server-side applications are not run because there is no verified isolated server-application adapter, even if Docker/Podman is installed. Playwright currently performs bounded passive GET-only observation of up to six same-origin routes; it does not submit forms, probe mutating APIs, or verify authentication/authorization vulnerabilities. Static-preview header, cookie, and CORS observations describe RedForge's preview response only; they are `not_tested` for the uploaded application's backend and cannot produce confirmed app findings.

Use RedForge only on projects you are authorized to inspect. See [Architecture](docs/ARCHITECTURE.md), [Limitations](docs/LIMITATIONS.md), and [Playwright setup](docs/PLAYWRIGHT.md) for details.
