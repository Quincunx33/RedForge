# RedForge

RedForge is a Limbo-based security assessment terminal for authorized project reviews. It streams structured source-analysis events, bounded/redacted code previews, findings, and passive browser activity to a responsive Live Inspector.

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

Use RedForge only on projects you are authorized to inspect. See [Architecture](docs/ARCHITECTURE.md), [Limitations](docs/LIMITATIONS.md), and [Playwright setup](docs/PLAYWRIGHT.md) for details.
