# Playwright browser checks

RedForge automatically attempts passive Playwright inspection after a successful source audit of a static-site upload. Server-side project code is not started. Client-side page scripts do execute in headless Chromium, so operate this feature only on projects you are authorized to inspect.

## Install on a VPS

Run setup as the same **non-root service account** that will run RedForge, so it can use the installed browser cache:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m playwright install chromium
REDFORGE_PORT=8767 python -m redforge
```

Run the app command from the directory containing the `redforge` package. The default port is 8080; set `REDFORGE_PORT` only when your host or reverse proxy expects a different listener.

On Ubuntu/Debian, if Chromium reports missing shared libraries, install Playwright's OS dependencies with the matching virtualenv Python (the command needs system package privileges):

```sh
sudo /absolute/path/to/redforge/.venv/bin/python -m playwright install-deps chromium
```

Alternatively, point RedForge at an installed compatible system browser with `REDFORGE_CHROMIUM_EXECUTABLE=/usr/bin/chromium`. Do not run RedForge as root: the browser runner refuses root launch so Chromium's process sandbox is not silently disabled. If Playwright or a compatible browser is absent, the event stream and report mark browser checks unavailable/not tested; they are not reported as passing.

## Scope and safety

Playwright navigates only to RedForge's temporary loopback static-preview origin. It inventories same-origin links, DOM structure, forms and cookie flags; checks actual response security headers; observes browser requests/responses; and captures a viewport screenshot. It does not fill or submit forms. HTTP(S) requests outside the exact loopback origin are aborted; WebSocket and EventSource are disabled, as are popups, downloads and service workers. Captured PNGs are stored as session-owned artifacts and shown in Browser Activity through the existing session-protected report route; WebSocket events carry only the image URL and metadata, not image bytes. Normal report cleanup removes expired artifact directories.

These browser routing controls are not a general operating-system network sandbox. The static file worker itself has no network namespace or process-level egress firewall; use normal VPS firewall/egress controls as an additional boundary. See [Limitations](LIMITATIONS.md) and [Architecture](ARCHITECTURE.md).
