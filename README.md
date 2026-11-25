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

## Tests and false-positive regressions

From the same parent directory:

```sh
PYTHONPATH="$PWD" python3 -m unittest discover -s redforge/tests -v
```

The regression suite pairs selected benign examples with vulnerable controls. It specifically checks that fixed non-empty HTML assigned to `innerHTML`, argv-based `child_process.spawn`, bare Java `createStatement()`, parameterized Python SQL, bound SQL values in DeepCode, `yaml.SafeLoader`, and `htmlspecialchars` output do not produce the corresponding injection findings, while selected unsafe controls still do. These tests reduce known false positives; they do **not** prove that every rule is false-positive-free. Pattern-based rules, incomplete language support, and context-dependent security decisions still require human review. Treat source-only `potential` findings as leads, not runtime proof.

## Self-host on a VPS (private, single-operator use only)

> **Public multi-user hosting is not safe with this build.** Guest access is enabled and RedForge does not implement authentication. `REDFORGE_LOGIN_URL` only displays a link; it does not protect the application. Project trees and project metadata are stored in an instance-wide directory without per-user ownership enforcement, so sessions on the same instance must not be treated as isolated tenants. Session/CSRF cookies are currently configured with `secure=False`, the WebSocket endpoint has no explicit origin allowlist, and session/job/admission state is process-local. Do not expose this build to untrusted users or the public Internet, even behind a generic login page. Use a private VPN or strict trusted-IP allowlist for one operator/trusted group until authentication, project ownership/isolation, secure-cookie handling, WebSocket-origin checks, and shared-state requirements have been addressed.

The example below is for an Ubuntu/Debian VPS, with Nginx terminating TLS and access restricted to a trusted VPN/network. Adapt package and firewall commands to your provider. The app currently binds to `0.0.0.0`; firewall the application port so it is reachable only through the local reverse proxy. Keep the VPS on persistent storage.

### 1. Install the application as a non-root service

Create a dedicated account, clone the repository using your authorized GitHub URL, and install the Python dependencies. Do not put access tokens in the repository or this README.

```sh
sudo apt update
sudo apt install -y git python3 python3-venv nginx
sudo useradd --system --user-group --create-home --home-dir /var/lib/redforge --shell /usr/sbin/nologin redforge
git clone <your-authorized-RedForge-repository-URL> /tmp/redforge-source
sudo mv /tmp/redforge-source /opt/redforge
sudo chown -R root:root /opt/redforge
sudo install -d -o redforge -g redforge /opt/redforge/data
sudo python3 -m venv /opt/redforge-venv
sudo /opt/redforge-venv/bin/python -m pip install -r /opt/redforge/requirements.txt
sudo -u redforge /opt/redforge-venv/bin/python -m playwright install chromium
```

For Ubuntu/Debian hosts where Chromium reports missing shared libraries, install its OS dependencies with the same virtualenv Python:

```sh
sudo /opt/redforge-venv/bin/python -m playwright install-deps chromium
```

Playwright must run under the non-root `redforge` account. If Playwright or Chromium is unavailable, browser checks are marked unavailable/not tested, not passed. Uploaded server-side project code is not started, but client-side scripts from static projects do run in headless Chromium. Browser request routing is not an OS-level network sandbox; apply VPS egress controls as well.

### 2. Run one systemd worker

Create `/etc/systemd/system/redforge.service`:

```ini
[Unit]
Description=RedForge security assessment console
After=network.target

[Service]
Type=simple
User=redforge
Group=redforge
WorkingDirectory=/opt
Environment=HOME=/var/lib/redforge
Environment=PYTHONPATH=/opt
Environment=REDFORGE_PORT=8080
Environment=REDFORGE_MAX_ACTIVE_SESSIONS=20
ExecStart=/opt/redforge-venv/bin/python -m redforge
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/opt/redforge/data /var/lib/redforge

[Install]
WantedBy=multi-user.target
```

Enable and inspect it:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now redforge
sudo systemctl status redforge
sudo journalctl -u redforge -f
```

Keep exactly one application worker: Limbo sessions, jobs, and the 20-active-console gate are process-local. `REDFORGE_MAX_ACTIVE_SESSIONS` changes that per-process console limit; it is not an authentication or tenant limit. The upload request limit is currently 32 MiB and is not configurable through an environment variable in this build.

### 3. Put Nginx in front and forward WebSockets

Configure a TLS-enabled Nginx virtual host and replace the example host, certificate paths, and trusted VPN CIDR below. The `allow`/`deny` directives intentionally restrict **all** routes, including `/ws`, to the trusted network. Do not remove the restriction to make the service public.

```nginx
server {
    listen 443 ssl;
    server_name redforge.example.net;

    ssl_certificate     /etc/letsencrypt/live/redforge.example.net/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/redforge.example.net/privkey.pem;

    allow 10.20.0.0/16;  # replace with your trusted VPN/network CIDR
    deny all;

    location /ws {
        proxy_pass http://127.0.0.1:8080/ws;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_read_timeout 3600s;
    }

    location / {
        client_max_body_size 33m;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_read_timeout 120s;
    }
}
```

Validate and reload Nginx with `sudo nginx -t && sudo systemctl reload nginx`. In the VPS and provider firewalls, allow HTTPS only from the trusted network and block direct public access to port 8080. If enabling UFW, first preserve the SSH rule needed to administer the VPS; for example, add the trusted-network HTTPS rule and deny 8080 before enabling the firewall. Use an equivalent WebSocket-upgrade configuration if you use a reverse proxy other than Nginx.

### 4. Persistence, backups, cleanup, and updates

Project trees, reports, screenshots, and the append-only audit log live under `/opt/redforge/data` (`projects/`, `reports/`, and `audit.jsonl`). Keep this directory on persistent disk, limit filesystem access, monitor its size, and store encrypted backups somewhere outside the VPS. For a consistent backup, stop the service, archive `data/`, then start it again; do not write backups inside `data/`.

Replace the example destination with an existing encrypted off-host backup mount:

```sh
sudo systemctl stop redforge
sudo tar -C /opt/redforge -czf /mnt/encrypted-backups/redforge-data-$(date -u +%Y%m%dT%H%M%SZ).tar.gz data
sudo systemctl start redforge
```

The configured retention age is seven days, but deletion is **manual**, not an automatic scheduled job. In the RedForge terminal, run `cleanup` to stop any temporary preview worker and remove expired project/report entries. This does not rotate `audit.jsonl`; manage audit-log retention separately. Confirm a backup exists before deleting data.

For an update, back up `data/`, review the new code, pull the intended repository revision, reinstall requirements if they changed, run the test command above from `/opt`, and restart with `sudo systemctl restart redforge`. Keep dependencies and the host OS patched.

## Safety boundaries

Uploaded server-side project code is not started. Static files may be served by a separate loopback worker. When available, passive Playwright may execute client-side page scripts in headless Chromium; off-origin HTTP(S) requests are blocked at the browser layer, WebSocket/EventSource and downloads/popups are disabled, and forms are inventoried but never submitted. This is not an OS-level network-egress sandbox; apply VPS firewall/egress controls as an additional boundary. If Playwright/Chromium cannot launch, browser checks are reported as unavailable/not tested, not as passing.

The Inspector has Live Logs, Source Preview, Analysis Trace, Playwright Browser Activity, and Findings tabs. Source and browser entries are emitted by actual engines over Limbo WebSockets, displayed as escaped text, and bounded in memory; secret-like values are redacted before events are sent. Pause, resume, and cancel controls act on the current assessment job; DeepCode checks cancellation cooperatively and records partial results as `not_tested`. The desktop Inspector divider supports mouse/pointer and keyboard resizing, while tablet/mobile use responsive overlays. The Python DeepCode engine inventories functions/classes, resolves conservative local calls, and traces a limited set of request/input data to SQL, command, file-path, and deserialization calls; it does not model complex containers, implicit flows, reflection, or sanitizer semantics.

On this build, static HTML/frontend uploads can receive automatic passive loopback checks. Python, Node.js, PHP, and other server-side applications are not run because there is no verified isolated server-application adapter, even if Docker/Podman is installed. Playwright currently performs bounded passive GET-only observation of up to six same-origin routes; it does not submit forms, probe mutating APIs, or verify authentication/authorization vulnerabilities. Static-preview header, cookie, and CORS observations describe RedForge's preview response only; they are `not_tested` for the uploaded application's backend and cannot produce confirmed app findings.

Use RedForge only on projects you are authorized to inspect. See [Architecture](docs/ARCHITECTURE.md), [Limitations](docs/LIMITATIONS.md), and [Playwright setup](docs/PLAYWRIGHT.md) for details.
