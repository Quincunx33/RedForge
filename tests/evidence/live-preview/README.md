# RedForge live-preview evidence

**Run date:** 2026-11-25 14:28 UTC (20:28 UTC+06:00)

**Preview under test:** the running local RedForge UI at `127.0.0.1:8767`

**Evidence:** five 1440 × 900 PNG captures of the actual RedForge terminal and Inspector after each upload.

Each fixture was uploaded through the preview's file picker. The harness checked the imported project type and completion outcome; both static fixtures were also required to return HTTP 200 from `/`. The preview page was reloaded between fixtures so an Inspector capture only shows events from its own upload. The fixtures contain synthetic, non-sensitive sample code.

## Results

| Fixture | Imported as | Observed result |
| --- | --- | --- |
| Single root `index.html` | `static-website` | Root GET returned **200**. Passive loopback Playwright checks completed; the temporary static worker was stopped afterwards. |
| ZIP with root `index.html`, `style.css`, and `app.js` | `web-frontend` | Root GET returned **200**. Passive browser navigation, DOM/network observations, and screenshot events were emitted; the temporary worker was stopped afterwards. |
| Python Flask ZIP (`app.py`, `requirements.txt`) | `server-application` | Source-only Python AST/dependency analysis ran. `FUNCTION_DISCOVERED` and `CALL_GRAPH_TRAVERSAL` were observed. Live deployment was explicitly skipped; server code was not started. A medium *potential* dependency-version finding was reported for Flask 3.0.0; it is not runtime exploit confirmation. |
| Node.js ZIP (`package.json`, `server.js`) | `node-application` | Source/dependency-manifest analysis ran. Live deployment was explicitly skipped; Node code was not started. A medium *potential* dependency-version finding was reported for Express 4.18.2; it is not runtime exploit confirmation. |
| SQLite-backed ZIP (`app.py`, `schema.sql`) | `server-application` | Python/SQL source-only analysis ran. Live deployment was explicitly skipped; neither the application nor a SQLite database was started. No finding appeared in this source-only view; that is not a runtime security result. |

The static checks also displayed a low-potential Content-Security-Policy observation against the temporary preview response. It should not be read as a finding about a separately hosted production site. Browser-layer restrictions reported by RedForge are not an OS-level egress firewall.

## Screenshots

### HTML file — root returned HTTP 200; passive Playwright activity

![RedForge Inspector after the single HTML upload](live-html-file.png)

### Frontend ZIP — root returned HTTP 200; passive Playwright activity

![RedForge Inspector after the frontend ZIP upload](live-frontend-zip-html-css-js.png)

### Python backend ZIP — AST/function trace; server execution skipped

![RedForge Inspector after the Python backend ZIP upload](live-python-backend-zip.png)

### Node.js ZIP — source/dependency trace; server execution skipped

![RedForge Inspector after the Node.js ZIP upload](live-node-js-app-zip.png)

### SQLite-backed ZIP — source trace; app/database execution skipped

![RedForge Inspector after the SQLite-backed ZIP upload](live-sqlite-backed-app-zip.png)
