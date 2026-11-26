<!-- RedForge | Responsible Security Assessment Terminal -->

<div align="center">

# 🔥 RedForge

### See the analysis. Follow the evidence.

**A Limbo-powered security assessment terminal for source review, dependency checks, and passive browser inspection.**

<br>

![Python](https://img.shields.io/badge/Python-3.13%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Limbo](https://img.shields.io/badge/Runtime-Limbo-7C3AED?style=flat-square)
![Security](https://img.shields.io/badge/Focus-Authorized%20Assessment-16A34A?style=flat-square)
![Status](https://img.shields.io/badge/Status-Experimental-orange?style=flat-square)

<br>

[Features](#-what-redforge-does) · [Screenshots](#-inside-the-inspector) · [How it works](#-how-it-works) · [Setup](#-quick-start) · [Security](#-security--scope)

</div>

---

## ⚡ What RedForge does

RedForge is a terminal-first workspace for inspecting projects you own or are explicitly authorized to assess. It combines source and dependency analysis with a live Inspector that streams structured events, previews, traces, and findings as an assessment runs.

It is designed to make the process visible — not just show a final alert list.

| Capability | Description |
| --- | --- |
| **Terminal workflow** | Command-driven project assessment |
| **Live Inspector** | Real-time structured events over Limbo WebSockets |
| **Source intelligence** | Python AST analysis, function inventory, conservative call resolution, and limited data-flow tracing |
| **Dependency review** | Dependency-version checks, including OSV lookups when configured/available |
| **Passive browser activity** | Bounded Playwright observation of supported static frontends |
| **Evidence and findings** | Source previews, analysis traces, findings, and browser observations |
| **Reports** | JSON, HTML, and PDF report output |
| **Responsive interface** | Inspector layouts adapt across desktop, tablet, and mobile |

## 🖥️ Inside the Inspector

The screenshots below are real captures from the test evidence in this repository. Each capture shows RedForge after a separate project upload.

### Static HTML — live preview

A single HTML file was imported as a static website. The preview root returned HTTP 200 and passive Playwright checks completed.

![RedForge Inspector — HTML file upload](tests/evidence/live-preview/live-html-file.png)

### Frontend ZIP — HTML, CSS, and JavaScript

A frontend archive was imported as a web frontend. Browser navigation, DOM/network observations, and screenshot events were emitted.

![RedForge Inspector — frontend ZIP upload](tests/evidence/live-preview/live-frontend-zip-html-css-js.png)

### Python backend ZIP — source analysis

The Python project was analyzed without starting its server. Function discovery and call-graph traversal events were observed.

![RedForge Inspector — Python backend ZIP upload](tests/evidence/live-preview/live-python-backend-zip.png)

### Node.js ZIP — source and dependency analysis

The Node.js project was inspected from its source and dependency manifest. Its server process was not launched.

![RedForge Inspector — Node.js ZIP upload](tests/evidence/live-preview/live-node-js-app-zip.png)

### SQLite-backed project — source inspection

The Python/SQL source was inspected without starting the application or database.

![RedForge Inspector — SQLite-backed ZIP upload](tests/evidence/live-preview/live-sqlite-backed-app-zip.png)

<sub>Evidence details and test conditions: <a href="tests/evidence/live-preview/README.md">tests/evidence/live-preview/README.md</a>.</sub>

## 🧠 Analysis engines

### DeepCode — Python source intelligence

DeepCode uses Python's standard-library AST to:

- Inventory functions and classes.
- Resolve conservative local function calls.
- Trace selected input flows toward SQL, command, file-path, and deserialization sinks.
- Support cooperative cancellation and mark incomplete work as `not_tested`.

**Language boundary:** DeepCode's AST/data-flow engine supports Python. Other languages are not supported by DeepCode; selected baseline pattern rules or dependency-manifest checks do not mean those languages receive equivalent semantic analysis.

### Dependency and baseline checks

RedForge combines source-analysis results with selected baseline pattern rules, secret scanning, and dependency-version checks. Exact-version dependency lookups may use OSV. Findings need human review: a source-only `potential` result is a lead, not proof of runtime exploitability.

### Passive Playwright inspection

When Playwright and Chromium are available, RedForge can inspect supported static frontend projects through a temporary loopback preview.

- Bounded, passive GET-only observation of up to six same-origin routes.
- Client-side scripts may execute in headless Chromium.
- Forms are inventoried but never submitted.
- Downloads, popups, WebSocket, and EventSource activity are disabled.
- Off-origin HTTP(S) requests are blocked at the browser request layer.

This browser routing is **not** an OS-level network-egress sandbox.

## 🧩 How it works

```text
       Uploaded project
              │
              ▼
       RedForge Terminal
              │
         Assessment job
              │
       ┌──────┴───────┐
       ▼              ▼
  Source analysis   Static preview
       │              │
   DeepCode +       Playwright
   baseline rules   (optional)
       │              │
       └──────┬───────┘
              ▼
       Limbo event stream
          WebSockets
              │
              ▼
        Live Inspector
     Logs · Source · Trace
       Browser · Findings
              │
              ▼
       JSON / HTML / PDF
```

## 🚀 Quick start

The repository itself is the Python package directory. Clone it into a folder named `redforge`, then run the commands from the directory containing that folder:

```bash
git clone https://github.com/Quincunx33/RedForge.git redforge
python3 -m venv .venv
. .venv/bin/activate

python -m pip install -r redforge/requirements.txt
python -m playwright install chromium

PYTHONPATH="$PWD" REDFORGE_PORT=8080 python -m redforge
```

Open the host and port configured for your environment (the example uses `8080`). Run the service as a non-root account when using Playwright/Chromium.

### Run the test suite

From the same parent directory:

```bash
PYTHONPATH="$PWD" python3 -m unittest discover -s redforge/tests -v
```

The suite includes source-analysis, deployment-matrix, Playwright, responsive-UI, and terminal-viewport tests. The committed live-preview evidence also documents five separate upload scenarios. See [test evidence](tests/evidence/live-preview/README.md).

## 🔐 Security & scope

<details>
<summary><strong>Important deployment warning — read before exposing RedForge</strong></summary>

**This build is not safe for public multi-user hosting.**

- Guest access is enabled; RedForge does not implement authentication.
- `REDFORGE_LOGIN_URL` only displays a link and does not protect the application.
- Project trees and metadata are instance-wide; per-user project ownership isolation is not implemented.
- Session/CSRF cookies currently use `secure=False`.
- The WebSocket endpoint has no explicit origin allowlist.
- Session, job, and admission state are process-local.

Do not expose this build to untrusted users or the public Internet, even behind a generic login page. For private use, restrict access with a VPN or strict trusted-IP allowlist and run a single application worker. Public multi-user deployment requires authentication, project isolation, secure-cookie handling, WebSocket-origin checks, and suitable shared-state support.

</details>

### What RedForge does not claim to do

- Uploaded server-side applications (Python, Node.js, PHP, etc.) are **not** launched.
- Static frontend checks do not verify authentication bypass, authorization flaws, IDOR/BOLA, rate limits, or mutating API behavior.
- Forms are not submitted and active exploitation is not performed.
- Static-preview header, cookie, and CORS observations describe RedForge's preview response — **not** the uploaded application's backend.
- If Playwright/Chromium cannot launch, browser checks are marked unavailable/not tested, not passed.
- Pattern rules and limited data-flow analysis can miss issues or produce false positives.

Use RedForge only on systems and source code you own or have explicit permission to assess.

## 📚 Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Known limitations](docs/LIMITATIONS.md)
- [Playwright setup](docs/PLAYWRIGHT.md)
- [Live-preview evidence and results](tests/evidence/live-preview/README.md)

---

<div align="center">

**RED FORGE · RESPONSIBLE SECURITY ASSESSMENT**

<sub>Inspect carefully. Validate findings. Stay authorized.</sub>

</div>
