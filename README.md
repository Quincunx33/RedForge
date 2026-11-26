<!--
  REDFORGE
  A Limbo-powered security assessment terminal.
  Keep capability and security claims aligned with docs/LIMITATIONS.md.
-->

<div align="center">

# <span>🔥 REDFORGE</span>

### **Discover the signal. Trace the evidence.**

A terminal-first security assessment workspace for source inspection, dependency review, and passive browser observation.

<br>

[![Python](https://img.shields.io/badge/Python-3.13%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Powered by Limbo](https://img.shields.io/badge/Powered%20by-Limbo-7C3AED?style=for-the-badge)](https://github.com/Quincunx33/Limbo)
[![Playwright](https://img.shields.io/badge/Browser-Playwright-2EAD33?style=for-the-badge&logo=playwright&logoColor=white)](https://playwright.dev/)
[![Authorized use](https://img.shields.io/badge/Use-Authorized%20Testing-16A34A?style=for-the-badge)](#-responsible-use)

<br>

**[Explore the tests](tests/) · [View evidence](tests/evidence/live-preview/README.md) · [Read limitations](docs/LIMITATIONS.md)**

<br>

<img src="https://img.shields.io/badge/Terminal-Driven-111827?style=flat-square" alt="Terminal driven">
<img src="https://img.shields.io/badge/Live-Event%20Stream-111827?style=flat-square" alt="Live event stream">
<img src="https://img.shields.io/badge/Reports-JSON%20%7C%20HTML%20%7C%20PDF-111827?style=flat-square" alt="Reports">

</div>

---

## ◈ The idea

RedForge turns a project review into a **visible, evidence-led workflow**.

Inspect source code, review dependencies, observe supported static frontends, and follow the assessment as it happens — all through a terminal-inspired interface powered by **Limbo**.

Instead of hiding the process behind a single final score, RedForge streams structured events into a live Inspector with logs, source previews, analysis traces, browser activity, and findings.

> Built to help you understand what was inspected, what was observed, and what still needs human review.

## ✦ Feature overview

<table>
<tr>
<td width="50%" valign="top">

### ⌘ Terminal workflow
Command-driven assessment flow with a focused terminal interface.

### ◉ Live Inspector
Structured event streaming over Limbo WebSockets, so analysis activity stays visible.

### ⌕ Source intelligence
Python AST inspection, function inventory, conservative local call resolution, and limited data-flow tracing.

### ◈ Dependency review
Dependency-version checks, with exact-version OSV lookups where available.

</td>
<td width="50%" valign="top">

### ◎ Passive browser observation
Optional Playwright inspection for supported static frontends through a temporary loopback preview.

### ▤ Evidence-first findings
Bounded source previews, analysis traces, browser observations, and potential findings.

### ⇩ Exportable reports
Assessment output in JSON, HTML, and PDF formats.

### ◫ Responsive interface
Terminal and Inspector layouts designed to adapt across desktop, tablet, and mobile screens.

</td>
</tr>
</table>

## ◈ A look inside RedForge

The following are **real screenshots committed in this repository**, captured during separate test uploads. They show the live Inspector and its observed assessment activity.

<details open>
<summary><strong>01 · Static HTML — live preview</strong></summary>

A single HTML file was imported as a static website. The preview root returned HTTP 200 and passive Playwright checks completed.

<p align="center">
<img src="tests/evidence/live-preview/live-html-file.png" alt="RedForge Inspector after a single HTML file upload" width="100%">
</p>
</details>

<details open>
<summary><strong>02 · Frontend archive — HTML, CSS and JavaScript</strong></summary>

A frontend ZIP was imported as a web frontend. Passive browser navigation, DOM/network observations, and screenshot events were emitted.

<p align="center">
<img src="tests/evidence/live-preview/live-frontend-zip-html-css-js.png" alt="RedForge Inspector after a frontend ZIP upload" width="100%">
</p>
</details>

<details>
<summary><strong>03 · Python backend — source analysis only</strong></summary>

The Python project was analyzed without starting its server. Function discovery and call-graph traversal events were observed.

<p align="center">
<img src="tests/evidence/live-preview/live-python-backend-zip.png" alt="RedForge Inspector after a Python backend ZIP upload" width="100%">
</p>
</details>

<details>
<summary><strong>04 · Node.js project — source and dependency review</strong></summary>

The Node.js source and dependency manifest were inspected. The server process was not launched.

<p align="center">
<img src="tests/evidence/live-preview/live-node-js-app-zip.png" alt="RedForge Inspector after a Node.js ZIP upload" width="100%">
</p>
</details>

<details>
<summary><strong>05 · SQLite-backed project — source inspection</strong></summary>

The Python/SQL source was inspected without starting the application or a SQLite database.

<p align="center">
<img src="tests/evidence/live-preview/live-sqlite-backed-app-zip.png" alt="RedForge Inspector after a SQLite-backed project ZIP upload" width="100%">
</p>
</details>

<sub>See the full [live-preview evidence report](tests/evidence/live-preview/README.md) for fixture details, observed outcomes, and test conditions.</sub>

## ◈ Under the hood

### 1. DeepCode · Python source intelligence

DeepCode uses Python's standard-library AST to:

- Discover functions and classes.
- Resolve conservative local function calls.
- Trace selected input flows toward SQL, command, file-path, and deserialization sinks.
- Support cooperative cancellation and mark incomplete work as `not_tested`.

**Important language boundary:** DeepCode's AST and data-flow engine supports Python. Selected text-pattern rules or dependency-manifest checks for other languages do not provide equivalent semantic analysis.

### 2. Baseline and dependency checks

RedForge combines its source-analysis results with selected pattern rules, secret scanning, and dependency-version checks. Exact-version dependency lookups may use OSV when available.

A `potential` finding is a review lead — **not proof of runtime exploitability**. Validate results manually and safely.

### 3. Playwright · Passive frontend observation

When Playwright and Chromium are installed and available, RedForge can inspect supported static frontend projects through a temporary loopback preview.

| Observation | Behavior |
| --- | --- |
| Route coverage | Bounded observation of up to six same-origin routes |
| Browser requests | Passive GET-only navigation |
| Client-side code | May execute in headless Chromium |
| Forms | Inventoried, never submitted |
| Downloads and popups | Disabled |
| WebSocket and EventSource | Disabled |
| Off-origin HTTP(S) | Blocked at the browser request layer |

This is **not an OS-level network-egress sandbox**. Use host-level controls when stronger isolation is required.

## ◈ Assessment flow

<div align="center">

```text
             YOUR PROJECT
                  │
                  ▼
          REDFORGE TERMINAL
                  │
             Assessment
                  │
        ┌─────────┴─────────┐
        ▼                   ▼
  SOURCE INSPECTION    STATIC PREVIEW
        │                   │
   DeepCode +            Playwright
   baseline rules         (optional)
        │                   │
        └─────────┬─────────┘
                  ▼
           LIMBO EVENT STREAM
               WebSockets
                  │
                  ▼
            LIVE INSPECTOR
       ┌──────────┼──────────┐
       ▼          ▼          ▼
     Logs       Trace     Findings
       │          │          │
       └──────────┼──────────┘
                  ▼
          JSON · HTML · PDF
```

</div>

## ◈ Quick start

RedForge's Python package directory is the repository itself. Clone it into a folder named `redforge`, then run the commands from the **parent directory**:

```bash
git clone https://github.com/Quincunx33/RedForge.git redforge

python3 -m venv .venv
. .venv/bin/activate

python -m pip install -r redforge/requirements.txt
python -m playwright install chromium

PYTHONPATH="$PWD" REDFORGE_PORT=8080 python -m redforge
```

The example uses port `8080`. Open the host and port configured for your environment. Run the service as a non-root user when using Playwright/Chromium.

### Run tests

From that same parent directory:

```bash
PYTHONPATH="$PWD" python3 -m unittest discover -s redforge/tests -v
```

### Test areas

| Test module | Focus |
| --- | --- |
| `test_redforge.py` | Core RedForge behavior |
| `test_deepcode.py` | DeepCode source analysis |
| `test_playwright_deep.py` | Deeper Playwright behavior |
| `test_deployment_matrix.py` | Deployment/import scenarios |
| `test_responsive_ui.py` | Responsive interface checks |
| `test_terminal_viewports.py` | Terminal viewport behavior |

The repository also includes committed [live-preview evidence](tests/evidence/live-preview/README.md) covering five upload scenarios: standalone HTML, frontend ZIP, Python backend ZIP, Node.js ZIP, and SQLite-backed ZIP.

## ◈ Security model & limitations

<details>
<summary><strong>⚠️ Critical deployment warning — expand before running or exposing RedForge</strong></summary>

### This build is not safe for public multi-user hosting.

- Guest access is enabled; RedForge does not implement authentication.
- `REDFORGE_LOGIN_URL` only displays a link. It does not protect the application.
- Project trees and metadata are instance-wide; per-user project ownership isolation is not implemented.
- Session/CSRF cookies currently use `secure=False`.
- The WebSocket endpoint has no explicit origin allowlist.
- Session, job, and admission state are process-local.

**Do not expose this build to untrusted users or the public Internet**, even behind a generic login page.

For private use, restrict access with a VPN or strict trusted-IP allowlist and run a single application worker. Public multi-user deployment requires authentication, project isolation, secure-cookie handling, WebSocket-origin checks, and suitable shared-state support.

</details>

### What RedForge does not do

- It does not launch uploaded server-side applications (Python, Node.js, PHP, and similar).
- Static frontend checks do not verify authentication bypass, authorization flaws, IDOR/BOLA, rate limits, or mutating API behavior.
- It does not submit forms or perform active exploitation.
- Static-preview header, cookie, and CORS observations describe RedForge's preview response — **not** the uploaded application's backend.
- If Playwright/Chromium cannot launch, browser checks are unavailable/not tested, not passed.
- Pattern rules and limited data-flow analysis can miss issues or produce false positives.

For the complete and authoritative boundaries, read [Known limitations](docs/LIMITATIONS.md).

## ◈ Documentation

| Guide | Description |
| --- | --- |
| [Architecture](docs/ARCHITECTURE.md) | How RedForge is structured |
| [Known limitations](docs/LIMITATIONS.md) | Supported behavior and explicit boundaries |
| [Playwright setup](docs/PLAYWRIGHT.md) | Browser inspection setup |
| [Test evidence](tests/evidence/live-preview/README.md) | Actual upload scenarios and screenshots |
| [Tests](tests/) | Automated test modules |

## ◈ Responsible use

RedForge is intended for **authorized security assessment**.

Only inspect source code and systems you own or have explicit permission to assess. Treat findings as hypotheses until reviewed and validated. Avoid disruptive testing and respect the boundaries documented above.

---

<div align="center">

### 🔥 REDFORGE

**Inspect the code. Understand the behavior. Follow the evidence.**

<sub>Powered by Limbo · Built for responsible security assessment</sub>

<br>

[Back to top](#-redforge)

</div>
