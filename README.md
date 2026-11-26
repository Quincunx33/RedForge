<!--
  RedForge — Security Assessment Terminal
  Keep claims aligned with docs/LIMITATIONS.md.
-->

<div align="center">

# 🔥 RedForge

### Discover the risks. Follow the evidence.

**A Limbo-powered security assessment terminal with live source inspection, structured analysis events, and passive browser observation.**

<br />

![Python](https://img.shields.io/badge/Python-3.13%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Limbo](https://img.shields.io/badge/Powered%20by-Limbo-7C3AED?style=for-the-badge)
![Security](https://img.shields.io/badge/Use-Authorized%20Testing-16A34A?style=for-the-badge)
![Status](https://img.shields.io/badge/Project-Experimental-F59E0B?style=for-the-badge)

</div>

---

## ⚡ What is RedForge?

RedForge is a terminal-style security assessment workspace for reviewing projects you own or are authorized to test.

It brings source inspection, findings, analysis traces, and passive browser activity into one responsive interface. Instead of presenting only a final list of alerts, RedForge streams structured events so you can follow what the assessment engine is inspecting.

> **Built for visibility, careful analysis, and evidence-led review — not automated exploitation.**

## ✨ Inside the Forge

| Module | What it does |
| --- | --- |
| **Live Terminal** | Command-driven assessment workflow |
| **Live Inspector** | Streams structured events over Limbo WebSockets |
| **Source Preview** | Displays bounded, escaped, redacted code excerpts |
| **Analysis Trace** | Shows analysis activity and trace events |
| **Findings** | Collects and presents potential security issues |
| **Browser Activity** | Passively observes supported static frontends with Playwright |
| **Reports** | Exports assessment results as JSON, HTML, and PDF |

### 🔎 Source intelligence

RedForge's DeepCode engine uses Python's standard-library AST to:

- Inventory functions and classes.
- Resolve conservative local function calls.
- Trace a limited set of input flows toward SQL, command, file-path, and deserialization sinks.
- Cooperatively stop work when an assessment is cancelled.

DeepCode's supported language is **Python**. Other languages are not parsed by DeepCode and must not be interpreted as supported merely because baseline pattern rules may recognize selected text patterns.

### 🌐 Passive browser inspection

When Playwright and Chromium are available, RedForge can observe supported static HTML/frontend projects in a loopback preview.

- Bounded, passive GET-only observation of up to six same-origin routes.
- Client-side page scripts may execute in headless Chromium.
- Forms are inventoried, never submitted.
- Downloads, popups, WebSocket, and EventSource activity are disabled.
- Off-origin HTTP(S) requests are blocked at the browser request layer.

This is **not** an OS-level network sandbox. Apply host-level network and egress controls where appropriate.

## 🧭 How it works

```text
        Project files
             │
             ▼
      RedForge Terminal
             │
       Assessment job
             │
       ┌─────┴──────┐
       ▼            ▼
  Source review   Static preview
       │            │
   DeepCode       Playwright
   + rules        (optional)
       │            │
       └─────┬──────┘
             ▼
    Limbo event stream
       (WebSockets)
             │
             ▼
      Live Inspector
   Logs · Trace · Findings
             │
             ▼
      JSON / HTML / PDF
```

## 🚀 Run locally

The Python package directory is named `redforge`. Run these commands from the directory **containing** that package:

```bash
python3 -m venv .venv
. .venv/bin/activate

python -m pip install -r redforge/requirements.txt
python -m playwright install chromium

PYTHONPATH="$PWD" REDFORGE_PORT=8080 python -m redforge
```

Open the host and port configured for your environment (the default above is `8080`). Run the service as a non-root user when using Playwright/Chromium.

### Run tests

From the same parent directory:

```bash
PYTHONPATH="$PWD" python3 -m unittest discover -s redforge/tests -v
```

The regression suite includes benign/vulnerable pairs for selected cases such as fixed `innerHTML` content, argv-based `child_process.spawn`, parameterized SQL, `yaml.SafeLoader`, and `htmlspecialchars`. Passing tests reduce known false positives; they do not prove that every rule is false-positive-free.

## 🛡️ Important security notice

<details>
<summary><strong>Read before deploying or exposing RedForge</strong></summary>

**This build is not safe for public multi-user hosting.**

- Guest access is enabled; RedForge does not implement authentication.
- `REDFORGE_LOGIN_URL` only displays a link. It does not protect the application.
- Project trees and metadata are instance-wide; there is no per-user project ownership isolation.
- Session/CSRF cookies currently use `secure=False`.
- The WebSocket endpoint has no explicit origin allowlist.
- Session, job, and admission state are process-local.

Do not expose this build to untrusted users or the public Internet, even behind a generic login page. For a private deployment, restrict access with a VPN or strict trusted-IP allowlist and run a single application worker. Public multi-user deployment requires authentication, project isolation, secure-cookie handling, WebSocket-origin checks, and appropriate shared-state support.

</details>

## ⚠️ Current boundaries

RedForge is an assessment aid, not a full penetration-testing platform.

- Uploaded **server-side** applications (Python, Node.js, PHP, etc.) are not started.
- Static frontend checks do not verify authentication, authorization, IDOR/BOLA, rate limits, or mutating API behavior.
- Playwright checks are passive and bounded; forms are not submitted.
- Static-preview header, cookie, and CORS observations describe RedForge's preview response, **not** the uploaded application's backend. These are marked `not_tested` for the app backend.
- Source-only `potential` findings are leads for human review, not proof of runtime exploitability.
- Pattern rules and limited data-flow analysis can miss issues or produce false positives.
- If Playwright/Chromium cannot launch, browser checks are unavailable/not tested — not passed.

## 📚 Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Known limitations](docs/LIMITATIONS.md)
- [Playwright setup](docs/PLAYWRIGHT.md)

## 🤝 Responsible use

Use RedForge only against systems and source code you own or have explicit permission to assess. Review findings manually and validate them safely before making security decisions.

---

<div align="center">

**RedForge** · See the analysis. Understand the evidence.

<sub>Built for responsible security assessment.</sub>

</div>
