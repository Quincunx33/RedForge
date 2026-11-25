# RedForge implementation TODO

## 1. Test 2A — Deep Code-Level Security Analysis — PARTIAL

- Implement a real `DeepCodeEngine` that analyzes the uploaded project using AST-based code analysis and language-specific parsers/analyzers where actually available.
- Discover functions and classes; construct a call graph; perform supported data-flow analysis; trace taint sources and sinks; analyze authentication/authorization syntax, SQL query construction, command-injection indicators, file handling/path traversal, unsafe deserialization, business-logic security checks, framework-aware indicators, and dependency/configuration correlation.
- Do not merely repeat Test 1's basic SAST scan. Show actual analysis evidence, source locations and confidence levels. Do not claim a language was parsed if it was only scanned by patterns.

Delivered: a Python stdlib-AST engine with class/function inventory, conservative direct-call resolution, simple request/input taint propagation to selected SQL/command/path/deserialization sinks, syntax-only route/auth signals, bounded source excerpts, explicit unsupported-language/parse-limit events, and cooperative pause/cancel checkpoints. Cancellation preserves partial evidence but reports the analysis as `not_tested`. Remaining: broader control/data-flow, framework-specific analysis, meaningful sanitizer semantics, and a richer supported-language parser set.

## 2. Test 2B — Isolated deployment of uploaded applications — BLOCKED ON ISOLATION RUNTIME

After user approval, the target workflow must detect the uploaded application's technology stack, identify runtime/dependency/configuration requirements, prepare an isolated execution environment, start the actual application, verify its backend, connect frontend/backend, generate a temporary URL, and then start Playwright.

Support static HTML/CSS/JavaScript, Python applications, Node.js applications, PHP applications, and other runtimes through modular adapters. Never execute untrusted uploaded code inside the privileged RedForge backend process. Require an isolated worker/container/VM with resource limits, restricted filesystem access, restricted network egress, execution timeouts and automatic cleanup. If dependencies or database services are missing, state the exact limitation rather than pretending deployment succeeded. Current host lacks a supported container runtime/network sandbox; keep backend execution refused until that boundary exists.

Implemented only for static file serving through the separate loopback worker, with cleanup after passive checks. Python, Node.js, PHP and database-dependent app fixtures are explicitly verified to be refused without a process or temporary URL. This remains true even when a container executable is present: this build has no verified isolated server-application adapter. No server-side runtime is available or claimed.

## 3. Playwright dynamic security testing — PARTIAL (passive only)

- Use Chromium initially, with architecture that can later support Firefox and WebKit.
- Browser checks must cover actual page/route discovery, DOM, forms/input-validation observation, reflected and DOM-based XSS verification only when safely exercised, browser storage, cookie security, authentication/session flow, redirects, security headers, CORS behavior and console errors.
- Backend/API checks are expected to use Playwright `APIRequestContext` and browser network inspection for REST/GraphQL, authentication/authorization, IDOR/BOLA, method validation, input validation, SQL injection verification, command-injection indicators, path traversal, SSRF indicators, file-upload validation, sensitive-data exposure, rate limiting and error handling.
- Use controlled payloads and synthetic test accounts, respect authorization/scope, and avoid destructive tests or uncontrolled denial of service. Correlate browser actions with actual backend requests/responses and store real evidence for findings. Do not report unperformed checks as passing.

Delivered: real Chromium passive inspection of up to six discovered same-origin pages and 80 allowed requests; observed browser/API GET events, DOM counts, form inventory/skip reason, cookie attributes, response-header presence, storage key names only, console-error metadata and session-private screenshots. Header/cookie/CORS observations on the static preview are explicitly preview-only and not tested against the uploaded application's backend; they cannot produce confirmed app findings. Non-GET, off-origin HTTP(S), WebSocket/EventSource, popups, downloads and form submission remain blocked/disabled. Active API, auth/session, mutation, injection-payload and source-to-runtime confirmation checks remain unimplemented because no isolated backend target exists.

## 4. Source-to-runtime correlation — PARTIAL

Connect Test 1, Test 2A and Test 2B. When source analysis finds a potentially unsafe database query, investigate its data flow and verify the corresponding live endpoint when a safe deployed application is available. Findings must use only these statuses: `Confirmed`, `Potential`, `False Positive`, `Not Tested`, or `Not Applicable`. Never mark a finding confirmed without sufficient evidence.

Source findings remain potentials unless supported by actual runtime evidence; deployment refusal produces no runtime confirmation. Existing internal status enums are lowercase (`potential`, `confirmed`, `false_positive`, `not_tested`, `not_applicable`). Full cross-phase endpoint correlation remains blocked until safe backend deployment exists.

## 5. Live Terminal Inspector — IMPLEMENTED FOR THE SAFE PASSIVE SCOPE

Preserve the Inspector panel and provide functional tabs for Live Logs, Source Preview, Analysis Trace, Playwright Browser Activity and Findings. Source Preview must show actual uploaded source, file path, inspected line numbers, syntax highlighting and relevant snippets. Analysis Trace must show actual function discovery, call-graph traversal, data-flow/taint propagation, security rules and vulnerability evidence. Browser Activity must show actual browser launch, navigation, DOM inspection, form interactions (or the precise reason skipped), requests/responses, screenshots and security results. Events must come from real engines over Limbo-compatible WebSocket or SSE. Provide pause/resume/cancel; redact secrets; safely escape uploaded source. Never display fabricated logs or code.

Delivered: all five tabs route real WebSocket engine events; Live Logs mirror actual terminal lines; source excerpts use escaped text nodes and bounded/redacted event data; actual Playwright observations are shown, including why form interaction is skipped; pause/resume/cancel controls remain wired to the active task. Broader dynamic/form/API activity cannot be claimed until safe isolated execution is available.

## 6. Responsive UI — IMPLEMENTED AND CHROMIUM-VERIFIED

Keep the terminal-first design and vanilla JS; do not introduce React/Vue/Angular. Desktop keeps a professional two-panel terminal-left/Inspector-right layout with resizable panels, readable content, all tabs and no clipped output. Tablet/iPad adapts to width, lets the user switch terminal/Inspector views, collapses Inspector, supports touch and portrait/landscape, avoids horizontal overflow and handles virtual-keyboard resizing. Mobile uses a single-column terminal-first layout; Inspector opens as a full-screen panel/drawer; tabs remain accessible; code scrolls horizontally only inside the code area; terminal input and Run/Pause/Resume/Cancel remain usable; no overlapping controls or page-level horizontal scroll.

Use CSS Grid/Flexbox, media queries, `min-width: 0` and `min-height: 0` on flexible/scrollable regions, iOS safe-area insets, touch-sized controls, fluid widths, orientation handling, `ResizeObserver` for xterm sizing, correct terminal rows/columns after layout changes, virtual-keyboard accommodation, and preservation of terminal scroll position during resizing.

Responsive behavior is implemented with safe-area/visual-viewport handling, xterm refitting, mobile full-screen Inspector, bounded event panels, horizontally-contained code/tabs, and an accessible desktop divider that supports pointer dragging and keyboard resizing. Real Chromium checks cover six requested viewport sizes, desktop splitter interaction, and a simulated mobile keyboard-height change; native iOS/iPadOS hardware is not available in this environment.

## 7. Automated verification and truthful support documentation — IMPLEMENTED FOR THE AVAILABLE TARGET MATRIX

Create actual tests for HTML-only projects, frontend ZIPs, Python backends, Node.js full-stack apps, and database-required apps. Verify Test 1, real Test 2A analysis, actual deployment/backend health when supported, Playwright against the actual target, API routing to the backend, evidence on findings, temporary-process cleanup and absence of fake Passed results. Verify responsive layout at 375×812, 430×932, 768×1024, 1024×768, 1440×900 and 1920×1080, including overflow, terminal usability, Inspector navigation, touch behavior and keyboard behavior.

Added tests for HTML-only projects, frontend ZIPs, Python backends, Node.js full-stack apps, and database-required apps. Static projects are checked against the real loopback worker; unsupported backend projects must be refused with no runtime URL or process, including when a container runtime is merely installed. A real Chromium viewport test exercises 375×812, 430×932, 768×1024, 1024×768, 1440×900 and 1920×1080, checks overflow and xterm/Inspector visibility, all five tabs, desktop splitter drag/keyboard controls, and a simulated mobile keyboard-height change. Remaining: backend health, backend API routing, active API security, and source-to-runtime evidence cannot be verified until an approved isolation runtime exists.

Keep the Limbo backend, HTML/CSS/vanilla-JS frontend and existing working features. Do not add FastAPI/Flask/Django, mock implementations, fake findings or fake completion. Inspect before editing, implement incrementally, run regression tests and document unsupported capabilities honestly.
