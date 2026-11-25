# RedForge Test 2 implementation plan

## Product constraints

Preserve RedForge's Limbo backend, terminal-first identity, dark amber/phosphor palette, existing WebSocket event stream, and vanilla HTML/CSS/JavaScript. Keep source inspection separate from deployment and dynamic browser observation. Structured Inspector data must originate in actual engine execution, be bounded, escaped in the browser, and redact secret-like values.

## Architecture and scope

- `engines/sast/` remains the initial Test 1 source audit. A separate `engines/deepcode/` engine will add Python AST project-level structure and conservative call/data-flow evidence for Test 2A; other languages remain explicitly unparsed unless a real parser is present.
- `core/assessment.py` and the Limbo command dispatcher will orchestrate Test 2A as a distinct source phase while preserving the existing approval gate.
- `engines/web/playwright_runner.py` will remain a loopback-only, non-destructive Chromium observer. It may discover same-origin pages and record observed DOM, console, request/response, storage and security-control evidence within fixed budgets; it will not submit project forms or mutate APIs absent a safe, explicit capability.
- `frontend/index.html` and `frontend/assets/terminal.css` / `terminal.js` remain the existing terminal UI, with the Inspector as a responsive drawer on small screens, safe-area/keyboard handling, and xterm resize synchronization.
- `deployment/` continues to refuse starting uploaded server-side code unless a real worker/container/VM boundary provides restricted filesystem/network egress, limits, timeout, health checks and cleanup.

## Safety and runtime constraints

The inspected environment has Chromium and the Python Playwright package, but no Docker, Podman, bubblewrap, firejail or nsjail, and no network namespace. The existing static worker is loopback-only but is not a process-level egress sandbox. Therefore this implementation must not claim or attempt isolated Python/Node/PHP backend execution. Missing runtime/database services must be reported as not tested/refused, not as passed. Any broader deployment adapter remains blocked until a supported isolation boundary is provisioned.

## Project structure

- `backend/`: Limbo HTTP/WebSocket routes, admission, session state and terminal commands.
- `core/`: project import/mapping, source/live assessment orchestration and findings.
- `engines/`: source-analysis engines, DeepCode AST analysis and browser observation.
- `deployment/`: capability detection, safe static worker lifecycle and future isolated runtime adapters.
- `frontend/`: terminal shell, Inspector tabs, responsive styles and xterm assets.
- `tests/`: regression, engine, safety and responsive-asset tests.
- `docs/`: truthful support matrix, runtime constraints and operator setup.

## Delivery intent

Implement the feasible source-analysis, browser-observation and responsive-UI improvements; run automated checks and correct regressions. Document all unimplemented isolation-dependent requirements instead of simulating them. Do not publish or claim backend deployment/active DAST without actual infrastructure and evidence.