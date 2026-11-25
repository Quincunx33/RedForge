# Limitations

These are properties of this build, not hidden failures.

- No container runtime is assumed. Python, Node, PHP, Java, Go, and similar server-side projects are not started or executed.
- Static targets run in a separate loopback process with path containment. There is no network namespace, so the worker itself does not have process-level outbound-egress isolation.
- When installed, Playwright runs client-side page code in sandboxed headless Chromium as a non-root user. Playwright request routing blocks off-origin HTTP(S); WebSocket/EventSource, popups, downloads and form submission are disabled. This is browser-policy isolation, not a general OS network sandbox. If Chromium or Playwright is unavailable, browser checks are reported as not tested.
- External scanners (Semgrep, Bandit, Trivy, Gitleaks, osv-scanner, Ruff) are used only when they are installed. A missing tool is reported as unavailable.
- OSV is consulted over HTTPS for exact versions. If the API cannot be reached, the dependency check stops and says so. Unpinned versions are not described as safe.
- CVSS is attached only when the rule has a defensible vector, usually because request data reaches the sink. Otherwise the score is withheld.
- A source pattern is `potential` unless the dangerous construct itself is present (a live header, a secret literal, `debug=True`, `shell=True`).
- Runtime confirmation requires a deployed target and an observation. Natural page scripts run during passive browser inspection, but RedForge does not inject source-derived DOM sink payloads or submit forms; such findings remain source leads unless directly observed.
- Password guessing, account enumeration, denial of service, and exploit chains are not implemented.
- Wireless testing needs a radio and is not performed.
- Binary review reads format magic and strings. It does not disassemble.
- Sessions and the job table are process-local. Project trees and reports are files.
