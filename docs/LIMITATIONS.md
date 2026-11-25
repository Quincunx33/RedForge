# Limitations

These are properties of this build, not hidden failures.

- This build has no verified isolated server-application adapter. Python, Node, PHP, Java, Go, and similar server-side projects are not started or executed even if Docker/Podman happens to be installed; runtime presence alone does not provide the required filesystem/network policy, resource limits, timeout, health check, or cleanup. DeepCode cooperates with pause/cancel checkpoints; interrupted analysis may preserve partial evidence but its test status is `not_tested`.
- DeepCode's interprocedural AST implementation is Python-only. It resolves only unique local definitions or explicit project imports and follows a bounded/simple subset of value propagation; implicit flows, complex containers, reflection, alias-heavy code, and sanitizer semantics are not modeled. Other languages can be covered by separate baseline patterns/tools, but are not parsed by DeepCode.
- Static targets run in a separate loopback process with path containment. There is no network namespace, so the worker itself does not have process-level outbound-egress isolation.
- When installed, Playwright runs client-side page code in sandboxed headless Chromium as a non-root user. Playwright request routing blocks off-origin HTTP(S); WebSocket/EventSource, popups, downloads and form submission are disabled. This is browser-policy isolation, not a general OS network sandbox. Static preview response header/cookie/CORS observations are not uploaded-app backend checks and are marked `not_tested`; they cannot be confirmed app findings. If Chromium or Playwright is unavailable, browser checks are reported as not tested.
- External scanners (Semgrep, Bandit, Trivy, Gitleaks, osv-scanner, Ruff) are used only when they are installed. A missing tool is reported as unavailable.
- OSV is consulted over HTTPS for exact versions. If the API cannot be reached, the dependency check stops and says so. Unpinned versions are not described as safe.
- CVSS is attached only when the rule has a defensible vector, usually because request data reaches the sink. Otherwise the score is withheld.
- A source pattern is `potential` unless the dangerous construct itself is present (a live header, a secret literal, `debug=True`, `shell=True`).
- Runtime confirmation requires a deployed target and an observation. Natural page scripts run during passive browser inspection, but RedForge does not inject source-derived DOM sink payloads or submit forms; such findings remain source leads unless directly observed.
- Password guessing, account enumeration, denial of service, and exploit chains are not implemented.
- Playwright does not submit forms or send non-GET/API mutation requests. API/auth/session security tests such as IDOR/BOLA, authorization bypass, rate-limit checks, SQL injection confirmation, file-upload validation, and credentialed workflow testing are not implemented; observed GET fetch/XHR responses are evidence of browser traffic only, not security validation.
- Wireless testing needs a radio and is not performed.
- Binary review reads format magic and strings. It does not disassemble.
- Sessions and the job table are process-local. Project trees and reports are files.
