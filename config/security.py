"""Safety limits for authorized testing. These are product policy, not suggestions."""

from __future__ import annotations

# Exact phrase required before any active or lab test.
AUTHORIZATION_PHRASE = "I_AUTHORIZE_THIS_TARGET"

# Live tests may only address the deployment this process started.
MAX_DAST_REQUESTS = 36
MAX_DAST_RESPONSE_BYTES = 512 * 1024
DAST_TIMEOUT_SECONDS = 3.0
DEPLOYMENT_MAX_SECONDS = 30 * 60

# Metadata and link-local targets are never in scope, even if typed.
DENIED_HOSTS = frozenset({
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.internal",
})

MODES = ("passive", "active", "lab")

# Categories that do not send attack payloads.
PASSIVE_CATEGORIES = ("web", "api", "auth", "network", "playwright")
ACTIVE_CATEGORIES = ("web", "api", "auth", "network")
LAB_CATEGORIES = (
    "web", "api", "auth", "network", "mobile", "cloud",
    "binary", "database", "server", "wireless", "runtime",
)
