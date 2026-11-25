"""Live tests stay inside the deployment this process started."""

from __future__ import annotations

from urllib.parse import urlsplit

from redforge.config.security import AUTHORIZATION_PHRASE, DENIED_HOSTS


class AuthorizationError(PermissionError):
    pass


def authorize(workspace, phrase: str) -> None:
    if phrase.strip() != AUTHORIZATION_PHRASE:
        raise AuthorizationError(
            "Authorization refused. The confirmation phrase did not match. Nothing was unlocked."
        )
    deployment = workspace.deployment
    if deployment is None or deployment.status != "running" or not deployment.base_url:
        raise AuthorizationError(
            "Authorization refused. Deploy an isolated target before authorizing live tests."
        )
    host = urlsplit(deployment.base_url).hostname or ""
    if host in DENIED_HOSTS or host not in {"127.0.0.1", "localhost"}:
        raise AuthorizationError("Authorization refused. The deployment origin is not the loopback worker.")
    workspace.authorized = True


def require_active(workspace, kind: str) -> None:
    if kind == "active" and workspace.mode not in {"active", "lab"}:
        raise AuthorizationError("Active tests are blocked in passive mode. Run: mode active")
    if kind == "lab" and workspace.mode != "lab":
        raise AuthorizationError("Lab tests are blocked. Run: mode lab")
    if kind in {"active", "lab"} and not workspace.authorized:
        raise AuthorizationError(
            "Live target is not authorized. Run: authorize I_AUTHORIZE_THIS_TARGET"
        )
    if workspace.deployment is None or workspace.deployment.status != "running":
        raise AuthorizationError("No isolated deployment is running.")
