"""Choose a deployment adapter. Limbo hosts RedForge; it does not import the target."""

from __future__ import annotations

from redforge.core.project_mapper import Project
from redforge.deployment.base import Deployment
from redforge.deployment.isolation import probe
from redforge.deployment.lifecycle import LifecycleError, start_static


def deploy(project: Project) -> Deployment:
    """Deploy a target only when it can be done without executing untrusted code."""
    caps = probe()
    kind = project.kind
    has_server = kind in {"server-application", "node-application"}
    has_manifest_server = any(item["manager"] in {"npm", "pip", "go", "cargo", "composer", "maven"} for item in project.manifests)
    if has_server or (kind == "web-frontend" and has_manifest_server):
        if not caps["dynamic_execution"]:
            return Deployment(
                adapter="refused",
                status="refused",
                detail=(
                    "This project needs a runtime (" + kind + "). "
                    + caps["detail"]
                    + " Deployment did not start."
                ),
            )
        return Deployment(
            adapter="refused",
            status="refused",
            detail=(
                "A container runtime is present, but this build has no image or runtime "
                "profile for this project yet. It was not started."
            ),
        )
    if kind not in {"static-website", "web-frontend"}:
        return Deployment(
            adapter="refused",
            status="refused",
            detail=f"No deployment adapter for project kind {kind}. Nothing was started.",
        )
    try:
        return start_static(project.root)
    except LifecycleError as exc:
        return Deployment(adapter="static-worker", status="failed", detail=str(exc))
