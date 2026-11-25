"""What isolation actually exists on this machine. Do not invent a sandbox."""

from __future__ import annotations

import shutil


def probe() -> dict:
    docker = shutil.which("docker")
    podman = shutil.which("podman")
    bwrap = shutil.which("bwrap")
    container_runtime = docker or podman
    runtime_name = "Docker" if docker else ("Podman" if podman else None)
    return {
        "docker": docker,
        "podman": podman,
        "bubblewrap": bwrap,
        "container_runtime_available": bool(container_runtime),
        # A binary's presence is not an implemented, policy-enforced runtime adapter.
        "dynamic_execution": False,
        "server_adapter": None,
        "static_worker": True,
        "network_namespace": False,
        "detail": (
            f"{runtime_name} is installed, but this build has no isolated server-application adapter "
            "with a verified filesystem/network policy. Uploaded server-side project code will not be started. "
            "Static files can use a separate loopback worker; browser request restrictions are not an OS egress firewall."
            if container_runtime else
            "No container runtime (Docker or Podman) is available, and this build has no alternate isolated server-application adapter. "
            "Uploaded server-side project code will not be started. Static files can use a separate loopback worker; "
            "browser request restrictions are not an OS egress firewall."
        ),
    }
