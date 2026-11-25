"""What isolation actually exists on this machine. Do not invent a sandbox."""

from __future__ import annotations

import shutil


def probe() -> dict:
    docker = shutil.which("docker")
    podman = shutil.which("podman")
    bwrap = shutil.which("bwrap")
    dynamic = bool(docker or podman)
    return {
        "docker": docker,
        "podman": podman,
        "bubblewrap": bwrap,
        "dynamic_execution": dynamic,
        "static_worker": True,
        "network_namespace": False,
        "detail": (
            "A container runtime is available for dynamic apps."
            if dynamic else
            "No container runtime (docker, podman) is available. "
            "Uploaded server-side project code will not be started. Static files can be served "
            "by a separate loopback worker; if Playwright/Chromium are installed, client-side page "
            "code may run there under browser-level request restrictions. This is not an OS egress firewall."
        ),
    }
