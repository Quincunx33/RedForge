"""Report wireless testing as unavailable unless a radio interface exists.

This module never claims a Wi-Fi assessment ran from the browser or from Limbo.
"""

from __future__ import annotations

import os

from redforge.core.vulnerability import TestRecord, ToolRun
from redforge.engines.base import Engine, EngineContext, EngineResult


class WirelessEngine(Engine):
    name = "wireless"
    category = "wireless"

    def available(self) -> tuple[bool, str]:
        interfaces = _radios()
        if interfaces:
            return True, "radio interfaces present: " + ", ".join(interfaces)
        return False, "no wireless interface"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        radios = _radios()
        if not radios:
            result.tests.append(TestRecord(
                "wireless",
                "not_tested",
                "No wireless interface is available. WPA, rogue-AP, and radio checks were not performed.",
                "wireless",
            ))
            result.limitations.append(
                "Wireless testing needs authorized radio hardware and a lab network. "
                "A browser session cannot do it."
            )
            result.tools.append(ToolRun("wireless", None, "unavailable", "No radio interface."))
            return result
        # Even with a radio, this build does not transmit.
        result.tests.append(TestRecord(
            "wireless",
            "not_tested",
            "A radio interface exists (" + ", ".join(radios) + ") but this build does not transmit or capture frames.",
            "wireless",
        ))
        result.limitations.append("Radio transmission is disabled in this build.")
        return result


def _radios() -> list[str]:
    root = "/sys/class/net"
    found = []
    try:
        names = os.listdir(root)
    except OSError:
        return found
    for name in names:
        if os.path.isdir(os.path.join(root, name, "wireless")) or os.path.isdir(os.path.join(root, name, "phy80211")):
            found.append(name)
    return found
