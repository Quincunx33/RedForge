"""Identify binary formats and suspicious strings. This is not a disassembler."""

from __future__ import annotations

import re

from redforge.core.vulnerability import TestRecord, make_finding
from redforge.engines.base import Engine, EngineContext, EngineResult

_MAGIC = (
    (b"\x7fELF", "ELF"),
    (b"MZ", "PE"),
    (b"\xfe\xed\xfa\xce", "Mach-O"),
    (b"\xfe\xed\xfa\xcf", "Mach-O"),
    (b"\xcf\xfa\xed\xfe", "Mach-O"),
    (b"\xca\xfe\xba\xbe", "Mach-O"),
    (b"\x00asm", "WASM"),
)
_FUNCS = re.compile(rb"\b(?:gets|strcpy|strcat|sprintf|system|popen)\b")


class BinaryEngine(Engine):
    name = "binary"
    category = "binary"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        binaries = [item for item in ctx.project.files if item.binary or item.language == "wasm"]
        identified = 0
        for item in binaries:
            path = ctx.project.root / item.path
            try:
                blob = path.read_bytes()[:2_000_000]
            except OSError:
                continue
            kind = next((name for magic, name in _MAGIC if blob.startswith(magic)), None)
            if kind is None:
                continue
            identified += 1
            if _FUNCS.search(blob):
                result.findings.append(make_finding(
                    title=f"{kind} binary contains an unsafe C function name",
                    severity="low",
                    cwe="CWE-120",
                    file=item.path,
                    line=None,
                    evidence=f"Format {kind}. A function name associated with unbounded copies or shells is present as a string.",
                    explanation="The name is in the binary. It may be an import, a leftover string, or a reachable call. This scan did not build a control-flow graph.",
                    impact="If the function is reachable with attacker-controlled lengths, memory corruption is plausible. That was not shown.",
                    confidence="low",
                    remediation="Inspect the import with a disassembler and replace unbounded functions.",
                    status="potential",
                    engine="binary",
                    phase="source",
                    rule_id="BIN-UNSAFE-001",
                    verification="source_only",
                ))
            result.tests.append(TestRecord(
                "binary",
                "executed",
                f"Identified {kind} at {item.path}. No disassembly was performed.",
                "binary",
            ))
        if identified == 0:
            result.tests.append(TestRecord(
                "binary",
                "not_applicable",
                "No ELF, PE, Mach-O, or WASM file was identified.",
                "binary",
            ))
        result.limitations.append("Binary review does not include a disassembler or emulator.")
        return result
