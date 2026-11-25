"""Source-to-runtime correlation. Does not invent a confirmation."""

from __future__ import annotations

from redforge.core.vulnerability import Finding, TestRecord, make_finding
from redforge.engines.base import Engine, EngineContext, EngineResult


class RuntimeEngine(Engine):
    name = "runtime"
    category = "runtime"
    phase = "runtime"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        source = [item for item in getattr(ctx, "prior_findings", []) if item.phase == "source"]
        live = [item for item in getattr(ctx, "prior_findings", []) if item.phase == "runtime"]
        if not source:
            result.tests.append(TestRecord(
                "correlation",
                "not_applicable",
                "No source findings to correlate.",
                "runtime",
            ))
            return result
        linked = 0
        for finding in source:
            match = _match(finding, live)
            if match is None:
                if ctx.deployment is None:
                    finding.verification = "not_tested"
                else:
                    finding.verification = "runtime_not_reproduced"
                continue
            finding.related.append(match.id)
            match.related.append(finding.id)
            if match.verification == "runtime_confirmed":
                finding.verification = "runtime_confirmed"
                if finding.confidence == "low":
                    finding.confidence = "medium"
                linked += 1
        result.tests.append(TestRecord(
            "correlation",
            "executed",
            f"Compared {len(source)} source finding(s) with {len(live)} runtime finding(s). {linked} linked.",
            "runtime",
        ))
        if ctx.mode != "lab":
            result.tests.append(TestRecord(
                "race-and-memory",
                "not_tested",
                "Race and memory-safety exploitation are lab-only and were not run.",
                "runtime",
            ))
        else:
            result.tests.append(TestRecord(
                "race-and-memory",
                "not_tested",
                "Lab mode is authorized, but this build does not run exploit chains. Memory-safety findings stay at the indicator level from SAST.",
                "runtime",
            ))
            result.limitations.append("Advanced lab exploitation is not implemented. Indicators were not promoted to confirmed.")
        result.findings.extend(_chain_notes(source))
        return result


def _match(source: Finding, live: list[Finding]) -> Finding | None:
    family = source.rule_id.split("-")[0]
    interests = {
        "PY": {"WEB", "API"},
        "JS": {"WEB"},
        "PHP": {"WEB"},
        "CFG": {"WEB", "NET"},
        "SEC": set(),
    }
    for item in live:
        if source.file and source.file == item.file:
            return item
        live_family = item.rule_id.split("-")[0]
        if live_family in interests.get(family, set()):
            if source.cwe and source.cwe == item.cwe:
                return item
        if source.cwe and source.cwe == item.cwe and item.verification == "runtime_confirmed":
            return item
    return None


def _chain_notes(source: list[Finding]) -> list[Finding]:
    cwes = {item.cwe for item in source}
    notes = []
    if "CWE-79" in cwes and "CWE-798" in cwes:
        notes.append(make_finding(
            title="Source findings could chain XSS with a stored secret",
            severity="informational",
            cwe="CWE-79",
            file="(correlation)",
            line=None,
            evidence="A cross-site scripting lead and a hardcoded-secret lead both exist. No chain was executed.",
            explanation="This is a hypothesis from two source leads. It is not a confirmed exploit path.",
            impact="If both are real and the secret is readable by script, the secret can leave the browser.",
            confidence="low",
            remediation="Fix each finding. Do not treat this note as a confirmed chain.",
            status="potential",
            engine="runtime",
            phase="runtime",
            rule_id="CHAIN-001",
            verification="not_tested",
        ))
    return notes
