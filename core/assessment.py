"""Run a selected set of engines and keep their limitations attached."""

from __future__ import annotations

from redforge.core.vulnerability import Finding
from redforge.engines.authentication.engine import AuthenticationEngine
from redforge.engines.base import EngineContext, EngineResult
from redforge.engines.binary.engine import BinaryEngine
from redforge.engines.cloud.engine import CloudEngine
from redforge.engines.configuration.engine import ConfigurationEngine
from redforge.engines.database.engine import DatabaseEngine
from redforge.engines.dependencies.engine import DependencyEngine
from redforge.engines.external import run_available
from redforge.engines.deepcode.engine import DeepCodeEngine
from redforge.engines.mobile.engine import MobileEngine
from redforge.engines.network.engine import NetworkEngine
from redforge.engines.sast.engine import SastEngine
from redforge.engines.secrets.engine import SecretsEngine
from redforge.engines.server.engine import ServerEngine
from redforge.engines.web.engine import WebEngine
from redforge.engines.web.playwright_runner import PlaywrightEngine
from redforge.engines.wireless.engine import WirelessEngine
from redforge.engines.api.engine import ApiEngine
from redforge.engines.runtime.engine import RuntimeEngine

SOURCE_ENGINES = {
    "sast": SastEngine,
    "deepcode": DeepCodeEngine,
    "secrets": SecretsEngine,
    "dependencies": DependencyEngine,
    "configuration": ConfigurationEngine,
    "mobile": MobileEngine,
    "cloud": CloudEngine,
    "binary": BinaryEngine,
    "database": DatabaseEngine,
    "server": ServerEngine,
    "wireless": WirelessEngine,
}


def run_engines(names: list[str], ctx: EngineContext, *, external: bool = False) -> EngineResult:
    merged = EngineResult()
    total = max(len(names), 1)
    for index, name in enumerate(names):
        if not ctx.checkpoint():
            merged.limitations.append("Assessment cancelled")
            break
        engine_cls = SOURCE_ENGINES.get(name)
        if engine_cls is None:
            merged.limitations.append(f"Unknown engine {name}")
            continue
        if ctx.progress:
            ctx.progress(int(index / total * 100), name)
        ctx.emit_event("ENGINE_STARTED", {"engine": name, "phase": "source", "index": index + 1, "total": total})

        def child_progress(pct: int, label: str, base=index, count=total) -> None:
            if ctx.progress:
                ctx.progress(int((base + pct / 100) / count * 100), label)

        child = EngineContext(
            project=ctx.project,
            mode=ctx.mode,
            cancel=ctx.cancel,
            progress=child_progress,
            deployment=ctx.deployment,
            pause=ctx.pause,
            event_callback=ctx.event_callback,
            artifact_callback=ctx.artifact_callback,
        )
        try:
            result = engine_cls().run(child)
        except Exception as exc:  # engine bugs must not look like a clean scan
            merged.limitations.append(f"{name} failed: {exc.__class__.__name__}")
            continue
        for finding in result.findings:
            ctx.emit_event(
                "FINDING_DETECTED",
                id=finding.id,
                title=finding.title,
                severity=finding.severity,
                path=finding.file,
                line=finding.line,
                rule_id=finding.rule_id,
                engine=finding.engine,
                phase=finding.phase,
            )
        merged.findings.extend(result.findings)
        merged.tests.extend(result.tests)
        merged.limitations.extend(result.limitations)
        merged.tools.extend(result.tools)
        ctx.emit_event("ENGINE_COMPLETED", {
            "engine": name, "phase": "source", "findings": len(result.findings),
            "tests": len(result.tests), "limitations": len(result.limitations),
        })
    if external and not ctx.stopped():
        languages = getattr(ctx.project, "languages", {}) or {}
        root = str(getattr(ctx.project, "root"))
        merged.tools.extend(run_available(root, languages))
    merged.findings = _dedupe(merged.findings)
    return merged


def run_live(categories: list[str], ctx: EngineContext, active: bool) -> EngineResult:
    merged = EngineResult()
    mapping = {
        "web": lambda: WebEngine(active=active),
        "playwright": PlaywrightEngine,
        "api": lambda: ApiEngine(active=active),
        "auth": AuthenticationEngine,
        "network": NetworkEngine,
        "mobile": MobileEngine,
        "cloud": CloudEngine,
        "binary": BinaryEngine,
        "database": DatabaseEngine,
        "server": ServerEngine,
        "wireless": WirelessEngine,
    }
    for name in categories:
        if not ctx.checkpoint():
            merged.limitations.append("Live testing cancelled")
            break
        factory = mapping.get(name)
        if factory is None:
            merged.limitations.append(f"Unknown category {name}")
            continue
        engine = factory() if name in {"web", "api"} else factory()
        # The lambdas for web/api already return instances. Classes need calling.
        if isinstance(engine, type):
            engine = engine()
        ctx.emit_event("ENGINE_STARTED", {"engine": name, "phase": "runtime"})
        result = engine.run(ctx)
        for finding in result.findings:
            ctx.emit_event(
                "FINDING_DETECTED",
                id=finding.id,
                title=finding.title,
                severity=finding.severity,
                path=finding.file,
                line=finding.line,
                rule_id=finding.rule_id,
                engine=finding.engine,
                phase=finding.phase,
            )
        merged.findings.extend(result.findings)
        merged.tests.extend(result.tests)
        merged.limitations.extend(result.limitations)
        merged.tools.extend(result.tools)
        ctx.emit_event("ENGINE_COMPLETED", {
            "engine": name, "phase": "runtime", "findings": len(result.findings),
            "tests": len(result.tests), "limitations": len(result.limitations),
        })
    return merged


def correlate(ctx: EngineContext, findings: list[Finding]) -> EngineResult:
    ctx.prior_findings = findings  # type: ignore[attr-defined]
    return RuntimeEngine().run(ctx)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen = set()
    unique = []
    for finding in findings:
        if finding.id in seen:
            continue
        seen.add(finding.id)
        unique.append(finding)
    return unique
