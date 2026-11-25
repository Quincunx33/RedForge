"""APK and IPA string inspection. DEX is not disassembled."""

from __future__ import annotations

import re
import zipfile

from redforge.core.vulnerability import TestRecord, ToolRun, make_finding
from redforge.engines.base import Engine, EngineContext, EngineResult


class MobileEngine(Engine):
    name = "mobile"
    category = "mobile"

    def run(self, ctx: EngineContext) -> EngineResult:
        result = EngineResult()
        packages = [
            item for item in ctx.project.files
            if item.path.lower().endswith((".apk", ".ipa"))
        ]
        if not packages:
            result.tests.append(TestRecord(
                "mobile",
                "not_applicable",
                "No APK or IPA was in the project. Mobile checks were not run.",
                "mobile",
            ))
            return result
        result.limitations.append("DEX and Mach-O disassembly are not available. Mobile review is string-level only.")
        result.tools.append(ToolRun("redforge-mobile", "0.9.0", "completed", "String inspection only."))
        for item in packages:
            path = ctx.project.root / item.path
            try:
                archive = zipfile.ZipFile(path)
                names = archive.namelist()[:2000]
            except zipfile.BadZipFile:
                result.tests.append(TestRecord("mobile", "failed", f"{item.path} is not a readable zip container.", "mobile"))
                continue
            kind = "apk" if item.path.lower().endswith(".apk") else "ipa"
            blob = "\n".join(names)
            if kind == "apk" and not any(name.endswith("AndroidManifest.xml") or name == "classes.dex" for name in names):
                result.limitations.append(f"{item.path} does not look like an APK (no manifest or classes.dex).")
            if "android:debuggable" in blob or any("debuggable" in name for name in names):
                pass
            # Read a bounded amount of small text-like entries.
            text = ""
            for name in names[:40]:
                info = archive.getinfo(name)
                if info.file_size > 200_000 or info.is_dir():
                    continue
                sample = archive.read(name)[:50_000]
                if b"\x00" in sample[:200]:
                    text += sample.decode("latin-1", "replace")
                else:
                    text += sample.decode("utf-8", "replace")
            if re.search(r"http://[A-Za-z0-9_.:/-]{6,}", text):
                result.findings.append(make_finding(
                    title="Cleartext HTTP URL inside a mobile package",
                    severity="medium",
                    cwe="CWE-319",
                    file=item.path,
                    line=None,
                    evidence="An http:// URL was present. The URL was not copied into the report.",
                    explanation="The package contains a cleartext HTTP URL. Certificate pinning was not tested.",
                    impact="Traffic to that URL can be read on a hostile network if the app uses it.",
                    confidence="medium",
                    remediation="Use HTTPS and a network security config that rejects cleartext.",
                    status="potential",
                    engine="mobile",
                    phase="source",
                    rule_id="MOB-HTTP-001",
                    verification="source_only",
                ))
            if "NSAllowsArbitraryLoads" in text or "usesCleartextTraffic" in text:
                result.findings.append(make_finding(
                    title="Cleartext traffic appears permitted",
                    severity="medium",
                    cwe="CWE-319",
                    file=item.path,
                    line=None,
                    evidence="usesCleartextTraffic or NSAllowsArbitraryLoads string was present.",
                    explanation="A configuration string associated with cleartext exceptions was found. The binary XML was not fully decoded.",
                    impact="The app may accept non-TLS connections.",
                    confidence="low",
                    remediation="Remove arbitrary-load exceptions unless a specific domain requires one.",
                    status="potential",
                    engine="mobile",
                    phase="source",
                    rule_id="MOB-CLEARTEXT-001",
                    verification="source_only",
                ))
            result.tests.append(TestRecord(
                "mobile",
                "executed",
                f"Inspected {kind} {item.path} ({len(names)} entries). Secrets inside binaries use the secret engine only when the file is text.",
                "mobile",
            ))
        result.tests.append(TestRecord(
            "webview",
            "not_tested",
            "WebView settings were not recovered from DEX. This is a gap, not a pass.",
            "mobile",
        ))
        return result
