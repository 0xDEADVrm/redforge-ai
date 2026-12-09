from __future__ import annotations

from .base import Tool
from .binaries import NmapScan, NucleiScan, NucleiValidate, PDHttpx, Subfinder, TsharkAnalyze
from .cloud import AWSAudit, AzureAudit, GCPAudit
from .defense import LogTimeline, SigmaCoverage
from .identity import LDAPAudit
from .intel import AttackLookup, EPSSLookup, KEVCatalog, NVDLookup
from .osint import CertTransparency, DNSRecon
from .scanners import BurpScan, ZapActiveScan, ZapBaseline
from .web import HTTPValidate, TLSInspect, WebProbe

TOOLS: dict[str, Tool] = {t.name: t for t in [
    NmapScan(), Subfinder(), PDHttpx(), NucleiScan(), NucleiValidate(), TsharkAnalyze(),
    WebProbe(), TLSInspect(), HTTPValidate(),
    DNSRecon(), CertTransparency(),
    NVDLookup(), KEVCatalog(), EPSSLookup(), AttackLookup(),
    ZapBaseline(), ZapActiveScan(), BurpScan(),
    AWSAudit(), AzureAudit(), GCPAudit(),
    LDAPAudit(),
    SigmaCoverage(), LogTimeline(),
]}


def get_tool(name: str) -> Tool:
    if name not in TOOLS:
        raise KeyError(f"unknown tool '{name}'")
    return TOOLS[name]


def inventory() -> list[dict]:
    return [t.describe() for t in TOOLS.values()]
