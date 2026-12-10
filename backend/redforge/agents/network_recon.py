from __future__ import annotations

from ..models import AssetKind
from .base import ActionSpec, AgentContext, BaseAgent
from .common import RISKY_SERVICES, compact, url_for_service
from ..governance.policy import capability_enabled


class NetworkReconAgent(BaseAgent):
    name = "network_recon"
    title = "Network Reconnaissance Agent"
    group = "recon"
    phase = 20
    description = "Authorized host/port/service discovery with nmap; flags risky network exposure."
    allowed_tools = frozenset({"nmap"})
    actions = {"scan": ActionSpec("TCP connect + service detection of in-scope hosts and networks")}
    system_prompt = ("You are a network penetration tester. Given nmap-derived service inventory, identify the most "
                     "significant exposure and why. Use only the provided data.")

    def do_scan(self, ctx: AgentContext, params: dict) -> dict:
        g = ctx.guard
        targets = [e.value for e in g.entries(AssetKind.ip, AssetKind.cidr)]
        targets += [a.identifier for a in ctx.memory.assets("domain") if a.attributes.get("resolves")]
        targets += [e.value for e in g.entries(AssetKind.domain) if e.value not in targets]
        targets += params.get("targets", [])
        targets, rejected = g.filter(sorted(set(targets)))
        if not targets:
            return {"hosts": 0, "note": "no in-scope network targets", "rejected": len(rejected)}

        hosts_up = services = 0
        batch = int(params.get("batch", 16))
        web_urls: list[str] = []
        for i in range(0, len(targets), batch):
            res = ctx.tool("nmap", targets[i:i + batch], timeout=int(params.get("timeout", 1800)),
                           top_ports=params.get("top_ports", 1000), ports=params.get("ports"),
                           version_intensity=int(params.get("version_intensity", 5)),
                           scripts=params.get("scripts", ["ssl-cert", "http-title", "http-server-header"])
                           if capability_enabled(ctx.engagement, "network_nse_scripts") else [])
            if res is None:
                break
            ev = [res.evidence_id]
            for h in res.parsed:
                hosts_up += 1
                label = h["hostnames"][0] if h["hostnames"] and g.check(h["hostnames"][0]).allowed else h["address"]
                host = ctx.memory.upsert_asset("host", h["address"], {"hostnames": h["hostnames"], "os": h["os"],
                                                                       "open_ports": [p["port"] for p in h["ports"]]},
                                               criticality=max(g.criticality(h["address"]), *(g.criticality(n) for n in h["hostnames"] or [h["address"]])),
                                               evidence_ids=ev)
                for p in h["ports"]:
                    services += 1
                    ident = f"{h['address']}:{p['port']}/{p['protocol']}"
                    ctx.memory.upsert_asset("service", ident, {**p, "host": h["address"], "hostname": label},
                                            parent_id=host.id, criticality=host.criticality, evidence_ids=ev)
                    url = url_for_service(label, p["port"], p.get("tunnel"), p.get("service"))
                    if url and g.check(url).allowed:
                        web_urls.append(url)
                    risky = RISKY_SERVICES.get(p["port"])
                    if risky:
                        title, sev, desc, tech = risky
                        ctx.memory.record_finding(
                            title=f"{title} on {label}:{p['port']}", category="network_exposure", severity=sev,
                            confidence=0.85 if p.get("service") else 0.6, target=ident, asset_id=host.id, tool="nmap",
                            description=f"{desc} Detected: {p.get('product') or p.get('service') or 'unknown'} {p.get('version') or ''}".strip(),
                            remediation="Restrict the listener to trusted networks (firewall/VPN), or disable it if unused.",
                            attack_techniques=[tech], evidence_ids=ev, dedupe_key=f"risky-port-{p['port']}")
                    if p["port"] == 21 and "Anonymous FTP login allowed" in str(p.get("scripts")):
                        ctx.memory.record_finding(title=f"Anonymous FTP login on {label}", category="network_exposure",
                                                  severity="high", confidence=0.95, target=ident, tool="nmap",
                                                  asset_id=host.id, evidence_ids=ev, attack_techniques=["T1078.001"],
                                                  remediation="Disable anonymous FTP.", dedupe_key="ftp-anon")
        # Persist discovered web endpoints so web recon picks them up (shared memory is the hand-off).
        for u in sorted(set(web_urls)):
            ctx.memory.upsert_asset("url", u, {"discovered_by": "nmap"})
        if services:
            inv = [{"svc": a.identifier, "product": a.attributes.get("product"), "version": a.attributes.get("version")}
                   for a in ctx.memory.assets("service")][:150]
            ctx.reason("exposure analysis", "Service inventory:\n" + compact(inv))
        return {"targets": len(targets), "hosts_up": hosts_up, "services": services, "web_endpoints": len(set(web_urls)),
                "rejected_targets": [d.target for d in rejected][:20]}
