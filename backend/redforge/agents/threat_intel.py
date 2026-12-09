from __future__ import annotations

from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact


class ThreatIntelAgent(BaseAgent):
    name = "threat_intel"
    title = "Threat Intelligence Agent"
    group = "defense"
    phase = 50
    description = "Enriches findings with CISA KEV exploitation status, FIRST EPSS likelihood and ATT&CK adversary usage."
    allowed_tools = frozenset({"cisa_kev", "epss", "mitre_attack"})
    actions = {"enrich": ActionSpec("Threat-informed enrichment of all CVE-bearing findings and techniques")}
    system_prompt = ("You are a CTI analyst. Given KEV/EPSS enrichment and adversary groups using the mapped "
                     "techniques, summarise which findings are most likely to be targeted in the wild and why.")

    def do_enrich(self, ctx: AgentContext, params: dict) -> dict:
        findings = ctx.memory.findings()
        cves = sorted({c for f in findings for c in (f.cve_ids or [])})
        kev_hits, epss = {}, {}
        if cves:
            k = ctx.tool("cisa_kev", cves, timeout=300)
            kev_hits = k.parsed["matches"] if k else {}
            e = ctx.tool("epss", cves, timeout=300)
            epss = e.parsed if e else {}
        enriched = 0
        for f in findings:
            if not f.cve_ids:
                continue
            in_kev = [c for c in f.cve_ids if c in kev_hits]
            scores = [epss[c]["epss"] for c in f.cve_ids if c in epss]
            changes = {}
            if in_kev and not f.kev:
                changes["kev"] = True
                changes["references"] = list(dict.fromkeys((f.references or []) + [
                    f"CISA KEV {c} (added {kev_hits[c].get('dateAdded')}, ransomware use: {kev_hits[c].get('knownRansomwareCampaignUse')})" for c in in_kev]))
            if scores:
                changes["epss"] = max(scores)
            if changes:
                ctx.memory.update_finding(f, **changes)
                enriched += 1
        techniques = sorted({t for f in findings for t in (f.attack_techniques or [])})
        groups: dict[str, set[str]] = {}
        if techniques:
            a = ctx.tool("mitre_attack", techniques, timeout=300)
            if a:
                for tid, meta in a.parsed.items():
                    for g in (meta or {}).get("groups", []):
                        groups.setdefault(g["name"], set()).add(tid)
        top_groups = sorted(((g, sorted(t)) for g, t in groups.items()), key=lambda x: -len(x[1]))[:15]
        ctx.memory.upsert_asset("threat_context", ctx.mission.id, {
            "kev_matches": {c: {k: v for k, v in m.items() if k in ("vulnerabilityName", "dateAdded", "knownRansomwareCampaignUse", "dueDate")}
                            for c, m in kev_hits.items()},
            "epss": epss, "groups": [{"name": g, "techniques": t} for g, t in top_groups]})
        if kev_hits or top_groups:
            ctx.reason("threat-informed prioritisation", compact({"kev": list(kev_hits), "groups": top_groups[:8],
                                                                  "high_epss": {c: v for c, v in epss.items() if v["epss"] > 0.1}}))
        return {"cves": len(cves), "kev_matches": len(kev_hits), "epss_scored": len(epss), "findings_enriched": enriched,
                "adversary_groups": len(groups)}
