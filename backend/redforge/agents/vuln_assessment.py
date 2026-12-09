from __future__ import annotations

from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact, sev_from_cvss


class VulnAssessmentAgent(BaseAgent):
    name = "vuln_assessment"
    title = "Vulnerability Assessment Agent"
    group = "vuln"
    phase = 40
    description = "Correlates detected product versions with NVD CVEs and runs non-intrusive nuclei templates."
    allowed_tools = frozenset({"nvd", "nuclei"})
    actions = {"correlate": ActionSpec("CVE correlation for detected services + template detection")}
    system_prompt = ("You are a vulnerability analyst. Given CVE matches derived from service versions, point out "
                     "where version-only matching is likely to be a false positive (backports, distro patches) and "
                     "which matches merit validation. Use only the supplied data.")

    def do_correlate(self, ctx: AgentContext, params: dict) -> dict:
        max_cpes = int(params.get("max_cpes", 25))
        per_service = int(params.get("max_cves_per_service", 15))
        cpe_services: dict[str, list] = {}
        for svc in ctx.memory.assets("service"):
            if not svc.attributes.get("version"):
                continue  # without a version, CPE matching is meaningless
            for cpe in svc.attributes.get("cpe") or []:
                if cpe.count(":") >= 4:  # includes a version component
                    cpe_services.setdefault(cpe, []).append(svc)
        cpes = sorted(cpe_services)[:max_cpes]
        version_matches = 0
        if cpes:
            res = ctx.tool("nvd", cpes, timeout=1800)
            if res:
                for cpe, cves in res.parsed.items():
                    top = sorted(cves, key=lambda c: c.get("cvss") or 0, reverse=True)[:per_service]
                    for svc in cpe_services[cpe]:
                        for c in top:
                            sev = sev_from_cvss(c.get("cvss"))
                            if sev == "info":
                                continue
                            version_matches += 1
                            ctx.memory.record_finding(
                                title=f"{c['id']} affects {svc.attributes.get('product')} {svc.attributes.get('version')} on {svc.identifier}",
                                category="known_vulnerability", severity=sev,
                                # Version-banner match only: moderate confidence until validated.
                                confidence=0.5 if svc.attributes.get("confidence", 0) < 10 else 0.6,
                                target=svc.identifier, asset_id=svc.parent_id, tool="nvd", cve_ids=[c["id"]],
                                cwe_ids=c.get("cwe", []), cvss=c.get("cvss"), references=c.get("references", [])[:5],
                                description=c.get("description", "")[:2000] + "\n\nBasis: service version banner matched NVD CPE configuration.",
                                remediation=f"Upgrade {svc.attributes.get('product')} to a fixed release per vendor advisory for {c['id']}.",
                                attack_techniques=["T1190"] if svc.attributes.get("port") else [],
                                evidence_ids=[res.evidence_id], dedupe_key=c["id"])

        urls = sorted({a.identifier for a in ctx.memory.assets("url") if a.attributes.get("reachable")})
        template_hits = 0
        if urls:
            nres = ctx.tool("nuclei", urls, timeout=int(params.get("nuclei_timeout", 3600)),
                            severity=params.get("severity", "low,medium,high,critical"))
            if nres:
                for h in nres.parsed:
                    target = h.get("matched_at") or h.get("host")
                    if not target or not ctx.guard.check(target).allowed:
                        continue
                    template_hits += 1
                    f = ctx.memory.record_finding(
                        title=h.get("name") or h["template_id"], category="known_vulnerability" if h.get("cve_ids") else "web_vulnerability",
                        severity=h.get("severity", "info") if h.get("severity") in ("info", "low", "medium", "high", "critical") else "info",
                        confidence=0.8, target=target, tool="nuclei", cve_ids=h.get("cve_ids", []),
                        cwe_ids=h.get("cwe_ids", []), cvss=h.get("cvss"), description=h.get("description", ""),
                        remediation=h.get("remediation") or "See references.", references=list(h.get("reference") or [])[:5],
                        attack_techniques=["T1190"], evidence_ids=[nres.evidence_id],
                        dedupe_key=(h.get("cve_ids") or [None])[0] or h["template_id"])
                    if not f.validation:
                        ctx.memory.update_finding(f, validation={"recipe": {"tool": "nuclei_validate", "target": target,
                                                                            "template_id": h["template_id"]}})
        if version_matches:
            sample = [{"title": f.title, "cvss": f.cvss} for f in ctx.memory.findings(categories=["known_vulnerability"])][:40]
            ctx.reason("false-positive triage of version matches", compact(sample))
        return {"cpes_queried": len(cpes), "version_matches": version_matches, "template_hits": template_hits,
                "urls_templated": len(urls)}
