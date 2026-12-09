from __future__ import annotations

from ..models import AssetKind
from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact, host_of, origin

SENSITIVE_PATH_FINDINGS = {
    "/.git/HEAD": ("Git repository metadata exposed", "high", "CWE-538", "Source code and history may be recoverable."),
    "/.env": ("Environment file exposed", "critical", "CWE-538", "Environment files typically contain secrets."),
    "/.DS_Store": ("macOS .DS_Store file exposed", "low", "CWE-538", "Discloses directory listings."),
    "/phpinfo.php": ("phpinfo() page exposed", "medium", "CWE-200", "Discloses detailed server configuration."),
    "/server-status": ("Apache server-status exposed", "medium", "CWE-200", "Discloses live request data and client IPs."),
}


class WebReconAgent(BaseAgent):
    name = "web_recon"
    title = "Web Application Recon Agent"
    group = "recon"
    phase = 30
    description = "Discovers web technologies, endpoints and directories; captures HTTP/TLS security configuration."
    allowed_tools = frozenset({"httpx", "web_probe", "tls_inspect"})
    actions = {"probe": ActionSpec("Fingerprint in-scope web applications")}
    system_prompt = ("You are a web application recon specialist. Summarise the attack surface (technologies, "
                     "interesting endpoints, exposed APIs) from the structured data given. No speculation beyond it.")

    def do_probe(self, ctx: AgentContext, params: dict) -> dict:
        g = ctx.guard
        urls = {e.value for e in g.entries(AssetKind.url)}
        urls |= {a.identifier for a in ctx.memory.assets("url")}
        if not ctx.memory.assets("service"):
            # Network scan absent/disallowed: fall back to default web ports for resolved domains.
            for a in ctx.memory.assets("domain"):
                if a.attributes.get("resolves"):
                    urls |= {f"https://{a.identifier}/", f"http://{a.identifier}/"}
        urls |= set(params.get("urls", []))
        urls, rejected = g.filter(sorted(urls))
        if not urls:
            return {"urls": 0, "note": "no in-scope web targets"}

        pd = ctx.tool("httpx", urls, timeout=900)
        if pd:
            for row in pd.parsed:
                u = row.get("url")
                if u and g.check(u).allowed:
                    ctx.memory.upsert_asset("url", u.rstrip("/") + "/", {"httpx": {k: row.get(k) for k in (
                        "status_code", "title", "webserver", "tech", "cdn_name", "host", "tls")}},
                        evidence_ids=[pd.evidence_id])

        probe = ctx.tool("web_probe", urls, timeout=900)
        live = 0
        exposures = 0
        tls_targets: set[str] = set()
        if probe:
            ev = [probe.evidence_id]
            for r in probe.parsed:
                if r.get("error"):
                    ctx.memory.upsert_asset("url", r["url"], {"reachable": False, "error": r["error"]})
                    continue
                live += 1
                tech = sorted({t for t in (r.get("server"), r.get("powered_by"), r.get("generator")) if t})
                a = ctx.memory.upsert_asset("url", r["url"], {
                    "reachable": True, "status": r["status"], "final_url": r["final_url"], "title": r["title"],
                    "technologies": tech, "headers": r["headers"], "cookies": r["cookies"],
                    "missing_security_headers": r["missing_security_headers"], "redirect_chain": r["redirect_chain"],
                    "paths": r["paths"]}, criticality=g.criticality(r["url"]), evidence_ids=ev)
                for link in r.get("same_origin_links", [])[:100]:
                    if g.check(link).allowed:
                        ctx.memory.upsert_asset("endpoint", link, {"source": "html_link"}, parent_id=a.id)
                for p in r["paths"]:
                    if p["status"] == 200 and p["marker_matched"]:
                        ep = origin(r["final_url"]) + p["path"]
                        ctx.memory.upsert_asset("endpoint", ep, {"source": "well_known", "description": p["description"],
                                                                 "status": p["status"]}, parent_id=a.id, evidence_ids=ev)
                        if p["path"] in SENSITIVE_PATH_FINDINGS:
                            title, sev, cwe, desc = SENSITIVE_PATH_FINDINGS[p["path"]]
                            marker = {"/.git/HEAD": r"^ref:\s*refs/", "/.env": r"^[A-Z_][A-Z0-9_]*\s*=",
                                      "/.DS_Store": "Bud1", "/phpinfo.php": r"PHP Version",
                                      "/server-status": "Apache Server Status"}[p["path"]]
                            f = ctx.memory.record_finding(
                                title=f"{title}: {ep}", category="sensitive_exposure", severity=sev, confidence=0.9,
                                target=ep, tool="web_probe", asset_id=a.id, cwe_ids=[cwe], attack_techniques=["T1213", "T1552.001"] if p["path"] == "/.env" else ["T1213"],
                                description=desc + " (Body content intentionally not stored.)",
                                remediation="Block access to the path at the web server and remove the file from the web root; rotate any exposed secrets.",
                                evidence_ids=ev, dedupe_key=f"path{p['path']}")
                            if not f.validation:
                                ctx.memory.update_finding(f, validation={"recipe": {"tool": "http_validate", "target": ep,
                                                                                    "check": {"type": "path_marker", "marker": marker}}})
                            exposures += 1
                        elif p["description"] == "API specification":
                            ctx.memory.record_finding(title=f"Public API specification at {ep}", category="attack_surface",
                                                      severity="info", confidence=0.9, target=ep, tool="web_probe",
                                                      asset_id=a.id, evidence_ids=ev, dedupe_key="api-spec",
                                                      description="Documents API endpoints for attackers and testers alike.",
                                                      remediation="Confirm public exposure is intended.")
                if r["final_url"].startswith("https://"):
                    u = r["final_url"]
                    port = u.split("://", 1)[1].split("/", 1)[0]
                    tls_targets.add(port if ":" in port else f"{port}:443")
                elif r["url"].startswith("https://"):
                    tls_targets.add(f"{host_of(r['url'])}:443")

        tls_targets = {t for t in tls_targets if g.check(t.rsplit(":", 1)[0]).allowed}
        if tls_targets:
            tls = ctx.tool("tls_inspect", sorted(tls_targets), timeout=600)
            if tls:
                for t in tls.parsed:
                    ctx.memory.upsert_asset("tls_endpoint", t["target"], t, evidence_ids=[tls.evidence_id])
        surface = [{"url": a.identifier, "title": a.attributes.get("title"), "tech": a.attributes.get("technologies")}
                   for a in ctx.memory.assets("url") if a.attributes.get("reachable")][:60]
        if surface:
            ctx.reason("web attack surface", compact({"applications": surface,
                                                      "endpoints": [e.identifier for e in ctx.memory.assets("endpoint")][:120]}))
        return {"urls_probed": len(urls), "live": live, "sensitive_exposures": exposures, "tls_endpoints": len(tls_targets),
                "rejected": len(rejected)}
