from __future__ import annotations

from ..governance.policy import PolicyViolation
from ..models import AssetKind
from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact


class ADSecurityAgent(BaseAgent):
    name = "ad_security"
    title = "Active Directory Security Agent"
    group = "vuln"
    phase = 40
    description = "Read-only LDAP audit of identity infrastructure; maps privilege exposure into identity attack paths."
    allowed_tools = frozenset({"ldap_ad"})
    actions = {"audit": ActionSpec("Audit in-scope AD domains (requires DC host in scope and bind credentials)")}
    system_prompt = ("You are an identity security specialist. Given AD configuration findings, describe the "
                     "privilege-escalation paths they create, without operational exploitation steps.")

    def do_audit(self, ctx: AgentContext, params: dict) -> dict:
        domains = ctx.guard.entries(AssetKind.ad_domain)
        cfg = params.get("domains") or {}
        audited = 0
        for d in domains:
            opts = cfg.get(d.value) or {}
            server = opts.get("server")
            if not server:
                ctx._unavailable("ldap_ad", f"no domain controller configured for {d.value} (mission option ad.domains.{d.value}.server)")
                continue
            if not ctx.guard.check(server).allowed:
                raise PolicyViolation(f"domain controller {server} is not in scope")
            res = ctx.tool("ldap_ad", [d.value], kind_hint="ad_domain", timeout=1800, server=server,
                           bind_user=opts.get("bind_user"), use_ssl=opts.get("use_ssl", True))
            if res is None:
                continue
            audited += 1
            ev = [res.evidence_id]
            dom = ctx.memory.upsert_asset("ad_domain", d.value, {"counts": res.parsed["counts"], "dc": server},
                                          criticality=5, evidence_ids=ev)
            for group, members in res.parsed["privileged_groups"].items():
                ctx.memory.upsert_asset("identity_group", f"{d.value}\\{group}", {"members": members, "privileged": True},
                                        parent_id=dom.id, criticality=5)
            for c in res.parsed["checks"]:
                objs = c.get("objects", [])
                for o in objs[:200]:
                    ctx.memory.upsert_asset("identity", f"{d.value}\\{o}", {"flags": [c["check_id"]],
                                                                             "privileged": o in (c.get("privileged_objects") or [])},
                                            parent_id=dom.id)
                ctx.memory.record_finding(
                    title=f"{c['title']} ({d.value})", category="identity", severity=c["severity"], confidence=0.95,
                    target=d.value, asset_id=dom.id, tool="ldap_ad",
                    description=f"{len(objs)} object(s): {', '.join(map(str, objs[:25]))}{' …' if len(objs) > 25 else ''}",
                    remediation=c["remediation"], attack_techniques=[c["technique"]] if c.get("technique") else [],
                    evidence_ids=ev, dedupe_key=c["check_id"])
        if audited:
            ctx.reason("identity attack paths", compact([{"title": f.title, "sev": f.severity.value}
                                                         for f in ctx.memory.findings(categories=["identity"])]))
        return {"domains_in_scope": len(domains), "audited": audited}
