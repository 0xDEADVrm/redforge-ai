from __future__ import annotations

from ..models import AssetKind
from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact

TECH = {"public": "T1530", "sg-open": "T1133", "fw-open": "T1133", "nsg-open": "T1133", "mfa": "T1078.004",
        "root": "T1078.004", "admin": "T1078.004", "cloudtrail": "T1562.008", "iam": "T1078.004"}


class CloudSecurityAgent(BaseAgent):
    name = "cloud_security"
    title = "Cloud Security Agent"
    group = "vuln"
    phase = 40
    description = "Read-only AWS/Azure/GCP configuration review: public resources, exposure, identity hygiene, logging."
    allowed_tools = frozenset({"aws_audit", "azure_audit", "gcp_audit"})
    actions = {"audit": ActionSpec("Audit in-scope cloud accounts with read-only credentials")}
    system_prompt = ("You are a cloud security architect. Given configuration check results, explain likely "
                     "blast radius and the order to fix them. Use only provided results.")

    def do_audit(self, ctx: AgentContext, params: dict) -> dict:
        g = ctx.guard
        jobs = [("aws_audit", e, "aws_account") for e in g.entries(AssetKind.aws_account)]
        jobs += [("azure_audit", e, "azure_subscription") for e in g.entries(AssetKind.azure_subscription)]
        jobs += [("gcp_audit", e, "gcp_project") for e in g.entries(AssetKind.gcp_project)]
        checks_total = 0
        for tool, entry, kind in jobs:
            target = entry.value
            opts = (params.get("options") or {}).get(target, {})
            res = ctx.tool(tool, [target], kind_hint=kind, timeout=3600, **opts)
            if res is None:
                continue
            acct = ctx.memory.upsert_asset("cloud_account", f"{kind}:{target}", {"provider": tool.split("_")[0],
                                                                                 "checks": len(res.parsed["checks"])},
                                           criticality=max(4, entry.criticality),
                                           evidence_ids=[res.evidence_id])
            for c in res.parsed["checks"]:
                checks_total += 1
                rsrc = ctx.memory.upsert_asset("cloud_resource", c["resource"], {"provider": tool.split("_")[0],
                                                                                 "check": c["check_id"]}, parent_id=acct.id)
                tech = next((v for k, v in TECH.items() if k in c["check_id"]), None)
                ctx.memory.record_finding(title=c["title"], category="cloud_misconfiguration", severity=c["severity"],
                                          confidence=0.95, target=c["resource"], asset_id=rsrc.id, tool=tool,
                                          description=f"{c['check_id']}: {compact(c['detail'], 1500)}",
                                          remediation=c["remediation"], references=[c["benchmark"]] if c["benchmark"] else [],
                                          attack_techniques=[tech] if tech else [], evidence_ids=[res.evidence_id],
                                          dedupe_key=c["check_id"])
        if checks_total:
            ctx.reason("cloud blast-radius analysis", compact([{"title": f.title, "sev": f.severity.value}
                                                               for f in ctx.memory.findings(categories=["cloud_misconfiguration"])][:60]))
        return {"accounts": len(jobs), "failed_checks": checks_total}
