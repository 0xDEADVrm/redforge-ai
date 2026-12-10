"""Chief Red Team Orchestrator.

Planning is deterministic and capability-driven: the plan is derived from the
authorized scope, engagement permissions and agent catalog. An LLM may review
and explain the plan, but its output is recorded only as analysis — it cannot
add tasks, targets or permissions. Authorization is decided exclusively by the
engagement record and human approvals, enforced again at every tool call.
"""
from __future__ import annotations

from collections import defaultdict

from sqlalchemy import select

from ..core.bus import send
from ..core.messages import Envelope, MsgType
from ..models import Artifact, AssetKind, Conflict, Finding, FindingStatus
from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact
from ..governance.policy import capability_enabled


def build_plan(engagement, scope_kinds: set[AssetKind], has_artifacts: bool, options: dict) -> list[dict]:
    """Returns ordered task specs: {key, agent, action, depends, params, skip_reason?, rationale}."""
    k = scope_kinds
    web_or_net = bool(k & {AssetKind.domain, AssetKind.wildcard_domain, AssetKind.ip, AssetKind.cidr, AssetKind.url})
    active = engagement.allow_active_recon
    agents_filter = set(options.get("agents") or [])
    plan: list[dict] = []

    def add(key, agent, action, depends, rationale, when=True, skip_reason=None, params=None):
        if agents_filter and agent not in agents_filter and agent not in ("orchestrator", "reporting"):
            when, skip_reason = False, "excluded by mission options"
        plan.append({"key": key, "agent": agent, "action": action, "depends": depends, "params": params or {},
                     "rationale": rationale, "skip_reason": None if when else (skip_reason or "not applicable to scope")})

    add("osint", "osint", "enumerate", [], "Passive footprinting precedes any active contact",
        when=bool(k & {AssetKind.domain, AssetKind.wildcard_domain, AssetKind.email_domain}),
        skip_reason="no domains in scope")
    net_targets = bool(k & {AssetKind.domain, AssetKind.wildcard_domain, AssetKind.ip, AssetKind.cidr})
    add("net", "network_recon", "scan", ["osint"], "Service inventory for in-scope hosts/networks",
        when=active and net_targets and capability_enabled(engagement, "network_port_scan"),
        skip_reason="active reconnaissance not authorized" if not active else
        ("no network targets in scope" if not net_targets else "capability 'network_port_scan' disabled for engagement"),
        params=options.get("network_recon", {}))
    add("web", "web_recon", "probe", ["osint", "net"], "Fingerprint discovered web applications",
        when=active and web_or_net, skip_reason="active reconnaissance not authorized" if not active else "no web targets")
    add("websec", "web_security", "assess", ["web"], "OWASP-oriented review of observed configuration",
        when=active and web_or_net, skip_reason="depends on web reconnaissance")
    add("vuln", "vuln_assessment", "correlate", ["net", "web"], "CVE correlation and template detection",
        when=active and web_or_net, skip_reason="depends on active reconnaissance", params=options.get("vuln_assessment", {}))
    add("cloud", "cloud_security", "audit", [], "Read-only cloud posture review",
        when=bool(k & {AssetKind.aws_account, AssetKind.azure_subscription, AssetKind.gcp_project})
        and capability_enabled(engagement, "cloud_config_audit"),
        skip_reason="no cloud accounts in scope" if not k & {AssetKind.aws_account, AssetKind.azure_subscription,
                                                              AssetKind.gcp_project}
        else "capability 'cloud_config_audit' disabled for engagement", params=options.get("cloud", {}))
    add("ad", "ad_security", "audit", [], "Read-only identity infrastructure review",
        when=active and AssetKind.ad_domain in k and capability_enabled(engagement, "ad_directory_audit"),
        skip_reason="no AD domain in scope" if AssetKind.ad_domain not in k else
        ("active reconnaissance not authorized" if not active else "capability 'ad_directory_audit' disabled for engagement"),
        params=options.get("ad", {}))
    add("social", "social_engineering", "assess", ["osint"], "Human-layer exposure and awareness campaign draft",
        when=AssetKind.email_domain in k, skip_reason="no email domains in scope")
    add("forensic", "forensics", "analyze", [], "Analyze client-supplied logs/pcaps", when=has_artifacts,
        skip_reason="no log/pcap artifacts uploaded")
    add("ti", "threat_intel", "enrich", ["vuln", "websec", "cloud", "ad", "osint", "forensic"],
        "Threat-informed enrichment of findings")
    add("conflicts", "orchestrator", "resolve_conflicts", ["ti"], "Reconcile contradictory agent results")
    add("paths", "attack_path", "analyze", ["conflicts", "social"], "Chain weaknesses into attack paths")
    add("xv", "exploit_validation", "propose", ["paths"], "Select attack-path findings for approved validation",
        when=capability_enabled(engagement, "targeted_validation"),
        skip_reason="active validation not authorized for engagement" if not engagement.allow_active_validation
        else "capability 'targeted_validation' disabled for engagement")
    add("emu", "red_team_emulation", "plan", ["paths"], "ATT&CK-mapped controlled emulation plan")
    add("blue", "blue_team", "analyze", ["emu", "forensic"], "Detection coverage of emulation plan")
    add("risk", "risk", "assess", ["paths", "xv", "blue"], "Prioritise remediation by risk")
    add("report", "reporting", "generate", ["risk"], "Produce the assessment report")
    return plan


def detect_conflicts(findings: list[Finding]) -> list[dict]:
    """Contradictions between agents about the same subject."""
    out = []
    # 1) Same CVE on the same host reported by different tools with diverging validation outcomes or severities.
    by_cve_host: dict[tuple, list[Finding]] = defaultdict(list)
    for f in findings:
        host = f.target.split("://")[-1].split("/")[0].split(":")[0]
        for c in f.cve_ids or []:
            by_cve_host[(c, host)].append(f)
    for (cve, host), fs in by_cve_host.items():
        if len({f.id for f in fs}) < 2:
            continue
        statuses = {f.status for f in fs}
        sevs = {f.severity.value for f in fs}
        if FindingStatus.not_reproduced in statuses and statuses - {FindingStatus.not_reproduced}:
            out.append({"subject": f"{cve} on {host}: validation contradicts detection", "findings": fs, "kind": "validation"})
        elif len(sevs) > 1 or len({f.source_agent for f in fs}) > 1:
            out.append({"subject": f"{cve} on {host}: reported by multiple sources", "findings": fs, "kind": "duplicate"})
    return out


def resolve(conflict: dict) -> tuple[str, dict[str, dict]]:
    """Evidence hierarchy: validated > not_reproduced (validated negative) > tool-detected (by confidence)."""
    fs: list[Finding] = conflict["findings"]
    validated = [f for f in fs if f.status == FindingStatus.validated]
    negative = [f for f in fs if f.status == FindingStatus.not_reproduced]
    updates: dict[str, dict] = {}
    if validated:
        primary = max(validated, key=lambda f: f.confidence)
        rationale = f"Validated result from {primary.source_agent}/{primary.tool} takes precedence."
    elif negative:
        primary = negative[0]
        rationale = (f"Approved validation did not reproduce ({primary.tool}); detection-only reports are downgraded "
                     f"to low confidence pending retest.")
        for f in fs:
            if f.status == FindingStatus.detected:
                updates[f.id] = {"confidence": min(f.confidence, 0.3)}
    else:
        primary = max(fs, key=lambda f: (f.confidence, f.tool != "nvd"))
        rationale = (f"Highest-confidence evidence ({primary.source_agent}/{primary.tool}, "
                     f"{primary.confidence:.2f}) is primary; others are recorded as corroboration.")
    for f in fs:
        if f.id != primary.id and f.status == FindingStatus.detected and conflict["kind"] == "duplicate":
            updates.setdefault(f.id, {})["duplicate_of"] = primary.id
    return rationale, updates | {"__primary__": {"id": primary.id}}


class OrchestratorAgent(BaseAgent):
    name = "orchestrator"
    title = "Chief Red Team Orchestrator"
    group = "command"
    phase = 0
    description = ("Plans the mission from authorized scope, delegates to specialist agents, tracks dependencies, "
                   "inserts approved follow-ups and resolves conflicting findings.")
    allowed_tools = frozenset()
    actions = {
        "plan": ActionSpec("Derive execution plan from scope and permissions"),
        "resolve_conflicts": ActionSpec("Detect and reconcile contradictory findings"),
    }
    system_prompt = ("You are the lead of an authorized red team. Review the execution plan and explain priorities and "
                     "risks to the operator. You cannot change scope, permissions or tasks; do not propose out-of-scope "
                     "activity.")

    def plan_for(self, ctx: AgentContext) -> list[dict]:
        kinds = {s.kind for s in ctx.guard.include}
        has_art = ctx.db.execute(select(Artifact.id).where(Artifact.engagement_id == ctx.engagement.id,
                                                           Artifact.kind.in_(["log", "pcap"])).limit(1)).first() is not None
        return build_plan(ctx.engagement, kinds, has_art, ctx.mission.options or {})

    def do_plan(self, ctx: AgentContext, params: dict) -> dict:
        plan = self.plan_for(ctx)
        ctx.reason("plan review", compact({"objective": ctx.mission.objective,
                                           "tasks": [{k: p[k] for k in ("agent", "action", "rationale", "skip_reason")} for p in plan]}))
        return {"tasks": len(plan), "skipped": sum(1 for p in plan if p["skip_reason"])}

    def do_resolve_conflicts(self, ctx: AgentContext, params: dict) -> dict:
        findings = ctx.memory.findings()
        resolved = 0
        for c in detect_conflicts(findings):
            rationale, updates = resolve(c)
            primary = updates.pop("__primary__")["id"]
            for fid, ch in updates.items():
                f = next(x for x in findings if x.id == fid)
                dup = ch.pop("duplicate_of", None)
                if dup:
                    ch["corroborated_by"] = list(dict.fromkeys((f.corroborated_by or []) + [f"duplicate_of:{dup}"]))
                if ch:
                    ctx.memory.update_finding(f, **ch)
            existing = ctx.db.execute(select(Conflict).where(Conflict.mission_id == ctx.mission.id,
                                                             Conflict.subject == c["subject"])).scalar_one_or_none()
            if existing:
                continue
            rec = Conflict(mission_id=ctx.mission.id, subject=c["subject"], finding_ids=[f.id for f in c["findings"]],
                           positions=[{"finding": f.id, "agent": f.source_agent, "tool": f.tool, "status": f.status.value,
                                       "severity": f.severity.value, "confidence": f.confidence} for f in c["findings"]],
                           resolution=f"{rationale} Primary: {primary}.")
            ctx.db.add(rec)
            ctx.db.commit()
            resolved += 1
            send(ctx.db, Envelope(mission_id=ctx.mission.id, sender=self.name, msg_type=MsgType.CONFLICT,
                                  subject=c["subject"], task_id=ctx.task.id,
                                  payload={"conflict_id": rec.id, "subject": c["subject"], "resolution": rec.resolution}))
        return {"conflicts_resolved": resolved}
