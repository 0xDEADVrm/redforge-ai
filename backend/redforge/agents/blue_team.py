from __future__ import annotations

from pathlib import Path

from sqlalchemy import select

from ..config import get_settings
from ..models import Artifact
from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact

GAP_SEVERITY = {"initial-access": "high", "credential-access": "high", "privilege-escalation": "high",
                "lateral-movement": "high", "exfiltration": "high", "impact": "high"}


class BlueTeamAgent(BaseAgent):
    name = "blue_team"
    title = "Blue Team Detection Agent"
    group = "defense"
    phase = 75
    description = ("Evaluates detection coverage of the emulation plan against the client's Sigma rule inventory "
                   "and ATT&CK data sources; recommends SIEM/EDR improvements.")
    allowed_tools = frozenset({"sigma_coverage"})
    actions = {"analyze": ActionSpec("Detection coverage and gap analysis")}
    system_prompt = ("You are a detection engineer. For each uncovered technique, recommend log sources and a "
                     "detection approach (described, not code). Use only the provided coverage data.")

    def do_analyze(self, ctx: AgentContext, params: dict) -> dict:
        techniques = ctx.memory.assets("technique")
        if not techniques:
            return {"note": "no techniques in emulation plan"}
        paths = [a.path for a in ctx.db.execute(select(Artifact).where(Artifact.engagement_id == ctx.engagement.id,
                                                                        Artifact.kind == "sigma")).scalars()]
        if get_settings().sigma_rules_dir and Path(get_settings().sigma_rules_dir).exists():
            paths.append(str(get_settings().sigma_rules_dir))
        if not paths:
            ctx._unavailable("sigma_coverage", "no detection inventory supplied (upload a Sigma rule archive or set REDFORGE_SIGMA_RULES_DIR); "
                                               "coverage cannot be assessed and no gaps are asserted")
            return {"techniques": len(techniques), "coverage": "unknown — no detection inventory"}
        res = ctx.tool("sigma_coverage", ["detection-inventory"], paths=paths, timeout=600)
        if res is None:
            return {"coverage": "unknown"}
        cov = res.parsed["coverage"]
        covered, gaps = [], []
        for t in techniques:
            tid = t.identifier
            parent = tid.split(".")[0]
            rules = cov.get(tid, []) + ([] if tid == parent else [r | {"via_parent": True} for r in cov.get(parent, [])])
            status = "covered" if cov.get(tid) else ("partial" if rules else "gap")
            ctx.memory.upsert_asset("technique", tid, {"detection_status": status, "rules": rules[:20]},
                                    evidence_ids=[res.evidence_id])
            (covered if rules else gaps).append(tid)
            if status == "gap":
                tactics = t.attributes.get("tactics") or []
                sev = next((GAP_SEVERITY[x] for x in tactics if x in GAP_SEVERITY), "medium")
                ds = t.attributes.get("data_sources") or []
                ctx.memory.record_finding(
                    title=f"No detection rule for {tid} {t.attributes.get('name') or ''}".strip(), category="detection_gap",
                    severity=sev, confidence=0.8, target=tid, tool="sigma_coverage", attack_techniques=[tid],
                    description=(f"Technique is reachable via {len(t.attributes.get('finding_ids') or [])} observed weakness(es) "
                                 f"and no Sigma rule in the supplied inventory ({res.parsed['rules_parsed']} rules) is tagged for it."),
                    remediation=("Collect: " + ", ".join(ds[:6]) + ". " if ds else "") +
                                "Author and test a detection; validate with the emulation procedure.",
                    references=[t.attributes.get("url")] if t.attributes.get("url") else [],
                    evidence_ids=[res.evidence_id], dedupe_key=f"gap-{tid}")
        if gaps:
            ctx.reason("detection engineering recommendations", compact(
                [{"technique": g, "data_sources": next((t.attributes.get("data_sources") for t in techniques if t.identifier == g), [])}
                 for g in gaps]))
        return {"techniques": len(techniques), "covered_or_partial": len(covered), "gaps": len(gaps),
                "rules_parsed": res.parsed["rules_parsed"],
                "coverage_pct": round(100 * len(covered) / len(techniques), 1)}
