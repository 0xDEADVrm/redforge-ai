"""Risk scoring.

risk = 100 × impact × likelihood, where
  impact     = severity base (CVSS when known) / 10 × asset criticality factor
  likelihood = exposure × exploitability × confidence, with KEV/EPSS/validation adjustments
All factors are persisted in ``risk_rationale`` so the score is explainable and reproducible.
"""
from __future__ import annotations

from sqlalchemy import select

from ..models import Asset, FindingStatus
from .base import ActionSpec, AgentContext, BaseAgent
from .common import SEV_BASE, compact

INTERNAL_CATEGORIES = {"identity", "detection_gap", "forensic_observation"}


def score_finding(f, criticality: int, on_path_score: float) -> tuple[float, dict]:
    base = f.cvss if f.cvss is not None else SEV_BASE[f.severity.value]
    crit_factor = {1: 0.6, 2: 0.8, 3: 1.0, 4: 1.15, 5: 1.3}.get(criticality, 1.0)
    impact = min(1.0, base / 10 * crit_factor)
    exposure = 0.6 if f.category in INTERNAL_CATEGORIES else 1.0
    exploit = 0.5
    if f.kev:
        exploit = 1.0
    elif f.epss is not None:
        exploit = max(0.3, min(1.0, 0.3 + f.epss * 1.4))
    if f.status == FindingStatus.validated:
        conf = 1.0
    elif f.status == FindingStatus.not_reproduced:
        conf = 0.2
    else:
        conf = max(0.3, f.confidence)
    path_boost = 1.0 + min(0.25, on_path_score / 400)
    likelihood = min(1.0, exposure * exploit * conf * path_boost)
    risk = round(100 * impact * likelihood, 1)
    return risk, {"base": base, "criticality": criticality, "impact": round(impact, 3), "exposure": exposure,
                  "exploitability": round(exploit, 3), "confidence_factor": round(conf, 3),
                  "attack_path_boost": round(path_boost, 3), "likelihood": round(likelihood, 3),
                  "formula": "100 × impact × likelihood"}


def priority_band(risk: float) -> str:
    return "P1" if risk >= 60 else "P2" if risk >= 35 else "P3" if risk >= 15 else "P4"


class RiskAgent(BaseAgent):
    name = "risk"
    title = "Risk Assessment Agent"
    group = "defense"
    phase = 80
    description = "Calculates explainable business/technical risk per finding and prioritizes remediation."
    allowed_tools = frozenset()
    actions = {"assess": ActionSpec("Score and prioritise all findings")}
    system_prompt = ("You are a security risk advisor speaking to executives. Given prioritised findings with scoring "
                     "rationale, write a short remediation roadmap (30/60/90 days). Use only the data provided.")

    def do_assess(self, ctx: AgentContext, params: dict) -> dict:
        on_path: dict[str, float] = {}
        for p in ctx.db.execute(select(Asset).where(Asset.mission_id == ctx.mission.id, Asset.kind == "attack_path")).scalars():
            for fid in p.attributes.get("finding_ids", []):
                on_path[fid] = max(on_path.get(fid, 0), p.attributes.get("score", 0))
        bands = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
        scored = []
        for f in ctx.memory.findings():
            if f.status in (FindingStatus.false_positive, FindingStatus.remediated):
                continue
            a = ctx.memory.asset(f.asset_id) if f.asset_id else None
            crit = a.criticality if a else ctx.guard.criticality(f.target)
            risk, why = score_finding(f, crit, on_path.get(f.id, 0))
            why["priority"] = priority_band(risk)
            why["on_attack_path"] = f.id in on_path
            ctx.memory.update_finding(f, risk_score=risk, risk_rationale=why)
            bands[why["priority"]] += 1
            scored.append((risk, f))
        scored.sort(key=lambda x: -x[0])
        posture = round(sum(r for r, _ in scored[:10]) / max(1, min(10, len(scored))), 1) if scored else 0.0
        top = [{"title": f.title, "risk": r, "priority": f.risk_rationale.get("priority"), "remediation": f.remediation[:200]}
               for r, f in scored[:15]]
        ctx.memory.upsert_asset("risk_summary", ctx.mission.id, {"bands": bands, "posture_score": posture, "top": top})
        if top:
            ctx.reason("remediation roadmap", compact(top))
        return {"scored": len(scored), "bands": bands, "posture_score": posture}
