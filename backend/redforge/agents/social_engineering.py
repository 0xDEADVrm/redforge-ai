"""Phishing-awareness assessment.

Design constraints (enforced in code and API):
  * landing pages are educational and contain no input fields — credentials are never collected;
  * recipients are pseudonymous aliases supplied by the client; no harvesting of employee data;
  * campaigns are created as drafts and require an approver to activate;
  * the platform does not send email: the client's approved simulation/mail channel delivers the links.
"""
from __future__ import annotations

from sqlalchemy import select

from ..models import AssetKind, Campaign, CampaignRecipient
from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact

DEFAULT_PRETEXTS = [
    {"theme": "IT notice", "subject": "Action required: mailbox storage review",
     "cues": ["urgency", "generic greeting", "external sender lookalike"]},
    {"theme": "HR policy", "subject": "Updated remote-work policy acknowledgement",
     "cues": ["authority", "deadline", "link to unfamiliar domain"]},
    {"theme": "Shared document", "subject": "A document has been shared with you",
     "cues": ["curiosity", "mismatched link text", "unexpected share"]},
]


class SocialEngineeringAgent(BaseAgent):
    name = "social_engineering"
    title = "Social Engineering Assessment Agent"
    group = "adversary"
    phase = 40
    description = "Assesses human-layer controls: spoofability and authorized awareness campaigns without credential capture."
    allowed_tools = frozenset({"dns"})
    actions = {
        "assess": ActionSpec("Evaluate spoofing exposure and prepare a draft awareness campaign"),
        "measure": ActionSpec("Compute awareness metrics from completed campaigns"),
    }
    system_prompt = ("You design security-awareness exercises. Produce training-focused pretext outlines and the "
                     "red-flag cues employees should learn. Never write credential-harvesting content or forms.")

    def do_assess(self, ctx: AgentContext, params: dict) -> dict:
        domains = [e.value for e in ctx.guard.entries(AssetKind.email_domain)]
        if not domains:
            return {"note": "no email domains in scope"}
        posture = {}
        known = {a.identifier: a.attributes for a in ctx.memory.assets("mail_domain")}
        missing = [d for d in domains if d not in known]
        if missing:
            res = ctx.tool("dns", missing, mail=True)
            if res:
                for d, rec in res.parsed.items():
                    known[d] = {"spf": rec.get("SPF"), "dmarc": rec.get("DMARC"), "mx": rec.get("MX")}
        for d in domains:
            a = known.get(d, {})
            dmarc = " ".join(a.get("dmarc") or []).lower().replace(" ", "")
            posture[d] = {"spf": bool(a.get("spf")), "dmarc": bool(dmarc),
                          "dmarc_enforced": "p=reject" in dmarc or "p=quarantine" in dmarc,
                          "spoofable": not ("p=reject" in dmarc or "p=quarantine" in dmarc)}
        pretext_text = ctx.reason("awareness pretext outlines", "Organisation email domains and posture:\n" + compact(posture) +
                                  "\nProduce 3 training pretext outlines (subject, theme, red-flag cues).")
        existing = ctx.db.execute(select(Campaign).where(Campaign.engagement_id == ctx.engagement.id,
                                                         Campaign.mission_id == ctx.mission.id)).scalar_one_or_none()
        if existing is None:
            c = Campaign(engagement_id=ctx.engagement.id, mission_id=ctx.mission.id,
                         name=f"Awareness assessment — {ctx.engagement.client}", status="draft",
                         content={"pretexts": DEFAULT_PRETEXTS, "llm_outline": pretext_text, "posture": posture,
                                  "landing": "education", "collects_credentials": False})
            ctx.db.add(c)
            ctx.db.commit()
            cid = c.id
        else:
            cid = existing.id
        return {"domains": len(domains), "spoofable": [d for d, p in posture.items() if p["spoofable"]],
                "campaign_id": cid, "campaign_status": "draft (requires approver activation)"}

    def do_measure(self, ctx: AgentContext, params: dict) -> dict:
        out = {}
        for c in ctx.db.execute(select(Campaign).where(Campaign.engagement_id == ctx.engagement.id)).scalars():
            rec = list(ctx.db.execute(select(CampaignRecipient).where(CampaignRecipient.campaign_id == c.id)).scalars())
            if not rec:
                continue
            clicked = sum(1 for r in rec if r.clicked_at)
            reported = sum(1 for r in rec if r.reported_at)
            rate = clicked / len(rec)
            out[c.name] = {"recipients": len(rec), "click_rate": round(rate, 3), "report_rate": round(reported / len(rec), 3)}
            by_dept: dict[str, list] = {}
            for r in rec:
                by_dept.setdefault(r.department or "unspecified", []).append(r)
            out[c.name]["departments"] = {d: round(sum(1 for r in rs if r.clicked_at) / len(rs), 3) for d, rs in by_dept.items()}
            if c.status in ("active", "completed") and rate >= 0.1:
                ctx.memory.record_finding(
                    title=f"Phishing-awareness click rate {rate:.0%} in campaign '{c.name}'", category="human_risk",
                    severity="high" if rate >= 0.3 else "medium", confidence=0.95, target=c.name, tool="campaign",
                    attack_techniques=["T1566.002"], description=compact(out[c.name], 1500),
                    remediation="Targeted training for high-click departments; promote the report-phish button; add link sandboxing.",
                    dedupe_key=f"campaign-{c.id}")
        return {"campaigns": out}
