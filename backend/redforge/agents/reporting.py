from __future__ import annotations

from ..core.evidence import store_evidence
from ..models import FindingStatus
from ..reporting.generator import build_context, render_html, render_pdf, write_report_files
from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact


class ReportingAgent(BaseAgent):
    name = "reporting"
    title = "Security Reporting Agent"
    group = "defense"
    phase = 90
    description = "Produces the penetration test report (HTML/PDF): executive summary, findings, evidence, validation."
    allowed_tools = frozenset()
    actions = {"generate": ActionSpec("Generate HTML/PDF report from recorded results")}
    system_prompt = ("You write executive summaries for penetration test reports. Use ONLY the facts provided; "
                     "do not add findings, numbers or claims that are not present. 3 short paragraphs, plain language.")

    def do_generate(self, ctx: AgentContext, params: dict) -> dict:
        findings = [f for f in ctx.memory.findings() if f.status != FindingStatus.false_positive]
        facts = {
            "client": ctx.engagement.client,
            "counts": {s: sum(1 for f in findings if f.severity.value == s) for s in ("critical", "high", "medium", "low")},
            "validated": sum(1 for f in findings if f.status == FindingStatus.validated),
            "top": [{"title": f.title, "risk": f.risk_score, "kev": f.kev} for f in
                    sorted(findings, key=lambda f: -(f.risk_score or 0))[:8]],
            "attack_paths": [a.attributes.get("objective") for a in ctx.memory.assets("attack_path")][:5],
        }
        summary = ctx.reason("executive summary", compact(facts)) if findings else None
        rctx = build_context(ctx.db, ctx.mission.id, executive_summary=summary)
        html = render_html(rctx)
        pdf = render_pdf(html)
        if pdf is None:
            ctx._unavailable("pdf_renderer", "WeasyPrint not installed; HTML report generated only")
        files = write_report_files(ctx.mission.id, html, pdf)
        ev = store_evidence(ctx.db, engagement_id=ctx.engagement.id, mission_id=ctx.mission.id, task_id=ctx.task.id,
                            agent=self.name, tool="report", kind="report", content=html, content_type="text/html",
                            description="Assessment report (HTML)")
        out = {"html": files["html"], "html_evidence": ev.id, "findings": len(findings), "llm_summary": summary is not None}
        if pdf:
            pev = store_evidence(ctx.db, engagement_id=ctx.engagement.id, mission_id=ctx.mission.id, task_id=ctx.task.id,
                                 agent=self.name, tool="report", kind="report", content=pdf, content_type="application/pdf",
                                 description="Assessment report (PDF)")
            out.update(pdf=files["pdf"], pdf_evidence=pev.id)
        return out
