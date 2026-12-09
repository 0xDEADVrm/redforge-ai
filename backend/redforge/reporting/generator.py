"""Report generation (HTML always; PDF when WeasyPrint is installed) and historical comparison."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import (SEVERITY_ORDER, AgentMessage, Approval, Asset, Conflict, Engagement, Evidence, Finding,
                      FindingStatus, Mission, Task)

_env = Environment(loader=FileSystemLoader(str(Path(__file__).parent / "templates")),
                   autoescape=select_autoescape(["html", "j2"]))


def build_context(db: Session, mission_id: str, executive_summary: str | None = None) -> dict:
    m = db.get(Mission, mission_id)
    e = db.get(Engagement, m.engagement_id)
    findings = list(db.execute(select(Finding).where(Finding.mission_id == mission_id)).scalars())
    findings.sort(key=lambda f: (-(f.risk_score or 0), -SEVERITY_ORDER[f.severity.value]))
    reportable = [f for f in findings if f.status not in (FindingStatus.false_positive,)]
    ev_ids = {i for f in reportable for i in (f.evidence_ids or [])}
    evidence = {ev.id: ev for ev in db.execute(select(Evidence).where(Evidence.id.in_(ev_ids))).scalars()} if ev_ids else {}
    assets = list(db.execute(select(Asset).where(Asset.mission_id == mission_id)).scalars())
    by_kind: dict[str, list[Asset]] = {}
    for a in assets:
        by_kind.setdefault(a.kind, []).append(a)
    tasks = list(db.execute(select(Task).where(Task.mission_id == mission_id).order_by(Task.phase)).scalars())
    unavailable = list(db.execute(select(AgentMessage).where(AgentMessage.mission_id == mission_id,
                                                             AgentMessage.msg_type == "integration_unavailable")).scalars())
    unavail = sorted({(u.payload.get("integration"), u.payload.get("reason")) for u in unavailable})
    approvals = list(db.execute(select(Approval).where(Approval.mission_id == mission_id)).scalars())
    conflicts = list(db.execute(select(Conflict).where(Conflict.mission_id == mission_id)).scalars())
    sev_counts = Counter(f.severity.value for f in reportable if f.status != FindingStatus.not_reproduced)
    risk = (by_kind.get("risk_summary") or [None])[0]
    return {
        "generated_at": datetime.now(timezone.utc), "mission": m, "engagement": e, "scope": e.scope,
        "findings": reportable, "evidence": evidence, "sev_counts": sev_counts,
        "validated": [f for f in reportable if f.status == FindingStatus.validated],
        "not_reproduced": [f for f in reportable if f.status == FindingStatus.not_reproduced],
        "paths": sorted(by_kind.get("attack_path", []), key=lambda a: -a.attributes.get("score", 0)),
        "techniques": by_kind.get("technique", []), "hosts": by_kind.get("host", []),
        "services": by_kind.get("service", []), "urls": [u for u in by_kind.get("url", []) if u.attributes.get("reachable")],
        "risk": risk.attributes if risk else None, "tasks": tasks, "unavailable": unavail, "approvals": approvals,
        "conflicts": conflicts, "executive_summary": executive_summary,
        "threat": (by_kind.get("threat_context") or [None])[0],
    }


def render_html(ctx: dict) -> str:
    return _env.get_template("report.html.j2").render(**ctx)


def render_pdf(html: str) -> bytes | None:
    try:
        from weasyprint import HTML
    except Exception:
        return None
    return HTML(string=html).write_pdf()


def write_report_files(mission_id: str, html: str, pdf: bytes | None) -> dict:
    d = Path(get_settings().report_dir) / mission_id
    d.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = {"html": str(d / f"report-{stamp}.html")}
    Path(out["html"]).write_text(html)
    if pdf:
        out["pdf"] = str(d / f"report-{stamp}.pdf")
        Path(out["pdf"]).write_bytes(pdf)
    return out


def compare_missions(db: Session, baseline_id: str, current_id: str) -> dict:
    def index(mid):
        return {f.fingerprint: f for f in db.execute(select(Finding).where(Finding.mission_id == mid)).scalars()
                if f.status not in (FindingStatus.false_positive, FindingStatus.not_reproduced)}
    a, b = index(baseline_id), index(current_id)

    def brief(f):
        return {"id": f.id, "title": f.title, "severity": f.severity.value, "target": f.target, "risk": f.risk_score}
    new = [brief(b[k]) for k in b.keys() - a.keys()]
    resolved = [brief(a[k]) for k in a.keys() - b.keys()]
    persisting = []
    for k in a.keys() & b.keys():
        persisting.append({**brief(b[k]), "previous_risk": a[k].risk_score,
                           "delta": round((b[k].risk_score or 0) - (a[k].risk_score or 0), 1)})
    sev = lambda xs: dict(Counter(x["severity"] for x in xs))  # noqa: E731
    return {"baseline": baseline_id, "current": current_id,
            "summary": {"new": len(new), "resolved": len(resolved), "persisting": len(persisting),
                        "new_by_severity": sev(new), "resolved_by_severity": sev(resolved)},
            "new": sorted(new, key=lambda x: -(x["risk"] or 0)), "resolved": resolved,
            "persisting": sorted(persisting, key=lambda x: -abs(x["delta"]))}
