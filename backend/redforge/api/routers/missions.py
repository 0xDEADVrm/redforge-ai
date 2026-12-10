from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from fastapi.responses import FileResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...agents.attack_path import build_attack_graph, graph_json
from ...core.evidence import read_evidence
from ...governance.audit import audit
from ...governance.scope import AuthorizationError
from ...models import (AgentMessage, Asset, Conflict, Engagement, EngagementStatus, Evidence, Finding, Mission,
                       MissionStatus, Task, TaskStatus, User)
from ...orchestration.engine import cancel_mission, insert_followup, resume_mission, start_mission, task_event
from ...agents.base import TaskRequest
from ...reporting.generator import build_context, compare_missions, render_html, render_pdf, write_report_files
from ...security.auth import get_db, require
from ... import assistant as mission_assistant
from ..schemas import AssistantIn, MissionIn, TechniqueStatusIn, to_dict

router = APIRouter(prefix="/api/missions", tags=["missions"])


def _get(db: Session, mid: str) -> Mission:
    m = db.get(Mission, mid)
    if not m:
        raise HTTPException(404, "mission not found")
    return m


def _summary(db: Session, m: Mission) -> dict:
    counts = dict(db.execute(select(Task.status, func.count()).where(Task.mission_id == m.id).group_by(Task.status)).all())
    fcount = dict(db.execute(select(Finding.severity, func.count()).where(Finding.mission_id == m.id)
                             .group_by(Finding.severity)).all())
    e = db.get(Engagement, m.engagement_id)
    return {**to_dict(m), "engagement_name": e.name if e else None, "client": e.client if e else None,
            "task_counts": {k.value: v for k, v in counts.items()},
            "finding_counts": {k.value: v for k, v in fcount.items()}}


@router.get("")
def list_missions(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return [_summary(db, m) for m in db.execute(select(Mission).order_by(Mission.created_at.desc())).scalars()]


@router.post("", status_code=201)
def create_mission(body: MissionIn, db: Session = Depends(get_db), user: User = Depends(require("mission.create"))):
    e = db.get(Engagement, body.engagement_id)
    if not e:
        raise HTTPException(404, "engagement not found")
    if e.status != EngagementStatus.approved:
        raise HTTPException(409, "missions can only be created under an approved engagement")
    m = Mission(engagement_id=e.id, name=body.name, objective=body.objective, options=body.options, created_by=user.username)
    db.add(m)
    db.commit()
    audit(db, user.username, "mission.created", "mission", m.id, e.id, {"name": m.name, "options": body.options})
    return _summary(db, m)


@router.get("/{mid}")
def get_mission(mid: str, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return _summary(db, _get(db, mid))


@router.post("/{mid}/start")
def start(mid: str, db: Session = Depends(get_db), user: User = Depends(require("mission.control"))):
    _get(db, mid)
    try:
        m = start_mission(db, mid, user.username)
    except AuthorizationError as exc:
        raise HTTPException(403, str(exc))
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    return _summary(db, m)


@router.post("/{mid}/resume")
def resume(mid: str, db: Session = Depends(get_db), user: User = Depends(require("mission.control"))):
    m = _get(db, mid)
    if m.status not in (MissionStatus.running, MissionStatus.awaiting_approval):
        raise HTTPException(409, f"mission is {m.status.value}")
    audit(db, user.username, "mission.resumed", "mission", m.id, m.engagement_id, {})
    resume_mission(mid)
    return _summary(db, m)


@router.post("/{mid}/cancel")
def cancel(mid: str, db: Session = Depends(get_db), user: User = Depends(require("mission.control"))):
    _get(db, mid)
    return _summary(db, cancel_mission(db, mid, user.username))


@router.post("/{mid}/tasks/{tid}/retry")
def retry_task(mid: str, tid: str, db: Session = Depends(get_db), user: User = Depends(require("mission.control"))):
    m = _get(db, mid)
    t = db.get(Task, tid)
    if not t or t.mission_id != mid or t.status not in (TaskStatus.failed, TaskStatus.partial):
        raise HTTPException(409, "only failed/partial tasks of this mission can be retried")
    t.status, t.error, t.attempts, t.not_before = TaskStatus.pending, None, 0, None
    if m.status in (MissionStatus.completed, MissionStatus.failed):
        m.status, m.finished_at = MissionStatus.running, None
    db.commit()
    audit(db, user.username, "task.retry", "task", t.id, m.engagement_id, {})
    resume_mission(mid)
    return task_event(t)


@router.post("/{mid}/tasks")
def request_task(mid: str, body: dict, db: Session = Depends(get_db), user: User = Depends(require("mission.control"))):
    """Operator-requested task. Same validation as agent requests; approval gates still apply."""
    m = _get(db, mid)
    anchor = db.execute(select(Task).where(Task.mission_id == mid).order_by(Task.created_at)).scalars().first()
    if anchor is None:
        raise HTTPException(409, "mission has not been planned")
    t = insert_followup(db, m, anchor, TaskRequest(body.get("agent", ""), body.get("action", ""), body.get("params") or {},
                                                   f"requested by operator {user.username}: {body.get('rationale', '')}"))
    if t is None:
        raise HTTPException(422, "invalid or duplicate task request")
    if m.status in (MissionStatus.completed, MissionStatus.failed):
        m.status, m.finished_at = MissionStatus.running, None
        db.commit()
    resume_mission(mid)
    return task_event(t)


@router.get("/{mid}/tasks")
def tasks(mid: str, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return [to_dict(t) for t in db.execute(select(Task).where(Task.mission_id == mid).order_by(Task.phase, Task.created_at)).scalars()]


@router.get("/{mid}/messages")
def messages(mid: str, agent: str | None = None, msg_type: str | None = None, limit: int = 500,
             db: Session = Depends(get_db), _: User = Depends(require("read"))):
    q = select(AgentMessage).where(AgentMessage.mission_id == mid)
    if agent:
        q = q.where((AgentMessage.sender == agent) | (AgentMessage.recipient == agent))
    if msg_type:
        q = q.where(AgentMessage.msg_type == msg_type)
    rows = db.execute(q.order_by(AgentMessage.created_at.desc()).limit(min(limit, 5000))).scalars()
    return [to_dict(r) for r in rows]


@router.get("/{mid}/assets")
def assets(mid: str, kind: str | None = None, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    q = select(Asset).where(Asset.mission_id == mid)
    if kind:
        q = q.where(Asset.kind.in_(kind.split(",")))
    return [to_dict(a) for a in db.execute(q.order_by(Asset.kind, Asset.identifier)).scalars()]


@router.get("/{mid}/attack-graph")
def attack_graph(mid: str, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    _get(db, mid)
    G = build_attack_graph(db, mid)
    paths = [a.attributes for a in db.execute(select(Asset).where(Asset.mission_id == mid, Asset.kind == "attack_path")).scalars()]
    return {**graph_json(G), "paths": sorted(paths, key=lambda p: -p.get("score", 0))}


@router.get("/{mid}/surface-graph")
def surface_graph(mid: str, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    """Hierarchical attack-surface graph: hosts → services → urls/endpoints, domains → hosts."""
    rows = list(db.execute(select(Asset).where(Asset.mission_id == mid, Asset.kind.in_(
        ["domain", "host", "service", "url", "endpoint", "tls_endpoint", "cloud_account", "cloud_resource", "ad_domain", "identity_group"]))).scalars())
    fcount = dict(db.execute(select(Finding.asset_id, func.count()).where(Finding.mission_id == mid).group_by(Finding.asset_id)).all())
    nodes = [{"id": a.id, "label": a.identifier, "kind": a.kind, "criticality": a.criticality, "findings": fcount.get(a.id, 0)} for a in rows]
    ids = {a.id for a in rows}
    edges = [{"source": a.parent_id, "target": a.id} for a in rows if a.parent_id in ids]
    host_ids = {a.identifier: a.id for a in rows if a.kind == "host"}
    for a in rows:
        if a.kind == "domain":
            for ip in (a.attributes.get("dns") or {}).get("A") or []:
                if ip in host_ids:
                    edges.append({"source": a.id, "target": host_ids[ip]})
    return {"nodes": nodes, "edges": edges}


@router.get("/{mid}/techniques")
def techniques(mid: str, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return [to_dict(a) for a in db.execute(select(Asset).where(Asset.mission_id == mid, Asset.kind == "technique")).scalars()]


@router.patch("/{mid}/techniques/{tid}")
def technique_status(mid: str, tid: str, body: TechniqueStatusIn, db: Session = Depends(get_db),
                     user: User = Depends(require("mission.control"))):
    a = db.execute(select(Asset).where(Asset.mission_id == mid, Asset.kind == "technique", Asset.identifier == tid)).scalar_one_or_none()
    if not a:
        raise HTTPException(404, "technique not in plan")
    hist = list(a.attributes.get("history", [])) + [{"status": body.status, "note": body.note, "by": user.username}]
    a.attributes = {**a.attributes, "status": body.status, "history": hist}
    db.commit()
    audit(db, user.username, "technique.status", "asset", a.id, a.engagement_id, {"technique": tid, "status": body.status})
    return to_dict(a)


@router.get("/{mid}/timeline")
def timeline(mid: str, limit: int = 5000, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    a = db.execute(select(Asset).where(Asset.mission_id == mid, Asset.kind == "timeline")).scalar_one_or_none()
    if not a:
        return {"events": [], "artifacts": [], "note": "forensics has not produced a timeline for this mission"}
    ev = db.get(Evidence, a.attributes["evidence_id"])
    return {"events": json.loads(read_evidence(ev))[:limit], "artifacts": a.attributes.get("artifacts", []),
            "evidence_sha256": ev.sha256}


@router.get("/{mid}/conflicts")
def conflicts(mid: str, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return [to_dict(c) for c in db.execute(select(Conflict).where(Conflict.mission_id == mid)).scalars()]


@router.get("/{mid}/compare/{baseline}")
def compare(mid: str, baseline: str, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    a, b = _get(db, baseline), _get(db, mid)
    if a.engagement_id != b.engagement_id and db.get(Engagement, a.engagement_id).client != db.get(Engagement, b.engagement_id).client:
        raise HTTPException(409, "comparison requires missions for the same client")
    return compare_missions(db, baseline, mid)


@router.post("/{mid}/report")
def generate_report(mid: str, db: Session = Depends(get_db), user: User = Depends(require("report.generate"))):
    """Regenerate the report from current state (deterministic summary; the agent run adds LLM narrative)."""
    _get(db, mid)
    html = render_html(build_context(db, mid))
    pdf = render_pdf(html)
    files = write_report_files(mid, html, pdf)
    audit(db, user.username, "report.generated", "mission", mid, db.get(Mission, mid).engagement_id,
          {"pdf": bool(pdf)})
    return {"html": Path(files["html"]).name, "pdf": Path(files["pdf"]).name if pdf else None,
            "pdf_unavailable_reason": None if pdf else "WeasyPrint not installed"}


@router.get("/{mid}/reports")
def list_reports(mid: str, _: User = Depends(require("read"))):
    from ...config import get_settings
    d = Path(get_settings().report_dir) / mid
    return sorted((p.name for p in d.glob("report-*")), reverse=True) if d.exists() else []


@router.get("/{mid}/reports/{name}")
def download_report(mid: str, name: str, _: User = Depends(require("read"))):
    from ...config import get_settings
    if "/" in name or ".." in name:
        raise HTTPException(400, "bad name")
    p = Path(get_settings().report_dir) / mid / name
    if not p.is_file():
        raise HTTPException(404, "report not found")
    return FileResponse(p, media_type="application/pdf" if name.endswith(".pdf") else "text/html", filename=name)


@router.post("/{mid}/assistant")
def ask_assistant(mid: str, body: AssistantIn, db: Session = Depends(get_db), user: User = Depends(require("read"))):
    """Mission-aware analyst. Read-only: answers from this mission's records, never acts."""
    m = _get(db, mid)
    try:
        mission_assistant.check_rate(user.username)
    except mission_assistant.RateLimited as exc:
        return JSONResponse({"detail": str(exc)}, status_code=429, headers={"Retry-After": str(exc.retry_after)})
    out = mission_assistant.answer(db, m, body.question, [t.model_dump() for t in body.history])
    audit(db, user.username, "assistant.ask", "mission", m.id, m.engagement_id,
          {"question": body.question[:500], "available": out["available"], "model": out["model"],
           "citations": [c["id"] for c in out["citations"]][:30], "invalid_citations": out["invalid_citations"][:30]})
    return out
