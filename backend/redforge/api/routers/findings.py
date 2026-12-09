from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core.bus import emit
from ...governance.audit import audit
from ...models import Approval, ApprovalStatus, Evidence, Finding, Mission, MissionStatus, Severity, User
from ...orchestration.engine import resume_mission
from ...security.auth import get_db, require
from ..schemas import ApprovalDecision, FindingPatch, to_dict

router = APIRouter(prefix="/api", tags=["findings", "approvals"])


@router.get("/findings")
def list_findings(mission_id: str | None = None, engagement_id: str | None = None, severity: str | None = None,
                  category: str | None = None, status: str | None = None, agent: str | None = None, q: str | None = None,
                  limit: int = 1000, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    stmt = select(Finding)
    if mission_id:
        stmt = stmt.where(Finding.mission_id == mission_id)
    if engagement_id:
        stmt = stmt.where(Finding.engagement_id == engagement_id)
    if severity:
        stmt = stmt.where(Finding.severity.in_([Severity(s) for s in severity.split(",")]))
    if category:
        stmt = stmt.where(Finding.category.in_(category.split(",")))
    if status:
        stmt = stmt.where(Finding.status.in_(status.split(",")))
    if agent:
        stmt = stmt.where(Finding.source_agent == agent)
    if q:
        stmt = stmt.where(Finding.title.ilike(f"%{q}%") | Finding.target.ilike(f"%{q}%"))
    rows = db.execute(stmt.order_by(Finding.risk_score.desc().nullslast(), Finding.created_at.desc()).limit(min(limit, 10000))).scalars()
    return [to_dict(f) for f in rows]


@router.get("/findings/{fid}")
def get_finding(fid: str, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    f = db.get(Finding, fid)
    if not f:
        raise HTTPException(404, "finding not found")
    ev = [to_dict(e, exclude={"path"}) for e in db.execute(select(Evidence).where(Evidence.id.in_(f.evidence_ids or []))).scalars()]
    return {**to_dict(f), "evidence": ev}


@router.patch("/findings/{fid}")
def triage(fid: str, body: FindingPatch, db: Session = Depends(get_db), user: User = Depends(require("finding.triage"))):
    f = db.get(Finding, fid)
    if not f:
        raise HTTPException(404, "finding not found")
    before = {"status": f.status.value, "severity": f.severity.value}
    if body.status:
        f.status = body.status
    if body.severity:
        f.severity = Severity(body.severity)
    f.validation = {**(f.validation or {}), "triage": (f.validation or {}).get("triage", []) + [
        {"by": user.username, "at": datetime.now(timezone.utc).isoformat(), "from": before,
         "to": {"status": f.status.value, "severity": f.severity.value}, "comment": body.comment}]}
    db.commit()
    audit(db, user.username, "finding.triaged", "finding", f.id, f.engagement_id,
          {"from": before, "to": {"status": f.status.value, "severity": f.severity.value}, "comment": body.comment})
    emit("finding", {"id": f.id, "title": f.title, "severity": f.severity.value, "status": f.status.value,
                     "agent": user.username}, f.mission_id)
    return to_dict(f)


@router.get("/approvals")
def list_approvals(status: str | None = None, mission_id: str | None = None, db: Session = Depends(get_db),
                   _: User = Depends(require("read"))):
    q = select(Approval)
    if status:
        q = q.where(Approval.status == ApprovalStatus(status))
    if mission_id:
        q = q.where(Approval.mission_id == mission_id)
    return [to_dict(a) for a in db.execute(q.order_by(Approval.created_at.desc())).scalars()]


@router.post("/approvals/{aid}/decision")
def decide(aid: str, body: ApprovalDecision, db: Session = Depends(get_db), user: User = Depends(require("approval.decide"))):
    a = db.get(Approval, aid)
    if not a:
        raise HTTPException(404, "approval not found")
    if a.status != ApprovalStatus.pending:
        raise HTTPException(409, f"approval already {a.status.value}")
    m = db.get(Mission, a.mission_id)
    if body.approve and m.created_by == user.username and user.role.value != "admin":
        raise HTTPException(403, "two-person rule: the mission creator cannot approve its active validation")
    a.status = ApprovalStatus.approved if body.approve else ApprovalStatus.rejected
    a.decided_by, a.decided_at, a.comment = user.username, datetime.now(timezone.utc), body.comment
    db.commit()
    audit(db, user.username, f"approval.{a.status.value}", "approval", a.id, m.engagement_id,
          {"action": a.action, "targets": a.targets, "comment": body.comment})
    emit("approval", {"id": a.id, "status": a.status.value, "decided_by": user.username}, a.mission_id)
    if m.status in (MissionStatus.awaiting_approval, MissionStatus.running):
        resume_mission(m.id)
    return to_dict(a)
