"""Agents catalog & metrics, tool inventory, model configuration, evidence, audit, and overview."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ...agents.registry import AGENT_CLASSES
from ...core.evidence import read_evidence, verify_evidence
from ...governance.audit import audit, verify_chain
from ...llm.router import DEFAULT_PROFILES, provider_health, resolve_route
from ...models import (Approval, ApprovalStatus, Asset, AuditLog, Engagement, EngagementStatus, Evidence, Finding,
                       FindingStatus, Mission, MissionStatus, ModelConfig, Task, TaskStatus, User)
from ...tools.registry import inventory
from ...security.auth import get_db, require
from ..schemas import ModelConfigIn, to_dict

router = APIRouter(prefix="/api", tags=["platform"])


@router.get("/agents")
def agents(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    stats = {row[0]: row[1:] for row in db.execute(select(
        Task.agent, func.avg(Task.duration_ms), func.max(Task.finished_at)).group_by(Task.agent)).all()}
    by_status = {}
    for agent, status, n in db.execute(select(Task.agent, Task.status, func.count()).group_by(Task.agent, Task.status)).all():
        by_status.setdefault(agent, {})[status.value] = n
    running = {a for (a,) in db.execute(select(Task.agent).where(Task.status == TaskStatus.running)).all()}
    findings = dict(db.execute(select(Finding.source_agent, func.count()).group_by(Finding.source_agent)).all())
    validated = dict(db.execute(select(Finding.source_agent, func.count()).where(Finding.status == FindingStatus.validated)
                                .group_by(Finding.source_agent)).all())
    fp = dict(db.execute(select(Finding.source_agent, func.count()).where(Finding.status.in_(
        [FindingStatus.false_positive, FindingStatus.not_reproduced])).group_by(Finding.source_agent)).all())
    tools = {t["name"]: t for t in inventory()}
    out = []
    for cls in AGENT_CLASSES:
        d = cls.describe()
        s = by_status.get(cls.name, {})
        total = sum(s.values())
        done = s.get("succeeded", 0) + s.get("partial", 0)
        route = resolve_route(db, cls.name)
        d.update({
            "state": "running" if cls.name in running else "idle",
            "tools": [{**t, "available": tools[t["name"]]["available"], "availability_reason": tools[t["name"]]["availability_reason"]}
                      for t in d["tools"]],
            "model": {"provider": route.provider, "model": route.model, "enabled": route.enabled},
            "metrics": {"tasks_total": total, "by_status": s,
                        "success_rate": round(done / executed, 3) if (executed := total - s.get("skipped", 0) - s.get("cancelled", 0)) > 0 else None,
                        "avg_duration_ms": int(stats[cls.name][0]) if cls.name in stats and stats[cls.name][0] else None,
                        "last_run": stats[cls.name][1].isoformat() if cls.name in stats and stats[cls.name][1] else None,
                        "findings": findings.get(cls.name, 0), "validated": validated.get(cls.name, 0),
                        "rejected_or_unreproduced": fp.get(cls.name, 0)},
        })
        out.append(d)
    return out


@router.get("/capabilities")
def capabilities(_: User = Depends(require("read"))):
    """Registry of granular per-engagement capabilities and the tools each one governs."""
    from ...governance.policy import CAPABILITIES, TOOL_CAPABILITY
    return [{"key": c.key, "label": c.label, "description": c.description, "group": c.group,
             "action_class": c.action_class.value, "default": c.default,
             "tools": sorted(t for t, k in TOOL_CAPABILITY.items() if k == c.key)} for c in CAPABILITIES.values()]


@router.get("/tools")
def tools(_: User = Depends(require("read"))):
    return inventory()


@router.get("/models")
def models(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    cfg = {c.agent: to_dict(c) for c in db.execute(select(ModelConfig)).scalars()}
    routes = {}
    for cls in AGENT_CLASSES:
        r = resolve_route(db, cls.name)
        routes[cls.name] = {"provider": r.provider, "model": r.model, "base_url": r.base_url, "temperature": r.temperature,
                            "max_tokens": r.max_tokens, "enabled": r.enabled, "source": "override" if cls.name in cfg else
                            ("global" if "*" in cfg else "default")}
    r = resolve_route(db, "analyst")
    routes["analyst"] = {"provider": r.provider, "model": r.model, "base_url": r.base_url, "temperature": r.temperature,
                         "max_tokens": r.max_tokens, "enabled": r.enabled, "source": "override" if "analyst" in cfg else
                         ("global" if "*" in cfg else "default")}
    return {"routes": routes, "overrides": cfg, "default_profiles": DEFAULT_PROFILES, "providers": provider_health()}


@router.put("/models/{agent}")
def set_model(agent: str, body: ModelConfigIn, db: Session = Depends(get_db), user: User = Depends(require("models.configure"))):
    if agent not in ("*", "analyst") and agent not in {c.name for c in AGENT_CLASSES}:
        raise HTTPException(404, "unknown agent")
    c = db.get(ModelConfig, agent) or ModelConfig(agent=agent)
    for k, v in body.model_dump().items():
        setattr(c, k, v)
    db.merge(c)
    db.commit()
    audit(db, user.username, "model.configured", "model_config", agent, None, body.model_dump())
    return to_dict(db.get(ModelConfig, agent))


@router.delete("/models/{agent}")
def reset_model(agent: str, db: Session = Depends(get_db), user: User = Depends(require("models.configure"))):
    c = db.get(ModelConfig, agent)
    if c:
        db.delete(c)
        db.commit()
        audit(db, user.username, "model.reset", "model_config", agent, None, {})
    return {"ok": True}


@router.get("/evidence/{eid}")
def evidence_meta(eid: str, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    ev = db.get(Evidence, eid)
    if not ev:
        raise HTTPException(404, "evidence not found")
    return {**to_dict(ev, exclude={"path"}), "integrity_ok": verify_evidence(ev)}


@router.get("/evidence/{eid}/raw")
def evidence_raw(eid: str, db: Session = Depends(get_db), user: User = Depends(require("evidence.read_raw"))):
    ev = db.get(Evidence, eid)
    if not ev:
        raise HTTPException(404, "evidence not found")
    if not verify_evidence(ev):
        raise HTTPException(409, "evidence integrity check failed")
    audit(db, user.username, "evidence.accessed", "evidence", ev.id, ev.engagement_id, {"sha256": ev.sha256})
    return Response(read_evidence(ev), media_type=ev.content_type if ev.content_type != "text/html" else "text/plain",
                    headers={"X-Content-SHA256": ev.sha256, "Content-Security-Policy": "sandbox"})


@router.get("/audit")
def audit_log(engagement_id: str | None = None, action: str | None = None, actor: str | None = None,
              limit: int = 500, before_seq: int | None = None, db: Session = Depends(get_db),
              _: User = Depends(require("audit.read"))):
    q = select(AuditLog)
    if engagement_id:
        q = q.where(AuditLog.engagement_id == engagement_id)
    if action:
        q = q.where(AuditLog.action.like(f"{action}%"))
    if actor:
        q = q.where(AuditLog.actor == actor)
    if before_seq:
        q = q.where(AuditLog.seq < before_seq)
    return [to_dict(r) for r in db.execute(q.order_by(AuditLog.seq.desc()).limit(min(limit, 5000))).scalars()]


@router.get("/audit/verify")
def audit_verify(db: Session = Depends(get_db), _: User = Depends(require("audit.read"))):
    return verify_chain(db)


@router.get("/overview")
def overview(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    sev = {k.value: v for k, v in db.execute(select(Finding.severity, func.count()).where(
        Finding.status.notin_([FindingStatus.false_positive, FindingStatus.not_reproduced, FindingStatus.remediated]))
        .group_by(Finding.severity)).all()}
    cats = dict(db.execute(select(Finding.category, func.count()).group_by(Finding.category)).all())
    top = [to_dict(f) for f in db.execute(select(Finding).where(Finding.risk_score.isnot(None))
                                          .order_by(Finding.risk_score.desc()).limit(10)).scalars()]
    missions = [to_dict(m) for m in db.execute(select(Mission).order_by(Mission.created_at.desc()).limit(10)).scalars()]
    risk_trend = []
    for m in db.execute(select(Mission).where(Mission.status == MissionStatus.completed).order_by(Mission.finished_at)).scalars():
        rs = db.execute(select(Asset).where(Asset.mission_id == m.id, Asset.kind == "risk_summary")).scalar_one_or_none()
        if rs:
            risk_trend.append({"mission": m.name, "mission_id": m.id, "at": m.finished_at.isoformat() if m.finished_at else None,
                               "posture": rs.attributes.get("posture_score"), "bands": rs.attributes.get("bands")})
    return {
        "engagements": {s.value: n for s, n in db.execute(select(Engagement.status, func.count()).group_by(Engagement.status)).all()},
        "active_engagements": db.scalar(select(func.count()).select_from(Engagement).where(Engagement.status == EngagementStatus.approved)),
        "missions": {s.value: n for s, n in db.execute(select(Mission.status, func.count()).group_by(Mission.status)).all()},
        "findings_by_severity": sev, "findings_by_category": cats,
        "validated": db.scalar(select(func.count()).select_from(Finding).where(Finding.status == FindingStatus.validated)),
        "kev": db.scalar(select(func.count()).select_from(Finding).where(Finding.kev.is_(True))),
        "pending_approvals": db.scalar(select(func.count()).select_from(Approval).where(Approval.status == ApprovalStatus.pending)),
        "running_tasks": db.scalar(select(func.count()).select_from(Task).where(Task.status == TaskStatus.running)),
        "assets": dict(db.execute(select(Asset.kind, func.count()).group_by(Asset.kind)).all()),
        "top_risks": top, "recent_missions": missions, "risk_trend": risk_trend,
    }
