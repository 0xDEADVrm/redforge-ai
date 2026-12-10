"""Mission execution engine.

State lives entirely in the database, so the engine is resumable: any driver
(thread or Celery worker) can pick a mission up after a crash. ``tick`` is
idempotent and advances the DAG one scheduling step.
"""
from __future__ import annotations

import logging
import threading
import time
import traceback
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..agents.base import AgentContext, TaskRequest
from ..agents.registry import AGENTS, get_agent
from ..config import get_settings
from ..core.bus import emit, send
from ..core.messages import Envelope, MsgType
from ..db import SessionLocal
from ..governance.audit import audit
from ..governance.policy import PolicyViolation
from ..governance.scope import AuthorizationError, ScopeGuard, ScopeViolation
from ..models import (TERMINAL_TASK_STATES, Approval, ApprovalStatus, Engagement, Mission, MissionStatus, ScopeAsset,
                      Task, TaskStatus)

log = logging.getLogger("redforge.engine")
NON_RETRYABLE = (PolicyViolation, ScopeViolation, AuthorizationError, KeyError)
CONSUMER_PHASE = 80  # dynamic follow-ups gate risk scoring and reporting


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime | None) -> datetime | None:
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def load_guard(db: Session, engagement_id: str) -> tuple[Engagement, ScopeGuard]:
    e = db.get(Engagement, engagement_id)
    scope = list(db.execute(select(ScopeAsset).where(ScopeAsset.engagement_id == engagement_id)).scalars())
    return e, ScopeGuard(e, scope)


def task_event(t: Task) -> dict:
    return {"id": t.id, "agent": t.agent, "action": t.action, "status": t.status.value, "attempts": t.attempts,
            "error": t.error, "result": t.result, "approval_id": t.approval_id, "depends_on": t.depends_on,
            "started_at": t.started_at, "finished_at": t.finished_at, "duration_ms": t.duration_ms}


def _set_mission_status(db: Session, m: Mission, status: MissionStatus, error: str | None = None) -> None:
    if m.status == status:
        return
    m.status = status
    if status in (MissionStatus.completed, MissionStatus.failed, MissionStatus.cancelled):
        m.finished_at = utcnow()
    if error:
        m.error = error
    db.commit()
    audit(db, "orchestrator", f"mission.{status.value}", "mission", m.id, m.engagement_id, {"error": error})
    emit("mission", {"id": m.id, "status": status.value, "error": error}, m.id)


def approval_targets(params: dict) -> list[str]:
    targets = [c["target"] for c in params.get("checks", []) if c.get("target")]
    targets += list(params.get("urls", []))
    return sorted(set(targets))


# ------------------------------------------------------------------------------------------------ planning

def plan_mission(db: Session, mission_id: str, actor: str) -> Mission:
    m = db.get(Mission, mission_id)
    if m.status != MissionStatus.planned:
        raise ValueError(f"mission is {m.status.value}; only planned missions can start")
    e, guard = load_guard(db, m.engagement_id)
    guard.assert_authorized()  # explicit authorization gate before any task exists
    orch = get_agent("orchestrator")
    plan_task = Task(mission_id=m.id, agent="orchestrator", action="plan", phase=0, status=TaskStatus.running,
                     started_at=utcnow(), attempts=1, rationale="Derive plan from authorized scope")
    db.add(plan_task)
    db.commit()
    ctx = AgentContext(db, orch, m, e, plan_task, guard)
    specs = orch.plan_for(ctx)
    key_to_id: dict[str, str] = {}
    for spec in specs:
        agent = AGENTS[spec["agent"]]
        aspec = agent.actions[spec["action"]]
        t = Task(mission_id=m.id, agent=spec["agent"], action=spec["action"], params=spec["params"],
                 phase=agent.phase, rationale=spec["rationale"], requires_approval=aspec.requires_approval,
                 max_attempts=get_settings().task_max_attempts,
                 depends_on=[key_to_id[d] for d in spec["depends"] if d in key_to_id])
        if spec["skip_reason"]:
            t.status = TaskStatus.skipped
            t.result = {"skip_reason": spec["skip_reason"]}
            t.finished_at = utcnow()
        db.add(t)
        db.flush()
        key_to_id[spec["key"]] = t.id
    db.commit()
    result = orch.run(ctx, "plan", {})
    plan_task.status = TaskStatus.partial if ctx.unavailable else TaskStatus.succeeded
    plan_task.result = {"summary": result.summary, "unavailable": ctx.unavailable, "restricted": ctx.restricted,
                        "llm_unavailable": ctx.llm_unavailable}
    plan_task.finished_at = utcnow()
    plan_task.duration_ms = int((plan_task.finished_at - _aware(plan_task.started_at)).total_seconds() * 1000)
    m.plan = {"tasks": [{"id": key_to_id[s["key"]], **{k: s[k] for k in ("key", "agent", "action", "depends", "rationale", "skip_reason")}}
                        for s in specs]}
    m.status = MissionStatus.running
    m.started_at = utcnow()
    db.commit()
    audit(db, actor, "mission.started", "mission", m.id, e.id, {"tasks": len(specs)})
    for t in db.execute(select(Task).where(Task.mission_id == m.id)).scalars():
        send(db, Envelope(mission_id=m.id, sender="orchestrator", recipient=t.agent, msg_type=MsgType.TASK_ASSIGNED,
                          subject=f"{t.agent}.{t.action}", task_id=t.id,
                          payload={"action": t.action, "rationale": t.rationale, "status": t.status.value}))
    emit("mission", {"id": m.id, "status": m.status.value}, m.id)
    return m


def insert_followup(db: Session, m: Mission, parent: Task, req: TaskRequest) -> Task | None:
    """Validate and insert an agent-requested task. Requests can never widen scope or bypass approval."""
    if req.agent not in AGENTS or req.agent == "orchestrator" or req.action not in AGENTS[req.agent].actions:
        send(db, Envelope(mission_id=m.id, sender="orchestrator", recipient=parent.agent, msg_type=MsgType.TASK_STATUS,
                          subject=f"rejected request {req.agent}.{req.action}", task_id=parent.id,
                          payload={"status": "rejected", "error": "unknown agent/action"}))
        return None
    existing = db.execute(select(Task).where(Task.mission_id == m.id, Task.agent == req.agent,
                                             Task.action == req.action)).scalars().all()
    if any(t.params == req.params for t in existing):
        return None
    agent = AGENTS[req.agent]
    spec = agent.actions[req.action]
    t = Task(mission_id=m.id, agent=req.agent, action=req.action, params=req.params, phase=agent.phase,
             priority=req.priority, requires_approval=spec.requires_approval, depends_on=[parent.id],
             rationale=req.rationale, created_by=f"agent:{parent.agent}", max_attempts=get_settings().task_max_attempts)
    db.add(t)
    db.flush()
    for d in db.execute(select(Task).where(Task.mission_id == m.id, Task.status == TaskStatus.pending,
                                           Task.phase >= CONSUMER_PHASE, Task.id != t.id)).scalars():
        d.depends_on = list(d.depends_on) + [t.id]
    db.commit()
    audit(db, "orchestrator", "task.inserted", "task", t.id, m.engagement_id,
          {"agent": t.agent, "action": t.action, "requested_by": parent.agent, "requires_approval": t.requires_approval})
    send(db, Envelope(mission_id=m.id, sender="orchestrator", recipient=t.agent, msg_type=MsgType.TASK_ASSIGNED,
                      subject=f"{t.agent}.{t.action} (requested by {parent.agent})", task_id=t.id,
                      payload={"action": t.action, "rationale": t.rationale, "status": t.status.value}))
    emit("task", task_event(t), m.id)
    return t


# ----------------------------------------------------------------------------------------------- scheduling

def tick(db: Session, mission_id: str, dispatch) -> bool:
    """Advance the mission. Returns True while the driver should keep polling."""
    m = db.get(Mission, mission_id)
    db.refresh(m)
    if m.status in (MissionStatus.completed, MissionStatus.failed, MissionStatus.cancelled, MissionStatus.planned):
        return False
    e, guard = load_guard(db, m.engagement_id)
    try:
        guard.assert_authorized()
    except AuthorizationError as exc:
        for t in db.execute(select(Task).where(Task.mission_id == m.id, Task.status.in_(
                [TaskStatus.pending, TaskStatus.awaiting_approval]))).scalars():
            t.status = TaskStatus.cancelled
            t.error = f"authorization lapsed: {exc}"
        db.commit()
        _set_mission_status(db, m, MissionStatus.failed, f"authorization lapsed: {exc}")
        return False

    tasks = {t.id: t for t in db.execute(select(Task).where(Task.mission_id == m.id)).scalars()}
    now = utcnow()
    stale = timedelta(seconds=get_settings().task_stale_seconds)
    for t in tasks.values():
        if t.status == TaskStatus.running:
            hb = _aware(t.heartbeat_at or t.started_at)
            if hb and now - hb > stale:
                t.status = TaskStatus.pending if t.attempts < t.max_attempts else TaskStatus.failed
                t.error = f"worker heartbeat lost after {stale}"
                audit(db, "orchestrator", "task.recovered", "task", t.id, m.engagement_id, {"new_status": t.status.value})
    db.commit()

    running = sum(1 for t in tasks.values() if t.status == TaskStatus.running)
    capacity = max(0, get_settings().max_parallel_tasks - running)
    ready: list[Task] = []
    for t in sorted(tasks.values(), key=lambda t: (t.phase, t.priority)):
        if t.status not in (TaskStatus.pending, TaskStatus.awaiting_approval):
            continue
        deps = [tasks.get(d) for d in t.depends_on]
        if any(d is not None and d.status not in TERMINAL_TASK_STATES for d in deps):
            continue
        if t.not_before and _aware(t.not_before) > now:
            continue
        if t.requires_approval:
            appr = db.get(Approval, t.approval_id) if t.approval_id else None
            if appr is None:
                targets = approval_targets(t.params)
                appr = Approval(mission_id=m.id, task_id=t.id, requested_by=t.agent, action=f"{t.agent}.{t.action}",
                                action_class="active_validation", targets=targets, justification=t.rationale)
                db.add(appr)
                db.flush()
                t.approval_id = appr.id
                t.status = TaskStatus.awaiting_approval
                db.commit()
                audit(db, "orchestrator", "approval.requested", "approval", appr.id, m.engagement_id,
                      {"task_id": t.id, "targets": targets})
                send(db, Envelope(mission_id=m.id, sender="orchestrator", recipient="*", msg_type=MsgType.APPROVAL_REQUIRED,
                                  subject=f"Approval required: {appr.action} on {len(targets)} target(s)", task_id=t.id,
                                  payload={"approval_id": appr.id, "targets": targets, "justification": t.rationale}))
                emit("approval", {"id": appr.id, "task_id": t.id, "action": appr.action, "targets": targets,
                                  "status": "pending"}, m.id)
                emit("task", task_event(t), m.id)
                continue
            if appr.status == ApprovalStatus.pending:
                continue
            if appr.status == ApprovalStatus.rejected:
                t.status = TaskStatus.skipped
                t.result = {"skip_reason": f"approval rejected by {appr.decided_by}: {appr.comment}"}
                t.finished_at = now
                db.commit()
                emit("task", task_event(t), m.id)
                continue
        ready.append(t)

    for t in ready[:capacity]:
        # Atomic claim prevents double dispatch from concurrent drivers.
        claimed = db.execute(update(Task).where(Task.id == t.id, Task.status.in_([TaskStatus.pending, TaskStatus.awaiting_approval]))
                             .values(status=TaskStatus.running, started_at=utcnow(), heartbeat_at=utcnow(),
                                     attempts=Task.attempts + 1)).rowcount
        db.commit()
        if claimed:
            db.refresh(t)
            emit("task", task_event(t), m.id)
            dispatch(t.id)

    db.expire_all()
    all_tasks = {t.id: t for t in db.execute(select(Task).where(Task.mission_id == m.id)).scalars()}
    states = [t.status for t in all_tasks.values()]
    if all(s in TERMINAL_TASK_STATES for s in states):
        failed = sum(1 for s in states if s == TaskStatus.failed)
        _set_mission_status(db, m, MissionStatus.completed, f"{failed} task(s) failed" if failed else None)
        return False

    def blocked(t: Task) -> bool:
        # A pending task is blocked when some dependency is still waiting (not merely in retry backoff).
        return any(all_tasks[d].status not in TERMINAL_TASK_STATES for d in t.depends_on if d in all_tasks)

    pending = [t for t in all_tasks.values() if t.status == TaskStatus.pending]
    if (TaskStatus.running not in states and TaskStatus.awaiting_approval in states
            and all(blocked(t) for t in pending)):
        _set_mission_status(db, m, MissionStatus.awaiting_approval)
        return False  # driver exits; an approval decision resumes the mission
    if m.status == MissionStatus.awaiting_approval:
        _set_mission_status(db, m, MissionStatus.running)
    return True


# ----------------------------------------------------------------------------------------------- execution

def run_task(task_id: str) -> None:
    db = SessionLocal()
    try:
        t = db.get(Task, task_id)
        m = db.get(Mission, t.mission_id)
        if m.status == MissionStatus.cancelled:
            t.status = TaskStatus.cancelled
            db.commit()
            return
        e, guard = load_guard(db, m.engagement_id)
        agent = get_agent(t.agent)
        ctx = AgentContext(db, agent, m, e, t, guard)
        t0 = time.monotonic()
        audit(db, f"agent:{agent.name}", "task.started", "task", t.id, e.id, {"action": t.action, "attempt": t.attempts})
        try:
            guard.assert_authorized()
            result = agent.run(ctx, t.action, t.params or {})
            t.status = TaskStatus.partial if ctx.unavailable else TaskStatus.succeeded
            t.result = {"summary": result.summary, "unavailable": ctx.unavailable, "restricted": ctx.restricted,
                        "tools": ctx.tool_runs,
                        "evidence": ctx.evidence_ids, "analyses": len(ctx.analyses),
                        "llm_unavailable": ctx.llm_unavailable}
            t.error = None
            for req in result.followups:
                insert_followup(db, m, t, req)
        except NON_RETRYABLE as exc:
            db.rollback()
            t.status = TaskStatus.failed
            t.error = f"{type(exc).__name__}: {exc}"
            audit(db, f"agent:{agent.name}", "task.blocked", "task", t.id, e.id, {"error": t.error})
        except Exception as exc:  # transient: retry with exponential backoff
            db.rollback()
            t.error = f"{type(exc).__name__}: {exc}"
            log.error("task %s failed: %s", t.id, traceback.format_exc())
            if t.attempts < t.max_attempts:
                t.status = TaskStatus.pending
                t.not_before = utcnow() + timedelta(seconds=min(300, 10 * 2 ** t.attempts))
            else:
                t.status = TaskStatus.failed
        t.finished_at = utcnow() if t.status in TERMINAL_TASK_STATES else None
        t.duration_ms = int((time.monotonic() - t0) * 1000)
        db.commit()
        audit(db, f"agent:{agent.name}", "task.finished", "task", t.id, e.id,
              {"status": t.status.value, "error": t.error, "duration_ms": t.duration_ms})
        send(db, Envelope(mission_id=m.id, sender=agent.name, recipient="orchestrator", msg_type=MsgType.TASK_STATUS,
                          subject=f"{t.agent}.{t.action}: {t.status.value}", task_id=t.id,
                          payload={"status": t.status.value, "summary": (t.result or {}).get("summary", {}), "error": t.error}))
        emit("task", task_event(t), m.id)
    finally:
        db.close()


# ----------------------------------------------------------------------------------------------- executors

class ThreadExecutor:
    """In-process execution for development and tests."""

    def __init__(self):
        from concurrent.futures import ThreadPoolExecutor
        self.pool = ThreadPoolExecutor(max_workers=get_settings().max_parallel_tasks, thread_name_prefix="agent")
        self._drivers: set[str] = set()
        self._lock = threading.Lock()

    def drive(self, mission_id: str) -> threading.Thread | None:
        with self._lock:
            if mission_id in self._drivers:
                return None
            self._drivers.add(mission_id)

        def loop():
            try:
                while True:
                    db = SessionLocal()
                    try:
                        more = tick(db, mission_id, lambda tid: self.pool.submit(run_task, tid))
                    except Exception:
                        log.exception("driver error for mission %s", mission_id)
                        more = True
                    finally:
                        db.close()
                    if not more:
                        # Re-check once: a task may have finished between tick and exit.
                        time.sleep(0.5)
                        db = SessionLocal()
                        try:
                            if not tick(db, mission_id, lambda tid: self.pool.submit(run_task, tid)):
                                return
                        finally:
                            db.close()
                    time.sleep(1.0)
            finally:
                with self._lock:
                    self._drivers.discard(mission_id)

        th = threading.Thread(target=loop, name=f"mission-{mission_id[:8]}", daemon=True)
        th.start()
        return th


class CeleryExecutor:
    def drive(self, mission_id: str):
        from ..worker import drive_mission
        drive_mission.delay(mission_id)


_executor = None


def executor():
    global _executor
    if _executor is None:
        _executor = CeleryExecutor() if get_settings().executor == "celery" else ThreadExecutor()
    return _executor


def start_mission(db: Session, mission_id: str, actor: str) -> Mission:
    m = plan_mission(db, mission_id, actor)
    executor().drive(mission_id)
    return m


def resume_mission(mission_id: str) -> None:
    executor().drive(mission_id)


def cancel_mission(db: Session, mission_id: str, actor: str) -> Mission:
    m = db.get(Mission, mission_id)
    for t in db.execute(select(Task).where(Task.mission_id == m.id, Task.status.in_(
            [TaskStatus.pending, TaskStatus.awaiting_approval]))).scalars():
        t.status = TaskStatus.cancelled
    db.commit()
    _set_mission_status(db, m, MissionStatus.cancelled)
    audit(db, actor, "mission.cancel_requested", "mission", m.id, m.engagement_id, {})
    return m
