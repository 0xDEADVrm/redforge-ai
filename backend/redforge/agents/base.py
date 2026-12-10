"""Agent framework.

An agent is a specialised unit with:
  * its own declared tool permissions (``allowed_tools``) — enforced by the gateway,
  * its own actions with declared action classes and approval requirements,
  * its own system prompt and model route for LLM-assisted analysis,
  * structured I/O: it reads shared memory, writes assets/findings, and emits typed messages.

Agents never receive raw tool handles. All tool use goes through ``AgentContext.tool``.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, ClassVar

from sqlalchemy.orm import Session

from ..config import get_settings
from ..core.bus import send
from ..core.evidence import store_evidence
from ..core.memory import SharedMemory
from ..core.messages import Envelope, MsgType
from ..governance.audit import audit
from ..governance.policy import (ActionClass, CapabilityDenied, PolicyViolation, check_capabilities, engagement_permits, rate_limiter,
                                 requires_human_approval)
from ..governance.scope import ScopeGuard
from ..llm.router import LLMUnavailable, complete
from ..models import Approval, ApprovalStatus, Engagement, Mission, Task
from ..tools.base import SCOPED_TARGET_KINDS, ToolCall, ToolOutput, ToolUnavailable
from ..tools.registry import get_tool


@dataclass(frozen=True)
class ActionSpec:
    description: str
    requires_approval: bool = False


@dataclass
class TaskRequest:
    agent: str
    action: str
    params: dict
    rationale: str
    priority: int = 50


@dataclass
class AgentResult:
    summary: dict[str, Any] = field(default_factory=dict)
    followups: list[TaskRequest] = field(default_factory=list)


class AgentContext:
    def __init__(self, db: Session, agent: "BaseAgent", mission: Mission, engagement: Engagement, task: Task,
                 guard: ScopeGuard):
        self.db = db
        self.agent = agent
        self.mission = mission
        self.engagement = engagement
        self.task = task
        self.guard = guard
        self.memory = SharedMemory(db, mission.id, engagement.id, agent.name, task.id)
        self.unavailable: list[dict] = []
        self.restricted: list[dict] = []
        self.evidence_ids: list[str] = []
        self.followups: list[TaskRequest] = []
        self.tool_runs: list[dict] = []
        self.analyses: list[dict] = []
        self.llm_unavailable: str | None = None

    # ------------------------------------------------------------------ tools
    def tool(self, name: str, targets: list[str], *, timeout: int | None = None, kind_hint: str | None = None,
             **options) -> ToolOutput | None:
        """Run a tool through every governance check. Returns None (and records why) if unavailable."""
        tool = get_tool(name)
        actor = f"agent:{self.agent.name}"
        if name not in self.agent.allowed_tools:
            raise PolicyViolation(f"agent '{self.agent.name}' is not permitted to use tool '{name}'")
        # 1. Authorization window — re-checked on every call, not just at mission start.
        self.guard.assert_authorized()
        # 2. Scope
        if tool.target_kind in SCOPED_TARGET_KINDS:
            hint = kind_hint or (tool.target_kind if tool.target_kind.endswith(("account", "subscription", "project", "ad_domain")) else None)
            self.guard.assert_in_scope(targets, hint)
        # 3. Engagement-level permission for this action class
        ok, why = engagement_permits(self.engagement, tool.action_class)
        if not ok:
            audit(self.db, actor, "tool.denied", "tool", name, self.engagement.id,
                  {"targets": targets, "reason": why, "task_id": self.task.id})
            raise PolicyViolation(why)
        # 3b. Granular engagement capabilities (tool- and option-level). A deliberate restriction, not an
        #     error: the call is skipped, audited and reported, and the agent continues with what is allowed.
        try:
            check_capabilities(self.engagement, name, options)
        except CapabilityDenied as exc:
            audit(self.db, actor, "tool.denied", "tool", name, self.engagement.id,
                  {"targets": targets[:50], "reason": str(exc), "capability": exc.capability, "task_id": self.task.id})
            self.restricted.append({"tool": name, "capability": exc.capability, "reason": str(exc)})
            send(self.db, Envelope(mission_id=self.mission.id, sender=self.agent.name, recipient="orchestrator",
                                   msg_type=MsgType.CAPABILITY_RESTRICTED, subject=f"{name} restricted by engagement",
                                   task_id=self.task.id, payload={"tool": name, "capability": exc.capability,
                                                                  "reason": str(exc)}))
            return None
        # 4. Human approval for active validation, bound to exact targets
        if requires_human_approval(tool.action_class):
            appr = self.db.get(Approval, self.task.approval_id) if self.task.approval_id else None
            if appr is None or appr.status != ApprovalStatus.approved:
                raise PolicyViolation(f"tool '{name}' requires an approved human checkpoint for this task")
            unapproved = [t for t in targets if t not in set(appr.targets)]
            if unapproved:
                raise PolicyViolation(f"targets not covered by approval {appr.id}: {unapproved[:5]}")
        # 5. Availability — report, never fabricate
        available, reason = tool.available()
        if not available:
            self._unavailable(name, reason)
            return None
        # 6. Rate limit
        if tool.action_class in (ActionClass.ACTIVE_RECON, ActionClass.ACTIVE_VALIDATION):
            per_worker = self.engagement.rate_limit_rps / max(1, get_settings().max_parallel_tasks)
            rate_limiter.acquire(self.engagement.id, max(0.1, per_worker))
        call = ToolCall(targets=targets, options=options, engagement_id=self.engagement.id,
                        rate_limit_rps=self.engagement.rate_limit_rps,
                        timeout=timeout or get_settings().default_tool_timeout)
        audit(self.db, actor, "tool.execute", "tool", name, self.engagement.id,
              {"targets": targets[:50], "target_count": len(targets), "action_class": tool.action_class.value,
               "task_id": self.task.id, "mission_id": self.mission.id,
               "options": {k: v for k, v in options.items() if k not in ("paths", "artifact_path")}})
        t0 = time.monotonic()
        try:
            out = tool.execute(call)
        except ToolUnavailable as exc:
            self._unavailable(name, str(exc))
            return None
        ms = int((time.monotonic() - t0) * 1000)
        ev = store_evidence(self.db, engagement_id=self.engagement.id, mission_id=self.mission.id, task_id=self.task.id,
                            agent=self.agent.name, tool=name, kind="tool_output", content=out.raw,
                            description=f"{name} output for {', '.join(targets[:3])}{'…' if len(targets) > 3 else ''}",
                            command=out.command, content_type=out.content_type)
        out.evidence_id = ev.id  # type: ignore[attr-defined]
        self.evidence_ids.append(ev.id)
        self.tool_runs.append({"tool": name, "targets": len(targets), "ms": ms, "evidence": ev.id})
        audit(self.db, actor, "tool.completed", "evidence", ev.id, self.engagement.id,
              {"tool": name, "sha256": ev.sha256, "duration_ms": ms, "task_id": self.task.id})
        self.heartbeat()
        return out

    def _unavailable(self, integration: str, reason: str) -> None:
        self.unavailable.append({"integration": integration, "reason": reason})
        send(self.db, Envelope(mission_id=self.mission.id, sender=self.agent.name, recipient="orchestrator",
                               msg_type=MsgType.INTEGRATION_UNAVAILABLE, subject=f"{integration} unavailable",
                               task_id=self.task.id, payload={"integration": integration, "reason": reason}))

    # --------------------------------------------------------------- analysis
    def reason(self, purpose: str, prompt: str) -> str | None:
        """LLM-assisted analysis with this agent's own system prompt and model route."""
        try:
            res = complete(self.db, self.agent.name, self.agent.system_prompt, prompt)
            payload = {"model": res.model, "provider": res.provider, "text": res.text, "available": True,
                       "purpose": purpose}
        except LLMUnavailable as exc:
            payload = {"model": None, "provider": None, "text": None, "available": False,
                       "purpose": f"{purpose} (unavailable: {exc})"[:500]}
            self.llm_unavailable = str(exc)[:300]
        send(self.db, Envelope(mission_id=self.mission.id, sender=self.agent.name, msg_type=MsgType.ANALYSIS,
                               subject=purpose, task_id=self.task.id, payload=payload))
        self.analyses.append(payload)
        return payload["text"]

    # ------------------------------------------------------------ delegation
    def request_task(self, agent: str, action: str, params: dict, rationale: str, priority: int = 50) -> None:
        req = TaskRequest(agent, action, params, rationale, priority)
        self.followups.append(req)
        send(self.db, Envelope(mission_id=self.mission.id, sender=self.agent.name, recipient="orchestrator",
                               msg_type=MsgType.TASK_REQUEST, subject=f"request {agent}.{action}", task_id=self.task.id,
                               payload={"agent": agent, "action": action, "params": params, "rationale": rationale,
                                        "priority": priority}))

    def heartbeat(self) -> None:
        self.task.heartbeat_at = datetime.now(timezone.utc)
        self.db.commit()

    def inbox(self, msg_types: list[str] | None = None) -> list:
        from sqlalchemy import or_, select

        from ..models import AgentMessage
        q = select(AgentMessage).where(AgentMessage.mission_id == self.mission.id,
                                       or_(AgentMessage.recipient == self.agent.name, AgentMessage.recipient == "*"))
        if msg_types:
            q = q.where(AgentMessage.msg_type.in_(msg_types))
        return list(self.db.execute(q.order_by(AgentMessage.created_at)).scalars())


class BaseAgent:
    name: ClassVar[str]
    title: ClassVar[str]
    group: ClassVar[str]
    description: ClassVar[str]
    allowed_tools: ClassVar[frozenset[str]] = frozenset()
    actions: ClassVar[dict[str, ActionSpec]] = {}
    phase: ClassVar[int] = 50  # coarse ordering used when inserting dynamic tasks
    system_prompt: ClassVar[str] = ""

    def run(self, ctx: AgentContext, action: str, params: dict) -> AgentResult:
        if action not in self.actions:
            raise PolicyViolation(f"agent '{self.name}' has no action '{action}'")
        handler: Callable[[AgentContext, dict], dict] = getattr(self, f"do_{action}")
        summary = handler(ctx, params) or {}
        return AgentResult(summary=summary, followups=ctx.followups)

    @classmethod
    def describe(cls) -> dict:
        from ..tools.registry import TOOLS
        return {
            "name": cls.name, "title": cls.title, "group": cls.group, "description": cls.description,
            "phase": cls.phase,
            "actions": {k: {"description": v.description, "requires_approval": v.requires_approval}
                        for k, v in cls.actions.items()},
            "tools": [{"name": t, "action_class": TOOLS[t].action_class.value} for t in sorted(cls.allowed_tools)],
        }
