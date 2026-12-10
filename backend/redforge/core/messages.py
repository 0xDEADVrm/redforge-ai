"""Inter-agent message protocol.

Agents never exchange free text. Every message is a typed envelope with a
schema-validated payload, persisted to the database and broadcast on the
event bus.
"""
from __future__ import annotations

import enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class MsgType(str, enum.Enum):
    TASK_ASSIGNED = "task_assigned"       # orchestrator -> agent
    TASK_STATUS = "task_status"           # agent -> orchestrator
    OBSERVATION = "observation"           # agent -> * : new asset/intel in shared memory
    FINDING = "finding"                   # agent -> * : new or updated finding
    TASK_REQUEST = "task_request"         # agent -> orchestrator : ask for follow-up work
    APPROVAL_REQUIRED = "approval_required"
    CONFLICT = "conflict"                 # orchestrator -> * : contradicting findings + resolution
    INTEGRATION_UNAVAILABLE = "integration_unavailable"
    CAPABILITY_RESTRICTED = "capability_restricted"  # agent -> orchestrator : call skipped by engagement capability
    ANALYSIS = "analysis"                 # LLM-assisted reasoning output (never a finding)


class ObservationPayload(BaseModel):
    asset_id: str
    kind: str
    identifier: str
    attributes: dict[str, Any] = Field(default_factory=dict)


class FindingPayload(BaseModel):
    finding_id: str
    title: str
    severity: str
    confidence: float
    target: str
    status: str
    created: bool


class TaskRequestPayload(BaseModel):
    agent: str
    action: str
    params: dict[str, Any] = Field(default_factory=dict)
    rationale: str
    priority: int = 50


class TaskStatusPayload(BaseModel):
    status: str
    summary: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class UnavailablePayload(BaseModel):
    integration: str
    reason: str


class RestrictedPayload(BaseModel):
    tool: str
    capability: str
    reason: str


class AnalysisPayload(BaseModel):
    model: str | None
    provider: str | None
    text: str | None
    available: bool
    purpose: str


class ConflictPayload(BaseModel):
    conflict_id: str
    subject: str
    resolution: str


PAYLOAD_SCHEMAS: dict[MsgType, type[BaseModel]] = {
    MsgType.OBSERVATION: ObservationPayload,
    MsgType.FINDING: FindingPayload,
    MsgType.TASK_REQUEST: TaskRequestPayload,
    MsgType.TASK_STATUS: TaskStatusPayload,
    MsgType.INTEGRATION_UNAVAILABLE: UnavailablePayload,
    MsgType.CAPABILITY_RESTRICTED: RestrictedPayload,
    MsgType.ANALYSIS: AnalysisPayload,
    MsgType.CONFLICT: ConflictPayload,
}


class Envelope(BaseModel):
    mission_id: str
    sender: str
    recipient: str = "*"
    msg_type: MsgType
    subject: str = ""
    payload: dict[str, Any]
    task_id: str | None = None
    correlation_id: str | None = None

    def validated(self) -> "Envelope":
        schema = PAYLOAD_SCHEMAS.get(self.msg_type)
        if schema is not None:
            self.payload = schema.model_validate(self.payload).model_dump()
        return self


class Event(BaseModel):
    """What the UI receives over WebSocket."""
    type: Literal["message", "task", "mission", "approval", "finding", "audit", "log"]
    mission_id: str | None = None
    data: dict[str, Any]
