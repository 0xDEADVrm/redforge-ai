from __future__ import annotations

import enum
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import inspect as sa_inspect

from ..models import AssetKind, FindingStatus, Role


def to_dict(obj, exclude: set[str] = frozenset()) -> dict[str, Any]:
    out = {}
    for c in sa_inspect(obj).mapper.column_attrs:
        if c.key in exclude:
            continue
        v = getattr(obj, c.key)
        if isinstance(v, enum.Enum):
            v = v.value
        elif isinstance(v, datetime):
            v = v.isoformat()
        out[c.key] = v
    return out


class LoginIn(BaseModel):
    username: str
    password: str


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=80, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=12)
    role: Role = Role.viewer


class UserPatch(BaseModel):
    role: Role | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=12)


class ScopeIn(BaseModel):
    kind: AssetKind
    value: str = Field(min_length=1, max_length=500)
    excluded: bool = False
    criticality: int = Field(default=3, ge=1, le=5)
    notes: str = ""

    @field_validator("value")
    @classmethod
    def no_global(cls, v: str) -> str:
        v = v.strip()
        if v in ("0.0.0.0/0", "::/0", "*", "*.*") or v.startswith("*.") and v.count(".") < 2:
            raise ValueError("scope entry is too broad")
        return v

    @model_validator(mode="after")
    def check_network_size(self):
        import ipaddress
        if self.kind == AssetKind.cidr and not self.excluded:
            net = ipaddress.ip_network(self.value, strict=False)
            if (net.version == 4 and net.prefixlen < 16) or (net.version == 6 and net.prefixlen < 48):
                raise ValueError("CIDR scope larger than /16 (IPv4) or /48 (IPv6) is not accepted")
        if self.kind == AssetKind.ip:
            ipaddress.ip_address(self.value)
        return self


class EngagementIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    client: str = Field(min_length=1, max_length=200)
    authorization_ref: str = Field(min_length=3, max_length=500, description="Contract / rules-of-engagement reference")
    authorized_contact: str = Field(min_length=3, max_length=200)
    starts_at: datetime
    ends_at: datetime
    allow_active_recon: bool = False
    allow_active_validation: bool = False
    rate_limit_rps: float = Field(default=5.0, gt=0, le=100)
    notes: str = ""
    scope: list[ScopeIn] = Field(min_length=1)
    capabilities: dict[str, bool] = Field(default_factory=dict,
                                          description="Granular switches; omitted keys use defaults (GET /api/capabilities)")

    @model_validator(mode="after")
    def window(self):
        if self.ends_at <= self.starts_at:
            raise ValueError("ends_at must be after starts_at")
        if self.allow_active_validation and not self.allow_active_recon:
            raise ValueError("active validation requires active reconnaissance to be authorized")
        self.capabilities = _check_caps(self.capabilities, self.allow_active_recon, self.allow_active_validation)
        return self


def _check_caps(caps: dict, active_recon: bool, active_validation: bool) -> dict:
    from ..governance.policy import CAPABILITIES, ActionClass, validate_capabilities
    caps = validate_capabilities(caps)
    allowed = {ActionClass.ANALYSIS, ActionClass.PASSIVE}
    if active_recon:
        allowed.add(ActionClass.ACTIVE_RECON)
    if active_validation:
        allowed.add(ActionClass.ACTIVE_VALIDATION)
    # Explicitly switching ON a capability whose action class is not authorized is a contradiction: refuse it.
    bad = [k for k, v in caps.items() if v and CAPABILITIES[k].action_class not in allowed]
    if bad:
        raise ValueError(f"capabilities {sorted(bad)} need their action class authorized "
                         "(allow_active_recon / allow_active_validation)")
    return caps


class CapabilitiesIn(BaseModel):
    capabilities: dict[str, bool] = Field(min_length=1)
    reason: str = Field(min_length=3, max_length=500)


class EngagementDecision(BaseModel):
    approve: bool
    comment: str = ""


class MissionIn(BaseModel):
    engagement_id: str
    name: str = Field(min_length=1, max_length=200)
    objective: str = ""
    options: dict[str, Any] = Field(default_factory=dict)


class ApprovalDecision(BaseModel):
    approve: bool
    comment: str = Field(default="", max_length=2000)


class FindingPatch(BaseModel):
    status: FindingStatus | None = None
    severity: str | None = Field(default=None, pattern="^(info|low|medium|high|critical)$")
    comment: str = ""


class ModelConfigIn(BaseModel):
    provider: str = Field(pattern="^(ollama|huggingface|openai|none)$")
    model: str
    base_url: str | None = None
    temperature: float = Field(default=0.2, ge=0, le=2)
    max_tokens: int = Field(default=1500, ge=64, le=32000)
    enabled: bool = True


class CampaignRecipientsIn(BaseModel):
    recipients: list[dict] = Field(description="[{alias, department}] — pseudonymous labels only, no email addresses")

    @field_validator("recipients")
    @classmethod
    def no_pii(cls, v):
        for r in v:
            if "@" in str(r.get("alias", "")):
                raise ValueError("use pseudonymous aliases, not email addresses")
        return v


class TechniqueStatusIn(BaseModel):
    status: str = Field(pattern="^(planned|executed|detected|not_detected|blocked)$")
    note: str = ""


class AssistantTurn(BaseModel):
    role: str = Field(pattern="^(user|assistant)$")
    content: str = Field(max_length=6000)


class AssistantIn(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    history: list[AssistantTurn] = Field(default_factory=list, max_length=12)
