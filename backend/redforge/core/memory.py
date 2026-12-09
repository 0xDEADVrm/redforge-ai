"""Shared intelligence memory (blackboard).

All agents read and write discovered intelligence through this interface.
Writes are idempotent (upsert by identity / fingerprint), attributed to the
writing agent, and announced on the bus so other agents and the UI see them.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import SEVERITY_ORDER, Asset, Finding, FindingStatus, Severity
from .bus import emit, send
from .messages import Envelope, MsgType


def fingerprint(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode()).hexdigest()


def _merge(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        elif isinstance(v, list) and isinstance(out.get(k), list):
            out[k] = list(dict.fromkeys([json.dumps(x, sort_keys=True, default=str) for x in out[k] + v]))
            out[k] = [json.loads(x) for x in out[k]]
        elif v is not None:
            out[k] = v
    return out


class SharedMemory:
    def __init__(self, db: Session, mission_id: str, engagement_id: str, agent: str, task_id: str | None = None):
        self.db = db
        self.mission_id = mission_id
        self.engagement_id = engagement_id
        self.agent = agent
        self.task_id = task_id

    # ---------------------------------------------------------------- assets
    def upsert_asset(self, kind: str, identifier: str, attributes: dict | None = None, *,
                     parent_id: str | None = None, criticality: int | None = None,
                     evidence_ids: Iterable[str] = ()) -> Asset:
        identifier = identifier.strip()
        a = self.db.execute(select(Asset).where(Asset.mission_id == self.mission_id, Asset.kind == kind,
                                                Asset.identifier == identifier)).scalar_one_or_none()
        attrs = attributes or {}
        if a is None:
            a = Asset(mission_id=self.mission_id, engagement_id=self.engagement_id, kind=kind,
                      identifier=identifier, attributes=attrs, parent_id=parent_id,
                      criticality=criticality or 3, source_agent=self.agent,
                      evidence_ids=list(evidence_ids))
            self.db.add(a)
            created = True
        else:
            a.attributes = _merge(a.attributes or {}, attrs)
            a.evidence_ids = list(dict.fromkeys((a.evidence_ids or []) + list(evidence_ids)))
            a.parent_id = a.parent_id or parent_id
            if criticality:
                a.criticality = max(a.criticality, criticality)
            a.last_seen = datetime.now(timezone.utc)
            created = False
        self.db.commit()
        if created:
            send(self.db, Envelope(mission_id=self.mission_id, sender=self.agent, msg_type=MsgType.OBSERVATION,
                                   subject=f"{kind}: {identifier}", task_id=self.task_id,
                                   payload={"asset_id": a.id, "kind": kind, "identifier": identifier,
                                            "attributes": attrs}))
        return a

    def assets(self, *kinds: str) -> list[Asset]:
        q = select(Asset).where(Asset.mission_id == self.mission_id)
        if kinds:
            q = q.where(Asset.kind.in_(kinds))
        return list(self.db.execute(q.order_by(Asset.first_seen)).scalars())

    def asset(self, asset_id: str) -> Asset | None:
        return self.db.get(Asset, asset_id)

    # -------------------------------------------------------------- findings
    def record_finding(self, *, title: str, category: str, severity: str | Severity, confidence: float,
                       target: str, tool: str, description: str = "", remediation: str = "",
                       asset_id: str | None = None, references: list[str] | None = None,
                       cve_ids: list[str] | None = None, cwe_ids: list[str] | None = None,
                       attack_techniques: list[str] | None = None, cvss: float | None = None,
                       evidence_ids: Iterable[str] = (), dedupe_key: Any = None) -> Finding:
        sev = Severity(severity) if not isinstance(severity, Severity) else severity
        fp = fingerprint(category, target, dedupe_key if dedupe_key is not None else title)
        f = self.db.execute(select(Finding).where(Finding.mission_id == self.mission_id,
                                                  Finding.fingerprint == fp)).scalar_one_or_none()
        created = f is None
        if created:
            f = Finding(mission_id=self.mission_id, engagement_id=self.engagement_id, fingerprint=fp,
                        title=title[:500], category=category, severity=sev, confidence=confidence,
                        target=target[:500], source_agent=self.agent, tool=tool, description=description,
                        remediation=remediation, asset_id=asset_id, references=references or [],
                        cve_ids=cve_ids or [], cwe_ids=cwe_ids or [], attack_techniques=attack_techniques or [],
                        cvss=cvss, evidence_ids=list(evidence_ids))
            self.db.add(f)
        else:
            # Corroboration from another agent/tool raises confidence; never silently lowers severity.
            if self.agent != f.source_agent or tool != f.tool:
                f.corroborated_by = list(dict.fromkeys((f.corroborated_by or []) + [f"{self.agent}:{tool}"]))
                f.confidence = round(min(0.99, max(f.confidence, confidence) + 0.1), 2)
            if SEVERITY_ORDER[sev.value] > SEVERITY_ORDER[f.severity.value]:
                f.severity = sev
            f.evidence_ids = list(dict.fromkeys((f.evidence_ids or []) + list(evidence_ids)))
            f.cve_ids = sorted(set((f.cve_ids or []) + (cve_ids or [])))
            f.attack_techniques = sorted(set((f.attack_techniques or []) + (attack_techniques or [])))
            if cvss is not None and (f.cvss is None or cvss > f.cvss):
                f.cvss = cvss
        self.db.commit()
        send(self.db, Envelope(mission_id=self.mission_id, sender=self.agent, msg_type=MsgType.FINDING,
                               subject=f"[{f.severity.value}] {f.title}", task_id=self.task_id,
                               payload={"finding_id": f.id, "title": f.title, "severity": f.severity.value,
                                        "confidence": f.confidence, "target": f.target, "status": f.status.value,
                                        "created": created}))
        emit("finding", {"id": f.id, "title": f.title, "severity": f.severity.value, "target": f.target,
                         "status": f.status.value, "agent": self.agent}, self.mission_id)
        return f

    def findings(self, *, categories: Iterable[str] | None = None, statuses: Iterable[FindingStatus] | None = None
                 ) -> list[Finding]:
        q = select(Finding).where(Finding.mission_id == self.mission_id)
        if categories:
            q = q.where(Finding.category.in_(list(categories)))
        if statuses:
            q = q.where(Finding.status.in_(list(statuses)))
        return list(self.db.execute(q.order_by(Finding.created_at)).scalars())

    def update_finding(self, f: Finding, **changes: Any) -> Finding:
        for k, v in changes.items():
            setattr(f, k, v)
        self.db.commit()
        emit("finding", {"id": f.id, "title": f.title, "severity": f.severity.value, "target": f.target,
                         "status": f.status.value, "agent": self.agent}, self.mission_id)
        return f
