"""Tamper-evident audit trail.

Each record's hash covers its content plus the previous record's hash, so any
modification or deletion breaks the chain. The database additionally refuses
UPDATE/DELETE on the table via triggers (see db.init_db).
"""
from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AuditLog

GENESIS = "0" * 64
_lock = threading.Lock()


def _canonical(ts: datetime, actor: str, action: str, object_type: str, object_id: str | None,
               engagement_id: str | None, details: dict, prev_hash: str) -> bytes:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    body = {
        "ts": ts.astimezone(timezone.utc).isoformat(),
        "actor": actor,
        "action": action,
        "object_type": object_type,
        "object_id": object_id,
        "engagement_id": engagement_id,
        "details": details,
        "prev_hash": prev_hash,
    }
    return json.dumps(body, sort_keys=True, default=str, separators=(",", ":")).encode()


def audit(db: Session, actor: str, action: str, object_type: str, object_id: str | None = None,
          engagement_id: str | None = None, details: dict[str, Any] | None = None) -> AuditLog:
    """Append an audit record. Commits immediately so the trail survives later rollbacks."""
    details = json.loads(json.dumps(details or {}, default=str))
    with _lock:
        last = db.execute(select(AuditLog).order_by(AuditLog.seq.desc()).limit(1)).scalar_one_or_none()
        prev = last.hash if last else GENESIS
        ts = datetime.now(timezone.utc)
        h = hashlib.sha256(_canonical(ts, actor, action, object_type, object_id, engagement_id, details, prev)).hexdigest()
        rec = AuditLog(ts=ts, actor=actor, action=action, object_type=object_type, object_id=object_id,
                       engagement_id=engagement_id, details=details, prev_hash=prev, hash=h)
        db.add(rec)
        db.commit()
    return rec


def verify_chain(db: Session) -> dict[str, Any]:
    prev = GENESIS
    count = 0
    for rec in db.execute(select(AuditLog).order_by(AuditLog.seq)).scalars():
        expected = hashlib.sha256(
            _canonical(rec.ts, rec.actor, rec.action, rec.object_type, rec.object_id,
                       rec.engagement_id, rec.details, prev)
        ).hexdigest()
        if rec.prev_hash != prev or rec.hash != expected:
            return {"valid": False, "broken_at_seq": rec.seq, "records_checked": count}
        prev = rec.hash
        count += 1
    return {"valid": True, "records_checked": count, "head": prev}
