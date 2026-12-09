"""Evidence store with integrity hashes.

Raw tool output is written once to a content-addressed path; the database
row records the SHA-256 so integrity can be re-verified at any time.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Evidence


def store_evidence(db: Session, *, engagement_id: str, mission_id: str | None, task_id: str | None,
                   agent: str, tool: str, kind: str, content: bytes | str, description: str = "",
                   command: str | None = None, content_type: str = "text/plain") -> Evidence:
    data = content.encode("utf-8", "replace") if isinstance(content, str) else content
    digest = hashlib.sha256(data).hexdigest()
    base = Path(get_settings().evidence_dir) / engagement_id / digest[:2]
    base.mkdir(parents=True, exist_ok=True)
    path = base / digest
    if not path.exists():
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(data)
        os.chmod(tmp, 0o440)
        tmp.replace(path)
    ev = Evidence(engagement_id=engagement_id, mission_id=mission_id, task_id=task_id, agent=agent, tool=tool,
                  kind=kind, description=description[:500], command=command, sha256=digest, path=str(path),
                  size=len(data), content_type=content_type)
    db.add(ev)
    db.commit()
    return ev


def verify_evidence(ev: Evidence) -> bool:
    p = Path(ev.path)
    if not p.is_file():
        return False
    return hashlib.sha256(p.read_bytes()).hexdigest() == ev.sha256


def read_evidence(ev: Evidence, limit: int | None = None) -> bytes:
    with open(ev.path, "rb") as fh:
        return fh.read(limit) if limit else fh.read()
