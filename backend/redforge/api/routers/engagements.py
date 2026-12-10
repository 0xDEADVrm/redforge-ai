from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...config import get_settings
from ...governance.audit import audit
from ...governance.policy import effective_capabilities, snapshot_capabilities
from ...governance.scope import ScopeGuard
from ...models import Artifact, Engagement, EngagementStatus, Mission, ScopeAsset, User
from ...security.auth import get_db, require
from ..schemas import CapabilitiesIn, EngagementDecision, EngagementIn, ScopeIn, _check_caps, to_dict

router = APIRouter(prefix="/api/engagements", tags=["engagements"])
MAX_UPLOAD = 512 * 1024 * 1024


def _get(db: Session, eid: str) -> Engagement:
    e = db.get(Engagement, eid)
    if not e:
        raise HTTPException(404, "engagement not found")
    return e


def _out(e: Engagement) -> dict:
    return {**to_dict(e), "capabilities": e.capabilities or {}, "capabilities_effective": effective_capabilities(e),
            "scope": [to_dict(s) for s in e.scope]}


@router.get("")
def list_engagements(db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return [_out(e) for e in db.execute(select(Engagement).order_by(Engagement.created_at.desc())).scalars()]


@router.post("", status_code=201)
def create_engagement(body: EngagementIn, db: Session = Depends(get_db), user: User = Depends(require("engagement.create"))):
    e = Engagement(**body.model_dump(exclude={"scope", "capabilities"}), created_by=user.username,
                   status=EngagementStatus.draft, capabilities=snapshot_capabilities(body.capabilities))
    e.scope = [ScopeAsset(**s.model_dump()) for s in body.scope]
    db.add(e)
    db.commit()
    audit(db, user.username, "engagement.created", "engagement", e.id, e.id,
          {"scope": [f"{s.kind.value}:{s.value}{' (excluded)' if s.excluded else ''}" for s in e.scope],
           "allow_active_recon": e.allow_active_recon, "allow_active_validation": e.allow_active_validation,
           "capabilities": {k: v["enabled"] for k, v in effective_capabilities(e).items()}})
    return _out(e)


@router.put("/{eid}/capabilities")
def set_capabilities(eid: str, body: CapabilitiesIn, db: Session = Depends(get_db),
                     user: User = Depends(require("engagement.create"))):
    """Change granular capabilities. Like scope: widening only while draft (so the approver signs off on it);
    narrowing (switching off) is allowed at any time and takes effect on the next tool call."""
    e = _get(db, eid)
    if e.status in (EngagementStatus.closed, EngagementStatus.revoked):
        raise HTTPException(409, f"engagement is {e.status.value}")
    try:
        req = _check_caps(body.capabilities, e.allow_active_recon, e.allow_active_validation)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    before = {k: v["setting"] for k, v in effective_capabilities(e).items()}
    widening = sorted(k for k, v in req.items() if v and not before[k])
    if widening and e.status != EngagementStatus.draft:
        raise HTTPException(409, f"capabilities can only be enabled while the engagement is a draft (re-approval "
                                 f"required); refused: {widening}. Switching capabilities off is allowed any time.")
    e.capabilities = {**(e.capabilities or {}), **req}
    db.commit()
    changed = {k: {"from": before[k], "to": v} for k, v in req.items() if before[k] != v}
    audit(db, user.username, "engagement.capabilities_changed", "engagement", e.id, e.id,
          {"changed": changed, "reason": body.reason, "status": e.status.value})
    return _out(e)


@router.get("/{eid}")
def get_engagement(eid: str, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return _out(_get(db, eid))


@router.post("/{eid}/scope", status_code=201)
def add_scope(eid: str, body: ScopeIn, db: Session = Depends(get_db), user: User = Depends(require("engagement.create"))):
    e = _get(db, eid)
    if e.status != EngagementStatus.draft and not body.excluded:
        raise HTTPException(409, "scope can only be widened while the engagement is a draft; exclusions may be added any time")
    s = ScopeAsset(engagement_id=e.id, **body.model_dump())
    db.add(s)
    db.commit()
    audit(db, user.username, "engagement.scope_added", "engagement", e.id, e.id, body.model_dump(mode="json"))
    return to_dict(s)


@router.post("/{eid}/decision")
def decide(eid: str, body: EngagementDecision, db: Session = Depends(get_db), user: User = Depends(require("engagement.approve"))):
    e = _get(db, eid)
    if e.status != EngagementStatus.draft:
        raise HTTPException(409, f"engagement is {e.status.value}")
    if user.username == e.created_by:
        raise HTTPException(403, "two-person rule: the creator cannot approve their own engagement")
    if body.approve:
        e.status, e.approved_by, e.approved_at = EngagementStatus.approved, user.username, datetime.now(timezone.utc)
    else:
        e.status = EngagementStatus.revoked
    db.commit()
    audit(db, user.username, "engagement.approved" if body.approve else "engagement.rejected", "engagement", e.id, e.id,
          {"comment": body.comment, "capabilities": {k: v["enabled"] for k, v in effective_capabilities(e).items()}})
    return _out(e)


@router.post("/{eid}/close")
def close(eid: str, revoke: bool = False, db: Session = Depends(get_db), user: User = Depends(require("engagement.approve"))):
    e = _get(db, eid)
    e.status = EngagementStatus.revoked if revoke else EngagementStatus.closed
    db.commit()
    audit(db, user.username, f"engagement.{e.status.value}", "engagement", e.id, e.id, {})
    return _out(e)


@router.post("/{eid}/check-scope")
def check_scope(eid: str, targets: list[str], db: Session = Depends(get_db), _: User = Depends(require("read"))):
    e = _get(db, eid)
    g = ScopeGuard(e, e.scope)
    return [{"target": t, **{k: v for k, v in g.check(t).__dict__.items() if k != "target"}} for t in targets]


@router.post("/{eid}/authorization-document")
async def upload_authorization(eid: str, file: UploadFile = File(...), db: Session = Depends(get_db),
                               user: User = Depends(require("engagement.create"))):
    e = _get(db, eid)
    if e.status != EngagementStatus.draft:
        raise HTTPException(409, "authorization document is fixed once approved")
    art = await _save_upload(db, e, file, "authorization", user)
    e.authorization_doc_sha256 = art.sha256
    db.commit()
    return to_dict(art)


@router.get("/{eid}/artifacts")
def list_artifacts(eid: str, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return [to_dict(a, exclude={"path"}) for a in db.execute(select(Artifact).where(Artifact.engagement_id == eid)).scalars()]


@router.post("/{eid}/artifacts", status_code=201)
async def upload_artifact(eid: str, kind: str = Form(...), file: UploadFile = File(...), db: Session = Depends(get_db),
                          user: User = Depends(require("artifact.upload"))):
    if kind not in ("log", "pcap", "sigma", "other"):
        raise HTTPException(422, "kind must be log | pcap | sigma | other")
    return to_dict(await _save_upload(db, _get(db, eid), file, kind, user), exclude={"path"})


async def _save_upload(db: Session, e: Engagement, file: UploadFile, kind: str, user: User) -> Artifact:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", Path(file.filename or "upload").name)[:200]
    d = Path(get_settings().upload_dir) / e.id
    d.mkdir(parents=True, exist_ok=True)
    h, size = hashlib.sha256(), 0
    tmp = d / f".{safe}.part"
    with open(tmp, "wb") as fh:
        while chunk := await file.read(1 << 20):
            size += len(chunk)
            if size > MAX_UPLOAD:
                tmp.unlink(missing_ok=True)
                raise HTTPException(413, "artifact too large")
            h.update(chunk)
            fh.write(chunk)
    dest = d / f"{h.hexdigest()[:16]}-{safe}"
    tmp.replace(dest)
    dest.chmod(0o440)
    art = Artifact(engagement_id=e.id, filename=safe, kind=kind, sha256=h.hexdigest(), size=size, path=str(dest),
                   uploaded_by=user.username)
    db.add(art)
    db.commit()
    audit(db, user.username, "artifact.uploaded", "artifact", art.id, e.id, {"filename": safe, "kind": kind,
                                                                             "sha256": art.sha256, "size": size})
    return art


@router.get("/{eid}/missions")
def engagement_missions(eid: str, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    return [to_dict(m) for m in db.execute(select(Mission).where(Mission.engagement_id == eid)
                                           .order_by(Mission.created_at.desc())).scalars()]
