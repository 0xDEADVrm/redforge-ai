"""Phishing-awareness campaigns. Tracking records clicks/reports only; the landing page has no form fields."""
from __future__ import annotations

import html
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from ...config import get_settings
from ...governance.audit import audit
from ...models import Campaign, CampaignRecipient, Engagement, EngagementStatus, User
from ...security.auth import get_db, require
from ..schemas import CampaignRecipientsIn, to_dict

router = APIRouter(tags=["campaigns"])

LANDING = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>Security awareness exercise</title>
<meta name="robots" content="noindex"><style>body{font-family:system-ui,sans-serif;max-width:640px;margin:60px auto;padding:0 20px;line-height:1.6;color:#111}
h1{color:#b91c1c}li{margin:6px 0}</style></head><body>
<h1>This was a security awareness exercise</h1>
<p>You followed a link in a simulated phishing message sent as part of an <b>authorized</b> security assessment for your organisation.
No information was collected from you beyond the fact that this link was opened.</p>
<h3>Red flags to look for next time</h3><ul>{cues}</ul>
<p>If you receive a suspicious message, use your organisation's <b>Report phishing</b> button.</p></body></html>"""


def _campaign(db: Session, cid: str) -> Campaign:
    c = db.get(Campaign, cid)
    if not c:
        raise HTTPException(404, "campaign not found")
    return c


@router.get("/api/campaigns")
def list_campaigns(engagement_id: str | None = None, db: Session = Depends(get_db), _: User = Depends(require("read"))):
    q = select(Campaign)
    if engagement_id:
        q = q.where(Campaign.engagement_id == engagement_id)
    out = []
    for c in db.execute(q.order_by(Campaign.created_at.desc())).scalars():
        rec = list(db.execute(select(CampaignRecipient).where(CampaignRecipient.campaign_id == c.id)).scalars())
        out.append({**to_dict(c), "recipients": len(rec), "clicked": sum(1 for r in rec if r.clicked_at),
                    "reported": sum(1 for r in rec if r.reported_at)})
    return out


@router.get("/api/campaigns/{cid}")
def get_campaign(cid: str, db: Session = Depends(get_db), user: User = Depends(require("read"))):
    c = _campaign(db, cid)
    rec = db.execute(select(CampaignRecipient).where(CampaignRecipient.campaign_id == cid)).scalars()
    base = get_settings().public_base_url.rstrip("/")
    show_links = user.role.value in ("admin", "operator") and c.status == "active"
    return {**to_dict(c), "recipients": [
        {**to_dict(r, exclude={"token"}), **({"link": f"{base}/t/{r.token}", "report_link": f"{base}/t/{r.token}/report"}
                                           if show_links else {})} for r in rec]}


@router.post("/api/campaigns/{cid}/recipients")
def add_recipients(cid: str, body: CampaignRecipientsIn, db: Session = Depends(get_db),
                   user: User = Depends(require("campaign.manage"))):
    c = _campaign(db, cid)
    if c.status != "draft":
        raise HTTPException(409, "recipients can only be added to draft campaigns")
    for r in body.recipients:
        db.add(CampaignRecipient(campaign_id=c.id, alias=str(r["alias"])[:120], department=str(r.get("department", ""))[:120],
                                 token=secrets.token_urlsafe(24)))
    db.commit()
    audit(db, user.username, "campaign.recipients_added", "campaign", c.id, c.engagement_id, {"count": len(body.recipients)})
    return {"added": len(body.recipients)}


@router.post("/api/campaigns/{cid}/status")
def set_status(cid: str, status: str, db: Session = Depends(get_db), user: User = Depends(require("read"))):
    c = _campaign(db, cid)
    allowed = {("draft", "active"): "campaign.activate", ("active", "completed"): "campaign.manage",
               ("draft", "cancelled"): "campaign.manage", ("active", "cancelled"): "campaign.manage"}
    perm = allowed.get((c.status, status))
    if not perm:
        raise HTTPException(409, f"cannot move campaign from {c.status} to {status}")
    from ...security.auth import PERMISSIONS
    if user.role not in PERMISSIONS[perm]:
        raise HTTPException(403, f"requires {perm}")
    if status == "active":
        e = db.get(Engagement, c.engagement_id)
        now = datetime.now(timezone.utc)
        ends = e.ends_at if e.ends_at.tzinfo else e.ends_at.replace(tzinfo=timezone.utc)
        if e.status != EngagementStatus.approved or now > ends:
            raise HTTPException(403, "engagement is not currently authorized")
        if (c.content or {}).get("collects_credentials"):
            raise HTTPException(403, "credential collection is prohibited")
    c.status = status
    db.commit()
    audit(db, user.username, f"campaign.{status}", "campaign", c.id, c.engagement_id, {})
    return to_dict(c)


def _track(db: Session, token: str, field: str) -> CampaignRecipient | None:
    r = db.execute(select(CampaignRecipient).where(CampaignRecipient.token == token)).scalar_one_or_none()
    if r is None:
        return None
    c = db.get(Campaign, r.campaign_id)
    if c.status != "active":
        return None
    if getattr(r, field) is None:
        setattr(r, field, datetime.now(timezone.utc))
        db.commit()
    return r


@router.get("/t/{token}", response_class=HTMLResponse, include_in_schema=False)
def landing(token: str, db: Session = Depends(get_db)):
    r = _track(db, token, "clicked_at")
    cues = []
    if r:
        c = db.get(Campaign, r.campaign_id)
        cues = sorted({cue for p in (c.content or {}).get("pretexts", []) for cue in p.get("cues", [])})
    cues = cues or ["Unexpected urgency or deadlines", "Sender address that does not match the organisation",
                    "Links whose destination differs from the displayed text"]
    return HTMLResponse(LANDING.replace("{cues}", "".join(f"<li>{html.escape(str(c))}</li>" for c in cues)),
                        headers={"Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})


@router.get("/t/{token}/report", response_class=HTMLResponse, include_in_schema=False)
def reported(token: str, db: Session = Depends(get_db)):
    _track(db, token, "reported_at")
    return HTMLResponse("<p>Thank you — reporting suspicious messages is exactly the right response.</p>")
