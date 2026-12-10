from __future__ import annotations

import asyncio
import json
import logging
import re

import jwt
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select

from .. import __version__
from ..config import get_settings
from ..core import bus
from ..db import SessionLocal, init_db
from ..models import Mission, MissionStatus
from ..security.auth import bootstrap_admin, decode_token
from .routers import auth, campaigns, engagements, findings, missions, platform

log = logging.getLogger("redforge.api")


class _RedactTokens(logging.Filter):
    """uvicorn logs request paths; WebSocket and download URLs carry the session JWT as ?token=…"""

    _re = re.compile(r"(token=)[^&\s\"']+")

    def filter(self, record: logging.LogRecord) -> bool:
        if record.args:
            record.args = tuple(self._re.sub(r"\1REDACTED", a) if isinstance(a, str) else a for a in record.args)
        if isinstance(record.msg, str):
            record.msg = self._re.sub(r"\1REDACTED", record.msg)
        return True


for _name in ("uvicorn.access", "uvicorn.error"):
    logging.getLogger(_name).addFilter(_RedactTokens())
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

app = FastAPI(title="REDFORGE AI", version=__version__,
              description="Autonomous 17-agent red teaming platform — authorized assessments only.")
app.add_middleware(CORSMiddleware, allow_origins=[o.strip() for o in get_settings().cors_origins.split(",") if o.strip()],
                   allow_methods=["*"], allow_headers=["*"], allow_credentials=True)
for r in (auth.router, engagements.router, missions.router, findings.router, platform.router, campaigns.router):
    app.include_router(r)


@app.middleware("http")
async def security_headers(request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    return resp


@app.on_event("startup")
def startup() -> None:
    init_db()
    db = SessionLocal()
    try:
        warn = bootstrap_admin(db)
        if warn:
            log.warning(warn)
        # Thread executor: resume missions interrupted by an API restart (Celery workers resume on their own).
        if get_settings().executor == "thread":
            from ..orchestration.engine import resume_mission
            for (mid,) in db.execute(select(Mission.id).where(Mission.status == MissionStatus.running)).all():
                resume_mission(mid)
    finally:
        db.close()


@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__, "executor": get_settings().executor}


@app.websocket("/api/ws")
async def events(ws: WebSocket):
    """Real-time event stream. Auth via ?token=<jwt>; optional ?mission_id= filter."""
    token = ws.query_params.get("token")
    try:
        decode_token(token or "")
    except jwt.PyJWTError:
        await ws.close(code=4401)
        return
    mission_filter = ws.query_params.get("mission_id")
    await ws.accept()
    redis_url = get_settings().redis_url
    try:
        if redis_url:
            import redis.asyncio as aioredis
            r = aioredis.from_url(redis_url, decode_responses=True)
            ps = r.pubsub()
            await ps.subscribe(bus.CHANNEL)
            try:
                while True:
                    msg = await ps.get_message(ignore_subscribe_messages=True, timeout=15)
                    if msg is None:
                        await ws.send_text(json.dumps({"type": "ping"}))
                        continue
                    if mission_filter and json.loads(msg["data"]).get("mission_id") not in (None, mission_filter):
                        continue
                    await ws.send_text(msg["data"])
            finally:
                await ps.unsubscribe(bus.CHANNEL)
                await r.aclose()
        else:
            q = bus.local.subscribe()
            try:
                while True:
                    try:
                        raw = await asyncio.wait_for(q.get(), timeout=15)
                    except asyncio.TimeoutError:
                        await ws.send_text(json.dumps({"type": "ping"}))
                        continue
                    if mission_filter and json.loads(raw).get("mission_id") not in (None, mission_filter):
                        continue
                    await ws.send_text(raw)
            finally:
                bus.local.unsubscribe(q)
    except WebSocketDisconnect:
        pass
