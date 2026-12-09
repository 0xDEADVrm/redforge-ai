"""Event bus: persists agent messages and fans out real-time events.

Redis pub/sub is used when configured (multi-process: API + Celery workers);
otherwise an in-process broadcaster is used (single-process dev mode).
"""
from __future__ import annotations

import asyncio
import json
import logging
import threading
from typing import Any

from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import AgentMessage
from .messages import Envelope, Event

log = logging.getLogger("redforge.bus")
CHANNEL = "redforge:events"


class _LocalBroadcaster:
    def __init__(self):
        self._subs: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = set()
        self._lock = threading.Lock()

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        with self._lock:
            self._subs.add((asyncio.get_running_loop(), q))
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        with self._lock:
            self._subs = {s for s in self._subs if s[1] is not q}

    def publish(self, raw: str) -> None:
        with self._lock:
            subs = list(self._subs)
        for loop, q in subs:
            def _put(q=q):
                if not q.full():
                    q.put_nowait(raw)
            try:
                loop.call_soon_threadsafe(_put)
            except RuntimeError:
                pass


local = _LocalBroadcaster()
_redis = None
_redis_lock = threading.Lock()


def _redis_client():
    global _redis
    url = get_settings().redis_url
    if not url:
        return None
    with _redis_lock:
        if _redis is None:
            import redis
            _redis = redis.Redis.from_url(url, decode_responses=True)
    return _redis


def publish_event(event: Event) -> None:
    raw = event.model_dump_json()
    r = _redis_client()
    if r is not None:
        try:
            r.publish(CHANNEL, raw)
            return
        except Exception as exc:  # pragma: no cover - depends on infra
            log.warning("redis publish failed, falling back to local: %s", exc)
    local.publish(raw)


def emit(event_type: str, data: dict[str, Any], mission_id: str | None = None) -> None:
    publish_event(Event(type=event_type, mission_id=mission_id, data=json.loads(json.dumps(data, default=str))))


def send(db: Session, env: Envelope) -> AgentMessage:
    env = env.validated()
    msg = AgentMessage(mission_id=env.mission_id, task_id=env.task_id, sender=env.sender,
                       recipient=env.recipient, msg_type=env.msg_type.value, subject=env.subject[:300],
                       payload=json.loads(json.dumps(env.payload, default=str)),
                       correlation_id=env.correlation_id)
    db.add(msg)
    db.commit()
    emit("message", {
        "id": msg.id, "sender": msg.sender, "recipient": msg.recipient, "type": msg.msg_type,
        "subject": msg.subject, "payload": msg.payload, "task_id": msg.task_id,
        "created_at": msg.created_at.isoformat(),
    }, env.mission_id)
    return msg
