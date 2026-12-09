"""Celery worker entrypoint.

    celery -A redforge.worker worker -l info -Q missions,agents

``drive_mission`` holds a Redis lock so exactly one driver advances a mission;
``run_agent_task`` executes one agent task. Both are idempotent with respect to
database state, so worker crashes are recovered by the stale-heartbeat logic.
"""
from __future__ import annotations

import time

from celery import Celery

from .config import get_settings

settings = get_settings()
app = Celery("redforge", broker=settings.redis_url or "redis://localhost:6379/0",
             backend=settings.redis_url or "redis://localhost:6379/0")
app.conf.update(task_acks_late=True, worker_prefetch_multiplier=1, task_reject_on_worker_lost=True,
                task_routes={"redforge.drive_mission": {"queue": "missions"},
                             "redforge.run_agent_task": {"queue": "agents"}},
                task_time_limit=settings.task_stale_seconds + 600)


@app.task(name="redforge.run_agent_task")
def run_agent_task(task_id: str) -> None:
    from .orchestration.engine import run_task
    run_task(task_id)


@app.task(name="redforge.drive_mission", bind=True)
def drive_mission(self, mission_id: str) -> None:
    import redis

    from .db import SessionLocal
    from .orchestration.engine import tick

    r = redis.Redis.from_url(settings.redis_url)
    lock = r.lock(f"redforge:drive:{mission_id}", timeout=120, blocking_timeout=1)
    if not lock.acquire():
        return  # another driver owns this mission
    try:
        while True:
            db = SessionLocal()
            try:
                more = tick(db, mission_id, lambda tid: run_agent_task.delay(tid))
            finally:
                db.close()
            lock.extend(120, replace_ttl=True)
            if not more:
                return
            time.sleep(2)
    finally:
        try:
            lock.release()
        except Exception:
            pass
