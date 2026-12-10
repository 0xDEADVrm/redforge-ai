import os
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

_TMP = tempfile.mkdtemp(prefix="redforge-test-")
os.environ.update({
    "REDFORGE_DATABASE_URL": f"sqlite:///{_TMP}/test.db",
    "REDFORGE_EVIDENCE_DIR": f"{_TMP}/evidence",
    "REDFORGE_UPLOAD_DIR": f"{_TMP}/uploads",
    "REDFORGE_REPORT_DIR": f"{_TMP}/reports",
    "REDFORGE_CACHE_DIR": f"{_TMP}/cache",
    "REDFORGE_OLLAMA_URL": "http://127.0.0.1:9",  # closed port: LLM unavailable, must degrade honestly
    "REDFORGE_JWT_SECRET": "test-secret-test-secret-test-secret-0123456789",
    "REDFORGE_BOOTSTRAP_ADMIN_PASSWORD": "admin-password-123",
    "REDFORGE_MAX_PARALLEL_TASKS": "3",
})
os.environ.pop("REDFORGE_REDIS_URL", None)

from redforge.db import SessionLocal, init_db  # noqa: E402
from redforge.models import AssetKind, Engagement, EngagementStatus, Mission, ScopeAsset, Task  # noqa: E402

init_db()


@pytest.fixture()
def db():
    s = SessionLocal()
    yield s
    s.close()


def make_engagement(db, scope, active=True, validation=False, status=EngagementStatus.approved, **kw):
    now = datetime.now(timezone.utc)
    e = Engagement(name=kw.get("name", "Test"), client=kw.get("client", "ACME"), authorization_ref="RoE-T",
                   authorized_contact="sec@acme.test", starts_at=kw.get("starts_at", now - timedelta(hours=1)),
                   ends_at=kw.get("ends_at", now + timedelta(days=1)), status=status, allow_active_recon=active,
                   allow_active_validation=validation, rate_limit_rps=50, created_by="op", approved_by="appr",
                   capabilities=kw.get("capabilities", {}))
    e.scope = [ScopeAsset(kind=AssetKind(k), value=v, excluded=ex, criticality=c) for k, v, ex, c in scope]
    db.add(e)
    db.commit()
    return e


def make_mission(db, e, **kw):
    m = Mission(engagement_id=e.id, name=kw.get("name", "M"), created_by="op", options=kw.get("options", {}))
    db.add(m)
    db.commit()
    return m


@pytest.fixture()
def engagement_factory(db):
    return lambda *a, **k: make_engagement(db, *a, **k)


@pytest.fixture()
def ctx_factory(db):
    from redforge.agents.base import AgentContext
    from redforge.agents.registry import get_agent
    from redforge.orchestration.engine import load_guard

    def make(agent_name, e, m=None, approval_id=None):
        m = m or make_mission(db, e)
        t = Task(mission_id=m.id, agent=agent_name, action="x", approval_id=approval_id)
        db.add(t)
        db.commit()
        e2, guard = load_guard(db, e.id)
        return AgentContext(db, get_agent(agent_name), m, e2, t, guard)
    return make


@pytest.fixture(scope="session")
def web_target():
    """A real local HTTP server with an exposed .git/HEAD, used as an in-scope lab target."""
    root = Path(_TMP) / "site"
    (root / ".git").mkdir(parents=True, exist_ok=True)
    (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (root / "index.html").write_text("<html><title>Lab</title><a href='/a'>a</a></html>")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    p = subprocess.Popen([sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1"], cwd=root,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.1)
    yield port
    p.terminate()


def wait_for(fn, timeout=180, interval=0.5):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(interval)
    raise AssertionError("condition not met in time")
