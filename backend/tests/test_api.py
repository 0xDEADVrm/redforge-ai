"""API flows: auth, RBAC, two-person rules, full mission lifecycle against a real local target."""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from redforge.api.main import app

from .conftest import wait_for


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def login(client, u, p):
    r = client.post("/api/auth/login", json={"username": u, "password": p})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def users(client):
    admin = login(client, "admin", "admin-password-123")
    out = {"admin": admin}
    for name, role in [("op1", "operator"), ("appr1", "approver"), ("view1", "viewer"), ("ana1", "analyst")]:
        r = client.post("/api/users", headers=admin, json={"username": name, "password": f"{name}-password-xyz", "role": role})
        assert r.status_code in (201, 409)
        out[name] = login(client, name, f"{name}-password-xyz")
    return out


def eng_body(port, **kw):
    now = datetime.now(timezone.utc)
    return {"name": "Lab", "client": "ACME", "authorization_ref": "SOW-42 §3", "authorized_contact": "ciso@acme.test",
            "starts_at": (now - timedelta(hours=1)).isoformat(), "ends_at": (now + timedelta(days=2)).isoformat(),
            "allow_active_recon": True, "allow_active_validation": True, "rate_limit_rps": 20,
            "scope": [{"kind": "ip", "value": "127.0.0.1", "criticality": 4}], **kw}


def test_auth_required_and_bad_login(client):
    assert client.get("/api/overview").status_code == 401
    assert client.post("/api/auth/login", json={"username": "admin", "password": "wrong"}).status_code == 401


def test_rbac(client, users):
    assert client.get("/api/overview", headers=users["view1"]).status_code == 200
    assert client.post("/api/engagements", headers=users["view1"], json=eng_body(1)).status_code == 403
    assert client.get("/api/audit", headers=users["op1"]).status_code == 403
    assert client.put("/api/models/osint", headers=users["op1"], json={"provider": "ollama", "model": "qwen3:8b"}).status_code == 403


def test_scope_validation_rejects_overbroad(client, users):
    body = eng_body(1, scope=[{"kind": "cidr", "value": "10.0.0.0/8"}])
    assert client.post("/api/engagements", headers=users["op1"], json=body).status_code == 422
    body = eng_body(1, scope=[{"kind": "wildcard_domain", "value": "*.com"}])
    assert client.post("/api/engagements", headers=users["op1"], json=body).status_code == 422


def test_full_mission_lifecycle(client, users, web_target):
    op, appr = users["op1"], users["appr1"]
    e = client.post("/api/engagements", headers=op, json=eng_body(web_target)).json()
    # Unapproved engagement: no missions.
    assert client.post("/api/missions", headers=op, json={"engagement_id": e["id"], "name": "m"}).status_code == 409
    # Two-person rule: an admin who did not create it may approve, but the creator may not.
    assert client.post(f"/api/engagements/{e['id']}/decision", headers=op, json={"approve": True}).status_code == 403
    r = client.post(f"/api/engagements/{e['id']}/decision", headers=appr, json={"approve": True})
    assert r.json()["status"] == "approved"

    checks = client.post(f"/api/engagements/{e['id']}/check-scope", headers=op, json=["127.0.0.1", "8.8.8.8"]).json()
    assert [c["allowed"] for c in checks] == [True, False]

    m = client.post("/api/missions", headers=op, json={"engagement_id": e["id"], "name": "lab run",
                                                       "options": {"network_recon": {"ports": str(web_target)}}}).json()
    assert client.post(f"/api/missions/{m['id']}/start", headers=op).status_code == 200

    def awaiting():
        return client.get(f"/api/missions/{m['id']}", headers=op).json()["status"] in ("awaiting_approval", "completed", "failed")
    wait_for(awaiting, timeout=240)
    approvals = client.get(f"/api/approvals?mission_id={m['id']}&status=pending", headers=op).json()
    assert approvals, client.get(f"/api/missions/{m['id']}/tasks", headers=op).json()
    a = approvals[0]
    assert all("127.0.0.1" in t for t in a["targets"])
    # Operator cannot approve; the mission creator (op1) cannot either.
    assert client.post(f"/api/approvals/{a['id']}/decision", headers=op, json={"approve": True}).status_code == 403
    assert client.post(f"/api/approvals/{a['id']}/decision", headers=appr, json={"approve": True, "comment": "ok"}).status_code == 200

    wait_for(lambda: client.get(f"/api/missions/{m['id']}", headers=op).json()["status"] in ("completed", "failed"), timeout=240)
    mission = client.get(f"/api/missions/{m['id']}", headers=op).json()
    assert mission["status"] == "completed", mission

    findings = client.get(f"/api/findings?mission_id={m['id']}", headers=op).json()
    git = [f for f in findings if "Git repository metadata" in f["title"]]
    assert git and git[0]["status"] == "validated" and git[0]["risk_score"] is not None and git[0]["evidence_ids"]

    detail = client.get(f"/api/findings/{git[0]['id']}", headers=op).json()
    ev = detail["evidence"][0]
    assert client.get(f"/api/evidence/{ev['id']}", headers=op).json()["integrity_ok"] is True

    tasks = {(t["agent"], t["action"]): t for t in client.get(f"/api/missions/{m['id']}/tasks", headers=op).json()}
    assert tasks[("osint", "enumerate")]["status"] == "skipped"
    assert tasks[("exploit_validation", "validate")]["status"] == "succeeded"
    assert tasks[("reporting", "generate")]["status"] in ("succeeded", "partial")

    msgs = client.get(f"/api/missions/{m['id']}/messages", headers=op).json()
    types = {x["msg_type"] for x in msgs}
    assert {"task_assigned", "observation", "finding", "task_request", "approval_required", "task_status"} <= types

    graph = client.get(f"/api/missions/{m['id']}/attack-graph", headers=op).json()
    assert graph["nodes"] and graph["paths"]
    reports = client.get(f"/api/missions/{m['id']}/reports", headers=op).json()
    assert reports and client.get(f"/api/missions/{m['id']}/reports/{reports[0]}", headers=op).status_code == 200

    # Triage by analyst is audited
    r = client.patch(f"/api/findings/{findings[-1]['id']}", headers=users["ana1"], json={"status": "accepted_risk", "comment": "by design"})
    assert r.status_code == 200
    assert client.get("/api/audit/verify", headers=appr).json()["valid"] is True
    agents = client.get("/api/agents", headers=op).json()
    assert len(agents) == 17 and any(a["metrics"]["tasks_total"] for a in agents)


def test_campaign_never_collects_credentials(client, users):
    op, appr = users["op1"], users["appr1"]
    body = eng_body(1, scope=[{"kind": "email_domain", "value": "acme.test"}], allow_active_recon=False, allow_active_validation=False)
    e = client.post("/api/engagements", headers=op, json=body).json()
    client.post(f"/api/engagements/{e['id']}/decision", headers=appr, json={"approve": True})
    from redforge.db import SessionLocal
    from redforge.models import Campaign
    db = SessionLocal()
    c = Campaign(engagement_id=e["id"], name="aw", content={"pretexts": [{"cues": ["urgency"]}], "collects_credentials": False})
    db.add(c)
    db.commit()
    cid = c.id
    db.close()
    assert client.post(f"/api/campaigns/{cid}/recipients", headers=op, json={"recipients": [{"alias": "bob@acme.test"}]}).status_code == 422
    client.post(f"/api/campaigns/{cid}/recipients", headers=op, json={"recipients": [{"alias": "fin-01", "department": "Finance"}]})
    assert client.post(f"/api/campaigns/{cid}/status?status=active", headers=op).status_code == 403
    assert client.post(f"/api/campaigns/{cid}/status?status=active", headers=appr).status_code == 200
    rec = client.get(f"/api/campaigns/{cid}", headers=op).json()["recipients"][0]
    page = client.get(rec["link"].split("8000", 1)[1])
    assert page.status_code == 200 and "<form" not in page.text.lower() and "<input" not in page.text.lower()
    assert client.get(f"/api/campaigns/{cid}", headers=op).json()["recipients"][0]["clicked_at"]


def test_login_lockout_after_repeated_failures(client, users):
    from redforge.security import lockout
    lockout.reset_all()
    try:
        for _ in range(lockout.USER_LIMIT):
            assert client.post("/api/auth/login", json={"username": "view1", "password": "wrong-password-000"}).status_code == 401
        r = client.post("/api/auth/login", json={"username": "view1", "password": "view1-password-xyz"})
        assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0   # correct password refused while locked
        assert client.post("/api/auth/login", json={"username": "ana1", "password": "ana1-password-xyz"}).status_code == 200
        audit_actions = [a["action"] for a in client.get("/api/audit", headers=users["admin"]).json()[:3]]
        assert "auth.login_locked" in audit_actions
    finally:
        lockout.reset_all()


def test_token_header_alternative_leaves_authorization_free(client, users):
    """The browser app sends X-Redforge-Token so a basic-auth gate can own the Authorization header."""
    token = users["view1"]["Authorization"].split()[1]
    r = client.get("/api/auth/me", headers={"X-Redforge-Token": token, "Authorization": "Basic cmVkZm9yZ2U6eA=="})
    assert r.status_code == 200 and r.json()["username"] == "view1"
    assert client.get("/api/auth/me", headers={"Authorization": "Basic cmVkZm9yZ2U6eA=="}).status_code == 401


def test_access_log_redacts_session_tokens():
    import logging
    from redforge.api.main import _RedactTokens
    rec = logging.LogRecord("uvicorn.error", logging.INFO, "", 0, '%s - "WebSocket %s" [accepted]',
                            ("1.2.3.4:5", "/api/ws?token=eyJabc.def.ghi&mission_id=m1"), None)
    _RedactTokens().filter(rec)
    assert "eyJ" not in rec.getMessage() and "token=REDACTED&mission_id=m1" in rec.getMessage()
