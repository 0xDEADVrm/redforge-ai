"""Granular per-engagement capabilities: enforced at the gateway, reflected in the plan, governed by approval."""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from redforge.agents.orchestrator import build_plan
from redforge.api.main import app
from redforge.governance.policy import (CAPABILITIES, CapabilityDenied, PolicyViolation, check_capabilities,
                                        effective_capabilities)
from redforge.models import AssetKind, AuditLog


def test_registry_has_no_destructive_capabilities():
    banned = ("brute", "dos", "exploit", "persist", "evasion", "stealth", "credential", "lateral", "phish", "payload")
    for key, cap in CAPABILITIES.items():
        assert not any(b in key for b in banned), key
        assert cap.action_class.value in ("analysis", "passive", "active_recon", "active_validation")


def test_effective_state_requires_action_class(engagement_factory):
    e = engagement_factory([("ip", "127.0.0.1", False, 3)], active=False)
    eff = effective_capabilities(e)
    assert eff["network_port_scan"]["setting"] is True and eff["network_port_scan"]["enabled"] is False
    assert eff["network_port_scan"]["blocked_by_class"] is True
    assert eff["cloud_config_audit"]["enabled"] is True  # passive: any approved engagement
    assert eff["network_full_port_range"]["enabled"] is False  # opt-in


def test_option_level_limits(engagement_factory):
    e = engagement_factory([("ip", "127.0.0.1", False, 3)])
    check_capabilities(e, "nmap", {"top_ports": 1000, "version_intensity": 5, "scripts": ["http-title"]})
    with pytest.raises(CapabilityDenied, match="network_full_port_range"):
        check_capabilities(e, "nmap", {"ports": "1-65535"})
    with pytest.raises(CapabilityDenied, match="network_full_port_range"):
        check_capabilities(e, "nmap", {"top_ports": 5000})
    with pytest.raises(CapabilityDenied, match="network_deep_fingerprint"):
        check_capabilities(e, "nmap", {"version_intensity": 9})
    with pytest.raises(PolicyViolation, match="invalid port"):
        check_capabilities(e, "nmap", {"ports": "100-10"})
    wide = engagement_factory([("ip", "127.0.0.1", False, 3)],
                              capabilities={"network_full_port_range": True, "network_deep_fingerprint": True})
    check_capabilities(wide, "nmap", {"ports": "1-65535", "version_intensity": 9})
    off = engagement_factory([("ip", "127.0.0.1", False, 3)], capabilities={"network_nse_scripts": False})
    with pytest.raises(CapabilityDenied, match="network_nse_scripts"):
        check_capabilities(off, "nmap", {"scripts": ["http-title"]})
    check_capabilities(off, "nmap", {"scripts": []})


def test_gateway_skips_audits_and_reports_restricted_call(db, engagement_factory, ctx_factory):
    e = engagement_factory([("ip", "127.0.0.1", False, 3)], capabilities={"network_port_scan": False})
    ctx = ctx_factory("network_recon", e)
    assert ctx.tool("nmap", ["127.0.0.1"]) is None
    assert ctx.tool_runs == [] and ctx.restricted[0]["capability"] == "network_port_scan"
    assert not ctx.unavailable  # a policy choice, not a missing integration
    denied = db.query(AuditLog).filter(AuditLog.action == "tool.denied", AuditLog.engagement_id == e.id).all()
    assert denied and denied[-1].details["capability"] == "network_port_scan"


def test_capabilities_never_bypass_scope_or_approval(db, engagement_factory, ctx_factory):
    from redforge.governance.scope import ScopeViolation
    e = engagement_factory([("ip", "127.0.0.1", False, 3)], validation=True,
                           capabilities={k: True for k in CAPABILITIES})
    with pytest.raises(ScopeViolation):
        ctx_factory("network_recon", e).tool("nmap", ["10.9.9.9"], ports="1-65535")
    with pytest.raises(PolicyViolation, match="approved human checkpoint"):
        ctx_factory("exploit_validation", e).tool("http_validate", ["http://127.0.0.1/"], check={"type": "x"})


def test_plan_reflects_disabled_capabilities(engagement_factory):
    e = engagement_factory([("ip", "127.0.0.1", False, 3), ("ad_domain", "corp.test", False, 3)], validation=True,
                           capabilities={"network_port_scan": False, "ad_directory_audit": False,
                                         "targeted_validation": False})
    plan = {p["key"]: p for p in build_plan(e, {AssetKind.ip, AssetKind.ad_domain}, False, {})}
    assert plan["net"]["skip_reason"] == "capability 'network_port_scan' disabled for engagement"
    assert plan["ad"]["skip_reason"] == "capability 'ad_directory_audit' disabled for engagement"
    assert plan["xv"]["skip_reason"] == "capability 'targeted_validation' disabled for engagement"
    assert plan["web"]["skip_reason"] is None


# ------------------------------------------------------------------------------------------------ API
@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def _login(client, u, p):
    r = client.post("/api/auth/login", json={"username": u, "password": p})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture(scope="module")
def people(client):
    admin = _login(client, "admin", "admin-password-123")
    for name, role in [("capop", "operator"), ("capappr", "approver")]:
        client.post("/api/users", headers=admin, json={"username": name, "password": f"{name}-password-xyz", "role": role})
    return {n: _login(client, n, f"{n}-password-xyz") for n in ("capop", "capappr")}


def _body(**kw):
    now = datetime.now(timezone.utc)
    return {"name": "Caps", "client": "ACME", "authorization_ref": "SOW-7", "authorized_contact": "ciso@acme.test",
            "starts_at": (now - timedelta(hours=1)).isoformat(), "ends_at": (now + timedelta(days=1)).isoformat(),
            "allow_active_recon": True, "allow_active_validation": False,
            "scope": [{"kind": "ip", "value": "127.0.0.1"}], **kw}


def test_api_capability_lifecycle(client, people):
    op, appr = people["capop"], people["capappr"]
    reg = client.get("/api/capabilities", headers=op).json()
    assert {c["key"] for c in reg} == set(CAPABILITIES) and any("nmap" in c["tools"] for c in reg)

    assert client.post("/api/engagements", headers=op, json=_body(capabilities={"nope": True})).status_code == 422
    r = client.post("/api/engagements", headers=op, json=_body(capabilities={"web_active_scan": True}))
    assert r.status_code == 422 and "action class" in r.text  # validation class not authorized

    e = client.post("/api/engagements", headers=op, json=_body(capabilities={"network_full_port_range": True})).json()
    assert e["capabilities_effective"]["network_full_port_range"]["enabled"] is True
    assert e["capabilities_effective"]["web_active_scan"]["enabled"] is False

    # Draft: widening allowed (approver will sign off on it).
    r = client.put(f"/api/engagements/{e['id']}/capabilities", headers=op,
                   json={"capabilities": {"network_deep_fingerprint": True}, "reason": "version accuracy"})
    assert r.status_code == 200 and r.json()["capabilities_effective"]["network_deep_fingerprint"]["enabled"]
    client.post(f"/api/engagements/{e['id']}/decision", headers=appr, json={"approve": True})

    # Approved: widening refused, narrowing allowed.
    r = client.put(f"/api/engagements/{e['id']}/capabilities", headers=op,
                   json={"capabilities": {"network_nse_scripts": False, "network_full_port_range": False},
                         "reason": "client asked to reduce load"})
    assert r.status_code == 200
    eff = r.json()["capabilities_effective"]
    assert eff["network_nse_scripts"]["enabled"] is False and eff["network_full_port_range"]["enabled"] is False
    r = client.put(f"/api/engagements/{e['id']}/capabilities", headers=op,
                   json={"capabilities": {"network_full_port_range": True}, "reason": "try again"})
    assert r.status_code == 409 and "draft" in r.text
    viewer_like = client.put(f"/api/engagements/{e['id']}/capabilities",
                             json={"capabilities": {"network_port_scan": False}, "reason": "anonymous"})
    assert viewer_like.status_code == 401

    audit = client.get(f"/api/audit?engagement_id={e['id']}", headers=appr).json()
    items = audit if isinstance(audit, list) else audit.get("items", [])
    changes = [a for a in items if a["action"] == "engagement.capabilities_changed"]
    assert len(changes) >= 2 and any("network_nse_scripts" in a["details"]["changed"] for a in changes)
    approved = [a for a in items if a["action"] == "engagement.approved"]
    assert approved and approved[0]["details"]["capabilities"]["network_deep_fingerprint"] is True


def test_new_engagements_default_both_network_options_on_and_store_every_switch(client, people):
    e = client.post("/api/engagements", headers=people["capop"], json=_body()).json()
    eff = e["capabilities_effective"]
    assert eff["network_full_port_range"]["enabled"] and eff["network_deep_fingerprint"]["enabled"]
    assert set(e["capabilities"]) == set(CAPABILITIES)  # snapshot: later default changes can't widen it
    off = client.post("/api/engagements", headers=people["capop"],
                      json=_body(capabilities={"network_full_port_range": False})).json()
    assert off["capabilities_effective"]["network_full_port_range"]["enabled"] is False
    assert off["capabilities_effective"]["network_deep_fingerprint"]["enabled"] is True


def test_engagements_without_stored_setting_keep_old_off_default(engagement_factory):
    # Rows created before the default changed have no stored key: they must not widen silently.
    legacy = engagement_factory([("ip", "127.0.0.1", False, 3)], capabilities={"network_port_scan": True})
    eff = effective_capabilities(legacy)
    assert eff["network_full_port_range"]["enabled"] is False and eff["network_deep_fingerprint"]["enabled"] is False
    with pytest.raises(CapabilityDenied):
        check_capabilities(legacy, "nmap", {"ports": "1-65535"})
