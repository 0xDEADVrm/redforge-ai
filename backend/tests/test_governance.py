from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from redforge.governance.audit import audit, verify_chain
from redforge.governance.policy import ActionClass, PolicyViolation, RateLimiter, assert_safe_arguments, engagement_permits
from redforge.governance.scope import AuthorizationError, ScopeGuard, ScopeViolation
from redforge.models import Approval, ApprovalStatus, EngagementStatus


def guard(engagement_factory, scope, **kw):
    e = engagement_factory(scope, **kw)
    return ScopeGuard(e, e.scope)


class TestScope:
    def test_domain_wildcard_and_exclusion(self, engagement_factory):
        g = guard(engagement_factory, [("wildcard_domain", "*.acme.test", False, 3),
                                       ("domain", "vpn.acme.test", True, 3)])
        assert g.check("acme.test").allowed
        assert g.check("app.acme.test").allowed
        assert g.check("https://deep.app.acme.test:8443/x").allowed
        assert not g.check("vpn.acme.test").allowed          # exclusion wins
        assert not g.check("acme.test.evil.com").allowed     # suffix trick
        assert not g.check("notacme.test").allowed

    def test_ip_cidr(self, engagement_factory):
        g = guard(engagement_factory, [("cidr", "10.1.0.0/24", False, 3), ("ip", "10.1.0.5", True, 3)])
        assert g.check("10.1.0.20").allowed
        assert not g.check("10.1.0.5").allowed
        assert not g.check("10.1.1.1").allowed
        assert g.check("10.1.0.128/25").allowed
        assert not g.check("10.1.0.0/24").allowed            # overlaps excluded host
        assert not g.check("10.0.0.0/8").allowed

    def test_url_prefix(self, engagement_factory):
        g = guard(engagement_factory, [("url", "https://shop.acme.test/app/", False, 3)])
        assert g.check("https://shop.acme.test/app/login").allowed
        assert not g.check("https://shop.acme.test/admin").allowed
        assert not g.check("http://shop.acme.test/app/").allowed  # scheme matters

    def test_cloud_requires_kind(self, engagement_factory):
        g = guard(engagement_factory, [("aws_account", "123456789012", False, 3)])
        assert g.check("123456789012", "aws_account").allowed
        assert not g.check("123456789012").allowed
        with pytest.raises(ScopeViolation):
            g.assert_in_scope(["999999999999"], "aws_account")

    def test_authorization_window_and_status(self, engagement_factory):
        now = datetime.now(timezone.utc)
        g = guard(engagement_factory, [("ip", "10.0.0.1", False, 3)], status=EngagementStatus.draft)
        with pytest.raises(AuthorizationError):
            g.assert_authorized()
        g = guard(engagement_factory, [("ip", "10.0.0.1", False, 3)], starts_at=now - timedelta(days=3),
                  ends_at=now - timedelta(days=1))
        with pytest.raises(AuthorizationError):
            g.assert_authorized()


class TestPolicy:
    def test_engagement_permissions(self, engagement_factory):
        e = engagement_factory([("ip", "10.0.0.1", False, 3)], active=False)
        assert engagement_permits(e, ActionClass.PASSIVE)[0]
        assert not engagement_permits(e, ActionClass.ACTIVE_RECON)[0]
        assert not engagement_permits(e, ActionClass.ACTIVE_VALIDATION)[0]

    def test_forbidden_arguments(self):
        with pytest.raises(PolicyViolation):
            assert_safe_arguments(["nmap", "--script=brute", "x"])

    def test_rate_limiter(self):
        rl = RateLimiter()
        waited = sum(rl.acquire("k", rate=20, burst=1) for _ in range(5))
        assert waited > 0.1


class TestGateway:
    def test_agent_tool_permission(self, engagement_factory, ctx_factory):
        e = engagement_factory([("ip", "127.0.0.1", False, 3)])
        ctx = ctx_factory("osint", e)
        with pytest.raises(PolicyViolation, match="not permitted"):
            ctx.tool("nmap", ["127.0.0.1"])

    def test_out_of_scope_blocked_before_execution(self, engagement_factory, ctx_factory):
        e = engagement_factory([("ip", "127.0.0.1", False, 3)])
        ctx = ctx_factory("network_recon", e)
        with pytest.raises(ScopeViolation):
            ctx.tool("nmap", ["127.0.0.2"])
        assert ctx.tool_runs == []

    def test_active_recon_requires_engagement_permission(self, engagement_factory, ctx_factory):
        e = engagement_factory([("ip", "127.0.0.1", False, 3)], active=False)
        ctx = ctx_factory("network_recon", e)
        with pytest.raises(PolicyViolation, match="not authorized"):
            ctx.tool("nmap", ["127.0.0.1"])

    def test_validation_requires_bound_approval(self, db, engagement_factory, ctx_factory, web_target):
        url = f"http://127.0.0.1:{web_target}/"
        e = engagement_factory([("ip", "127.0.0.1", False, 3)], validation=True)
        ctx = ctx_factory("exploit_validation", e)
        check = {"type": "header_absent", "header": "content-security-policy"}
        with pytest.raises(PolicyViolation, match="approved human checkpoint"):
            ctx.tool("http_validate", [url], check=check)
        appr = Approval(mission_id=ctx.mission.id, task_id=ctx.task.id, requested_by="exploit_validation", action="v",
                        action_class="active_validation", targets=[url], status=ApprovalStatus.approved, decided_by="appr")
        db.add(appr)
        db.commit()
        ctx.task.approval_id = appr.id
        db.commit()
        with pytest.raises(PolicyViolation, match="not covered by approval"):
            ctx.tool("http_validate", [url + "other"], check=check)
        out = ctx.tool("http_validate", [url], check=check)
        assert out.parsed["reproduced"] is True

    def test_unavailable_integration_reported_not_fabricated(self, engagement_factory, ctx_factory):
        e = engagement_factory([("domain", "acme.test", False, 3)])
        from redforge.tools.registry import TOOLS
        if TOOLS["subfinder"].available()[0]:
            pytest.skip("subfinder installed")
        ctx = ctx_factory("osint", e)
        assert ctx.tool("subfinder", ["acme.test"]) is None
        assert ctx.unavailable and ctx.unavailable[0]["integration"] == "subfinder"


class TestAudit:
    def test_chain_and_immutability(self, db):
        audit(db, "tester", "x.one", "thing", "1", None, {"a": 1})
        audit(db, "tester", "x.two", "thing", "2", None, {"b": 2})
        assert verify_chain(db)["valid"]
        with pytest.raises(Exception, match="append-only"):
            db.execute(text("UPDATE audit_log SET actor='evil'"))
            db.commit()
        db.rollback()
        with pytest.raises(Exception, match="append-only"):
            db.execute(text("DELETE FROM audit_log"))
            db.commit()
        db.rollback()

    def test_tamper_detected(self, db):
        audit(db, "tester", "x.three", "thing", "3", None, {"c": 3})
        # Simulate a privileged attacker bypassing the trigger.
        db.execute(text("DROP TRIGGER audit_log_no_update"))
        db.execute(text("UPDATE audit_log SET details='{\"c\": 4}' WHERE action='x.three'"))
        db.commit()
        assert verify_chain(db)["valid"] is False
        db.execute(text("UPDATE audit_log SET details='{\"c\": 3}' WHERE action='x.three'"))
        db.commit()
        from redforge.db import SQLITE_AUDIT_IMMUTABILITY_SQL
        db.execute(text(SQLITE_AUDIT_IMMUTABILITY_SQL[0]))
        db.commit()
        assert verify_chain(db)["valid"]
