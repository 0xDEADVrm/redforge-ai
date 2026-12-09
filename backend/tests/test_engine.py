"""Engine behaviour: planning from scope, retries, approval gating, dynamic follow-ups, conflicts, scoring."""
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from redforge.agents.attack_path import build_attack_graph, rank_paths
from redforge.agents.base import ActionSpec, BaseAgent
from redforge.agents.orchestrator import build_plan, detect_conflicts, resolve
from redforge.agents.registry import AGENTS
from redforge.agents.risk import score_finding
from redforge.core.memory import SharedMemory
from redforge.models import (Approval, ApprovalStatus, AssetKind, FindingStatus, MissionStatus, Task, TaskStatus)
from redforge.orchestration import engine

from .conftest import make_mission


def test_seventeen_distinct_agents_with_isolated_tools():
    assert len(AGENTS) == 17
    assert "nmap" in AGENTS["network_recon"].allowed_tools
    assert "nmap" not in AGENTS["osint"].allowed_tools
    validators = {n for n, a in AGENTS.items() if a.allowed_tools & {"http_validate", "nuclei_validate", "zap_active", "burp"}}
    assert validators == {"exploit_validation", "web_security"}
    for a in AGENTS.values():
        for action, spec in a.actions.items():
            assert hasattr(a, f"do_{action}")


def test_plan_respects_permissions(engagement_factory):
    e = engagement_factory([("domain", "acme.test", False, 3), ("email_domain", "acme.test", False, 3)], active=False)
    plan = {p["key"]: p for p in build_plan(e, {AssetKind.domain, AssetKind.email_domain}, False, {})}
    assert plan["osint"]["skip_reason"] is None
    assert plan["net"]["skip_reason"] == "active reconnaissance not authorized"
    assert plan["xv"]["skip_reason"] == "active validation not authorized for engagement"
    assert plan["social"]["skip_reason"] is None
    assert plan["report"]["skip_reason"] is None


class Flaky(BaseAgent):
    name = "flaky"
    title = group = description = "t"
    actions = {"go": ActionSpec("x")}
    calls = 0

    def do_go(self, ctx, params):
        Flaky.calls += 1
        if Flaky.calls < 2:
            raise RuntimeError("transient")
        return {"ok": True}


def test_retry_with_backoff(db, engagement_factory, monkeypatch):
    monkeypatch.setitem(AGENTS, "flaky", Flaky())
    e = engagement_factory([("ip", "127.0.0.1", False, 3)])
    m = make_mission(db, e)
    m.status = MissionStatus.running
    t = Task(mission_id=m.id, agent="flaky", action="go", max_attempts=3, status=TaskStatus.running, attempts=1)
    db.add(t)
    db.commit()
    engine.run_task(t.id)
    db.refresh(t)
    assert t.status == TaskStatus.pending and t.not_before is not None and "transient" in t.error
    t.attempts = 2
    db.commit()
    engine.run_task(t.id)
    db.refresh(t)
    assert t.status == TaskStatus.succeeded and t.result["summary"] == {"ok": True}


def test_approval_gate_and_followup_insertion(db, engagement_factory):
    e = engagement_factory([("ip", "127.0.0.1", False, 3)], validation=True)
    m = make_mission(db, e)
    m.status = MissionStatus.running
    parent = Task(mission_id=m.id, agent="exploit_validation", action="propose", status=TaskStatus.succeeded)
    report = Task(mission_id=m.id, agent="reporting", action="generate", phase=90, depends_on=[])
    db.add_all([parent, report])
    db.commit()
    from redforge.agents.base import TaskRequest
    t = engine.insert_followup(db, m, parent, TaskRequest("exploit_validation", "validate",
                                                          {"checks": [{"target": "http://127.0.0.1/", "finding_id": "f"}]}, "why"))
    assert t.requires_approval and t.id in db.get(Task, report.id).depends_on
    assert engine.insert_followup(db, m, parent, TaskRequest("exploit_validation", "validate",
                                                             {"checks": [{"target": "http://127.0.0.1/", "finding_id": "f"}]}, "dup")) is None
    assert engine.insert_followup(db, m, parent, TaskRequest("nope", "x", {}, "bad")) is None
    dispatched = []
    engine.tick(db, m.id, dispatched.append)
    db.refresh(t)
    assert t.status == TaskStatus.awaiting_approval and not dispatched
    appr = db.get(Approval, t.approval_id)
    assert appr.targets == ["http://127.0.0.1/"]
    db.refresh(m)
    assert m.status == MissionStatus.awaiting_approval  # report is blocked behind the approval
    appr.status, appr.decided_by = ApprovalStatus.rejected, "appr"
    db.commit()
    engine.tick(db, m.id, dispatched.append)
    db.refresh(t)
    assert t.status == TaskStatus.skipped and dispatched == [report.id]


def test_conflict_resolution_prefers_validated_negative(db, engagement_factory):
    e = engagement_factory([("ip", "10.0.0.5", False, 3)])
    m = make_mission(db, e)
    nvd = SharedMemory(db, m.id, e.id, "vuln_assessment")
    a = nvd.record_finding(title="CVE-2099-1 on 10.0.0.5:443/tcp", category="known_vulnerability", severity="critical",
                           confidence=0.6, target="10.0.0.5:443/tcp", tool="nvd", cve_ids=["CVE-2099-1"])
    b = nvd.record_finding(title="Template CVE-2099-1", category="known_vulnerability", severity="critical",
                           confidence=0.8, target="https://10.0.0.5/", tool="nuclei", cve_ids=["CVE-2099-1"])
    nvd.update_finding(b, status=FindingStatus.not_reproduced)
    conflicts = detect_conflicts([a, b])
    assert len(conflicts) == 1
    rationale, updates = resolve(conflicts[0])
    assert "did not reproduce" in rationale and updates[a.id]["confidence"] == 0.3


def test_memory_corroboration_and_dedupe(db, engagement_factory):
    e = engagement_factory([("ip", "10.0.0.5", False, 3)])
    m = make_mission(db, e)
    f1 = SharedMemory(db, m.id, e.id, "osint").record_finding(title="No DMARC", category="email_security", severity="medium",
                                                              confidence=0.7, target="acme.test", tool="dns", dedupe_key="dmarc")
    f2 = SharedMemory(db, m.id, e.id, "social_engineering").record_finding(title="No DMARC record", category="email_security",
                                                                           severity="high", confidence=0.7, target="acme.test",
                                                                           tool="dns", dedupe_key="dmarc")
    assert f1.id == f2.id and f2.severity.value == "high" and f2.confidence == 0.8
    assert f2.corroborated_by == ["social_engineering:dns"]


def test_risk_scoring_explainable(db, engagement_factory):
    e = engagement_factory([("ip", "10.0.0.5", False, 3)])
    m = make_mission(db, e)
    mem = SharedMemory(db, m.id, e.id, "vuln_assessment")
    f = mem.record_finding(title="x", category="known_vulnerability", severity="critical", confidence=0.6,
                           target="10.0.0.5:80/tcp", tool="nvd", cvss=9.8)
    base, why = score_finding(f, 5, 0)
    mem.update_finding(f, kev=True, status=FindingStatus.validated)
    boosted, why2 = score_finding(f, 5, 80)
    assert boosted > base and why2["exploitability"] == 1.0 and why2["formula"]


def test_attack_graph_paths(db, engagement_factory):
    e = engagement_factory([("ip", "10.0.0.5", False, 5)])
    m = make_mission(db, e)
    mem = SharedMemory(db, m.id, e.id, "network_recon")
    h = mem.upsert_asset("host", "10.0.0.5", {"hostnames": []}, criticality=5)
    mem.upsert_asset("service", "10.0.0.5:443/tcp", {"host": "10.0.0.5", "port": 443}, parent_id=h.id, criticality=5)
    mem.record_finding(title="RCE", category="known_vulnerability", severity="critical", confidence=0.9,
                       target="10.0.0.5:443/tcp", tool="nuclei", asset_id=h.id)
    G = build_attack_graph(db, m.id)
    paths = rank_paths(G)
    assert paths and paths[0]["objective"] == "Control of 10.0.0.5" and paths[0]["finding_ids"]
