from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

from ..core.evidence import store_evidence
from ..governance.audit import audit
from ..models import Artifact
from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class ForensicsAgent(BaseAgent):
    name = "forensics"
    title = "Digital Forensics Agent"
    group = "defense"
    phase = 40
    description = "Analyzes authorized logs and packet captures, builds timelines, and preserves evidence provenance."
    allowed_tools = frozenset({"log_timeline", "tshark"})
    actions = {"analyze": ActionSpec("Integrity-verify uploaded artifacts and build a unified timeline")}
    system_prompt = ("You are a DFIR analyst. Given correlated log patterns and timeline excerpts, describe the "
                     "likely sequence of activity and what additional evidence would confirm it.")

    def do_analyze(self, ctx: AgentContext, params: dict) -> dict:
        arts = list(ctx.db.execute(select(Artifact).where(Artifact.engagement_id == ctx.engagement.id,
                                                          Artifact.kind.in_(["log", "pcap"]))).scalars())
        if params.get("artifact_ids"):
            arts = [a for a in arts if a.id in set(params["artifact_ids"])]
        if not arts:
            return {"note": "no log/pcap artifacts uploaded for this engagement"}
        verified, tampered = [], []
        for a in arts:
            ok = Path(a.path).is_file() and _sha256(a.path) == a.sha256
            (verified if ok else tampered).append(a)
            audit(ctx.db, f"agent:{self.name}", "artifact.integrity_check", "artifact", a.id, ctx.engagement.id,
                  {"sha256": a.sha256, "verified": ok})
        for a in tampered:
            ctx.memory.record_finding(title=f"Artifact integrity check failed: {a.filename}", category="evidence_integrity",
                                      severity="high", confidence=1.0, target=a.filename, tool="sha256",
                                      description=f"Stored SHA-256 {a.sha256} does not match current content.",
                                      remediation="Re-acquire the artifact from source; investigate custody chain.",
                                      dedupe_key=f"integrity-{a.id}")
        timeline: list[dict] = []
        patterns: list[dict] = []
        logs = [a for a in verified if a.kind == "log"]
        if logs:
            res = ctx.tool("log_timeline", [a.id for a in logs], paths=[a.path for a in logs], timeout=1200)
            if res:
                timeline += res.parsed["timeline"]
                patterns += res.parsed["patterns"]
        for a in [x for x in verified if x.kind == "pcap"]:
            res = ctx.tool("tshark", [a.id], artifact_path=a.path, timeout=1200)
            if res:
                for e in res.parsed["events"]:
                    ts = datetime.fromtimestamp(float(e["frame.time_epoch"]), tz=timezone.utc).isoformat()
                    desc = e.get("dns.qry.name") and f"DNS query {e['dns.qry.name']}" or \
                        e.get("http.host") and f"HTTP {e.get('http.request.method')} {e['http.host']}{e.get('http.request.uri') or ''}" or \
                        e.get("tls.handshake.extensions_server_name") and f"TLS ClientHello SNI {e['tls.handshake.extensions_server_name']}" or \
                        f"TCP SYN {e.get('ip.src')} -> {e.get('ip.dst')}:{e.get('tcp.dstport')}"
                    timeline.append({"ts": ts, "type": "network", "severity": "info", "src_ip": e.get("ip.src"),
                                     "dst_ip": e.get("ip.dst"), "message": desc, "source": a.filename})
        timeline.sort(key=lambda e: e.get("ts") or "")
        tl_ev = store_evidence(ctx.db, engagement_id=ctx.engagement.id, mission_id=ctx.mission.id, task_id=ctx.task.id,
                               agent=self.name, tool="timeline", kind="timeline", content=json.dumps(timeline),
                               description=f"Unified timeline ({len(timeline)} events) from {len(verified)} verified artifact(s)",
                               content_type="application/json")
        for p in patterns:
            ctx.memory.record_finding(
                title=f"{p['pattern'].replace('_', ' ').title()}" + (f" from {p['src_ip']}" if p.get("src_ip") else ""),
                category="forensic_observation", severity=p["severity"], confidence=0.75, target=p.get("src_ip") or p.get("user") or "logs",
                tool="log_timeline", attack_techniques=[p["technique"]] if p.get("technique") else [],
                description=compact({k: v for k, v in p.items() if k not in ("pattern",)}, 2000),
                remediation="Investigate the source, confirm whether activity was authorized testing, and contain if not.",
                evidence_ids=[tl_ev.id], dedupe_key=f"{p['pattern']}-{p.get('src_ip')}-{p.get('user')}")
        ctx.memory.upsert_asset("timeline", ctx.mission.id, {"evidence_id": tl_ev.id, "events": len(timeline),
                                                              "artifacts": [{"id": a.id, "filename": a.filename, "sha256": a.sha256}
                                                                            for a in verified]})
        if patterns:
            ctx.reason("incident sequence reconstruction", compact({"patterns": patterns[:20],
                                                                    "excerpt": [e for e in timeline if e.get("severity") != "info"][:60]}))
        return {"artifacts_verified": len(verified), "integrity_failures": len(tampered), "events": len(timeline),
                "patterns": len(patterns), "timeline_evidence": tl_ev.id}
