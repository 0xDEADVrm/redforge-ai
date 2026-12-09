"""Attack path analysis.

Builds a directed, probability-weighted graph from shared memory:
  internet → exposed surface → weakness (finding) → compromise/objective
and ranks the most likely paths to high-value objectives. Only evidence in
memory creates edges; inferred edges are labelled with their basis.
"""
from __future__ import annotations

import math

import networkx as nx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Asset, Finding, FindingStatus
from .base import ActionSpec, AgentContext, BaseAgent
from .common import compact, host_of

PROGRESS_CATEGORIES = {"known_vulnerability", "web_vulnerability", "network_exposure", "sensitive_exposure",
                       "cloud_misconfiguration", "identity", "session_management", "email_security"}
SEV_P = {"critical": 0.9, "high": 0.7, "medium": 0.4, "low": 0.15, "info": 0.0}


def likelihood(f: Finding) -> float:
    p = SEV_P[f.severity.value] * (0.5 + 0.5 * f.confidence)
    if f.status == FindingStatus.validated:
        p = max(p, 0.85)
    if f.kev:
        p = min(0.99, p + 0.2)
    if f.epss:
        p = max(p, min(0.99, f.epss * 1.5))
    return round(max(0.01, min(0.99, p)), 3)


def build_attack_graph(db: Session, mission_id: str) -> nx.DiGraph:
    G = nx.DiGraph()
    G.add_node("internet", label="Internet (assessor vantage point)", kind="entry", criticality=0)
    assets = list(db.execute(select(Asset).where(Asset.mission_id == mission_id)).scalars())
    findings = [f for f in db.execute(select(Finding).where(Finding.mission_id == mission_id)).scalars()
                if f.category in PROGRESS_CATEGORIES and f.severity.value != "info"
                and f.status not in (FindingStatus.false_positive, FindingStatus.not_reproduced, FindingStatus.remediated)]
    host_by_name: dict[str, str] = {}
    for a in assets:
        if a.kind == "host":
            G.add_node(f"host:{a.identifier}", label=a.identifier, kind="host", criticality=a.criticality, asset_id=a.id)
            G.add_node(f"own:{a.identifier}", label=f"Control of {a.identifier}", kind="objective", criticality=a.criticality)
            host_by_name[a.identifier] = a.identifier
            for n in a.attributes.get("hostnames") or []:
                host_by_name[n.lower()] = a.identifier
    surface: dict[str, str] = {}  # target string -> surface node
    for a in assets:
        if a.kind in ("service", "url", "tls_endpoint"):
            nid = f"{a.kind}:{a.identifier}"
            G.add_node(nid, label=a.identifier, kind=a.kind, criticality=a.criticality, asset_id=a.id)
            G.add_edge("internet", nid, p=1.0, basis="reachable from assessor")
            surface[a.identifier] = nid
            h = a.attributes.get("host") or host_by_name.get(host_of(a.identifier))
            if h and f"host:{h}" in G:
                G.add_edge(nid, f"host:{h}", p=1.0, basis="runs on")
        elif a.kind == "cloud_account":
            G.add_node(f"cloud:{a.identifier}", label=f"Control of {a.identifier}", kind="objective", criticality=5)
        elif a.kind == "ad_domain":
            G.add_node(f"da:{a.identifier}", label=f"Domain Admin in {a.identifier}", kind="objective", criticality=5)
        elif a.kind == "mail_domain":
            G.add_node(f"mail:{a.identifier}", label=a.identifier, kind="mail_domain", criticality=3)
            G.add_edge("internet", f"mail:{a.identifier}", p=1.0, basis="public DNS")
    G.add_node("cred", label="Credential / secret exposure", kind="pivot", criticality=4)
    G.add_node("phish", label="User workstation foothold via phishing", kind="pivot", criticality=3)
    G.add_node("data", label="Sensitive data exposure", kind="objective", criticality=4)

    def surface_for(target: str) -> str | None:
        if target in surface:
            return surface[target]
        for k, nid in surface.items():  # url findings with paths beneath an application
            if target.startswith(k.rstrip("/")):
                return nid
        h = host_by_name.get(host_of(target))
        return f"host:{h}" if h else None

    for f in findings:
        fid = f"finding:{f.id}"
        p = likelihood(f)
        G.add_node(fid, label=f.title[:120], kind="finding", severity=f.severity.value, finding_id=f.id, p=p,
                   status=f.status.value)
        if f.category == "identity":
            dom = f.target
            for src in [n for n, d in G.nodes(data=True) if d.get("kind") == "objective" and n.startswith("own:")] + ["phish", "cred"]:
                G.add_edge(src, fid, p=p, basis="internal foothold required (inferred)")
            if f"da:{dom}" in G:
                G.add_edge(fid, f"da:{dom}", p=0.6 if f.severity.value in ("high", "critical") else 0.3,
                           basis="privilege escalation via identity weakness")
            continue
        if f.category == "email_security":
            src = f"mail:{f.target}" if f"mail:{f.target}" in G else "internet"
            G.add_edge(src, fid, p=1.0, basis="public DNS")
            G.add_edge(fid, "phish", p=round(p * 0.5, 3), basis="spoofed sender raises phishing success (inferred)")
            continue
        if f.category == "cloud_misconfiguration":
            G.add_edge("internet", fid, p=1.0, basis="cloud control plane / public resource")
            acct = next((n for n in G if n.startswith("cloud:")), None)
            if "public" in f.title.lower() or "bucket" in f.title.lower():
                G.add_edge(fid, "data", p=p, basis="public data access")
            elif acct:
                G.add_edge(fid, acct, p=round(p * 0.6, 3), basis="identity/control weakness")
            continue
        src = surface_for(f.target)
        if not src:
            continue
        G.add_edge(src, fid, p=1.0, basis="weakness on surface")
        hnode = next((s for s in G.successors(src) if s.startswith("host:")), src if src.startswith("host:") else None)
        own = f"own:{hnode.split(':', 1)[1]}" if hnode else None
        if f.category == "sensitive_exposure":
            G.add_edge(fid, "cred", p=p, basis="secrets/source disclosure")
            G.add_edge(fid, "data", p=p, basis="information disclosure")
        elif f.category in ("known_vulnerability", "web_vulnerability") and own and f.severity.value in ("high", "critical"):
            G.add_edge(fid, own, p=p, basis="exploitation of remote vulnerability")
        elif f.category == "network_exposure" and own:
            G.add_edge(fid, own, p=round(p * 0.5, 3), basis="exposed remote service (credential attacks/exploits)")
        elif f.category == "session_management":
            G.add_edge(fid, "cred", p=round(p * 0.3, 3), basis="session hijack")
    for acct in [n for n in G if n.startswith(("cloud:", "da:"))]:
        G.add_edge("cred", acct, p=0.3, basis="credential reuse (inferred)")
    # Drop isolated scaffolding nodes for readability
    G.remove_nodes_from([n for n in list(G) if G.degree(n) == 0 and n != "internet"])
    return G


def rank_paths(G: nx.DiGraph, k: int = 15, cutoff: int = 7) -> list[dict]:
    paths = []
    objectives = [n for n, d in G.nodes(data=True) if d.get("kind") == "objective" and n in G]
    H = G.copy()
    for u, v, d in H.edges(data=True):
        d["w"] = -math.log(max(d["p"], 1e-6))
    for obj in objectives:
        if not nx.has_path(H, "internet", obj):
            continue
        for i, path in enumerate(nx.shortest_simple_paths(H, "internet", obj, weight="w")):
            if i >= 3 or len(path) > cutoff + 1:
                break
            prob = math.prod(G.edges[a, b]["p"] for a, b in zip(path, path[1:]))
            crit = G.nodes[obj].get("criticality", 3)
            if not any(G.nodes[n].get("kind") == "finding" for n in path):
                continue
            paths.append({"objective": G.nodes[obj]["label"], "objective_node": obj, "probability": round(prob, 4),
                          "score": round(prob * crit / 5 * 100, 1), "nodes": path,
                          "steps": [{"node": n, "label": G.nodes[n].get("label"), "kind": G.nodes[n].get("kind")} for n in path],
                          "finding_ids": [G.nodes[n]["finding_id"] for n in path if G.nodes[n].get("kind") == "finding"],
                          "inferred_edges": sum(1 for a, b in zip(path, path[1:]) if "inferred" in G.edges[a, b]["basis"])})
    paths.sort(key=lambda p: p["score"], reverse=True)
    return paths[:k]


def graph_json(G: nx.DiGraph) -> dict:
    return {"nodes": [{"id": n, **{k: v for k, v in d.items()}} for n, d in G.nodes(data=True)],
            "edges": [{"source": a, "target": b, **d} for a, b, d in G.edges(data=True)]}


class AttackPathAgent(BaseAgent):
    name = "attack_path"
    title = "Attack Path Analysis Agent"
    group = "adversary"
    phase = 60
    description = "Connects exposure and weaknesses into ranked attack chains towards high-value objectives."
    allowed_tools = frozenset()
    actions = {"analyze": ActionSpec("Build attack graph and rank paths")}
    system_prompt = ("You are an attack-path analyst. Given ranked paths (with probabilities and whether edges are "
                     "inferred), explain the top chains and which single fixes break the most paths. "
                     "Do not provide exploitation instructions.")

    def do_analyze(self, ctx: AgentContext, params: dict) -> dict:
        G = build_attack_graph(ctx.db, ctx.mission.id)
        paths = rank_paths(G, k=int(params.get("max_paths", 15)))
        for i, p in enumerate(paths):
            ctx.memory.upsert_asset("attack_path", f"path-{i + 1}", p)
        # Chokepoints: findings appearing on the most top paths.
        freq: dict[str, int] = {}
        for p in paths:
            for fid in p["finding_ids"]:
                freq[fid] = freq.get(fid, 0) + 1
        chokepoints = sorted(freq.items(), key=lambda x: -x[1])[:10]
        if paths:
            ctx.reason("attack chain narrative", compact([{k: p[k] for k in ("objective", "probability", "inferred_edges")}
                                                          | {"steps": [s["label"] for s in p["steps"]]} for p in paths[:8]]))
        return {"nodes": G.number_of_nodes(), "edges": G.number_of_edges(), "paths": len(paths),
                "top_score": paths[0]["score"] if paths else 0, "chokepoint_findings": chokepoints}
