from __future__ import annotations

from .ad_security import ADSecurityAgent
from .attack_path import AttackPathAgent
from .base import BaseAgent
from .blue_team import BlueTeamAgent
from .cloud_security import CloudSecurityAgent
from .exploit_validation import ExploitValidationAgent
from .forensics import ForensicsAgent
from .network_recon import NetworkReconAgent
from .orchestrator import OrchestratorAgent
from .osint import OSINTAgent
from .red_team_emulation import RedTeamEmulationAgent
from .reporting import ReportingAgent
from .risk import RiskAgent
from .social_engineering import SocialEngineeringAgent
from .threat_intel import ThreatIntelAgent
from .vuln_assessment import VulnAssessmentAgent
from .web_recon import WebReconAgent
from .web_security import WebSecurityAgent

AGENT_CLASSES: list[type[BaseAgent]] = [
    OrchestratorAgent,
    OSINTAgent, NetworkReconAgent, WebReconAgent,
    VulnAssessmentAgent, WebSecurityAgent, CloudSecurityAgent, ADSecurityAgent,
    AttackPathAgent, ExploitValidationAgent, RedTeamEmulationAgent, SocialEngineeringAgent,
    BlueTeamAgent, ThreatIntelAgent, ForensicsAgent, RiskAgent, ReportingAgent,
]
AGENTS: dict[str, BaseAgent] = {cls.name: cls() for cls in AGENT_CLASSES}
assert len(AGENTS) == 17, "REDFORGE requires exactly 17 agents"


def get_agent(name: str) -> BaseAgent:
    if name not in AGENTS:
        raise KeyError(f"unknown agent '{name}'")
    return AGENTS[name]
