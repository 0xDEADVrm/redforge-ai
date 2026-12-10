"""Action classes and execution policy.

Every tool declares an ``ActionClass``. The gateway maps the class to the
engagement's permissions and to human-approval requirements. There is no
class for destructive exploitation, persistence, stealth, credential capture
or lateral movement: such tools cannot be registered.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass
import threading
import time
from collections import defaultdict


class ActionClass(str, enum.Enum):
    # Only local computation over data already held (memory, uploads, cached feeds).
    ANALYSIS = "analysis"
    # Queries to third-party sources (CT logs, DNS, NVD, cloud control-plane read APIs).
    PASSIVE = "passive"
    # Packets to in-scope targets that do not attempt to trigger a vulnerability.
    ACTIVE_RECON = "active_recon"
    # Non-destructive proof checks against a specific suspected weakness.
    ACTIVE_VALIDATION = "active_validation"


class PolicyViolation(Exception):
    pass


def requires_human_approval(cls: ActionClass) -> bool:
    return cls == ActionClass.ACTIVE_VALIDATION


def engagement_permits(engagement, cls: ActionClass) -> tuple[bool, str]:
    if cls in (ActionClass.ANALYSIS, ActionClass.PASSIVE):
        return True, "passive/analysis permitted under any approved engagement"
    if cls == ActionClass.ACTIVE_RECON:
        return (bool(engagement.allow_active_recon),
                "active reconnaissance " + ("permitted" if engagement.allow_active_recon else "not authorized for this engagement"))
    if cls == ActionClass.ACTIVE_VALIDATION:
        return (bool(engagement.allow_active_validation),
                "active validation " + ("permitted" if engagement.allow_active_validation else "not authorized for this engagement"))
    return False, "unknown action class"


# --------------------------------------------------------------------------- capabilities
# Granular, per-engagement switches *inside* the action classes above. They can only narrow or
# widen intensity within authorized, non-destructive testing: every capability still passes the
# authorization window, scope allowlist, action-class permission and (for validation) human approval.
# There is deliberately no capability for destructive exploitation, DoS, brute force, persistence,
# evasion, credential capture or lateral movement.

@dataclass(frozen=True)
class Capability:
    key: str
    action_class: ActionClass
    default: bool
    label: str
    description: str
    group: str
    # Value assumed when an engagement has no stored setting for this key (rows created before the default
    # changed). Keeps already-approved engagements from silently widening when a default is raised.
    fallback: bool | None = None

    def stored_or_fallback(self, stored: dict) -> bool:
        if self.key in stored:
            return bool(stored[self.key])
        return self.default if self.fallback is None else self.fallback


CAPABILITIES: dict[str, Capability] = {c.key: c for c in [
    Capability("network_port_scan", ActionClass.ACTIVE_RECON, True, "Port & service scanning",
               "nmap TCP connect scan of in-scope hosts (by default the top 1,000 ports at version intensity 5).", "Network"),
    Capability("network_full_port_range", ActionClass.ACTIVE_RECON, True, "Full port range",
               "Allow scanning more than 1,000 ports per host (up to all 65,535).", "Network", fallback=False),
    Capability("network_deep_fingerprint", ActionClass.ACTIVE_RECON, True, "Deep service fingerprinting",
               "Allow nmap version intensity above 5 (up to 9): more probes per port, more accurate versions.", "Network",
               fallback=False),
    Capability("network_nse_scripts", ActionClass.ACTIVE_RECON, True, "Safe NSE scripts",
               "Run nmap scripts from the platform's safe allowlist (banners, TLS, headers, SMB/SSH settings).", "Network"),
    Capability("web_vuln_templates", ActionClass.ACTIVE_RECON, True, "Template-based detection",
               "Nuclei detection templates (intrusive, DoS, fuzzing and brute-force templates are always excluded).", "Web"),
    Capability("web_passive_scan", ActionClass.ACTIVE_RECON, True, "Passive web scanning",
               "OWASP ZAP baseline (spider + passive rules) against in-scope web apps.", "Web"),
    Capability("web_active_scan", ActionClass.ACTIVE_VALIDATION, True, "Active web scanning",
               "ZAP active scan / Burp scan of specific URLs. Each run still needs human approval.", "Web"),
    Capability("targeted_validation", ActionClass.ACTIVE_VALIDATION, True, "Targeted proof checks",
               "Non-destructive single-request proof checks of suspected findings. Each run still needs human approval.",
               "Validation"),
    Capability("ad_directory_audit", ActionClass.ACTIVE_RECON, True, "AD directory audit",
               "Read-only LDAP review of identity configuration (no password attempts, no ticket requests).", "Identity"),
    Capability("cloud_config_audit", ActionClass.PASSIVE, True, "Cloud configuration audit",
               "Read-only control-plane review of AWS/Azure/GCP with client-supplied read-only credentials.", "Cloud"),
]}

TOOL_CAPABILITY: dict[str, str] = {
    "nmap": "network_port_scan", "nuclei": "web_vuln_templates", "zap_baseline": "web_passive_scan",
    "zap_active": "web_active_scan", "burp": "web_active_scan", "http_validate": "targeted_validation",
    "nuclei_validate": "targeted_validation", "ldap_ad": "ad_directory_audit",
    "aws_audit": "cloud_config_audit", "azure_audit": "cloud_config_audit", "gcp_audit": "cloud_config_audit",
}

PORT_LIMIT_WITHOUT_FULL_RANGE = 1000
VERSION_INTENSITY_WITHOUT_DEEP = 5


class CapabilityDenied(PolicyViolation):
    def __init__(self, capability: str, reason: str):
        super().__init__(reason)
        self.capability = capability


def validate_capabilities(requested: dict | None) -> dict[str, bool]:
    """Reject unknown keys and non-bool values; return only explicit settings."""
    out: dict[str, bool] = {}
    for k, v in (requested or {}).items():
        if k not in CAPABILITIES:
            raise ValueError(f"unknown capability '{k}'")
        if not isinstance(v, bool):
            raise ValueError(f"capability '{k}' must be true or false")
        out[k] = v
    return out


def snapshot_capabilities(requested: dict[str, bool]) -> dict[str, bool]:
    """Full explicit settings for a new engagement: current defaults overlaid with the request."""
    return {k: requested.get(k, c.default) for k, c in CAPABILITIES.items()}


def capability_enabled(engagement, key: str) -> bool:
    """Effective state: the engagement's setting (or default) AND its action class being permitted."""
    cap = CAPABILITIES[key]
    stored = getattr(engagement, "capabilities", None) or {}
    if not cap.stored_or_fallback(stored):
        return False
    return engagement_permits(engagement, cap.action_class)[0]


def effective_capabilities(engagement) -> dict[str, dict]:
    stored = getattr(engagement, "capabilities", None) or {}
    out = {}
    for k, c in CAPABILITIES.items():
        setting = c.stored_or_fallback(stored)
        class_ok, _ = engagement_permits(engagement, c.action_class)
        out[k] = {"enabled": bool(setting and class_ok), "setting": bool(setting), "default": c.default,
                  "explicit": k in stored, "action_class": c.action_class.value, "label": c.label,
                  "description": c.description, "group": c.group,
                  "blocked_by_class": bool(setting and not class_ok)}
    return out


def _count_ports(spec: str) -> int:
    total = 0
    for part in str(spec).replace(" ", "").split(","):
        if not part:
            continue
        part = part.split(":", 1)[-1]  # T:80 / U:53 prefixes
        if part == "-":
            return 65535
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo_i, hi_i = int(lo or 1), int(hi or 65535)
            if hi_i < lo_i:
                raise PolicyViolation(f"invalid port range '{part}'")
            total += hi_i - lo_i + 1
        else:
            int(part)
            total += 1
    return total


def check_capabilities(engagement, tool_name: str, options: dict) -> None:
    """Raise CapabilityDenied when this call needs a capability the engagement does not grant."""
    key = TOOL_CAPABILITY.get(tool_name)
    if key and not capability_enabled(engagement, key):
        raise CapabilityDenied(key, f"capability '{key}' ({CAPABILITIES[key].label}) is disabled for this engagement")
    if tool_name != "nmap":
        return
    o = options or {}
    if not capability_enabled(engagement, "network_full_port_range"):
        try:
            n = _count_ports(o["ports"]) if o.get("ports") else int(o.get("top_ports", 1000))
        except ValueError as exc:
            raise PolicyViolation(f"invalid port specification: {exc}") from exc
        if n > PORT_LIMIT_WITHOUT_FULL_RANGE:
            raise CapabilityDenied("network_full_port_range",
                                   f"{n} ports requested; more than {PORT_LIMIT_WITHOUT_FULL_RANGE} needs capability "
                                   "'network_full_port_range'")
    if int(o.get("version_intensity", 5)) > VERSION_INTENSITY_WITHOUT_DEEP and \
            not capability_enabled(engagement, "network_deep_fingerprint"):
        raise CapabilityDenied("network_deep_fingerprint",
                               "version intensity above 5 needs capability 'network_deep_fingerprint'")
    if [s for s in o.get("scripts", []) if s] and not capability_enabled(engagement, "network_nse_scripts"):
        raise CapabilityDenied("network_nse_scripts", "NSE scripts need capability 'network_nse_scripts'")


def assert_safe_arguments(args: list[str]) -> None:
    joined = " ".join(args).lower()
    for kw in ("--script=brute", "--os-shell", "--sql-shell", "secretsdump", "mimikatz"):
        if kw in joined:
            raise PolicyViolation(f"argument '{kw}' is prohibited by platform policy")


class RateLimiter:
    """Token bucket per key (engagement id). Thread-safe, process-local.

    Each worker process enforces its own budget; the configured rate is divided
    by REDFORGE_MAX_PARALLEL_TASKS at the gateway to bound aggregate rate.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._state: dict[str, tuple[float, float]] = defaultdict(lambda: (0.0, time.monotonic()))

    def acquire(self, key: str, rate: float, cost: float = 1.0, burst: float | None = None) -> float:
        burst = burst or max(1.0, rate)
        waited = 0.0
        while True:
            with self._lock:
                tokens, last = self._state.get(key, (burst, time.monotonic()))
                now = time.monotonic()
                tokens = min(burst, tokens + (now - last) * rate)
                if tokens >= cost:
                    self._state[key] = (tokens - cost, now)
                    return waited
                need = (cost - tokens) / rate
                self._state[key] = (tokens, now)
            time.sleep(min(need, 1.0))
            waited += min(need, 1.0)


rate_limiter = RateLimiter()
