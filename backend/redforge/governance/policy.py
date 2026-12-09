"""Action classes and execution policy.

Every tool declares an ``ActionClass``. The gateway maps the class to the
engagement's permissions and to human-approval requirements. There is no
class for destructive exploitation, persistence, stealth, credential capture
or lateral movement: such tools cannot be registered.
"""
from __future__ import annotations

import enum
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
