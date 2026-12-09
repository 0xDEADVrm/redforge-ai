"""Scope validation.

Every target an agent wants to touch passes through ``ScopeGuard.check``.
Exclusions always win over inclusions. Hostnames that resolve to IPs are
checked by name; IP targets are checked against ip/cidr entries.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse

from ..models import AssetKind, Engagement, EngagementStatus, ScopeAsset


class ScopeViolation(Exception):
    pass


class AuthorizationError(Exception):
    pass


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    target: str
    reason: str
    matched: str | None = None


def _norm_host(h: str) -> str:
    return h.strip().lower().rstrip(".")


def extract_host(target: str) -> str:
    t = target.strip()
    if "://" in t:
        return _norm_host(urlparse(t).hostname or "")
    # host:port
    if t.count(":") == 1 and not t.startswith("["):
        t = t.split(":", 1)[0]
    return _norm_host(t.strip("[]"))


def _as_ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _as_net(value: str):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


class ScopeGuard:
    def __init__(self, engagement: Engagement, scope: list[ScopeAsset]):
        self.engagement = engagement
        self.include = [s for s in scope if not s.excluded]
        self.exclude = [s for s in scope if s.excluded]

    # -- authorization window -------------------------------------------------
    def assert_authorized(self, now: datetime | None = None) -> None:
        e = self.engagement
        if e.status != EngagementStatus.approved:
            raise AuthorizationError(f"engagement '{e.name}' is {e.status.value}, not approved")
        now = now or datetime.now(timezone.utc)
        starts = e.starts_at if e.starts_at.tzinfo else e.starts_at.replace(tzinfo=timezone.utc)
        ends = e.ends_at if e.ends_at.tzinfo else e.ends_at.replace(tzinfo=timezone.utc)
        if not (starts <= now <= ends):
            raise AuthorizationError(
                f"outside authorized window {starts.isoformat()} – {ends.isoformat()}")

    # -- matching ------------------------------------------------------------
    @staticmethod
    def _matches(entry: ScopeAsset, target: str, kind_hint: str | None) -> bool:
        host = extract_host(target)
        ip = _as_ip(host)
        v = entry.value.strip()
        k = entry.kind
        if k in (AssetKind.domain, AssetKind.email_domain, AssetKind.ad_domain):
            if kind_hint and k != AssetKind.domain and kind_hint != k.value:
                return False
            return host == _norm_host(v)
        if k == AssetKind.wildcard_domain:
            base = _norm_host(v.lstrip("*."))
            return host == base or host.endswith("." + base)
        if k == AssetKind.ip:
            return ip is not None and ip == _as_ip(v)
        if k == AssetKind.cidr:
            net = _as_net(v)
            return ip is not None and net is not None and ip in net
        if k == AssetKind.url:
            # URL scope covers the origin and anything beneath its path
            if "://" not in target:
                return host == extract_host(v)
            tu, su = urlparse(target), urlparse(v)
            same_origin = (tu.scheme, extract_host(target), tu.port) == (su.scheme, extract_host(v), su.port)
            return same_origin and (tu.path or "/").startswith(su.path or "/")
        if k in (AssetKind.aws_account, AssetKind.azure_subscription, AssetKind.gcp_project):
            return kind_hint == k.value and target.strip() == v
        return False

    def check(self, target: str, kind_hint: str | None = None) -> ScopeDecision:
        if not target or not target.strip():
            return ScopeDecision(False, target, "empty target")
        for ex in self.exclude:
            if self._matches(ex, target, kind_hint):
                return ScopeDecision(False, target, "explicitly excluded", ex.value)
        net = _as_net(target) if "/" in target and "://" not in target else None
        if net is not None and net.num_addresses > 1:
            # A network target must be fully contained in an in-scope CIDR and not overlap exclusions.
            for ex in self.exclude:
                exn = _as_net(ex.value)
                if exn is not None and exn.overlaps(net):
                    return ScopeDecision(False, target, "network overlaps exclusion", ex.value)
            for inc in self.include:
                incn = _as_net(inc.value) if inc.kind in (AssetKind.cidr, AssetKind.ip) else None
                if incn is not None and incn.version == net.version and net.subnet_of(incn):
                    return ScopeDecision(True, target, "within in-scope network", inc.value)
            return ScopeDecision(False, target, "network not contained in scope")
        for inc in self.include:
            if self._matches(inc, target, kind_hint):
                return ScopeDecision(True, target, "matched scope entry", inc.value)
        return ScopeDecision(False, target, "not in allowlisted scope")

    def assert_in_scope(self, targets: list[str], kind_hint: str | None = None) -> None:
        bad = [d for d in (self.check(t, kind_hint) for t in targets) if not d.allowed]
        if bad:
            detail = "; ".join(f"{d.target}: {d.reason}" for d in bad[:10])
            raise ScopeViolation(f"{len(bad)} target(s) out of scope — {detail}")

    def filter(self, targets: list[str], kind_hint: str | None = None) -> tuple[list[str], list[ScopeDecision]]:
        ok, rejected = [], []
        for t in targets:
            d = self.check(t, kind_hint)
            (ok if d.allowed else rejected).append(t if d.allowed else d)
        return ok, rejected

    def criticality(self, target: str) -> int:
        best = 0
        for inc in self.include:
            if self._matches(inc, target, None):
                best = max(best, inc.criticality)
        return best or 3

    def entries(self, *kinds: AssetKind) -> list[ScopeAsset]:
        return [s for s in self.include if s.kind in kinds]
