"""Brute-force protection for /api/auth/login.

Failed attempts are counted per username and per client IP in a sliding window. Counts are kept in Redis when
REDFORGE_REDIS_URL is set (shared by every API worker), otherwise in process memory.
"""
from __future__ import annotations

import threading
import time

from ..config import get_settings

USER_LIMIT = 5       # failures per username per window
IP_LIMIT = 20        # failures per client IP per window
WINDOW = 15 * 60     # seconds

_lock = threading.Lock()
_mem: dict[str, list[float]] = {}


def _redis():
    url = get_settings().redis_url
    if not url:
        return None
    try:
        import redis
        r = redis.Redis.from_url(url, socket_timeout=2)
        r.ping()
        return r
    except Exception:
        return None


def _keys(username: str, ip: str) -> list[tuple[str, int]]:
    return [(f"redforge:login:user:{username.lower()[:80]}", USER_LIMIT), (f"redforge:login:ip:{ip}", IP_LIMIT)]


def retry_after(username: str, ip: str) -> int:
    """Seconds until the caller may try again; 0 if not locked out."""
    now = time.time()
    r = _redis()
    wait = 0
    for key, limit in _keys(username, ip):
        if r is not None:
            r.zremrangebyscore(key, 0, now - WINDOW)
            if r.zcard(key) >= limit:
                oldest = r.zrange(key, 0, 0, withscores=True)
                wait = max(wait, int(oldest[0][1] + WINDOW - now) + 1 if oldest else WINDOW)
        else:
            with _lock:
                hits = [t for t in _mem.get(key, []) if t > now - WINDOW]
                _mem[key] = hits
                if len(hits) >= limit:
                    wait = max(wait, int(hits[0] + WINDOW - now) + 1)
    return wait


def record_failure(username: str, ip: str) -> None:
    now = time.time()
    r = _redis()
    for key, _ in _keys(username, ip):
        if r is not None:
            r.zadd(key, {f"{now}": now})
            r.expire(key, WINDOW)
        else:
            with _lock:
                _mem.setdefault(key, []).append(now)


def clear(username: str) -> None:
    """A successful login clears the per-username counter (not the per-IP one)."""
    key = _keys(username, "")[0][0]
    r = _redis()
    if r is not None:
        r.delete(key)
    else:
        with _lock:
            _mem.pop(key, None)


def reset_all() -> None:
    with _lock:
        _mem.clear()
