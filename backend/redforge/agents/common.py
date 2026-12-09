from __future__ import annotations

import json
from urllib.parse import urlparse

from ..governance.scope import extract_host

CVSS_TO_SEV = [(9.0, "critical"), (7.0, "high"), (4.0, "medium"), (0.1, "low")]
SEV_BASE = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.5}

# Exposed services that are high-signal on their own, with ATT&CK technique for initial access / remote services.
RISKY_SERVICES = {
    23: ("Telnet exposed", "high", "Telnet transmits credentials in clear text.", "T1021"),
    21: ("FTP service exposed", "medium", "FTP transmits credentials in clear text.", "T1021"),
    445: ("SMB exposed", "high", "SMB exposure enables remote exploitation and relay attacks.", "T1021.002"),
    139: ("NetBIOS session service exposed", "medium", "Legacy NetBIOS exposure.", "T1021.002"),
    3389: ("RDP exposed", "high", "Internet-facing RDP is a frequent ransomware entry point.", "T1133"),
    5900: ("VNC exposed", "high", "VNC is frequently weakly authenticated.", "T1021.005"),
    3306: ("MySQL exposed", "medium", "Database listeners should not be broadly reachable.", "T1190"),
    5432: ("PostgreSQL exposed", "medium", "Database listeners should not be broadly reachable.", "T1190"),
    1433: ("MSSQL exposed", "medium", "Database listeners should not be broadly reachable.", "T1190"),
    1521: ("Oracle TNS exposed", "medium", "Database listeners should not be broadly reachable.", "T1190"),
    6379: ("Redis exposed", "high", "Redis is often deployed without authentication.", "T1190"),
    9200: ("Elasticsearch exposed", "high", "Elasticsearch is often deployed without authentication.", "T1190"),
    27017: ("MongoDB exposed", "high", "MongoDB is often deployed without authentication.", "T1190"),
    11211: ("Memcached exposed", "medium", "Memcached can leak data and be abused for amplification.", "T1190"),
    2375: ("Docker API exposed (unencrypted)", "critical", "Unauthenticated Docker API allows host takeover.", "T1610"),
    5985: ("WinRM exposed", "medium", "Remote management interface exposed.", "T1021.006"),
    161: ("SNMP exposed", "medium", "SNMP may disclose configuration with default communities.", "T1602"),
}


def sev_from_cvss(score: float | None) -> str:
    if score is None:
        return "info"
    for thr, sev in CVSS_TO_SEV:
        if score >= thr:
            return sev
    return "info"


def url_for_service(host: str, port: int, tunnel: str | None, service: str | None) -> str | None:
    svc = (service or "").lower()
    if "http" not in svc and port not in (80, 443, 8080, 8443, 8000, 8888):
        return None
    secure = tunnel == "ssl" or "https" in svc or port in (443, 8443)
    scheme = "https" if secure else "http"
    default = 443 if secure else 80
    return f"{scheme}://{host}" + ("" if port == default else f":{port}") + "/"


def host_of(target: str) -> str:
    return extract_host(target)


def origin(url: str) -> str:
    u = urlparse(url)
    return f"{u.scheme}://{u.netloc}"


def compact(obj, limit: int = 6000) -> str:
    s = json.dumps(obj, default=str, indent=1)
    return s if len(s) <= limit else s[:limit] + "\n…(truncated)"
