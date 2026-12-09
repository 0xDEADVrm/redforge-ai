"""Built-in HTTP/TLS reconnaissance and non-destructive validation (no external binary required)."""
from __future__ import annotations

import json
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import httpx

from ..governance.policy import ActionClass, PolicyViolation
from .base import Tool, ToolCall, ToolOutput

UA = "REDFORGE-AI/1.0 (authorized security assessment)"

SECURITY_HEADERS = [
    "strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options",
    "referrer-policy", "permissions-policy", "cross-origin-opener-policy", "cross-origin-resource-policy",
]

# (path, marker-check, description). Bodies of sensitive paths are never stored — only a boolean marker.
WELL_KNOWN = [
    ("/robots.txt", None, "robots"),
    ("/sitemap.xml", None, "sitemap"),
    ("/.well-known/security.txt", None, "security.txt"),
    ("/.git/HEAD", re.compile(r"^ref:\s*refs/", re.M), "exposed git metadata"),
    ("/.env", re.compile(r"^[A-Z_][A-Z0-9_]*\s*=", re.M), "exposed environment file"),
    ("/server-status", re.compile(r"Apache Server Status", re.I), "apache server-status"),
    ("/.DS_Store", re.compile(r"Bud1"), "exposed .DS_Store"),
    ("/swagger.json", re.compile(r'"(swagger|openapi)"\s*:'), "API specification"),
    ("/openapi.json", re.compile(r'"openapi"\s*:'), "API specification"),
    ("/v2/api-docs", re.compile(r'"swagger"\s*:'), "API specification"),
    ("/graphql", re.compile(r"(errors|data|graphql)", re.I), "GraphQL endpoint"),
    ("/actuator/health", re.compile(r'"status"\s*:'), "Spring actuator"),
    ("/phpinfo.php", re.compile(r"phpinfo\(\)|PHP Version", re.I), "phpinfo exposure"),
    ("/wp-login.php", re.compile(r"wp-submit|WordPress", re.I), "WordPress login"),
]
SENSITIVE = {"/.git/HEAD", "/.env", "/.DS_Store", "/phpinfo.php", "/server-status"}

_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_GENERATOR = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.I)
_LINK = re.compile(r'(?:href|src|action)=["\']([^"\'#]+)', re.I)


def _client(timeout: float = 10.0) -> httpx.Client:
    # Certificates are inspected separately by tls_inspect; here we must reach misconfigured hosts too.
    return httpx.Client(verify=False, timeout=timeout, follow_redirects=False, headers={"User-Agent": UA})


def _cookies(resp: httpx.Response) -> list[dict]:
    out = []
    for raw in resp.headers.get_list("set-cookie"):
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0]
        flags = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True) for p in parts[1:]}
        out.append({"name": name, "secure": "secure" in flags, "httponly": "httponly" in flags,
                    "samesite": flags.get("samesite")})
    return out


def _fetch(client: httpx.Client, url: str, max_redirects: int = 5) -> tuple[httpx.Response, list[str]]:
    chain = []
    resp = client.get(url)
    while resp.is_redirect and len(chain) < max_redirects:
        chain.append(str(resp.url))
        nxt = urljoin(str(resp.url), resp.headers.get("location", ""))
        if urlparse(nxt).hostname != urlparse(url).hostname:
            break  # never follow off-host redirects (scope)
        resp = client.get(nxt)
    return resp, chain


class WebProbe(Tool):
    name = "web_probe"
    description = "Fetches the landing page and a small set of well-known paths; records headers, cookies, tech hints."
    action_class = ActionClass.ACTIVE_RECON
    target_kind = "url"

    def execute(self, call: ToolCall) -> ToolOutput:
        results = []
        with _client() as c:
            for url in call.targets:
                entry: dict = {"url": url}
                try:
                    resp, chain = _fetch(c, url)
                except httpx.HTTPError as exc:
                    entry["error"] = f"{type(exc).__name__}: {exc}"
                    results.append(entry)
                    continue
                body = resp.text[:200_000] if "text" in resp.headers.get("content-type", "") or not resp.headers.get("content-type") else ""
                title = _TITLE.search(body)
                gen = _GENERATOR.search(body)
                links = sorted({urljoin(str(resp.url), m) for m in _LINK.findall(body)
                                if urlparse(urljoin(str(resp.url), m)).hostname == urlparse(url).hostname})[:200]
                entry.update({
                    "final_url": str(resp.url), "status": resp.status_code, "redirect_chain": chain,
                    "headers": {k.lower(): v for k, v in resp.headers.items() if k.lower() != "set-cookie"},
                    "missing_security_headers": [h for h in SECURITY_HEADERS if h not in {k.lower() for k in resp.headers}],
                    "cookies": _cookies(resp),
                    "title": title.group(1).strip()[:200] if title else None,
                    "server": resp.headers.get("server"), "powered_by": resp.headers.get("x-powered-by"),
                    "generator": gen.group(1) if gen else None,
                    "same_origin_links": links,
                })
                paths = []
                base = f"{urlparse(str(resp.url)).scheme}://{urlparse(str(resp.url)).netloc}"
                if call.options.get("well_known", True):
                    for path, marker, desc in WELL_KNOWN:
                        try:
                            r = c.get(base + path)
                        except httpx.HTTPError:
                            continue
                        matched = bool(marker.search(r.text[:20000])) if marker is not None and r.status_code == 200 else r.status_code == 200
                        rec = {"path": path, "status": r.status_code, "length": len(r.content), "marker_matched": matched,
                               "description": desc}
                        if path not in SENSITIVE and r.status_code == 200 and path in ("/robots.txt", "/.well-known/security.txt"):
                            rec["content"] = r.text[:4000]
                        paths.append(rec)
                entry["paths"] = paths
                results.append(entry)
        return ToolOutput(self.name, json.dumps(results, indent=2), results, f"GET {' '.join(call.targets)}",
                          "application/json")


def _decode_der(der: bytes) -> dict:
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except Exception:
            san = []
        return {"subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
                "not_before": cert.not_valid_before_utc.isoformat(), "not_after": cert.not_valid_after_utc.isoformat(),
                "serial": hex(cert.serial_number), "san": san,
                "signature_algorithm": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None,
                "public_key_bits": getattr(cert.public_key(), "key_size", None)}
    except ImportError:
        return {"note": "install 'cryptography' for certificate decoding"}


def _probe_version(host: str, port: int, version: ssl.TLSVersion) -> str:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, ssl.SSLError):
        return "untestable_locally"
    try:
        with socket.create_connection((host, port), timeout=8) as s, ctx.wrap_socket(s, server_hostname=host):
            return "accepted"
    except ssl.SSLError as exc:
        # "no protocols available" means the local OpenSSL build refuses this version, not the server.
        if "no protocols available" in str(exc).lower():
            return "untestable_locally"
        return "rejected"
    except OSError:
        return "connection_failed"


class TLSInspect(Tool):
    name = "tls_inspect"
    description = "Certificate validity, chain verification and protocol version support for host:port."
    action_class = ActionClass.ACTIVE_RECON
    target_kind = "host"

    def execute(self, call: ToolCall) -> ToolOutput:
        results = []
        for t in call.targets:
            host, _, port_s = t.rpartition(":") if ":" in t else (t, "", "443")
            port = int(port_s or 443)
            entry: dict = {"target": f"{host}:{port}"}
            verified = ssl.create_default_context()
            try:
                with socket.create_connection((host, port), timeout=8) as s, verified.wrap_socket(s, server_hostname=host) as ss:
                    entry["chain_valid"] = True
                    entry["negotiated"] = ss.version()
                    entry["cipher"] = ss.cipher()[0] if ss.cipher() else None
                    der = ss.getpeercert(binary_form=True)
            except ssl.SSLCertVerificationError as exc:
                entry["chain_valid"] = False
                entry["verify_error"] = exc.verify_message or str(exc)
                der = None
            except OSError as exc:
                entry["error"] = f"{type(exc).__name__}: {exc}"
                results.append(entry)
                continue
            if der is None:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                try:
                    with socket.create_connection((host, port), timeout=8) as s, ctx.wrap_socket(s, server_hostname=host) as ss:
                        der = ss.getpeercert(binary_form=True)
                        entry["negotiated"] = ss.version()
                except OSError as exc:
                    entry["error"] = f"{type(exc).__name__}: {exc}"
            if der:
                entry["certificate"] = _decode_der(der)
                na = entry["certificate"].get("not_after")
                if na:
                    days = (datetime.fromisoformat(na) - datetime.now(timezone.utc)).days
                    entry["days_until_expiry"] = days
            entry["protocols"] = {v.name: _probe_version(host, port, v) for v in
                                  (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3)}
            results.append(entry)
        return ToolOutput(self.name, json.dumps(results, indent=2), results, f"TLS handshake {' '.join(call.targets)}",
                          "application/json")


VALIDATION_TYPES = {"header_absent", "path_marker", "cookie_flag_missing", "status_equals"}


class HTTPValidate(Tool):
    name = "http_validate"
    description = "Non-destructive re-check of a specific HTTP condition (GET/HEAD only), approval required."
    action_class = ActionClass.ACTIVE_VALIDATION
    target_kind = "url"

    def execute(self, call: ToolCall) -> ToolOutput:
        check = call.options.get("check") or {}
        ctype = check.get("type")
        if ctype not in VALIDATION_TYPES:
            raise PolicyViolation(f"unsupported validation type {ctype!r}; allowed: {sorted(VALIDATION_TYPES)}")
        url = call.targets[0]
        with _client() as c:
            r = c.get(url)
        headers = {k.lower(): v for k, v in r.headers.items()}
        reproduced = False
        observed: dict = {"status": r.status_code}
        if ctype == "header_absent":
            h = check["header"].lower()
            reproduced = h not in headers
            observed["header_value"] = headers.get(h)
        elif ctype == "path_marker":
            marker = re.compile(check["marker"], re.M)
            reproduced = r.status_code == 200 and bool(marker.search(r.text[:20000]))
            observed["marker_matched"] = reproduced
        elif ctype == "cookie_flag_missing":
            flag = check["flag"].lower()
            ck = next((x for x in _cookies(r) if x["name"] == check["cookie"]), None)
            observed["cookie"] = ck
            reproduced = ck is not None and not ck.get(flag)
        elif ctype == "status_equals":
            reproduced = r.status_code == int(check["status"])
        result = {"url": url, "check": check, "reproduced": reproduced, "observed": observed,
                  "checked_at": datetime.now(timezone.utc).isoformat()}
        return ToolOutput(self.name, json.dumps(result, indent=2), result, f"GET {url}", "application/json")
