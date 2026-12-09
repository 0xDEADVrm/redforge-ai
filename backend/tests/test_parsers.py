import io
import json
import zipfile

from redforge.tools.base import ToolCall
from redforge.tools.binaries import _parse_nuclei, parse_nmap_xml
from redforge.tools.defense import LogTimeline, SigmaCoverage, detect_patterns, parse_log_lines
from redforge.tools.intel import AttackKnowledgeBase, _parse_cve, cpe22_to_23

NMAP_XML = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<hostnames><hostname name="web.acme.test"/></hostnames><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" product="nginx" version="1.18.0" tunnel="ssl" conf="10">
<cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe></service><script id="http-title" output="Shop"/></port>
<port protocol="tcp" portid="23"><state state="closed"/></port></ports></host>
<host><status state="down"/><address addr="10.0.0.6" addrtype="ipv4"/></host></nmaprun>"""


def test_nmap_parser():
    hosts = parse_nmap_xml(NMAP_XML)
    assert len(hosts) == 1
    p = hosts[0]["ports"]
    assert len(p) == 1 and p[0]["port"] == 443 and p[0]["tunnel"] == "ssl"
    assert p[0]["cpe"] == ["cpe:/a:igor_sysoev:nginx:1.18.0"] and p[0]["scripts"]["http-title"] == "Shop"


def test_cpe_conversion():
    assert cpe22_to_23("cpe:/a:igor_sysoev:nginx:1.18.0") == "cpe:2.3:a:igor_sysoev:nginx:1.18.0:*:*:*:*:*:*:*"


def test_nuclei_parser():
    line = json.dumps({"template-id": "git-config", "host": "https://a.test", "matched-at": "https://a.test/.git/config",
                       "info": {"name": "Git Config", "severity": "medium", "classification": {"cve-id": None, "cwe-id": ["cwe-200"]}}})
    rows = _parse_nuclei("noise\n" + line)
    assert rows[0]["template_id"] == "git-config" and rows[0]["cwe_ids"] == ["CWE-200"] and rows[0]["cve_ids"] == []


def test_nvd_parse():
    item = {"cve": {"id": "CVE-2021-0001", "descriptions": [{"lang": "en", "value": "bad"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "AV:N"}}]},
                    "weaknesses": [{"description": [{"value": "CWE-79"}]}], "references": [{"url": "https://x"}]}}
    c = _parse_cve(item)
    assert c["cvss"] == 9.8 and c["severity"] == "critical" and c["cwe"] == ["CWE-79"]


def test_log_parsing_and_correlation(tmp_path):
    lines = [f"Dec  9 10:00:{i:02d} host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2" for i in range(12)]
    lines += ["Dec  9 10:01:00 host sshd[1]: Accepted password for root from 203.0.113.9 port 22 ssh2",
              '198.51.100.7 - - [09/Dec/2026:10:02:00 +0000] "GET /../../etc/passwd HTTP/1.1" 404 12 "-" "curl"',
              "Dec  9 10:03:00 host useradd[9]: new user: name=backdoor, UID=1001"]
    evs = parse_log_lines(lines, "auth.log")
    assert sum(1 for e in evs if e["type"] == "auth_failure") == 12
    pats = {p["pattern"] for p in detect_patterns(evs)}
    assert {"brute_force", "success_after_bruteforce", "web_attack_probing", "account_created"} <= pats
    f = tmp_path / "auth.log"
    f.write_text("\n".join(lines))
    out = LogTimeline().execute(ToolCall(["a"], {"paths": [str(f)]}, "e", 1, 60))
    assert out.parsed["event_count"] == len(evs)


def test_sigma_coverage_from_zip(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("rules/a.yml", "title: Brute force\nstatus: stable\nlevel: medium\ntags:\n  - attack.credential_access\n  - attack.t1110\n")
        z.writestr("rules/b.yml", "title: Old\nstatus: deprecated\ntags:\n  - attack.t1190\n")
    p = tmp_path / "rules.zip"
    p.write_bytes(buf.getvalue())
    out = SigmaCoverage().execute(ToolCall(["x"], {"paths": [str(p)]}, "e", 1, 60))
    assert out.parsed["rules_parsed"] == 1 and set(out.parsed["coverage"]) == {"T1110"}


def test_attack_kb_index():
    bundle = {"objects": [
        {"type": "attack-pattern", "id": "ap--1", "name": "Exploit Public-Facing Application",
         "external_references": [{"source_name": "mitre-attack", "external_id": "T1190", "url": "u"}],
         "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "initial-access"}]},
        {"type": "intrusion-set", "id": "is--1", "name": "APT-X", "external_references": [{"source_name": "mitre-attack", "external_id": "G0001"}]},
        {"type": "relationship", "relationship_type": "uses", "source_ref": "is--1", "target_ref": "ap--1"}]}
    kb = AttackKnowledgeBase(bundle)
    t = kb.get("T1190")
    assert t["tactics"] == ["initial-access"] and t["groups"][0]["name"] == "APT-X"
