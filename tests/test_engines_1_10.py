"""Tests for the nine 1.10.0 engines (theHarvester, masscan, Amass,
WhatWeb, Nikto, Gobuster, ffuf, SNMP, ZMap).

Three layers:
(a) pure unit tests — argv building + parsers, incl. the nasty cases
    from the briefs (masscan --version exits 1, onesixtyone exits 0
    with errors, Nikto exits 0 with an invalid -Format, ZMap hangs,
    Gobuster wildcard abort, theHarvester exits 0 with every source
    failed);
(b) fake-binary end-to-end runs of every runner against the test
    SQLite DB (fake binaries are small scripts in tmp_path, pointed
    at via the *_PATH env vars the runners read);
(c) router RBAC matrix + import validation + migration 0027
    round-trip + vuln_updates engine rows.

No Docker, no live binaries, no network beyond the test DB.
"""
import json
import os
import time
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect

from backend.app.database import SessionLocal
from backend.app.models import (
    AuditLog, Device, MetasploitSession, Port, Report, Scan, ScanStatus,
    VulnerabilityFinding, engine_result_model, engine_run_model,
)
from scanner.amass_runner import (
    build_amass_args, parse_amass_txt, run_amass_run,
)
from scanner.ffuf_runner import build_ffuf_args, parse_ffuf_json, run_ffuf_run
from scanner.gobuster_runner import (
    _is_sensitive, build_gobuster_args, parse_gobuster_dir,
    parse_gobuster_dns, run_gobuster_run,
)
from scanner.harvester_runner import (
    build_harvester_args, parse_harvester_json, parse_harvester_jsonl,
    parse_harvester_xml_pairs, run_harvester_run, validate_sources,
)
from scanner.masscan_runner import (
    adapter_port_for, build_masscan_args, parse_masscan_json,
    parse_masscan_version, parse_masscan_xml, run_masscan_scan,
)
from scanner.nikto_runner import (
    build_nikto_args, nikto_severity_for, parse_nikto_xml, run_nikto_run,
)
from scanner.snmp_runner import (
    build_onesixtyone_args, build_snmpwalk_args, community_fingerprint,
    parse_onesixtyone_output, parse_snmpwalk_output, run_snmp_run,
)
from scanner.whatweb_runner import (
    build_whatweb_args, clean_version, parse_whatweb_json, run_whatweb_run,
)
from scanner.zmap_runner import (
    build_zmap_args, parse_zmap_json, run_zmap_scan,
)

TABLE_ENGINES = ["harvester", "amass", "whatweb", "nikto", "gobuster", "ffuf", "snmp"]
ALL_ENGINES = TABLE_ENGINES + ["masscan", "zmap"]


# --- helpers ---------------------------------------------------------------

def _write_script(path: Path, body: str) -> str:
    path.write_text(body)
    path.chmod(0o755)
    return str(path)


def _make_run(slug: str, target: str, options: dict | None = None) -> str:
    db = SessionLocal()
    try:
        model = engine_run_model(slug)
        run = model(target=target, options=options or {}, status="pending")
        db.add(run)
        db.commit()
        return str(run.id)
    finally:
        db.close()


def _run_row(slug: str, run_id: str):
    db = SessionLocal()
    try:
        model = engine_run_model(slug)
        return db.query(model).filter(model.id == uuid.UUID(run_id)).first()
    finally:
        db.close()


def _results(slug: str, run_id: str):
    db = SessionLocal()
    try:
        model = engine_result_model(slug)
        return db.query(model).filter(
            model.run_id == uuid.UUID(run_id)).order_by(model.value).all()
    finally:
        db.close()


def _findings(source: str):
    db = SessionLocal()
    try:
        return db.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.source == source).all()
    finally:
        db.close()


def _login(client, username: str, password: str = "Str0ngPass!"):
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _make_user_headers(client, auth_headers, username: str, role: str):
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=auth_headers)
    assert r.status_code == 201, r.text
    return _login(client, username)


def _enable_engine(client, auth_headers, slug: str):
    r = client.put("/api/v1/settings", json={f"{slug}_enabled": True},
                   headers=auth_headers)
    assert r.status_code == 200, r.text


# --- (a) theHarvester: args + validation + parsers -------------------------

def test_harvester_args_dns_lookup_maps_to_resolve_flag():
    # Deviation from the brief's open question: dns_lookup -> -r
    # (resolve found names), NOT -n (PTR sweep of found /24s).
    args = build_harvester_args(domain="example.com", sources=["crtsh"],
                                limit=500, dns_lookup=True, output_stem="/tmp/x")
    assert "-r" in args and "-n" not in args
    args = build_harvester_args(domain="example.com", sources=["crtsh"],
                                limit=500, dns_lookup=False, output_stem="/tmp/x")
    assert "-r" not in args
    assert args[:7] == ["theHarvester", "-d", "example.com", "-b", "crtsh",
                        "-l", "500"]


def test_harvester_validate_sources():
    assert validate_sources([" CRTsh ", "urlscan"]) == ["crtsh", "urlscan"]
    with pytest.raises(ValueError, match="unknown theHarvester source"):
        validate_sources(["notasource"])
    with pytest.raises(ValueError, match="at least one source"):
        validate_sources([])
    with pytest.raises(ValueError, match="'all' cannot be combined"):
        validate_sources(["all", "crtsh"])


def test_harvester_jsonl_parses_rows_summary_and_skips_malformed():
    text = "\n".join([
        json.dumps({"type": "hostname", "value": "www.example.com",
                    "sources": ["crtsh", "urlscan"]}),
        json.dumps({"type": "email", "value": "a@example.com",
                    "sources": ["haveibeenpwned"]}),
        json.dumps({"type": "ip", "value": "93.184.216.34", "sources": ["crtsh"]}),
        "this line is not json",
        json.dumps({"type": "summary", "source_executions": [
            {"source": "crtsh", "status": "ok"},
            {"source": "urlscan", "status": "failed",
             "stop_reason": "rate-limited"}]}),
        json.dumps({"type": "weird", "value": "x"}),
    ])
    rows, summary = parse_harvester_jsonl(text)
    assert [r["value"] for r in rows] == [
        "www.example.com", "a@example.com", "93.184.216.34"]
    assert rows[0]["kind"] == "host" and rows[0]["source"] == "crtsh"
    assert rows[0]["extra"] == {"sources": ["crtsh", "urlscan"]}
    assert summary["_malformed_lines"] == 1
    assert summary["source_executions"][1]["status"] == "failed"


def test_harvester_json_fallback_and_xml_pairs():
    rows = parse_harvester_json(json.dumps({
        "hosts": ["a.example.com"], "ips": ["1.2.3.4"],
        "emails": ["b@example.com"], "urls": ["http://a.example.com/x"]}))
    assert {(r["kind"], r["value"]) for r in rows} == {
        ("host", "a.example.com"), ("ip", "1.2.3.4"),
        ("email", "b@example.com"), ("url", "http://a.example.com/x")}
    with pytest.raises(ValueError, match="not valid JSON"):
        parse_harvester_json("{bad")
    pairs = parse_harvester_xml_pairs(
        "<root><host><ip>1.2.3.4</ip><hostname>a.example.com</hostname>"
        "</host></root>")
    assert pairs == {"a.example.com": "1.2.3.4"}
    assert parse_harvester_xml_pairs("<broken") == {}


# --- (a) masscan: args + parsers + version quirk --------------------------

def test_masscan_version_parser_ignores_exit_code():
    # masscan --version exits 1 by design — the parser reads stdout
    # only; there is no exit-code parameter at all.
    assert parse_masscan_version("Masscan version 1.3.2 ( https://github.com/robertdavidgraham/masscan )") == "1.3.2"
    assert parse_masscan_version("something else") is None


def test_masscan_args_validation_and_flags():
    with pytest.raises(ValueError, match="at least one target"):
        build_masscan_args(targets=[], ports="22", rate=100.0,
                           banners=False, output_file="/tmp/o.json")
    with pytest.raises(ValueError, match="needs a ports spec"):
        build_masscan_args(targets=["192.168.1.1"], ports="  ", rate=100.0,
                           banners=False, output_file="/tmp/o.json")
    with pytest.raises(ValueError, match="--rate must be a positive"):
        build_masscan_args(targets=["192.168.1.1"], ports="22", rate=0,
                           banners=False, output_file="/tmp/o.json")
    # No cap: an enormous rate is accepted (user instruction — no limits).
    args = build_masscan_args(targets=["192.168.1.1"], ports="22",
                              rate=10000000.0, banners=True, exclude=["10.0.0.0/8"],
                              adapter_port=45000, output_file="/tmp/o.json")
    assert "--banners" in args and "--rate" in args
    assert args[args.index("--rate") + 1] == "10000000.0"
    assert args[args.index("--exclude") + 1] == "10.0.0.0/8"
    assert args[-2:] == ["-oJ", "/tmp/o.json"]
    assert "--adapter-port" in args


def test_masscan_adapter_port_deterministic_and_in_range():
    run_id = str(uuid.uuid4())
    assert adapter_port_for(run_id) == adapter_port_for(run_id)
    assert 40000 <= adapter_port_for(run_id) < 60000


def test_masscan_json_merges_banner_records_and_rejects_bad_rows():
    text = json.dumps([
        {"ip": "192.168.1.10", "timestamp": "1",
         "ports": [{"port": 80, "proto": "tcp", "status": "open",
                    "reason": "syn-ack", "ttl": 64}]},
        {"ip": "192.168.1.10", "timestamp": "2",
         "ports": [{"port": 80, "proto": "tcp", "status": "open",
                    "service": {"name": "http", "banner": "Server: nginx"}}]},
        {"ip": "192.168.1.11", "timestamp": "3",
         "ports": [{"port": 22, "proto": "tcp", "status": "open",
                    "reason": "syn-ack", "ttl": 64}]},
    ])
    rows = parse_masscan_json(text)
    assert {(r["ip"], r["port"]) for r in rows} == {
        ("192.168.1.10", 80), ("192.168.1.11", 22)}
    merged = next(r for r in rows if r["port"] == 80)
    assert merged["service_name"] == "http" and merged["banner"] == "Server: nginx"
    with pytest.raises(ValueError, match="must be a JSON array"):
        parse_masscan_json("{}")
    with pytest.raises(ValueError, match="missing 'ip'"):
        parse_masscan_json(json.dumps([{"ports": [{"port": 80, "proto": "tcp"}]}]))
    with pytest.raises(ValueError, match="bad port"):
        parse_masscan_json(json.dumps([
            {"ip": "1.2.3.4", "ports": [{"port": 99999, "proto": "tcp"}]}]))


def test_masscan_xml_parser():
    xml = ("<nmaprun><host><address addr='192.168.1.10' addrtype='ipv4'/>"
           "<ports><port protocol='tcp' portid='443'>"
           "<state state='open'/><service name='https'/></port>"
           "</ports></host></nmaprun>")
    rows = parse_masscan_xml(xml)
    assert rows == [{"ip": "192.168.1.10", "port": 443, "proto": "tcp",
                     "status": "open", "reason": None, "ttl": None,
                     "service_name": "https", "banner": None}]
    with pytest.raises(ValueError, match="not valid XML"):
        parse_masscan_xml("<broken")
    with pytest.raises(ValueError, match="root must be <nmaprun>"):
        parse_masscan_xml("<host></host>")


# --- (a) Amass / WhatWeb / Nikto -------------------------------------------

def test_amass_args_modes():
    args = build_amass_args(domain="example.com", output_file="/tmp/a.txt",
                            log_file="/tmp/a.log")
    assert "-passive" in args and "-brute" not in args
    args = build_amass_args(domain="example.com", output_file="/tmp/a.txt",
                            log_file="/tmp/a.log", passive=False, brute=True)
    assert "-brute" in args and "-passive" not in args
    args = build_amass_args(domain="example.com", output_file="/tmp/a.txt",
                            log_file="/tmp/a.log", active=True)
    assert "-active" in args


def test_amass_txt_parser_skips_blanks_and_dedups():
    assert parse_amass_txt("www.example.com\n\napi.example.com\nwww.example.com\n") == [
        "api.example.com", "www.example.com"]  # sorted + deduped


def test_whatweb_args_and_version_cleaning():
    with pytest.raises(ValueError, match="aggression must be 1, 2, 3 or 4"):
        build_whatweb_args(url="http://192.168.1.10", aggression=5,
                           output_file="/tmp/w.json")
    args = build_whatweb_args(url="http://192.168.1.10", aggression=3,
                              output_file="/tmp/w.json")
    assert args[-3:] == ["-a", "3", "http://192.168.1.10"]
    assert clean_version("3.12.3,") == "3.12.3"
    assert clean_version("nginx/1.18.0") == "nginx/1.18.0"


def test_whatweb_json_parser_bare_plugin_has_no_values():
    text = json.dumps([{
        "target": "http://192.168.1.10", "http_status": 200,
        "plugins": {
            "Server": {"string": ["nginx/1.18.0"]},
            "Python": {"version": ["3.12.3,"]},
            "Title": {},
        }}])
    plugins = parse_whatweb_json(text)
    by_name = {p["plugin"]: p for p in plugins}
    assert by_name["Server"]["values"] == {"string": ["nginx/1.18.0"]}
    assert by_name["Python"]["display"] == "3.12.3"  # trailing comma stripped
    assert by_name["Title"]["values"] == {}  # bare {} -> result only, no finding
    assert parse_whatweb_json("[]") == []
    with pytest.raises(ValueError, match="must be a JSON array"):
        parse_whatweb_json("{}")


NIKTO_XML = """<niktoscan><scandetails targetip="192.168.1.10"
targethostname="192.168.1.10" targetport="80" targetbanner="nginx"
errors="0" checks="7000">
<item id="999957" osvdbid="0" method="GET"><description>X-Frame-Options header is missing.</description><uri>/</uri><namelink>https://example.com/x</namelink></item>
<item id="999957" osvdbid="3233" method="GET"><description>SQL injection point found in parameter.</description><uri>/search?q=1</uri><namelink></namelink></item>
</scandetails></niktoscan>"""


def test_nikto_args_and_severity_rules():
    with pytest.raises(ValueError, match="invalid nikto tuning"):
        build_nikto_args(url="http://192.168.1.10", tuning="zzz",
                         output_file="/tmp/n.xml")
    args = build_nikto_args(url="http://192.168.1.10", tuning="89",
                            timeout=10, output_file="/tmp/n.xml")
    assert "-Tuning" in args and args[args.index("-Tuning") + 1] == "89"
    # Decided single-category table (brief §5): tuning 8/9/4 -> high.
    assert nikto_severity_for("anything at all", "8") == "high"
    assert nikto_severity_for("anything at all", "5") == "medium"
    assert nikto_severity_for("anything at all", "2") == "low"
    assert nikto_severity_for("anything at all", "1") == "info"
    # All-tuning runs use keyword rules (XML carries no category).
    assert nikto_severity_for("SQL injection point found", "") == "high"
    assert nikto_severity_for("Cross-site scripting vulnerability", "") == "medium"
    assert nikto_severity_for("Default file found", "") == "low"
    assert nikto_severity_for("X-Frame-Options header is missing.", "") == "info"


def test_nikto_xml_parser_loud_on_bad_input():
    details, items = parse_nikto_xml(NIKTO_XML)
    assert details["target_ip"] == "192.168.1.10"
    assert len(items) == 2 and items[1]["osvdbid"] == "3233"
    with pytest.raises(ValueError, match="no <scandetails>"):
        parse_nikto_xml("<niktoscan></niktoscan>")
    with pytest.raises(ValueError, match="not valid XML"):
        parse_nikto_xml("<broken")


# --- (a) Gobuster / ffuf ----------------------------------------------------

def test_gobuster_args_and_parsers():
    with pytest.raises(ValueError, match="unsupported gobuster mode"):
        build_gobuster_args(mode="s3", target="http://x", wordlist="/tmp/w",
                            output_file="/tmp/g.txt")
    args = build_gobuster_args(mode="dir", target="http://192.168.1.10",
                               wordlist="/tmp/w", threads=20,
                               extensions="php,html", output_file="/tmp/g.txt")
    assert args[:2] == ["gobuster", "dir"] and "-q" in args
    assert "--no-progress" in args
    rows = parse_gobuster_dir(
        "/admin (Status: 200) [Size: 1234]\n"
        "/login (Status: 301) [Size: 0] [--> /login/]\n"
        "Gobuster v3.8.2\n"
        "/.env (Status: 403) [Size: 512]\n")
    assert [(r["value"], r["extra"]["status"]) for r in rows] == [
        ("admin", 200), ("login", 301), (".env", 403)]
    assert rows[1]["extra"]["redirect"] == "/login/"
    rows = parse_gobuster_dns("www.example.com  93.184.216.34\napi.example.com  93.184.216.35\n")
    assert [(r["value"], r["extra"]["ip"]) for r in rows] == [
        ("www.example.com", "93.184.216.34"), ("api.example.com", "93.184.216.35")]
    assert _is_sensitive("admin") and _is_sensitive(".env")
    assert _is_sensitive("admin/users") and not _is_sensitive("about")


def test_ffuf_args_and_parser_kinds():
    with pytest.raises(ValueError, match="must contain the FUZZ keyword"):
        build_ffuf_args(url="http://192.168.1.10/", wordlist="/tmp/w",
                        output_file="/tmp/f.json")
    args = build_ffuf_args(url="http://FUZZ.example.com/", wordlist="/tmp/w",
                           output_file="/tmp/f.json")
    assert "-ac" in args and "-noninteractive" in args  # -ac defaults ON
    args = build_ffuf_args(url="http://192.168.1.10/FUZZ", wordlist="/tmp/w",
                           auto_calibrate=False, output_file="/tmp/f.json")
    assert "-ac" not in args
    text = json.dumps({"kind": "ffufscan", "results": [
        {"input": {"FUZZ": "admin"}, "status": 200, "length": 1234,
         "words": 10, "lines": 5, "url": "http://192.168.1.10/admin",
         "host": "192.168.1.10", "duration": 100, "content-type": "text/html"},
        {"input": {"FUZZ": "id"}, "status": 200, "length": 99,
         "words": 2, "lines": 1, "url": "http://192.168.1.10/search?id=1",
         "host": "192.168.1.10", "duration": 50, "content-type": "text/html"},
        {"input": {"FUZZ": "www"}, "status": 200, "length": 10,
         "words": 1, "lines": 1, "url": "http://www.example.com/",
         "host": "www.example.com", "duration": 10, "content-type": "text/html"},
    ]})
    rows = parse_ffuf_json(text)
    assert [(r["kind"], r["value"]) for r in rows] == [
        ("path", "admin"), ("param", "?id="), ("host", "www")]
    with pytest.raises(ValueError, match="must be an object with a 'results' list"):
        parse_ffuf_json("{}")


# --- (a) SNMP / ZMap --------------------------------------------------------

def test_snmp_args_and_parsers():
    args = build_onesixtyone_args(communities_file="/tmp/c.txt",
                                  host="192.168.1.10")
    assert args == ["onesixtyone", "-c", "/tmp/c.txt", "-w", "5", "192.168.1.10"]
    with pytest.raises(ValueError, match="unsupported SNMP version"):
        build_snmpwalk_args(community="public", host="192.168.1.10", version="9")
    args = build_snmpwalk_args(community="public", host="192.168.1.10",
                               version="2c")
    assert args[:5] == ["snmpwalk", "-v2c", "-c", "public", "-t"]
    # The community string itself is NEVER returned by the parser.
    hits = parse_onesixtyone_output(
        "Scanning 1 hosts, 2 communities\n"
        "192.168.1.10 [public] Linux nas 5.10.0\n"
        "Error in sendto: No route to host\n"
        "192.168.1.11 [secret123] \n")
    assert len(hits) == 2
    assert hits[0]["host"] == "192.168.1.10"
    assert hits[0]["is_default"] is True
    assert hits[0]["community_fingerprint"] == community_fingerprint("public")
    assert "public" not in json.dumps(hits)
    assert hits[1]["is_default"] is False  # 'secret123' is not a default
    # ('private' IS a default — DEFAULT_COMMUNITIES is ("public", "private").)
    assert community_fingerprint("public") == community_fingerprint("public")
    assert community_fingerprint("public") != community_fingerprint("private")
    rows = parse_snmpwalk_output(
        "1.3.6.1.2.1.1.1.0 Linux nas 5.10.0\n"
        "1.3.6.1.2.1.1.5.0 nas\n"
        "Timeout: No Response from 192.168.1.10\n")
    assert [(r["oid"], r["value"]) for r in rows] == [
        ("1.3.6.1.2.1.1.1.0", "Linux nas 5.10.0"),
        ("1.3.6.1.2.1.1.5.0", "nas")]
    # Real Net-SNMP -On output prefixes every OID with a leading dot.
    rows = parse_snmpwalk_output(
        ".1.3.6.1.2.1.1.1.0 \"EPSON Built-in Print Server\"\n"
        ".1.3.6.1.2.1.1.5.0 \"EpsonStylusOfficeBX525WD-69EDC2\"\n"
        ".1.3.6.1.2.1.1.2.0 .1.3.6.1.4.1.1248.1.1.2.1.3.5.69.69.80.83.50\n")
    assert [(r["oid"], r["value"]) for r in rows] == [
        ("1.3.6.1.2.1.1.1.0", '"EPSON Built-in Print Server"'),
        ("1.3.6.1.2.1.1.5.0", '"EpsonStylusOfficeBX525WD-69EDC2"'),
        ("1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.1248.1.1.2.1.3.5.69.69.80.83.50")]


def test_zmap_args_and_parser():
    with pytest.raises(ValueError, match="at least one target"):
        build_zmap_args(targets=[], ports="22", rate=None,
                        blacklist_file="/tmp/b.txt", output_file="/tmp/z.json")
    args = build_zmap_args(targets=["192.168.1.0/24"], ports="22", rate=10000,
                           blacklist_file="/tmp/b.txt", output_file="/tmp/z.json")
    assert "--blacklist-file" in args and "-O" in args and args[args.index("-O") + 1] == "json"
    text = "\n".join([
        json.dumps({"saddr": "192.168.1.10", "daddr": "192.168.1.1",
                    "sport": 22, "dport": 40000, "success": 1, "ttl": 64,
                    "classification": "synack", "timestamp-str": "2026-11-29T00:00:00Z"}),
        json.dumps({"saddr": "192.168.1.11", "daddr": "192.168.1.1",
                    "sport": 22, "dport": 40001, "success": 0, "ttl": 0,
                    "classification": "rst", "timestamp-str": "2026-11-29T00:00:00Z"}),
    ])
    rows = parse_zmap_json(text)
    assert rows == [{"ip": "192.168.1.10", "port": 22, "proto": "tcp",
                     "ttl": 64, "classification": "synack",
                     "timestamp": "2026-11-29T00:00:00Z"}]
    with pytest.raises(ValueError, match="zmap JSON line 2 is not valid JSON"):
        parse_zmap_json("{}\n{bad")
    with pytest.raises(ValueError, match="bad 'sport'"):
        parse_zmap_json(json.dumps({"saddr": "1.2.3.4", "sport": 0, "success": 1}))

# --- (b) fake-binary end-to-end runs -----------------------------------------

FAKE_HARVESTER = '''#!/usr/bin/env python3
import json, os, sys
argv = sys.argv[1:]
stem = argv[argv.index("-f") + 1]
mode = os.environ.get("FAKE_HARVESTER_MODE", "ok")
if mode == "fail":
    lines = [{"type": "summary", "source_executions": [
        {"source": "crtsh", "status": "failed", "stop_reason": "timeout"},
        {"source": "urlscan", "status": "skipped"}]}]
else:
    lines = [
        {"type": "hostname", "value": "www.example.com", "sources": ["crtsh"]},
        {"type": "email", "value": "admin@example.com", "sources": ["crtsh"]},
        {"type": "ip", "value": "93.184.216.34", "sources": ["crtsh"]},
        {"type": "summary", "source_executions": [
            {"source": "crtsh", "status": "ok"}]},
    ]
with open(os.path.splitext(stem)[0] + ".jsonl", "w") as f:
    # ^ the real theHarvester derives its output names from -f via
    # splitext — a dotted stem makes it write elsewhere (live bug
    # 2026-11-29). The fake replicates that so the runner's stem
    # must stay dot-free.
    for obj in lines:
        f.write(json.dumps(obj) + "\\n")
'''

FAKE_AMASS = '''#!/usr/bin/env python3
import os, sys
argv = sys.argv[1:]
out = argv[argv.index("-o") + 1]
mode = os.environ.get("FAKE_AMASS_MODE", "ok")
text = "" if mode == "empty" else "www.example.com\\napi.example.com\\n"
with open(out, "w") as f:
    f.write(text)
'''

FAKE_WHATWEB = '''#!/usr/bin/env python3
import json, sys
argv = sys.argv[1:]
out = argv[argv.index("--log-json") + 1]
data = [{"target": "http://192.168.1.10", "http_status": 200, "plugins": {
    "Server": {"string": ["nginx/1.18.0"]},
    "Title": {},
}}]
with open(out, "w") as f:
    json.dump(data, f)
'''

FAKE_NIKTO = '''#!/usr/bin/env python3
import os, sys
argv = sys.argv[1:]
out = argv[argv.index("-o") + 1]
if os.environ.get("FAKE_NIKTO_MODE") == "no-output":
    sys.exit(0)
if os.environ.get("FAKE_NIKTO_MODE") == "dup-values":
    # Regression (live 2026-11-29): three distinct findings sharing
    # method+URI+check-id — the old value ``GET /`` collided on the
    # (run_id, kind, value, source) unique constraint and crashed the
    # run, leaving it stuck ``running``.
    xml = """<niktoscan><scandetails targetip="192.168.1.10"
targethostname="192.168.1.10" targetport="80" targetbanner="nginx"
errors="0" checks="7000">
<item id="013587" osvdbid="0" method="GET"><description>/: Suggested security header missing: permissions-policy.</description><uri>/</uri><namelink></namelink></item>
<item id="013587" osvdbid="0" method="GET"><description>/: Suggested security header missing: content-security-policy.</description><uri>/</uri><namelink></namelink></item>
<item id="013587" osvdbid="0" method="GET"><description>/: Suggested security header missing: strict-transport-security.</description><uri>/</uri><namelink></namelink></item>
</scandetails></niktoscan>"""
    with open(out, "w") as f:
        f.write(xml)
    sys.exit(0)
xml = """<niktoscan><scandetails targetip="192.168.1.10"
targethostname="192.168.1.10" targetport="80" targetbanner="nginx"
errors="0" checks="7000">
<item id="1" osvdbid="0" method="GET"><description>X-Frame-Options header is missing.</description><uri>/</uri><namelink>https://example.com/x</namelink></item>
<item id="2" osvdbid="3233" method="GET"><description>SQL injection point found in parameter.</description><uri>/search?q=1</uri><namelink></namelink></item>
</scandetails></niktoscan>"""
with open(out, "w") as f:
    f.write(xml)
'''

FAKE_GOBUSTER = '''#!/usr/bin/env python3
import os, sys
argv = sys.argv[1:]
out = argv[argv.index("-o") + 1]
if os.environ.get("FAKE_GOBUSTER_MODE") == "wildcard":
    sys.stderr.write("Error: the server returned the same IP for every domain\\n")
    sys.exit(1)
with open(out, "w") as f:
    f.write("/admin (Status: 200) [Size: 1234]\\n")
    f.write("/about (Status: 200) [Size: 99]\\n")
'''

FAKE_FFUF = '''#!/usr/bin/env python3
import json, sys
argv = sys.argv[1:]
out = argv[argv.index("-o") + 1]
data = {"kind": "ffufscan", "results": [
    {"input": {"FUZZ": "admin"}, "status": 200, "length": 1234,
     "words": 10, "lines": 5, "url": "http://192.168.1.10/admin",
     "host": "192.168.1.10", "duration": 100, "content-type": "text/html"},
]}
with open(out, "w") as f:
    json.dump(data, f)
'''

FAKE_ONESIXTYONE = '''#!/usr/bin/env python3
import sys
print("Scanning 1 hosts, 2 communities")
print("192.168.1.10 [public] Linux nas 5.10.0")
'''

FAKE_SNMPWALK = '''#!/usr/bin/env python3
# Real Net-SNMP -On output prefixes OIDs with a leading dot.
print(".1.3.6.1.2.1.1.1.0 Linux nas 5.10.0")
print(".1.3.6.1.2.1.1.5.0 nas")
print(".1.3.6.1.2.1.1.2.0 1.3.6.1.4.1.8072.3.2.10")
'''

FAKE_MASSCAN = '''#!/usr/bin/env python3
import json, os, sys
argv = sys.argv[1:]
out = argv[argv.index("-oJ") + 1]
mode = os.environ.get("FAKE_MASSCAN_MODE", "a")
if mode == "a":
    data = [
        {"ip": "192.168.1.10", "timestamp": "1", "ports": [
            {"port": 22, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64},
            {"port": 80, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64}]},
        {"ip": "192.168.1.11", "timestamp": "1", "ports": [
            {"port": 443, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64}]},
    ]
else:
    data = [
        {"ip": "192.168.1.10", "timestamp": "2", "ports": [
            {"port": 22, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64}]},
    ]
with open(out, "w") as f:
    json.dump(data, f)
'''

FAKE_ZMAP = '''#!/usr/bin/env python3
import json, sys
argv = sys.argv[1:]
out = argv[argv.index("-o") + 1]
lines = [
    {"saddr": "192.168.1.10", "daddr": "192.168.1.1", "sport": 22,
     "dport": 40000, "success": 1, "ttl": 64, "classification": "synack",
     "timestamp-str": "2026-11-29T00:00:00Z"},
    {"saddr": "192.168.1.11", "daddr": "192.168.1.1", "sport": 22,
     "dport": 40001, "success": 0, "ttl": 0, "classification": "rst",
     "timestamp-str": "2026-11-29T00:00:00Z"},
]
with open(out, "w") as f:
    for obj in lines:
        f.write(json.dumps(obj) + "\\n")
'''

FAKE_ZMAP_HANG = '''#!/usr/bin/env python3
import time
time.sleep(30)
'''


def test_harvester_run_happy_path(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-harvester", FAKE_HARVESTER)
    monkeypatch.setenv("HARVESTER_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("harvester", "example.com",
                       {"sources": ["crtsh"], "limit": 500, "dns_lookup": False})
    out = run_harvester_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    row = _run_row("harvester", run_id)
    assert row.status == "completed"
    assert row.emails_found == 1 and row.hosts_found == 1 and row.ips_found == 1
    rows = _results("harvester", run_id)
    assert {(r.kind, r.value) for r in rows} == {
        ("host", "www.example.com"), ("email", "admin@example.com"),
        ("ip", "93.184.216.34")}


def test_harvester_run_exit_zero_all_sources_failed_is_loud_failure(db, tmp_path, monkeypatch):
    # The nasty case: theHarvester exits 0 even when every source
    # failed — the JSONL summary, not the exit code, decides.
    fake = _write_script(tmp_path / "fake-harvester", FAKE_HARVESTER)
    monkeypatch.setenv("HARVESTER_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    monkeypatch.setenv("FAKE_HARVESTER_MODE", "fail")
    run_id = _make_run("harvester", "example.com",
                       {"sources": ["crtsh", "urlscan"], "limit": 500})
    out = run_harvester_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "failed", out
    row = _run_row("harvester", run_id)
    assert row.status == "failed"
    assert "every source failed" in (row.error or "")


def test_amass_run_happy_path_and_zero_results(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-amass", FAKE_AMASS)
    monkeypatch.setenv("AMASS_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("amass", "example.com", {})
    out = run_amass_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    rows = _results("amass", run_id)
    assert [r.value for r in rows] == ["api.example.com", "www.example.com"]
    assert all(r.extra.get("ips") is not None for r in rows)
    # Zero results is COMPLETED with an honest note, not a failure
    # (the probe sandbox broke Amass's HTTP/DNS clients — a 0 must
    # be re-verified live, not hidden).
    monkeypatch.setenv("FAKE_AMASS_MODE", "empty")
    run_id2 = _make_run("amass", "example.com", {})
    out = run_amass_run(run_id2, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    row = _run_row("amass", run_id2)
    assert "0 subdomains" in (row.progress_note or "")


def test_whatweb_run_stores_results_and_info_findings(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-whatweb", FAKE_WHATWEB)
    monkeypatch.setenv("WHATWEB_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("whatweb", "http://192.168.1.10", {"aggression": 1})
    out = run_whatweb_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    rows = _results("whatweb", run_id)
    assert len(rows) == 2  # Server (with values) + Title (bare {})
    findings = _findings("whatweb")
    assert len(findings) == 1  # only the plugin WITH a value becomes a finding
    assert findings[0].severity == "info"
    assert findings[0].name == "Server nginx/1.18.0 detected"
    assert findings[0].host == "192.168.1.10" and findings[0].port == 80


def test_nikto_run_happy_path_and_exit_zero_no_output(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-nikto", FAKE_NIKTO)
    monkeypatch.setenv("NIKTO_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("nikto", "http://192.168.1.10", {})
    out = run_nikto_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    rows = _results("nikto", run_id)
    assert len(rows) == 2
    findings = _findings("nikto")
    assert len(findings) == 2
    by_template = {f.template_id: f for f in findings}
    # Keyword severity (all-tuning run): SQLi -> high, header -> info.
    assert by_template["OSVDB-3233"].severity == "high"
    assert by_template["nikto-1"].severity == "info"
    assert by_template["OSVDB-3233"].reference == "/search?q=1"
    # Nikto findings carry no CVSS anywhere (the model has no cvss
    # column — CVSS comes from NVD at report time, and Nikto items
    # have no CVE to look up): the finding dict must not invent one.
    assert not hasattr(findings[0], "cvss_score")
    # Exit 0 with no XML is a loud failure (invalid -Format exits 0).
    monkeypatch.setenv("FAKE_NIKTO_MODE", "no-output")
    run_id2 = _make_run("nikto", "http://192.168.1.10", {})
    out = run_nikto_run(run_id2, db_factory=SessionLocal)
    assert out["status"] == "failed", out
    assert "wrote no XML output" in (_run_row("nikto", run_id2).error or "")


def test_nikto_run_same_uri_distinct_findings_all_store(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-nikto", FAKE_NIKTO)
    monkeypatch.setenv("NIKTO_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    monkeypatch.setenv("FAKE_NIKTO_MODE", "dup-values")
    run_id = _make_run("nikto", "http://192.168.1.10", {})
    out = run_nikto_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    rows = _results("nikto", run_id)
    assert len(rows) == 3  # all three header findings stored, not 1
    assert len({r.value for r in rows}) == 3
    findings = _findings("nikto")
    assert len(findings) == 3


def test_gobuster_run_happy_path_and_wildcard_abort(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-gobuster", FAKE_GOBUSTER)
    monkeypatch.setenv("GOBUSTER_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("gobuster", "http://192.168.1.10",
                       {"mode": "dir", "wordlist": "default", "threads": 10})
    out = run_gobuster_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    rows = _results("gobuster", run_id)
    assert [r.value for r in rows] == ["about", "admin"]
    findings = _findings("gobuster")
    assert len(findings) == 1  # /admin is a sensitive path -> low finding
    assert findings[0].severity == "low"
    assert findings[0].name == "Sensitive path found: /admin"
    monkeypatch.setenv("FAKE_GOBUSTER_MODE", "wildcard")
    run_id2 = _make_run("gobuster", "http://192.168.1.10",
                        {"mode": "dns", "wordlist": "default"})
    out = run_gobuster_run(run_id2, db_factory=SessionLocal)
    assert out["status"] == "failed", out
    assert "wildcard" in (_run_row("gobuster", run_id2).error or "").lower()


def test_ffuf_run_happy_path(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-ffuf", FAKE_FFUF)
    monkeypatch.setenv("FFUF_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("ffuf", "http://192.168.1.10/FUZZ",
                       {"wordlist": "default", "threads": 10})
    out = run_ffuf_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    rows = _results("ffuf", run_id)
    assert [(r.kind, r.value) for r in rows] == [("path", "admin")]
    assert rows[0].extra["status"] == 200


def test_snmp_run_sweep_walk_and_redaction(db, tmp_path, monkeypatch):
    one = _write_script(tmp_path / "fake-onesixtyone", FAKE_ONESIXTYONE)
    walk = _write_script(tmp_path / "fake-snmpwalk", FAKE_SNMPWALK)
    monkeypatch.setenv("ONESIXTYONE_PATH", one)
    monkeypatch.setenv("SNMPWALK_PATH", walk)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("snmp", "192.168.1.10",
                       {"use_default_communities": True})
    out = run_snmp_run(run_id, db_factory=SessionLocal,
                       secrets={"communities": ["public"]})
    assert out["status"] == "completed", out
    rows = _results("snmp", run_id)
    kinds = {r.kind for r in rows}
    assert "community" in kinds and "oid" in kinds  # the walk RAN (regression:
    # an earlier build redacted stdout before parsing, so the
    # fingerprint never matched and the walk never happened)
    comm = next(r for r in rows if r.kind == "community")
    assert comm.extra["community_fingerprint"] == community_fingerprint("public")
    assert comm.extra["is_default"] is True
    assert "public" not in json.dumps([r.extra for r in rows])
    findings = _findings("snmp")
    assert len(findings) == 1
    assert findings[0].severity == "high"  # default community works
    assert findings[0].host == "192.168.1.10" and findings[0].port == 161
    assert "public" not in (findings[0].description or "")
    # Inventory enrichment: Device created with SNMP fields, and the
    # run row stores fingerprints only — never the string.
    db = SessionLocal()
    try:
        dev = db.query(Device).filter(Device.ip == "192.168.1.10").first()
        assert dev is not None and dev.snmp_sysdescr == "Linux nas 5.10.0"
        assert dev.snmp_sysname == "nas"
    finally:
        db.close()
    row = _run_row("snmp", run_id)
    assert "public" not in json.dumps(row.options or {})
    # Fingerprints only (public + the well-known defaults the run asked
    # for) — never the strings.
    assert community_fingerprint("public") in row.options["community_fingerprints"]


def test_snmp_run_no_communities_is_loud_failure(db, tmp_path, monkeypatch):
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("snmp", "192.168.1.10", {})
    out = run_snmp_run(run_id, db_factory=SessionLocal, secrets=None)
    assert out["status"] == "failed", out
    assert "no SNMP community strings supplied" in (
        _run_row("snmp", run_id).error or "")


def _make_masscan_scan(targets, ports, rate=100.0):
    db = SessionLocal()
    try:
        scan = Scan(scan_type="masscan", targets=list(targets), ports=ports,
                    status=ScanStatus.PENDING, masscan_rate=rate,
                    masscan_banners=False,
                    expanded_targets=list(targets))
        db.add(scan)
        db.commit()
        return str(scan.id)
    finally:
        db.close()


def _port_state(ip, port):
    db = SessionLocal()
    try:
        dev = db.query(Device).filter(Device.ip == ip).first()
        if dev is None:
            return None
        p = db.query(Port).filter(Port.device_id == dev.id,
                                  Port.port == port).first()
        return (dev.status, p.state if p else None)
    finally:
        db.close()


def test_masscan_run_upserts_and_never_closes_ports(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-masscan", FAKE_MASSCAN)
    monkeypatch.setenv("MASSCAN_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    # Run A finds .10:22+80 and .11:443.
    scan_a = _make_masscan_scan(["192.168.1.10", "192.168.1.11"], "22,80,443")
    out = run_masscan_scan(scan_a, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    assert _port_state("192.168.1.10", 22) == ("active", "open")
    assert _port_state("192.168.1.10", 80) == ("active", "open")
    assert _port_state("192.168.1.11", 443) == ("active", "open")
    # Run B (same targets, ports 22 only) sees .10:22 only. Masscan
    # mode must NOT close .10:80 and must NOT mark .11 inactive —
    # masscan reports no negative evidence.
    monkeypatch.setenv("FAKE_MASSCAN_MODE", "b")
    scan_b = _make_masscan_scan(["192.168.1.10", "192.168.1.11"], "22")
    out = run_masscan_scan(scan_b, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    assert _port_state("192.168.1.10", 80) == ("active", "open")
    assert _port_state("192.168.1.11", 443) == ("active", "open")
    db = SessionLocal()
    try:
        dev = db.query(Device).filter(Device.ip == "192.168.1.11").first()
        assert dev.status == "active"
    finally:
        db.close()


def test_zmap_run_only_success_rows_and_hang_timeout(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-zmap", FAKE_ZMAP)
    monkeypatch.setenv("ZMAP_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    scan_id = _make_masscan_scan(["192.168.1.10"], "22")  # same shape; retarget below
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
        scan.scan_type = "zmap"
        db.commit()
    finally:
        db.close()
    out = run_zmap_scan(scan_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    assert _port_state("192.168.1.10", 22) == ("active", "open")
    assert _port_state("192.168.1.11", 22) is None  # success==0 row ignored
    # ZMap hangs even with -t: the hard timeout must kill it (2 s here).
    # 1.10.1 item 7: the timeout comes from the Settings key
    # `zmap_timeout_seconds` (the MASSCAN/ZMAP_TIMEOUT_SECONDS env
    # vars are no longer read — the shipped compose default of 1800
    # killed the user's 44-minute masscan run).
    hang = _write_script(tmp_path / "fake-zmap-hang", FAKE_ZMAP_HANG)
    monkeypatch.setenv("ZMAP_PATH", hang)
    from backend.app.models import Setting
    s = SessionLocal()
    try:
        s.add(Setting(key="zmap_timeout_seconds", value="2"))
        s.commit()
    finally:
        s.close()
    scan_id2 = _make_masscan_scan(["192.168.1.10"], "22")
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == uuid.UUID(scan_id2)).first()
        scan.scan_type = "zmap"
        db.commit()
    finally:
        db.close()
    started = time.monotonic()
    out = run_zmap_scan(scan_id2, db_factory=SessionLocal)
    assert time.monotonic() - started < 20, "zmap hang must be cut off by timeout"
    assert out["status"] == "failed", out
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == uuid.UUID(scan_id2)).first()
        assert scan.status == ScanStatus.FAILED
    finally:
        db.close()

# --- (c) router RBAC + import + scan-engine endpoints -----------------------

CREATE_PAYLOADS = {
    # NOTE: harvester/amass targets are LAN IPs here, not domains:
    # this VM's DNS returns 198.18.241.x for every public name and
    # scope.enforce blocks that benchmarking range. Live DNS resolves
    # real domains normally; the router path is identical either way.
    "harvester": {"target": "192.168.1.10",
                  "options": {"sources": ["crtsh"], "limit": 10}},
    "amass": {"target": "192.168.1.10", "options": {}},
    "whatweb": {"target": "http://192.168.1.10", "options": {}},
    "nikto": {"target": "http://192.168.1.10", "options": {}},
    "gobuster": {"target": "http://192.168.1.10",
                 "options": {"mode": "dir", "wordlist": "default"}},
    "ffuf": {"target": "http://192.168.1.10/FUZZ",
             "options": {"wordlist": "default"}},
    "snmp": {"target": "192.168.1.10",
             "options": {"use_default_communities": True},
             "communities": ["public"]},
}


@pytest.mark.parametrize("slug", TABLE_ENGINES)
def test_table_engine_rbac_matrix(client, auth_headers, slug):
    junior = _make_user_headers(client, auth_headers, f"jun-{slug}", "junior")
    senior = _make_user_headers(client, auth_headers, f"sen-{slug}", "senior")
    _enable_engine(client, auth_headers, slug)
    base = f"/api/v1/{slug}"
    # Unauthenticated: 401.
    assert client.get(f"{base}/runs").status_code == 401
    # Junior: view only.
    r = client.get(f"{base}/runs", headers=junior)
    assert r.status_code == 200, r.text
    assert isinstance(r.json(), list)
    r = client.post(f"{base}/runs", json=CREATE_PAYLOADS[slug], headers=junior)
    assert r.status_code == 403, r.text
    # Senior: run.
    r = client.post(f"{base}/runs", json=CREATE_PAYLOADS[slug], headers=senior)
    assert r.status_code == 201, r.text
    assert r.json()["status"] == "pending"
    assert r.json()["target"] == CREATE_PAYLOADS[slug]["target"]


@pytest.mark.parametrize("slug", TABLE_ENGINES)
def test_table_engine_create_refuses_when_disabled(client, auth_headers, slug):
    senior = _make_user_headers(client, auth_headers, f"sen2-{slug}", "senior")
    r = client.post(f"/api/v1/{slug}/runs", json=CREATE_PAYLOADS[slug],
                    headers=senior)
    assert r.status_code == 403, r.text
    assert "disabled" in r.text


@pytest.mark.parametrize("slug", ["masscan", "zmap"])
def test_scan_engine_rbac_and_create(client, auth_headers, slug):
    junior = _make_user_headers(client, auth_headers, f"jun-{slug}", "junior")
    senior = _make_user_headers(client, auth_headers, f"sen-{slug}", "senior")
    _enable_engine(client, auth_headers, slug)
    base = f"/api/v1/{slug}-runs"
    assert client.get(base).status_code == 401
    r = client.get(base, headers=junior)
    assert r.status_code == 200, r.text
    payload = {"targets": ["192.168.1.10"], "ports": "22", "rate": 100}
    r = client.post(base, json=payload, headers=junior)
    assert r.status_code == 403, r.text
    r = client.post(base, json=payload, headers=senior)
    assert r.status_code == 201, r.text
    assert r.json()["scan_type"] == slug
    assert r.json()["status"] == "pending"


def test_masscan_create_refuses_oversized_public_range(client, auth_headers):
    senior = _make_user_headers(client, auth_headers, "sen-masscan-big", "senior")
    _enable_engine(client, auth_headers, "masscan")
    # 8.8.8.0/21 expands to 2,048 hosts — over the 1024-host cap.
    r = client.post("/api/v1/masscan-runs",
                    json={"targets": ["8.8.8.0/21"], "ports": "22", "rate": 100},
                    headers=senior)
    assert r.status_code == 400, r.text
    # A single public IP is fine (public checks were removed 2026-11-29).
    r = client.post("/api/v1/masscan-runs",
                    json={"targets": ["8.8.8.8"], "ports": "22", "rate": 100},
                    headers=senior)
    assert r.status_code == 201, r.text


def test_scans_endpoint_rejects_masscan_and_zmap(client, auth_headers):
    # masscan/zmap scans must be created via their own routers.
    for slug in ("masscan", "zmap"):
        r = client.post("/api/v1/scans", json={
            "scan_type": slug, "targets": ["192.168.1.10"], "ports": "22"},
            headers=auth_headers)
        assert r.status_code == 400, r.text
        assert slug in r.text


def test_restart_dispatches_by_scan_type(client, auth_headers):
    # A completed masscan row restarted via /scans/{id}/restart must
    # re-enqueue run_masscan (not run_scan): the row leaves COMPLETED.
    db = SessionLocal()
    try:
        scan = Scan(scan_type="masscan", targets=["192.168.1.10"], ports="22",
                    status=ScanStatus.COMPLETED, masscan_rate=100.0,
                    expanded_targets=["192.168.1.10"])
        db.add(scan)
        db.commit()
        scan_id = str(scan.id)
    finally:
        db.close()
    r = client.post(f"/api/v1/scans/{scan_id}/restart", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] != "completed"


def test_harvester_import_round_trip_and_malformed(client, auth_headers):
    senior = _make_user_headers(client, auth_headers, "sen-harv-imp", "senior")
    _enable_engine(client, auth_headers, "harvester")
    jsonl = "\n".join([
        json.dumps({"type": "hostname", "value": "www.example.com",
                    "sources": ["crtsh"]}),
        json.dumps({"type": "email", "value": "a@example.com",
                    "sources": ["crtsh"]}),
        "garbage line is skipped, not fatal",
    ])
    r = client.post("/api/v1/harvester/import",
                    files={"file": ("out.jsonl", jsonl.encode())},
                    headers=senior)
    assert r.status_code == 201, r.text
    assert r.json()["status"] == "completed"
    assert r.json()["results_count"] == 2
    assert r.json()["hosts_found"] == 1 and r.json()["emails_found"] == 1
    # Wrong extension is a loud 400 naming the problem.
    r = client.post("/api/v1/harvester/import",
                    files={"file": ("out.txt", jsonl.encode())}, headers=senior)
    assert r.status_code == 400 and "json" in r.text.lower()
    # Invalid .json is a loud 400.
    r = client.post("/api/v1/harvester/import",
                    files={"file": ("out.json", b"{not json")}, headers=senior)
    assert r.status_code == 400, r.text
    # WhatWeb import of non-JSON is a loud 400.
    _enable_engine(client, auth_headers, "whatweb")
    r = client.post("/api/v1/whatweb/import",
                    files={"file": ("out.json", b"not json at all")},
                    headers=senior)
    assert r.status_code == 400, r.text
    # SNMP import with no recognisable results is a loud 400.
    _enable_engine(client, auth_headers, "snmp")
    r = client.post("/api/v1/snmp/import",
                    files={"file": ("out.txt", b"nothing to see here\n")},
                    headers=senior)
    assert r.status_code == 400 and "no SNMP results" in r.text


def test_nikto_import_same_uri_distinct_findings_all_store(client, auth_headers):
    # Regression (live 2026-11-29): the import parser built values as
    # "GET /" only, so three distinct header findings collapsed to
    # one stored row while results_count said 3.
    senior = _make_user_headers(client, auth_headers, "sen-nik-imp", "senior")
    _enable_engine(client, auth_headers, "nikto")
    xml = """<niktoscan><scandetails targetip="192.168.1.10"
targethostname="192.168.1.10" targetport="80" targetbanner="nginx"
errors="0" checks="7000">
<item id="013587" osvdbid="0" method="GET"><description>/: Suggested security header missing: permissions-policy.</description><uri>/</uri><namelink></namelink></item>
<item id="013587" osvdbid="0" method="GET"><description>/: Suggested security header missing: content-security-policy.</description><uri>/</uri><namelink></namelink></item>
<item id="013587" osvdbid="0" method="GET"><description>/: Suggested security header missing: strict-transport-security.</description><uri>/</uri><namelink></namelink></item>
</scandetails></niktoscan>"""
    r = client.post("/api/v1/nikto/import?target=http://192.168.1.10",
                    files={"file": ("out.xml", xml.encode())}, headers=senior)
    assert r.status_code == 201, r.text
    assert r.json()["results_count"] == 3, r.json()
    run_id = r.json()["id"]
    rows = client.get(f"/api/v1/nikto/runs/{run_id}/results",
                      headers=senior).json()
    assert len(rows) == 3
    assert len({row["value"] for row in rows}) == 3


def test_masscan_import_malformed_json_is_400(client, auth_headers):
    senior = _make_user_headers(client, auth_headers, "sen-ms-imp", "senior")
    _enable_engine(client, auth_headers, "masscan")
    r = client.post("/api/v1/masscan-runs/import",
                    files={"file": ("out.json", b"{bad json")}, headers=senior)
    assert r.status_code == 400, r.text
    good = json.dumps([{"ip": "192.168.1.10", "ports": [
        {"port": 22, "proto": "tcp", "status": "open", "reason": "syn-ack",
         "ttl": 64}]}])
    r = client.post("/api/v1/masscan-runs/import",
                    files={"file": ("out.json", good.encode())}, headers=senior)
    assert r.status_code == 201, r.text
    assert r.json()["ports_found"] >= 1


# --- (c) migration 0027 round-trip ------------------------------------------

def _load_migration(name: str):
    import importlib.util
    path = Path(__file__).resolve().parents[1] / "backend" / "alembic" / "versions" / name
    spec = importlib.util.spec_from_file_location(f"mig_{path.stem}", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_0027_up_down_up_on_sqlite():
    from sqlalchemy import text as sa_text
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    mod = _load_migration("0027_engines_1_10.py")
    assert mod.revision == "0027" and mod.down_revision == "0026"
    engine = create_engine("sqlite://")

    def run(direction):
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with ctx.begin_transaction(_per_migration=True):
                with Operations.context(ctx):
                    getattr(mod, direction)()

    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE roles (id CHAR(32) PRIMARY KEY, name VARCHAR(100), "
            "permissions JSON)"))
        conn.execute(sa_text(
            "CREATE TABLE scans (id CHAR(32) PRIMARY KEY)"))
        # Built-in roles (pre-backfill keys) + one custom role.
        conn.execute(sa_text(
            "INSERT INTO roles (id, name, permissions) VALUES "
            "('11111111111111111111111111111111', 'junior', '[]'),"
            "('22222222222222222222222222222222', 'senior', '[]'),"
            "('33333333333333333333333333333333', 'custom-ops', '[\"scans.view\"]')"))
    run("upgrade")
    tables = set(inspect(engine).get_table_names())
    expected = {"harvester_runs", "harvester_results", "amass_runs",
                "amass_subdomains", "whatweb_runs", "whatweb_results",
                "nikto_runs", "nikto_results", "gobuster_runs",
                "gobuster_results", "ffuf_runs", "ffuf_results",
                "snmp_runs", "snmp_results"}
    assert expected <= tables
    cols = {c["name"] for c in inspect(engine).get_columns("scans")}
    assert {"masscan_rate", "masscan_banners", "masscan_output"} <= cols
    with engine.connect() as conn:
        perms = {r[0]: json.loads(r[1]) for r in conn.execute(
            sa_text("SELECT name, permissions FROM roles"))}
    assert set(perms["junior"]) == {f"{s}.view" for s in ALL_ENGINES}
    assert len(perms["junior"]) == 9
    assert len(perms["senior"]) == 63  # 9 engines x 7 actions
    assert "harvester.run" in perms["senior"] and "zmap.delete" in perms["senior"]
    assert perms["custom-ops"] == ["scans.view"]  # custom roles untouched
    run("downgrade")
    tables = set(inspect(engine).get_table_names())
    assert not (expected & tables)
    cols = {c["name"] for c in inspect(engine).get_columns("scans")}
    assert not ({"masscan_rate", "masscan_banners", "masscan_output"} & cols)
    with engine.connect() as conn:
        perms = {r[0]: json.loads(r[1]) for r in conn.execute(
            sa_text("SELECT name, permissions FROM roles"))}
    assert perms["junior"] == [] and perms["senior"] == []
    run("upgrade")
    tables = set(inspect(engine).get_table_names())
    assert expected <= tables  # re-runnable after downgrade


# --- (c) vuln_updates engine rows -------------------------------------------

def test_data_sources_engine_rows_never_run_then_current(db):
    from backend.app.services.vuln_updates import _data_sources, read_status
    rows = _data_sources({}, None)
    by_key = {r["key"]: r for r in rows}
    assert by_key["harvester"]["status"] == "never_run"
    assert "enable it in Settings" in by_key["harvester"]["note"]
    assert by_key["zmap"]["status"] == "never_run"
    # Record a run the way record_engine_version does and re-read.
    from scanner.engine_common import record_engine_version
    sdb = SessionLocal()
    try:
        record_engine_version(sdb, "harvester", "5.0.0",
                              "theHarvester 5.0.0 · 1 sources", status="current")
    finally:
        sdb.close()
    status = read_status(SessionLocal())
    by_key = {r["key"]: r for r in status["sources"]}
    assert by_key["harvester"]["status"] == "current"
    # _source_row has no "version" key — the version rides in detail.
    assert "5.0.0" in by_key["harvester"]["detail"]
    assert by_key["harvester"]["last_updated"] is not None
    assert by_key["masscan"]["status"] == "never_run"


# --- (d) engine-run bulk delete (1.10.1) ------------------------------------
# POST /{slug}/runs/bulk-delete and /{slug}-runs/bulk-delete: the
# devices/scans A1 pattern — {slug}.delete + superadmin-only, ids or
# filter mode, BULK_MAX cap, one audit entry, pending/running runs
# skipped (never deleted mid-flight).

BULK_CONFIRM = {"confirmation": "DELETE"}


def _make_run_with_status(slug: str, target: str, status: str = "completed") -> str:
    db = SessionLocal()
    try:
        model = engine_run_model(slug)
        run = model(target=target, options={}, status=status)
        db.add(run)
        db.commit()
        return str(run.id)
    finally:
        db.close()


def _add_results(slug: str, run_id: str, values: list[str]) -> None:
    db = SessionLocal()
    try:
        model = engine_result_model(slug)
        for v in values:
            db.add(model(run_id=uuid.UUID(run_id), kind="host", value=v, source="test"))
        db.commit()
    finally:
        db.close()


def _run_exists(slug: str, run_id: str) -> bool:
    return _run_row(slug, run_id) is not None


def _result_count(slug: str, run_id: str) -> int:
    return len(_results(slug, run_id))


def _audit_count(action: str) -> int:
    db = SessionLocal()
    try:
        return db.query(AuditLog).filter(AuditLog.action == action).count()
    finally:
        db.close()


def _seed_scan_engine_row(slug: str, status: ScanStatus = ScanStatus.COMPLETED,
                          targets=None) -> str:
    db = SessionLocal()
    try:
        scan = Scan(scan_type=slug, targets=list(targets or ["192.168.1.10"]),
                    ports="22", status=status, masscan_rate=100.0,
                    masscan_banners=False, expanded_targets=list(targets or ["192.168.1.10"]))
        db.add(scan)
        db.commit()
        return str(scan.id)
    finally:
        db.close()


def _scan_exists(scan_id: str) -> bool:
    db = SessionLocal()
    try:
        return db.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first() is not None
    finally:
        db.close()


@pytest.mark.parametrize("slug", ["harvester", "nikto"])
def test_table_engine_single_delete_removes_run_and_results(client, auth_headers, slug):
    run_id = _make_run_with_status(slug, "example.com", "completed")
    _add_results(slug, run_id, ["a.example.com", "b.example.com", "c.example.com"])
    assert _result_count(slug, run_id) == 3
    r = client.delete(f"/api/v1/{slug}/runs/{run_id}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"status": "deleted", "id": run_id}
    assert not _run_exists(slug, run_id)
    # The FK declares ondelete CASCADE, but the run model has no ORM
    # relationship to the results — on SQLite (FKs off) the rows would
    # be orphaned without the explicit delete in the endpoint.
    assert _result_count(slug, run_id) == 0


@pytest.mark.parametrize("slug", ["harvester"])
def test_table_engine_bulk_delete_ids_mode(client, auth_headers, slug):
    keep_running = _make_run_with_status(slug, "example.com", "running")
    _add_results(slug, keep_running, ["run.example.com"])
    gone = [_make_run_with_status(slug, "example.com", "completed") for _ in range(3)]
    for rid in gone:
        _add_results(slug, rid, [f"{rid[:8]}.example.com", f"x-{rid[:8]}.example.com"])
    unknown = str(uuid.uuid4())
    r = client.post(f"/api/v1/{slug}/runs/bulk-delete",
                    json={"ids": gone + [keep_running, unknown], **BULK_CONFIRM},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["deleted"] == 3, body
    assert body["scope"] == "ids"
    assert len(body["skipped"]) == 2, body
    reasons = {s["id"]: s["reason"] for s in body["skipped"]}
    assert "cancel the run first" in reasons[keep_running]
    assert reasons[unknown] == "not found"
    assert set(body["ids"]) == set(gone)
    for rid in gone:
        assert not _run_exists(slug, rid)
        assert _result_count(slug, rid) == 0
    # The running run — and its results — survive untouched.
    assert _run_exists(slug, keep_running)
    assert _result_count(slug, keep_running) == 1
    # Exactly ONE audit entry for the whole bulk action.
    assert _audit_count(f"{slug}_runs_bulk_deleted") == 1


def test_table_engine_bulk_delete_filter_mode_skips_running(client, auth_headers):
    slug = "harvester"
    gone = [_make_run_with_status(slug, "example.com", "completed") for _ in range(2)]
    running = _make_run_with_status(slug, "example.com", "running")
    other = _make_run_with_status(slug, "other.example", "completed")
    r = client.post(f"/api/v1/{slug}/runs/bulk-delete",
                    json={"filter": {"search": "example.com"}, **BULK_CONFIRM},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["deleted"] == 2, body
    assert body["matched"] == 3, body  # matched includes the skipped running run
    assert len(body["skipped"]) == 1, body
    assert "cancel the run first" in body["skipped"][0]["reason"]
    assert not _run_exists(slug, gone[0]) and not _run_exists(slug, gone[1])
    assert _run_exists(slug, running) and _run_exists(slug, other)
    assert _audit_count(f"{slug}_runs_bulk_deleted") == 1


def test_table_engine_bulk_delete_superadmin_only_and_guards(client, auth_headers):
    slug = "harvester"
    run_id = _make_run_with_status(slug, "example.com", "completed")
    senior = _make_user_headers(client, auth_headers, "sen-bulk-eng", "senior")
    junior = _make_user_headers(client, auth_headers, "jun-bulk-eng", "junior")
    # Senior holds harvester.delete but may NOT bulk-delete.
    r = client.post(f"/api/v1/{slug}/runs/bulk-delete",
                    json={"ids": [run_id], **BULK_CONFIRM}, headers=senior)
    assert r.status_code == 403, r.text
    # Junior has no delete permission at all.
    r = client.post(f"/api/v1/{slug}/runs/bulk-delete",
                    json={"ids": [run_id], **BULK_CONFIRM}, headers=junior)
    assert r.status_code == 403, r.text
    # Missing confirmation token is a 400, even for the superadmin.
    r = client.post(f"/api/v1/{slug}/runs/bulk-delete",
                    json={"ids": [run_id]}, headers=auth_headers)
    assert r.status_code == 400, r.text
    # The 1000-row cap is enforced up front.
    ids = [str(uuid.uuid4()) for _ in range(1001)]
    r = client.post(f"/api/v1/{slug}/runs/bulk-delete",
                    json={"ids": ids, **BULK_CONFIRM}, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "1000" in r.text
    # Nothing was deleted by any refused call.
    assert _run_exists(slug, run_id)
    assert _audit_count(f"{slug}_runs_bulk_deleted") == 0


def test_engine_results_pagination_stable_with_duplicate_values(client, auth_headers):
    """1.10.1 item 2 regression (found live 2026-11-29): results paging
    ordered by `value` alone, which is not a total order — many rows
    share a value (same host/IP from several sources). Postgres
    re-ordered the ties between LIMIT/OFFSET queries, so one harvester
    row (apps.example.com) appeared on BOTH page 1 and page 2 of a
    549-row run and another row was skipped. The endpoint now orders
    by (value, id), so pages are disjoint and cover every row."""
    slug = "harvester"
    _enable_engine(client, auth_headers, slug)
    run_id = _make_run_with_status(slug, "example.com", "completed")
    # Same value from DIFFERENT sources: the results table is unique
    # on (run_id, kind, value, source), so duplicates can only arise
    # this way — exactly the live case (one host found by several
    # theHarvester sources). _add_results uses one source, so seed
    # directly here.
    db = SessionLocal()
    try:
        model = engine_result_model(slug)
        for value, source in [("dup.example.com", "crt-name"),
                              ("dup.example.com", "certspotter"),
                              ("dup.example.com", "robtex"),
                              ("a.example.com", "crt-name"),
                              ("z.example.com", "crt-name")]:
            db.add(model(run_id=uuid.UUID(run_id), kind="host",
                         value=value, source=source))
        db.commit()
    finally:
        db.close()

    def _page(skip, limit):
        r = client.get(f"/api/v1/{slug}/runs/{run_id}/results?skip={skip}&limit={limit}",
                       headers=auth_headers)
        assert r.status_code == 200, r.text
        assert r.headers["X-Total-Count"] == "5", r.headers
        return [row["id"] for row in r.json()]

    p1 = _page(0, 2)
    p2 = _page(2, 2)
    p3 = _page(4, 2)
    assert len(p1) == 2 and len(p2) == 2 and len(p3) == 1
    # No row on two pages, and paging through covers every row.
    assert len(set(p1) & set(p2)) == 0
    assert len(set(p1) & set(p3)) == 0
    assert len(set(p2) & set(p3)) == 0
    assert len(set(p1) | set(p2) | set(p3)) == 5
    # Same page fetched twice is identical.
    assert _page(0, 2) == p1


def test_scan_engine_bulk_delete_leaves_inventory_untouched(client, auth_headers):
    slug = "masscan"
    doomed = _seed_scan_engine_row(slug, ScanStatus.COMPLETED)
    other_masscan = _seed_scan_engine_row(slug, ScanStatus.COMPLETED,
                                          targets=["192.168.1.11"])
    zmap_row = _seed_scan_engine_row("zmap", ScanStatus.COMPLETED,
                                     targets=["192.168.1.12"])
    db = SessionLocal()
    try:
        dev = Device(ip="192.168.1.10", hostname="masscan-host", status="active")
        db.add(dev)
        db.commit()
        db.add(Port(device_id=dev.id, port=22, protocol="tcp", state="open",
                    service_name="ssh"))
        db.add(VulnerabilityFinding(scan_id=uuid.UUID(doomed), device_id=dev.id,
                                    host="192.168.1.10", port=22, template_id="t-1",
                                    name="f1", severity="high", source="nuclei"))
        db.add(Report(scan_id=uuid.UUID(doomed), title="r1", report_type="scan"))
        db.add(MetasploitSession(scan_id=uuid.UUID(doomed), device_id=dev.id,
                                 host="192.168.1.10", session_id=1))
        db.commit()
        dev_id = dev.id
    finally:
        db.close()
    r = client.post(f"/api/v1/{slug}-runs/bulk-delete",
                    json={"ids": [doomed], **BULK_CONFIRM}, headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["deleted"] == 1, body
    assert body["ids"] == [doomed]
    assert body["skipped"] == []
    assert not _scan_exists(doomed)
    db = SessionLocal()
    try:
        # Shared inventory survives: device + its open port.
        assert db.query(Device).filter(Device.id == dev_id).first() is not None
        assert db.query(Port).filter(Port.device_id == dev_id,
                                     Port.port == 22).first() is not None
        # Rows that referenced the scan survive with scan_id NULL.
        f = db.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.template_id == "t-1").first()
        assert f is not None and f.scan_id is None
        assert f.device_id == dev_id
        rep = db.query(Report).filter(Report.title == "r1").first()
        assert rep is not None and rep.scan_id is None
        sess = db.query(MetasploitSession).filter(
            MetasploitSession.session_id == 1).first()
        assert sess is not None and sess.scan_id is None
    finally:
        db.close()
    # Other scans — same engine and the other engine — are untouched.
    assert _scan_exists(other_masscan) and _scan_exists(zmap_row)
    assert _audit_count(f"{slug}_runs_bulk_deleted") == 1


def test_scan_engine_bulk_delete_skips_running_and_single_unlinks(client, auth_headers):
    slug = "masscan"
    running = _seed_scan_engine_row(slug, ScanStatus.RUNNING)
    done = _seed_scan_engine_row(slug, ScanStatus.COMPLETED)
    r = client.post(f"/api/v1/{slug}-runs/bulk-delete",
                    json={"ids": [done, running], **BULK_CONFIRM}, headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["deleted"] == 1, body
    assert body["ids"] == [done]
    assert len(body["skipped"]) == 1, body
    assert "cancel the scan first" in body["skipped"][0]["reason"]
    assert not _scan_exists(done) and _scan_exists(running)
    # The single delete unlinks shared rows the same way (scans.py
    # single delete does this; the scan-engine single delete did not
    # until 1.10.1).
    linked = _seed_scan_engine_row(slug, ScanStatus.COMPLETED)
    db = SessionLocal()
    try:
        db.add(VulnerabilityFinding(scan_id=uuid.UUID(linked), host="192.168.1.10",
                                    port=22, template_id="t-2", name="f2",
                                    severity="low", source="nuclei"))
        db.commit()
    finally:
        db.close()
    r = client.delete(f"/api/v1/{slug}-runs/{linked}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert not _scan_exists(linked)
    db = SessionLocal()
    try:
        f = db.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.template_id == "t-2").first()
        assert f is not None and f.scan_id is None
    finally:
        db.close()


def test_scan_engine_single_delete_is_audit_logged(client, auth_headers):
    # 1.10.4: the scan-engine single delete deleted the row but wrote
    # NO audit entry — the bulk path (`{slug}_runs_bulk_deleted`) and
    # the table-engine single delete (`{slug}_run_deleted`) both log.
    # Found live on 1.10.3 (Pass 2): deleting masscan run 661f6779
    # returned 200 and the row was gone, but `masscan_run_deleted`
    # never appeared in audit_logs. Negative control: without the
    # write_audit in _scan_engine_factory.delete_run this fails with 0.
    slug = "masscan"
    run_id = _seed_scan_engine_row(slug, ScanStatus.COMPLETED)
    assert _audit_count(f"{slug}_run_deleted") == 0
    r = client.delete(f"/api/v1/{slug}-runs/{run_id}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"status": "deleted", "id": run_id}
    assert not _scan_exists(run_id)
    assert _audit_count(f"{slug}_run_deleted") == 1


def test_scan_engine_bulk_delete_superadmin_only(client, auth_headers):
    slug = "zmap"
    run_id = _seed_scan_engine_row(slug, ScanStatus.COMPLETED)
    senior = _make_user_headers(client, auth_headers, "sen-bulk-zmap", "senior")
    r = client.post(f"/api/v1/{slug}-runs/bulk-delete",
                    json={"ids": [run_id], **BULK_CONFIRM}, headers=senior)
    assert r.status_code == 403, r.text
    assert _scan_exists(run_id)
    assert _audit_count(f"{slug}_runs_bulk_deleted") == 0
