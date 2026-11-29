"""Reporting-engine rework tests (2026-11-28).

Covers: report types that actually differ, NSE vuln findings parsed
from nmap XML and persisted with source="nse", customisable outputs
(tier / scope / sections / min_severity), the three detail tiers,
PDF/CSV-only enforcement, the options sidecar round-trip, and graceful
degradation when there are no findings. PDF text extraction reuses the
pdftotext pattern from tests/test_reports_pdf.py.
"""
import json
import os
import re
import shutil
import subprocess
import uuid

import pytest

from backend.app.database import SessionLocal
from backend.app.models import Device, DeviceHistory, Port, Scan, ScanStatus, VulnerabilityFinding
from backend.app.services.reports import options_sidecar_path
from scanner.nmap_runner import nse_severity_for, parse_nse_vuln_findings

pdftotext = shutil.which("pdftotext")
pdfinfo = shutil.which("pdfinfo")
needs_tools = pytest.mark.skipif(not pdftotext or not pdfinfo,
                                 reason="pdftotext/pdfinfo not available")

NSE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.95">
<host><status state="up"/><address addr="192.168.1.20" addrtype="ipv4"/>
<hostnames><hostname name="vulnbox.local" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="445"><state state="open"/>
<service name="microsoft-ds"/>
<script id="smb-vuln-ms17-010" output="VULNERABLE:&#xa;  Remote Code Execution vulnerability in Microsoft SMBv1 servers&#xa;  State: VULNERABLE&#xa;  IDs: CVE:CVE-2017-0144&#xa;  Risk factor: HIGH"/>
</port>
<port protocol="tcp" portid="443"><state state="open"/>
<service name="https"/>
<script id="ssl-heartbleed" output="VULNERABLE:&#xa;  The Heartbleed Bug is a serious vulnerability in OpenSSL&#xa;  State: VULNERABLE"/>
<script id="http-title" output="Welcome to nginx"/>
</port>
<port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh"/>
<script id="banner" output="VULNERABLE-looking banner text, but not a vuln script"/>
</port>
</ports>
<hostscript><script id="smb-vuln-ms08-067" output="VULNERABLE:&#xa;  State: VULNERABLE&#xa;  IDs: CVE:CVE-2008-4250"/></hostscript>
</host>
<host><status state="up"/><address addr="192.168.1.21" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/>
<service name="http"/>
<script id="http-vuln-cve2017-5638" output="VULNERABLE:&#xa;  Apache Struts2 Remote Code Execution&#xa;  IDs: CVE:CVE-2017-5638"/>
</port></ports>
</host>
</nmaprun>
"""


def _seed_devices():
    db = SessionLocal()
    try:
        for ip, hostname, os_name, ports in [
            ("192.168.1.10", "nas.local", "Linux 5.15",
             [(22, "ssh"), (80, "http"), (443, "https")]),
            ("192.168.1.11", "printer.local", None, [(9100, "jetdirect")]),
        ]:
            dev = db.query(Device).filter(Device.ip == ip).first()
            if dev is None:
                dev = Device(ip=ip, hostname=hostname, os_name=os_name, status="active")
                db.add(dev)
                db.flush()
            for port, service in ports:
                if not db.query(Port).filter(Port.device_id == dev.id,
                                             Port.port == port).first():
                    db.add(Port(device_id=dev.id, port=port, protocol="tcp",
                                state="open", service_name=service))
            if not db.query(DeviceHistory).filter(
                    DeviceHistory.device_id == dev.id,
                    DeviceHistory.event_type == "port_opened").first():
                db.add(DeviceHistory(device_id=dev.id, event_type="port_opened",
                                     description=f"Port {ports[0][0]}/tcp opened on {ip}",
                                     new_value=f"{ports[0][0]}/tcp {ports[0][1]}"))
        db.commit()
    finally:
        db.close()


def _seed_scan_with_xml():
    """A completed scan whose stored XML names only 192.168.1.10 — so a
    scan report for it must contain .10 and NOT .11 (scan->device
    linkage via the scan XML). Idempotent with _seed_devices(): reuses
    the .10 device when it already exists. Findings mirror
    tests/test_nuclei._seed_findings (critical + info + low)."""
    db = SessionLocal()
    try:
        dev = db.query(Device).filter(Device.ip == "192.168.1.10").first()
        if dev is None:
            dev = Device(ip="192.168.1.10", hostname="nas.local", status="active")
            db.add(dev)
        scan = Scan(scan_type="vuln", targets=["192.168.1.10"],
                    status=ScanStatus.COMPLETED, vulnerability_scan=True)
        db.add(scan)
        db.flush()
        db.add_all([
            VulnerabilityFinding(scan_id=scan.id, device_id=dev.id, host="192.168.1.10",
                                 port=8080, protocol="http", template_id="http/cves/2021/CVE-2021-44228",
                                 name="Apache Log4j2 RCE", severity="critical",
                                 description="Log4j2 RCE.", matched_at="http://192.168.1.10:8080/?x=1",
                                 reference="CVE-2021-44228"),
            VulnerabilityFinding(scan_id=scan.id, device_id=dev.id, host="192.168.1.10",
                                 port=443, protocol="tcp", template_id="ssl/tls-version-detect",
                                 name="TLS Version Detection", severity="info",
                                 matched_at="192.168.1.10:443"),
            VulnerabilityFinding(scan_id=scan.id, device_id=None, host="192.168.1.11",
                                 port=80, protocol="http", template_id="http/technologies/nginx-detect",
                                 name="Nginx Detection", severity="low",
                                 matched_at="http://192.168.1.11:80/"),
        ])
        scan.xml_output = (
            '<?xml version="1.0"?><nmaprun><host><status state="up"/>'
            '<address addr="192.168.1.10" addrtype="ipv4"/>'
            '<ports><port protocol="tcp" portid="8080"><state state="open"/>'
            '<service name="http"/></port></ports></host></nmaprun>')
        db.commit()
        return str(scan.id), str(dev.id)
    finally:
        db.close()


def _make_report(client, auth_headers, payload):
    r = client.post("/api/v1/reports", json=payload, headers=auth_headers)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    dl = client.get(f"/api/v1/reports/{rid}/download", headers=auth_headers)
    assert dl.status_code == 200, dl.text
    return rid, dl.content


def _pdf_text(pdf_bytes):
    return subprocess.run([pdftotext, "-", "-"], input=pdf_bytes,
                          capture_output=True, check=True).stdout.decode()


def _pdf_pages(pdf_bytes):
    out = subprocess.run([pdfinfo, "-"], input=pdf_bytes,
                         capture_output=True, check=True).stdout.decode()
    return int([ln for ln in out.splitlines() if ln.startswith("Pages:")][0].split(":")[1])


def _present(needle, text):
    flat_nl = text.replace("\n", "")
    flat_ws = re.sub(r"\s+", "", text)
    return needle in flat_nl or re.sub(r"\s+", "", needle) in flat_ws


# --- NSE parsing -------------------------------------------------------------

def test_parse_nse_vuln_findings_fixture():
    rows = parse_nse_vuln_findings(NSE_XML)
    by_script = {r["template_id"]: r for r in rows}
    # 4 findings: ms17-010 (port), heartbleed (port), ms08-067
    # (hostscript), struts (second host). http-title is clean and
    # "banner" is not a vuln script — neither becomes a finding even
    # though the banner text contains the word VULNERABLE.
    assert set(by_script) == {"smb-vuln-ms17-010", "ssl-heartbleed",
                              "smb-vuln-ms08-067", "http-vuln-cve2017-5638"}, by_script
    ms17 = by_script["smb-vuln-ms17-010"]
    assert ms17["host"] == "192.168.1.20" and ms17["port"] == 445
    assert ms17["severity"] == "high"  # "Remote Code Execution" in output
    assert "CVE-2017-0144" in ms17["reference"]
    assert "VULNERABLE" in ms17["description"]
    assert ms17["matched_at"] == "192.168.1.20:445"
    assert by_script["ssl-heartbleed"]["severity"] == "medium"  # no CVE, no RCE wording
    assert by_script["ssl-heartbleed"]["reference"] == ""
    assert by_script["smb-vuln-ms08-067"]["port"] is None  # hostscript: no port
    assert by_script["smb-vuln-ms08-067"]["severity"] == "high"  # known RCE probe
    assert by_script["http-vuln-cve2017-5638"]["host"] == "192.168.1.21"
    assert by_script["http-vuln-cve2017-5638"]["severity"] == "high"
    assert all(r["host"] for r in rows)


def test_nse_severity_heuristic_documented_cases():
    assert nse_severity_for("smb-vuln-ms17-010", "VULNERABLE", []) == "high"
    assert nse_severity_for("http-vuln-cve2017-5638",
                             "VULNERABLE remote code execution", ["CVE-2017-5638"]) == "high"
    assert nse_severity_for("ssl-heartbleed", "VULNERABLE", []) == "medium"
    assert nse_severity_for("http-vuln-cve2011-3192", "VULNERABLE",
                             ["CVE-2011-3192"]) == "medium"


def test_parse_nse_empty_and_invalid_xml_returns_no_rows():
    assert parse_nse_vuln_findings("") == []
    assert parse_nse_vuln_findings(None) == []
    assert parse_nse_vuln_findings("<not xml") == []
    assert parse_nse_vuln_findings("<nmaprun></nmaprun>") == []


def test_run_scan_persists_nse_findings_end_to_end(client, auth_headers, tmp_path):
    """Full pipeline with a fake nmap binary that writes the NSE
    fixture XML: devices upserted AND NSE findings stored (source=nse),
    scan still completes, Nuclei/ZAP/Metasploit stages untouched."""
    fake = tmp_path / "nmap"
    fake.write_text("#!/bin/sh\nfor a in \"$@\"; do "
                    "if [ \"$prev\" = \"-oX\" ]; then cp \"$FIXTURE\" \"$a\"; fi; "
                    "prev=\"$a\"; done\nexit 0\n")
    fake.chmod(0o755)
    fixture = tmp_path / "nse.xml"
    fixture.write_text(NSE_XML)
    env = dict(os.environ, NMAP_PATH=str(fake), FIXTURE=str(fixture),
               SCAN_OUTPUT_DIR=str(tmp_path / "scans"))
    db = SessionLocal()
    try:
        scan = Scan(scan_type="standard", targets=["192.168.1.20", "192.168.1.21"],
                    status=ScanStatus.PENDING)
        db.add(scan)
        db.commit()
        scan_id = str(scan.id)
    finally:
        db.close()
    from scanner.nmap_runner import run_scan
    import unittest.mock as mock
    with mock.patch.dict(os.environ, env):
        result = run_scan(scan.id)  # UUID object, not str: the SQLite
        # UUID type needs a real UUID (a str fails with AttributeError:
        # 'str' object has no attribute 'hex').
    assert result["hosts"] == 2, result
    db = SessionLocal()
    try:
        scan = db.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
        assert scan.status == ScanStatus.COMPLETED, scan.status
        nse = db.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.scan_id == scan.id,
            VulnerabilityFinding.source == "nse").all()
        assert len(nse) == 4, [(f.template_id, f.severity) for f in nse]
        assert {f.severity for f in nse} == {"high", "medium"}
        assert any("CVE-2017-0144" in (f.reference or "") for f in nse)
        # Findings API: source filter + summary by_source include nse.
        r = client.get(f"/api/v1/findings?source=nse", headers=auth_headers)
        assert r.status_code == 200 and r.headers["X-Total-Count"] == "4", r.text
        r = client.get(f"/api/v1/findings/summary?scan_id={scan_id}", headers=auth_headers)
        assert r.json()["by_source"]["nse"] == 4, r.text
        assert r.json()["total"] == 4
    finally:
        db.close()


# --- Report types differ -----------------------------------------------------

def test_report_types_differ_in_content(client, auth_headers):
    _seed_devices()
    scan_id, _dev_id = _seed_scan_with_xml()
    # inventory: both devices.
    _, inv = _make_report(client, auth_headers,
                          {"title": "inv", "report_type": "inventory", "format": "csv"})
    inv = inv.decode()
    assert "192.168.1.10" in inv and "192.168.1.11" in inv
    # scan: only the device the scan's XML names (.10), plus scan metadata.
    _, sc = _make_report(client, auth_headers,
                         {"title": "sc", "report_type": "scan", "format": "csv",
                          "scan_id": scan_id})
    sc = sc.decode()
    assert "192.168.1.10" in sc
    # .11 is not a device of this scan — it must not appear in the
    # Devices block (it may still appear in the Findings block: the
    # low Nginx finding belongs to this scan but its host is .11).
    assert "192.168.1.11" not in sc.split("Findings")[0]
    # vulnerability: one row per finding, no device rows.
    _, vuln = _make_report(client, auth_headers,
                           {"title": "vuln", "report_type": "vulnerability", "format": "csv"})
    vuln = vuln.decode()
    assert "CVE-2021-44228" in vuln and "Apache Log4j2 RCE" in vuln
    assert "192.168.1.11" not in vuln.split("Findings")[0]  # no device table
    assert vuln.count("CVE-2021-44228") >= 1
    # ports: one row per open port.
    _, ports = _make_report(client, auth_headers,
                            {"title": "ports", "report_type": "ports", "format": "csv"})
    ports = ports.decode()
    assert "9100" in ports and "jetdirect" in ports
    # port-changes: history events, one row per event.
    _, changes = _make_report(client, auth_headers,
                              {"title": "changes", "report_type": "port-changes", "format": "csv"})
    changes = changes.decode()
    assert "port_opened" in changes and "192.168.1.10" in changes
    # executive: summary + risks, no raw port table.
    _, exe = _make_report(client, auth_headers,
                          {"title": "exec", "report_type": "executive", "format": "csv"})
    exe = exe.decode()
    assert "Top risks" in exe and "Apache Log4j2 RCE" in exe
    assert "9100" not in exe
    assert inv != sc != vuln != ports != changes != exe


def test_scan_report_without_scan_id_shows_all_and_says_so(client, auth_headers):
    _seed_devices()
    _, body = _make_report(client, auth_headers,
                           {"title": "scan-noscan", "report_type": "scan", "format": "csv"})
    text = body.decode()
    assert "192.168.1.10" in text and "192.168.1.11" in text
    assert "No scan selected" in text


def test_unknown_report_type_is_400(client, auth_headers):
    r = client.post("/api/v1/reports",
                    json={"title": "bad", "report_type": "fortune", "format": "pdf"},
                    headers=auth_headers)
    assert r.status_code == 400, r.text


# --- Tiers -------------------------------------------------------------------

@needs_tools
def test_tiers_change_pdf_output(client, auth_headers):
    scan_id, _ = _seed_scan_with_xml()
    _seed_devices()
    # Executive: 1-2 pages, leadership label, no raw CVE ids, no raw
    # port numbers, no device table.
    _, exe = _make_report(client, auth_headers,
                          {"title": "exec pdf", "report_type": "executive",
                           "format": "pdf", "tier": "executive"})
    assert _pdf_pages(exe) <= 2, _pdf_pages(exe)
    text = _pdf_text(exe)
    assert "For leadership" in text
    assert "CVE-2021-44228" not in text
    assert "8080" not in text and "9100" not in text
    assert "Top risks" in text and "Apache Log4j2 RCE" in text
    assert "Recommended next steps" in text
    # Junior: full detail — every finding with CVE/template id,
    # evidence, host:port; every device and port.
    _, jun = _make_report(client, auth_headers,
                          {"title": "jun pdf", "report_type": "vulnerability",
                           "format": "pdf", "tier": "junior"})
    text = _pdf_text(jun)
    assert "For engineers" in text
    assert _present("CVE-2021-44228", text)
    assert _present("192.168.1.10:8080", text)
    assert "Log4j2 RCE." in text or _present("Log4j2 RCE", text)
    assert "Upgrade Log4j2" in text or "Fix:" in text or _present("http/cves/2021/CVE-2021-44228", text)
    # Senior (default): grouped findings table with Source column.
    _, sen = _make_report(client, auth_headers,
                          {"title": "sen pdf", "report_type": "scan",
                           "format": "pdf", "scan_id": scan_id})
    text = _pdf_text(sen)
    assert "For team leads" in text
    assert "Vulnerability Findings (3)" in text
    assert "Source" in text
    assert exe != jun != sen


def test_tier_and_sections_change_csv(client, auth_headers):
    _seed_scan_with_xml()
    _, full = _make_report(client, auth_headers,
                           {"title": "full", "report_type": "scan", "format": "csv"})
    _, minimal = _make_report(client, auth_headers,
                              {"title": "min", "report_type": "scan", "format": "csv",
                               "sections": ["summary"]})
    assert full.decode() != minimal.decode()
    assert "Devices" not in minimal.decode()
    assert "Devices" in full.decode()
    # Invalid tier / section / min_severity are 422s, not silent defaults.
    for payload in ({"tier": "boss"}, {"sections": ["nope"]},
                    {"min_severity": "scary"}, {"scope": "scan"},
                    {"scope": "device"}):
        r = client.post("/api/v1/reports",
                        json={"title": "x", "report_type": "inventory",
                              "format": "csv", **payload}, headers=auth_headers)
        assert r.status_code == 422, (payload, r.text)


# --- Severity filter + scope ---------------------------------------------------

def test_min_severity_excludes_lower_findings(client, auth_headers):
    _seed_scan_with_xml()  # critical + info + low findings
    _, all_csv = _make_report(client, auth_headers,
                              {"title": "all", "report_type": "vulnerability", "format": "csv"})
    assert "CVE-2021-44228" in all_csv.decode()
    assert "TLS Version Detection" in all_csv.decode()
    _, high_csv = _make_report(client, auth_headers,
                               {"title": "high", "report_type": "vulnerability",
                                "format": "csv", "min_severity": "high"})
    text = high_csv.decode()
    assert "CVE-2021-44228" in text
    assert "TLS Version Detection" not in text  # info excluded
    assert "Nginx Detection" not in text  # low excluded
    assert all_csv != high_csv


def test_device_scope_limits_report_to_one_device(client, auth_headers):
    _seed_devices()
    db = SessionLocal()
    try:
        dev_id = str(db.query(Device).filter(Device.ip == "192.168.1.11").first().id)
    finally:
        db.close()
    _, body = _make_report(client, auth_headers,
                           {"title": "one", "report_type": "inventory", "format": "csv",
                            "scope": "device", "device_id": dev_id})
    text = body.decode()
    assert "192.168.1.11" in text and "192.168.1.10" not in text


# --- Sidecar round-trip ---------------------------------------------------------

def test_options_sidecar_round_trip(client, auth_headers):
    _seed_scan_with_xml()
    r = client.post("/api/v1/reports",
                    json={"title": "sidecar", "report_type": "vulnerability",
                          "format": "csv", "tier": "junior",
                          "min_severity": "high", "sections": ["summary", "vulnerabilities"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    # Sidecar exists on disk next to the report, with the options.
    from backend.app.config import get_settings
    sidecar = options_sidecar_path(type("R", (), {"id": uuid.UUID(rid)})())
    assert os.path.exists(sidecar), sidecar
    stored = json.load(open(sidecar))
    assert stored["tier"] == "junior" and stored["min_severity"] == "high"
    assert stored["sections"] == ["summary", "vulnerabilities"]
    # Download in the other format re-generates with the SAME options
    # (severity filter still applied — the info/low findings stay out).
    # Note the download switches the report's stored format to pdf, so
    # the CSV check below must ask for ?format=csv explicitly.
    dl = client.get(f"/api/v1/reports/{rid}/download?format=pdf", headers=auth_headers)
    assert dl.status_code == 200 and dl.content.startswith(b"%PDF")
    dl2 = client.get(f"/api/v1/reports/{rid}/download?format=csv", headers=auth_headers)
    text = dl2.content.decode()
    assert "CVE-2021-44228" in text
    assert "TLS Version Detection" not in text


def test_legacy_report_without_sidecar_uses_defaults(client, auth_headers):
    """A report row created before sidecars existed (no options file)
    still generates with senior defaults instead of failing."""
    _seed_devices()
    db = SessionLocal()
    try:
        from backend.app.models import Report
        from backend.app.services.reports import generate_report_file
        rep = Report(title="legacy", report_type="inventory", format="csv",
                     status="generating")
        db.add(rep)
        db.commit()
        db.refresh(rep)
        assert not os.path.exists(options_sidecar_path(rep))
        path = generate_report_file(db, rep)
        assert os.path.exists(path)
        assert "192.168.1.10" in open(path).read()
    finally:
        db.close()


# --- Graceful degradation -------------------------------------------------------

def test_vulnerability_report_with_no_findings_says_so(client, auth_headers):
    _seed_devices()
    _, body = _make_report(client, auth_headers,
                           {"title": "nofind", "report_type": "vulnerability", "format": "csv"})
    assert "No vulnerability findings in scope" in body.decode()
    r = client.post("/api/v1/reports",
                    json={"title": "nofind pdf", "report_type": "vulnerability",
                          "format": "pdf"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    dl = client.get(f"/api/v1/reports/{r.json()['id']}/download", headers=auth_headers)
    assert dl.status_code == 200 and dl.content.startswith(b"%PDF")


@needs_tools
def test_vulnerability_pdf_with_no_findings_says_so_in_text(client, auth_headers):
    _seed_devices()
    _, pdf = _make_report(client, auth_headers,
                          {"title": "nofind pdf", "report_type": "vulnerability",
                           "format": "pdf"})
    assert "No vulnerability findings in scope" in _pdf_text(pdf)


def test_port_changes_report_with_no_history_says_so(client, auth_headers):
    _, body = _make_report(client, auth_headers,
                           {"title": "nohist", "report_type": "port-changes", "format": "csv"})
    text = body.decode()
    assert "Port changes" in text
    assert "port_opened" not in text  # no history rows at all


def test_nse_finding_in_vulnerability_report(client, auth_headers, tmp_path):
    """A vulnerability report includes an NSE finding from the fixture
    (proves the scanner->report path, not just the parser)."""
    test_run_scan_persists_nse_findings_end_to_end(client, auth_headers, tmp_path)
    _, body = _make_report(client, auth_headers,
                           {"title": "nse rep", "report_type": "vulnerability",
                            "format": "csv", "min_severity": "medium"})
    text = body.decode()
    assert "smb-vuln-ms17-010" in text
    assert "CVE-2017-0144" in text
    assert "nse" in text

# --- CVE / CVSS enrichment ---------------------------------------------------

def _clear_cvss_cache():
    from backend.app.services.cvss import cache_path
    p = cache_path()
    if os.path.exists(p):
        os.remove(p)


def _mock_nvd_100(monkeypatch):
    """NVD returns CVSS 10.0 (critical) for CVE-2021-44228."""
    import backend.app.services.cvss as cvss
    calls = []

    def fake_fetch(cve_id):
        calls.append(cve_id)
        return {"vulnerabilities": [{"cve": {
            "id": cve_id,
            "metrics": {"cvssMetricV31": [{"cvssData": {
                "baseScore": 10.0, "baseSeverity": "CRITICAL"}}]}}}]}
    monkeypatch.setattr(cvss, "_fetch_nvd_json", fake_fetch)
    return calls


def test_extract_cve_ids_and_nvd_link():
    from backend.app.services.cvss import cvss_band, extract_cve_ids, nvd_link
    assert extract_cve_ids("CVE-2021-44228, CWE-917", "see cve-2017-0144 too") == [
        "CVE-2021-44228", "CVE-2017-0144"]
    assert extract_cve_ids(None, "") == []
    assert nvd_link("cve-2021-44228") == "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
    assert cvss_band(10.0) == "critical" and cvss_band(7.5) == "high"
    assert cvss_band(5.0) == "medium" and cvss_band(2.0) == "low"
    assert cvss_band(None) is None


def test_cvss_enrichment_with_mocked_nvd(client, auth_headers, monkeypatch, tmp_path):
    monkeypatch.setenv("CVSS_CACHE_PATH", str(tmp_path / "cvss_cache.json"))
    _clear_cvss_cache()
    calls = _mock_nvd_100(monkeypatch)
    _seed_scan_with_xml()
    _, body = _make_report(client, auth_headers,
                           {"title": "cvss", "report_type": "vulnerability", "format": "csv"})
    text = body.decode()
    # One row per finding with the CVE/CVSS columns.
    assert "cvss_score" in text and "cve_ids" in text and "nvd_link" in text
    assert "affected_software" in text and "remediation" in text
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" in text
    assert "10.0" in text  # mocked CVSS for the Log4j CVE
    assert calls == ["CVE-2021-44228"]  # fetched once (only CVE with a score path)
    # Second report reuses the cache — no second fetch.
    _, body2 = _make_report(client, auth_headers,
                            {"title": "cvss2", "report_type": "vulnerability", "format": "csv"})
    assert "10.0" in body2.decode()
    assert calls == ["CVE-2021-44228"]


def test_nvd_unreachable_means_score_unavailable_not_a_crash(
        client, auth_headers, monkeypatch, tmp_path):
    # Isolated cache file: a concurrent suite run's real NVD fetch
    # must not repopulate the shared cache mid-test (NVD is reachable
    # from this VM, so the shared cache would otherwise defeat this test).
    monkeypatch.setenv("CVSS_CACHE_PATH", str(tmp_path / "cvss_cache.json"))
    _clear_cvss_cache()
    import backend.app.services.cvss as cvss
    monkeypatch.setattr(cvss, "_fetch_nvd_json", lambda cve: (_ for _ in ()).throw(
        ConnectionError("NVD down")))
    _seed_scan_with_xml()
    _, body = _make_report(client, auth_headers,
                           {"title": "nvd-down", "report_type": "vulnerability",
                            "format": "csv"})
    text = body.decode()
    assert "CVE-2021-44228" in text  # CVE id + link still shown
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" in text
    # No score anywhere for that row — the cvss_score column is empty.
    assert "10.0" not in text
    import csv as _csv
    import io as _io
    lines = text.splitlines()
    hdr = next(i for i, ln in enumerate(lines) if ln.startswith("template_id,"))
    rows = list(_csv.DictReader(_io.StringIO("\n".join(lines[hdr:]))))
    log4j = [r for r in rows if r.get("template_id") == "http/cves/2021/CVE-2021-44228"]
    assert log4j and log4j[0]["cvss_score"] in ("", None), log4j
    _, pdf = _make_report(client, auth_headers,
                          {"title": "nvd-down pdf", "report_type": "vulnerability",
                           "format": "pdf", "tier": "junior"})
    assert _present("Score unavailable", _pdf_text(pdf))


def test_no_cve_finding_has_no_invented_score(client, auth_headers):
    _seed_scan_with_xml()  # includes the info TLS finding with no CVE
    r = client.get("/api/v1/findings?severity=info", headers=auth_headers)
    assert r.status_code == 200, r.text
    row = r.json()[0]
    assert row["cve_ids"] == [] and row["cvss_score"] is None
    assert row["cvss_severity"] is None
    assert row["remediation_links"] == []
    assert row["remediation_source"] == "general"  # generic guidance, labelled
    _, body = _make_report(client, auth_headers,
                           {"title": "nocve", "report_type": "vulnerability", "format": "csv"})
    text = body.decode()
    tls = [ln for ln in text.splitlines() if "TLS Version Detection" in ln]
    assert tls
    assert "general" in tls[0]  # remediation_source column


@needs_tools
def test_no_cve_finding_pdf_says_so_plainly(client, auth_headers):
    _seed_scan_with_xml()
    _, pdf = _make_report(client, auth_headers,
                          {"title": "nocve pdf", "report_type": "vulnerability",
                           "format": "pdf", "tier": "junior"})
    text = _pdf_text(pdf)
    assert "No CVE" in text
    assert "General guidance:" in text


def test_affected_software_from_port_join_and_vendor_remediation(client, auth_headers):
    db = SessionLocal()
    try:
        dev = Device(ip="192.168.1.10", hostname="nas.local", status="active")
        db.add(dev)
        db.flush()
        db.add(Port(device_id=dev.id, port=8080, protocol="tcp", state="open",
                    service_name="http", service_product="Apache Tomcat",
                    service_version="9.0.1"))
        scan = Scan(scan_type="vuln", targets=["192.168.1.10"],
                    status=ScanStatus.COMPLETED)
        db.add(scan)
        db.flush()
        db.add(VulnerabilityFinding(
            scan_id=scan.id, device_id=dev.id, host="192.168.1.10", port=8080,
            protocol="tcp", template_id="http/cves/2021/CVE-2021-44228",
            name="Apache Log4j2 RCE", severity="critical",
            description="Log4j2 RCE.", matched_at="http://192.168.1.10:8080/?x=1",
            reference="CVE-2021-44228",
            remediation="Upgrade Log4j2 to 2.17.0 or later (vendor advisory)."))
        db.commit()
    finally:
        db.close()
    _, body = _make_report(client, auth_headers,
                           {"title": "sw", "report_type": "vulnerability", "format": "csv"})
    text = body.decode()
    assert "Apache Tomcat 9.0.1" in text  # from the Port row, not guessed
    assert "vendor" in text  # remediation_source for the vendor text
    assert "Upgrade Log4j2 to 2.17.0 or later" in text
    # Findings API exposes the same enrichment on screen.
    r = client.get("/api/v1/findings?severity=critical", headers=auth_headers)
    assert r.status_code == 200, r.text
    row = r.json()[0]
    assert row["affected_software"] == "Apache Tomcat 9.0.1"
    assert row["cve_ids"] == ["CVE-2021-44228"]
    assert row["remediation_links"] == [
        "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]
    assert row["remediation_source"] == "vendor"


@needs_tools
def test_vulnerability_pdf_has_clickable_nvd_link(client, auth_headers, monkeypatch, tmp_path):
    monkeypatch.setenv("CVSS_CACHE_PATH", str(tmp_path / "cvss_cache.json"))
    _clear_cvss_cache()
    _mock_nvd_100(monkeypatch)
    _seed_scan_with_xml()
    _, pdf = _make_report(client, auth_headers,
                          {"title": "links", "report_type": "vulnerability",
                           "format": "pdf", "tier": "junior"})
    # ReportLab link annotation: the NVD URL is a real /URI in the PDF.
    assert b"/URI" in pdf
    assert b"nvd.nist.gov/vuln/detail/CVE-2021-44228" in pdf
    text = _pdf_text(pdf)
    assert "10.0" in text  # CVSS score shown next to the finding
    assert "Apache Tomcat" not in text  # no port row seeded here: software unavailable
    assert "Not recorded" in text


def test_senior_vulnerability_pdf_has_cve_id_and_nvd_link(client, auth_headers, monkeypatch, tmp_path):
    """Senior tier must also carry the CVE id and clickable NVD link —
    a bare CVSS score is not enough for a team lead to look the CVE up.
    (Found live in pass 1: senior showed the score but no CVE/link.)"""
    monkeypatch.setenv("CVSS_CACHE_PATH", str(tmp_path / "cvss_cache.json"))
    _clear_cvss_cache()
    _mock_nvd_100(monkeypatch)
    _seed_scan_with_xml()
    _, pdf = _make_report(client, auth_headers,
                          {"title": "links senior", "report_type": "vulnerability",
                           "format": "pdf", "tier": "senior"})
    assert b"/URI" in pdf
    assert b"nvd.nist.gov/vuln/detail/CVE-2021-44228" in pdf
    text = _pdf_text(pdf)
    assert "CVE-2021-44228" in text
    assert "10.0" in text


@needs_tools
def test_executive_top_risks_show_cvss_without_cve_ids(client, auth_headers, monkeypatch, tmp_path):
    monkeypatch.setenv("CVSS_CACHE_PATH", str(tmp_path / "cvss_cache.json"))
    _clear_cvss_cache()
    _mock_nvd_100(monkeypatch)
    _seed_scan_with_xml()
    _, pdf = _make_report(client, auth_headers,
                          {"title": "exec cvss", "report_type": "executive",
                           "format": "pdf", "tier": "executive"})
    text = _pdf_text(pdf)
    assert "CVSS 10.0" in text
    assert "CVE-2021-44228" not in text  # executive: no raw CVE lists
    assert _pdf_pages(pdf) <= 2
