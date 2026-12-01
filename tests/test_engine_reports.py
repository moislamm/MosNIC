"""Engine reporting tests (MosNIC 1.10.1, Alembic 0028).

Every engine family gets a real PDF + a real CSV generated from a
fake-binary run against the test DB (fake binaries imported from
tests/test_engines_1_10.py — the same fakes the runner tests use),
and the content is asserted against that run's real results:
counts, rows, findings. Also: Executive tier is shorter than Junior
for the same run; a vulnerability report with engine findings and a
ports report with masscan/ZMap ports contain the real rows; unknown
runs 404; a scheduled report with an engine scope generates the
same engine content; migration 0028 round-trips on SQLite.

PDF text extraction reuses the pdftotext pattern from
tests/test_reports_rework.py.
"""
import importlib.util
import os
import shutil
import subprocess
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect

from backend.app.database import SessionLocal
from backend.app.models import (
    Device, Scan, ScanStatus, ScheduledReport, User,
    engine_run_model,
)
from scanner.amass_runner import run_amass_run
from scanner.ffuf_runner import run_ffuf_run
from scanner.gobuster_runner import run_gobuster_run
from scanner.harvester_runner import run_harvester_run
from scanner.masscan_runner import run_masscan_scan
from scanner.nikto_runner import run_nikto_run
from scanner.snmp_runner import run_snmp_run
from scanner.whatweb_runner import run_whatweb_run
from scanner.zmap_runner import run_zmap_scan
from tests.test_engines_1_10 import (
    FAKE_AMASS, FAKE_FFUF, FAKE_GOBUSTER, FAKE_HARVESTER, FAKE_MASSCAN,
    FAKE_NIKTO, FAKE_ONESIXTYONE, FAKE_SNMPWALK, FAKE_WHATWEB, FAKE_ZMAP,
    _make_run,
)

pdftotext = shutil.which("pdftotext")
pdfinfo = shutil.which("pdfinfo")
needs_tools = pytest.mark.skipif(not pdftotext or not pdfinfo,
                                 reason="pdftotext/pdfinfo not available")


def _write_script(path: Path, body: str) -> str:
    path.write_text(body)
    path.chmod(0o755)
    return str(path)


def _make_report(client, auth_headers, payload):
    r = client.post("/api/v1/reports", json=payload, headers=auth_headers)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    dl = client.get(f"/api/v1/reports/{rid}/download", headers=auth_headers)
    assert dl.status_code == 200, dl.text
    return rid, r.json(), dl.content


def _pdf_text(pdf_bytes):
    return subprocess.run([pdftotext, "-", "-"], input=pdf_bytes,
                          capture_output=True, check=True).stdout.decode()


def _pdf_pages(pdf_bytes):
    out = subprocess.run([pdfinfo, "-"], input=pdf_bytes,
                         capture_output=True, check=True).stdout.decode()
    return int([ln for ln in out.splitlines() if ln.startswith("Pages:")][0].split(":")[1])


def _make_masscan_scan(targets, ports, scan_type="masscan", rate=100.0,
                      expanded_targets=None):
    db = SessionLocal()
    try:
        scan = Scan(scan_type=scan_type, targets=list(targets), ports=ports,
                    status=ScanStatus.PENDING, masscan_rate=rate,
                    masscan_banners=False,
                    expanded_targets=list(expanded_targets if expanded_targets is not None
                                         else targets))
        db.add(scan)
        db.commit()
        return str(scan.id)
    finally:
        db.close()


def _seed_device(ip, hostname=None):
    db = SessionLocal()
    try:
        dev = db.query(Device).filter(Device.ip == ip).first()
        if dev is None:
            dev = Device(ip=ip, hostname=hostname, status="active")
            db.add(dev)
            db.commit()
        return str(dev.id)
    finally:
        db.close()


# --- masscan / zmap: ports + port-changes -----------------------------------

def test_masscan_ports_report_lists_real_ports(db, client, auth_headers, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-masscan", FAKE_MASSCAN)
    monkeypatch.setenv("MASSCAN_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    scan_id = _make_masscan_scan(["192.168.1.10", "192.168.1.11"], "22,80,443")
    out = run_masscan_scan(scan_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    _, body, csv = _make_report(client, auth_headers, {
        "title": "masscan ports", "report_type": "ports", "format": "csv",
        "scope": "engine", "engine": "masscan", "engine_run_id": scan_id})
    assert body["engine"] == "masscan" and body["engine_run_id"] == scan_id
    assert body["scan_id"] == scan_id  # scan-engine: run id IS the scan id
    text = csv.decode()
    assert "192.168.1.10" in text and "192.168.1.11" in text
    for port in ("22", "80", "443"):
        assert port in text
    assert "Masscan" in text  # engine named in the meta block


@needs_tools
def test_masscan_ports_report_pdf_and_port_changes(db, client, auth_headers, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-masscan", FAKE_MASSCAN)
    monkeypatch.setenv("MASSCAN_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    scan_id = _make_masscan_scan(["192.168.1.10", "192.168.1.11"], "22,80,443")
    assert run_masscan_scan(scan_id, db_factory=SessionLocal)["status"] == "completed"
    _, _, pdf = _make_report(client, auth_headers, {
        "title": "masscan ports pdf", "report_type": "ports", "format": "pdf",
        "scope": "engine", "engine": "masscan", "engine_run_id": scan_id})
    text = _pdf_text(pdf)
    assert "Masscan" in text and "192.168.1.10" in text
    assert "22" in text and "80" in text and "443" in text
    # Port-changes for this run: the port_opened events _upsert wrote
    # inside the run's own window, compared honestly with no previous
    # masscan run to compare against.
    _, _, changes = _make_report(client, auth_headers, {
        "title": "masscan changes", "report_type": "port-changes", "format": "csv",
        "scope": "engine", "engine": "masscan", "engine_run_id": scan_id})
    assert "port_opened" in changes.decode()
    assert "192.168.1.10" in changes.decode()
    _, _, pdf2 = _make_report(client, auth_headers, {
        "title": "masscan changes pdf", "report_type": "port-changes", "format": "pdf",
        "scope": "engine", "engine": "masscan", "engine_run_id": scan_id})
    assert "No previous Masscan run to compare with" in _pdf_text(pdf2)


def test_masscan_ports_report_by_hostname_links_resolved_ip(db, client, auth_headers, tmp_path, monkeypatch):
    """1.10.1 item 4 + item 6 regression (found live 2026-11-29): a
    masscan run by HOSTNAME produced a ports report with zero ports —
    scan_device_linkage matched devices only against the raw targets
    (["example.com"]), which can never match a device IP, and never
    consulted the scan's stored expanded_targets (["208.91.197.27"]).
    The report said "no devices linked to this scan" while the device
    existed with open ports. Linkage now includes expanded_targets."""
    fake = _write_script(tmp_path / "fake-masscan", FAKE_MASSCAN)
    monkeypatch.setenv("MASSCAN_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    scan_id = _make_masscan_scan(["myhost.example"], "22,80,443",
                                 expanded_targets=["192.168.1.10", "192.168.1.11"])
    out = run_masscan_scan(scan_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    _, body, csv = _make_report(client, auth_headers, {
        "title": "masscan ports by hostname", "report_type": "ports", "format": "csv",
        "scope": "engine", "engine": "masscan", "engine_run_id": scan_id})
    assert body["engine"] == "masscan" and body["engine_run_id"] == scan_id
    text = csv.decode()
    assert "no devices linked to this scan" not in text
    assert "192.168.1.10" in text and "192.168.1.11" in text
    for port in ("22", "80", "443"):
        assert port in text


def test_zmap_ports_report_only_success_rows(db, client, auth_headers, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-zmap", FAKE_ZMAP)
    monkeypatch.setenv("ZMAP_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    scan_id = _make_masscan_scan(["192.168.1.10"], "22", scan_type="zmap")
    assert run_zmap_scan(scan_id, db_factory=SessionLocal)["status"] == "completed"
    _, _, csv = _make_report(client, auth_headers, {
        "title": "zmap ports", "report_type": "ports", "format": "csv",
        "scope": "engine", "engine": "zmap", "engine_run_id": scan_id})
    text = csv.decode()
    assert "192.168.1.10" in text and "22" in text
    # success==0 row for .11 is ignored by the runner — it must not
    # appear as a port row in the report either.
    assert "192.168.1.11" not in text


# --- nikto / whatweb / snmp: vulnerability reports --------------------------

def test_nikto_vulnerability_report_has_real_findings_no_invented_cvss(
        db, client, auth_headers, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-nikto", FAKE_NIKTO)
    monkeypatch.setenv("NIKTO_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("nikto", "http://192.168.1.10", {})
    assert run_nikto_run(run_id, db_factory=SessionLocal)["status"] == "completed"
    _, _, csv = _make_report(client, auth_headers, {
        "title": "nikto vuln", "report_type": "vulnerability", "format": "csv",
        "scope": "engine", "engine": "nikto", "engine_run_id": run_id})
    text = csv.decode()
    assert "OSVDB-3233" in text and "SQL injection point found" in text
    assert "X-Frame-Options header is missing" in text
    assert "nikto" in text.lower()
    # Nikto reports no CVE and no CVSS: the enrichment must leave
    # cve_ids empty and cvss_score None — never a made-up score.
    # (The CSV leaves those columns blank; the "No CVE" wording is
    # in the PDF — asserted in the tier test below.)
    from backend.app.models import Report
    from backend.app.services.reports import build_report_context, load_report_options
    sdb = SessionLocal()
    try:
        rep = sdb.query(Report).filter(Report.engine_run_id == uuid.UUID(run_id)).first()
        assert rep is not None
        ctx = build_report_context(sdb, rep, load_report_options(rep))
        assert len(ctx["findings"]) == 2
        for f in ctx["findings"]:
            assert f["cve_ids"] == [] and f["cvss_score"] is None
    finally:
        sdb.close()


@needs_tools
def test_nikto_executive_shorter_than_junior(db, client, auth_headers, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-nikto", FAKE_NIKTO)
    monkeypatch.setenv("NIKTO_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("nikto", "http://192.168.1.10", {})
    assert run_nikto_run(run_id, db_factory=SessionLocal)["status"] == "completed"
    _, _, exe = _make_report(client, auth_headers, {
        "title": "nikto exec", "report_type": "vulnerability", "format": "pdf",
        "tier": "executive", "scope": "engine", "engine": "nikto",
        "engine_run_id": run_id})
    _, _, jun = _make_report(client, auth_headers, {
        "title": "nikto jun", "report_type": "vulnerability", "format": "pdf",
        "tier": "junior", "scope": "engine", "engine": "nikto",
        "engine_run_id": run_id})
    exe_text, jun_text = _pdf_text(exe), _pdf_text(jun)
    assert len(exe_text) < len(jun_text)
    assert _pdf_pages(exe) <= _pdf_pages(jun)
    assert "SQL injection point found" in jun_text
    assert "For leadership" in exe_text and "For engineers" in jun_text
    # Nikto findings carry no CVE: the junior PDF says so plainly
    # ("No CVE — no CVSS applies"), never a made-up score.
    assert "No CVE" in jun_text
    # Executive tier carries no CVE ids (there are none here) and no
    # raw finding tables — the top risk is named in plain words.
    assert "Top risks" in exe_text


def test_whatweb_vulnerability_report_has_technology_finding(
        db, client, auth_headers, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-whatweb", FAKE_WHATWEB)
    monkeypatch.setenv("WHATWEB_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("whatweb", "http://192.168.1.10", {"aggression": 1})
    assert run_whatweb_run(run_id, db_factory=SessionLocal)["status"] == "completed"
    _, _, csv = _make_report(client, auth_headers, {
        "title": "whatweb vuln", "report_type": "vulnerability", "format": "csv",
        "scope": "engine", "engine": "whatweb", "engine_run_id": run_id})
    text = csv.decode()
    assert "Server nginx/1.18.0 detected" in text
    assert "info" in text
    # The bare Title plugin becomes a result row, not a finding.
    _, _, scan_csv = _make_report(client, auth_headers, {
        "title": "whatweb scan", "report_type": "scan", "format": "csv",
        "scope": "engine", "engine": "whatweb", "engine_run_id": run_id})
    assert "Title" in scan_csv.decode()


def test_snmp_vulnerability_report_has_default_community_finding(
        db, client, auth_headers, tmp_path, monkeypatch):
    one = _write_script(tmp_path / "fake-onesixtyone", FAKE_ONESIXTYONE)
    walk = _write_script(tmp_path / "fake-snmpwalk", FAKE_SNMPWALK)
    monkeypatch.setenv("ONESIXTYONE_PATH", one)
    monkeypatch.setenv("SNMPWALK_PATH", walk)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("snmp", "192.168.1.10", {"use_default_communities": True})
    out = run_snmp_run(run_id, db_factory=SessionLocal, secrets={"communities": ["public"]})
    assert out["status"] == "completed", out
    _, _, csv = _make_report(client, auth_headers, {
        "title": "snmp vuln", "report_type": "vulnerability", "format": "csv",
        "scope": "engine", "engine": "snmp", "engine_run_id": run_id})
    text = csv.decode()
    assert "snmp-default-community" in text
    assert "A default SNMP community string works on this device" in text
    assert "high" in text
    # The community string itself must never appear in a report.
    assert "public" not in text
    # The walked device is in the inventory section of a scan report.
    _, _, scan_csv = _make_report(client, auth_headers, {
        "title": "snmp scan", "report_type": "scan", "format": "csv",
        "scope": "engine", "engine": "snmp", "engine_run_id": run_id})
    assert "192.168.1.10" in scan_csv.decode()


# --- gobuster / ffuf: scan reports ------------------------------------------

def test_gobuster_and_ffuf_scan_reports_list_discovered_paths(
        db, client, auth_headers, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-gobuster", FAKE_GOBUSTER)
    monkeypatch.setenv("GOBUSTER_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("gobuster", "http://192.168.1.10",
                       {"mode": "dir", "wordlist": "default", "threads": 10})
    assert run_gobuster_run(run_id, db_factory=SessionLocal)["status"] == "completed"
    _, _, csv = _make_report(client, auth_headers, {
        "title": "gobuster scan", "report_type": "scan", "format": "csv",
        "scope": "engine", "engine": "gobuster", "engine_run_id": run_id})
    text = csv.decode()
    assert "admin" in text and "about" in text
    # /admin is a sensitive path — it also appears as a low finding.
    assert "gobuster-sensitive-path" in text

    fake_ffuf = _write_script(tmp_path / "fake-ffuf", FAKE_FFUF)
    monkeypatch.setenv("FFUF_PATH", fake_ffuf)
    run_id2 = _make_run("ffuf", "http://192.168.1.10/FUZZ",
                        {"wordlist": "default", "threads": 10})
    assert run_ffuf_run(run_id2, db_factory=SessionLocal)["status"] == "completed"
    _, _, csv2 = _make_report(client, auth_headers, {
        "title": "ffuf scan", "report_type": "scan", "format": "csv",
        "scope": "engine", "engine": "ffuf", "engine_run_id": run_id2})
    assert "admin" in csv2.decode()
    # ffuf writes no findings: the vulnerability report for it says
    # so honestly instead of failing or faking rows.
    _, _, vuln = _make_report(client, auth_headers, {
        "title": "ffuf vuln", "report_type": "vulnerability", "format": "csv",
        "scope": "engine", "engine": "ffuf", "engine_run_id": run_id2})
    assert "No vulnerability findings in scope" in vuln.decode()


# --- harvester / amass: inventory reports -----------------------------------

def test_harvester_inventory_report_marks_discovered_not_in_inventory(
        db, client, auth_headers, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-harvester", FAKE_HARVESTER)
    monkeypatch.setenv("HARVESTER_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    # The discovered IP is in the inventory; the hostname is not.
    _seed_device("93.184.216.34", hostname="www.example.com")
    run_id = _make_run("harvester", "example.com",
                       {"sources": ["crtsh"], "limit": 500, "dns_lookup": False})
    assert run_harvester_run(run_id, db_factory=SessionLocal)["status"] == "completed"
    _, _, csv = _make_report(client, auth_headers, {
        "title": "harvester inv", "report_type": "inventory", "format": "csv",
        "scope": "engine", "engine": "harvester", "engine_run_id": run_id})
    text = csv.decode()
    assert "www.example.com" in text
    assert "admin@example.com" in text
    assert "93.184.216.34" in text
    # Discovered-hosts table: the hostname is in the inventory (the
    # seeded device carries it) and the IP row is too.
    assert "Discovered hosts" in text


def test_amass_inventory_report_and_empty_run_says_so(
        db, client, auth_headers, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-amass", FAKE_AMASS)
    monkeypatch.setenv("AMASS_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("amass", "example.com", {})
    assert run_amass_run(run_id, db_factory=SessionLocal)["status"] == "completed"
    _, _, csv = _make_report(client, auth_headers, {
        "title": "amass inv", "report_type": "inventory", "format": "csv",
        "scope": "engine", "engine": "amass", "engine_run_id": run_id})
    text = csv.decode()
    assert "www.example.com" in text and "api.example.com" in text
    # Neither subdomain has a device row: both are listed as
    # discovered-only, never invented as devices.
    assert "no" in text  # in_inventory=no in the discovered-hosts table
    # An empty run generates a report that says so, not a failure.
    monkeypatch.setenv("FAKE_AMASS_MODE", "empty")
    run_id2 = _make_run("amass", "example.com", {})
    assert run_amass_run(run_id2, db_factory=SessionLocal)["status"] == "completed"
    _, _, csv2 = _make_report(client, auth_headers, {
        "title": "amass empty", "report_type": "inventory", "format": "csv",
        "scope": "engine", "engine": "amass", "engine_run_id": run_id2})
    assert "found no results" in csv2.decode()


# --- validation: 404 / 422 ---------------------------------------------------

def test_engine_report_validation(client, auth_headers, db):
    # Unknown run id -> 404.
    r = client.post("/api/v1/reports", json={
        "title": "ghost", "report_type": "scan", "format": "csv",
        "scope": "engine", "engine": "nikto",
        "engine_run_id": str(uuid.uuid4())}, headers=auth_headers)
    assert r.status_code == 404, r.text
    # Unknown engine slug -> 422 from the schema.
    r = client.post("/api/v1/reports", json={
        "title": "bad", "report_type": "scan", "format": "csv",
        "scope": "engine", "engine": "nmap",
        "engine_run_id": str(uuid.uuid4())}, headers=auth_headers)
    assert r.status_code == 422, r.text
    # Scope engine without the pair -> 422.
    r = client.post("/api/v1/reports", json={
        "title": "bad", "report_type": "scan", "format": "csv",
        "scope": "engine", "engine": "nikto"}, headers=auth_headers)
    assert r.status_code == 422, r.text
    # A masscan id passed as a zmap run -> 404 (run belongs to the
    # engine it was created by).
    scan_id = _make_masscan_scan(["192.168.1.10"], "22")
    r = client.post("/api/v1/reports", json={
        "title": "wrong", "report_type": "ports", "format": "csv",
        "scope": "engine", "engine": "zmap", "engine_run_id": scan_id},
        headers=auth_headers)
    assert r.status_code == 404, r.text


# --- scheduled reports with an engine scope ---------------------------------

def test_scheduled_engine_report_generates_same_content(
        db, client, auth_headers, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-nikto", FAKE_NIKTO)
    monkeypatch.setenv("NIKTO_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("nikto", "http://192.168.1.10", {})
    assert run_nikto_run(run_id, db_factory=SessionLocal)["status"] == "completed"
    # Create the schedule via the API (owner-scoped, reports.schedule).
    r = client.post("/api/v1/scheduled-reports", json={
        "name": "weekly nikto", "report_type": "vulnerability",
        "tier": "senior", "schedule_type": "weekly", "day_of_week": 0,
        "recipients": ["owner@example.com"], "format": "csv",
        "engine": "nikto", "engine_run_id": run_id}, headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["engine"] == "nikto"
    sched_id = r.json()["id"]
    # Run it with a fake mail sender and check the attachment carries
    # the same engine content as the on-demand report.
    from backend.app.services.scheduled_reports import run_scheduled_report
    sent = {}

    def fake_mail(*, to, subject, body_text, db=None, attachments=None, **kw):
        sent["to"] = to
        sent["attachments"] = attachments or []

    sdb = SessionLocal()
    try:
        sched = sdb.query(ScheduledReport).filter(
            ScheduledReport.id == uuid.UUID(sched_id)).first()
        assert sched is not None
        result = run_scheduled_report(sdb, sched, mail_sender=fake_mail)
    finally:
        sdb.close()
    assert result["status"] == "sent", result
    assert sent["to"] == ["owner@example.com"]
    assert len(sent["attachments"]) == 1
    attached = sent["attachments"][0][1].decode()
    assert "OSVDB-3233" in attached and "SQL injection point found" in attached
    # And a schedule for a deleted/unknown run is a 404 at creation.
    r = client.post("/api/v1/scheduled-reports", json={
        "name": "ghost", "report_type": "vulnerability",
        "tier": "senior", "schedule_type": "weekly", "day_of_week": 0,
        "recipients": ["owner@example.com"], "format": "csv",
        "engine": "nikto", "engine_run_id": str(uuid.uuid4())},
        headers=auth_headers)
    assert r.status_code == 404, r.text


# --- migration 0028 round-trip ----------------------------------------------

def _load_migration(name: str):
    path = Path(__file__).resolve().parents[1] / "backend" / "alembic" / "versions" / name
    spec = importlib.util.spec_from_file_location(f"mig_{path.stem}", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_0028_up_down_up_on_sqlite():
    from sqlalchemy import text as sa_text
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    mod = _load_migration("0028_engine_reports_1_10_1.py")
    assert mod.revision == "0028" and mod.down_revision == "0027"
    engine = create_engine("sqlite://")

    def run(direction):
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with ctx.begin_transaction(_per_migration=True):
                with Operations.context(ctx):
                    getattr(mod, direction)()

    with engine.begin() as conn:
        conn.execute(sa_text("CREATE TABLE reports (id CHAR(32) PRIMARY KEY)"))
        conn.execute(sa_text("CREATE TABLE scheduled_reports (id CHAR(32) PRIMARY KEY)"))
    run("upgrade")
    rep_cols = {c["name"] for c in inspect(engine).get_columns("reports")}
    sched_cols = {c["name"] for c in inspect(engine).get_columns("scheduled_reports")}
    assert {"engine", "engine_run_id"} <= rep_cols
    assert {"engine", "engine_run_id"} <= sched_cols
    run("downgrade")
    rep_cols = {c["name"] for c in inspect(engine).get_columns("reports")}
    assert "engine" not in rep_cols and "engine_run_id" not in rep_cols
    run("upgrade")
    assert {"engine", "engine_run_id"} <= {
        c["name"] for c in inspect(engine).get_columns("scheduled_reports")}
