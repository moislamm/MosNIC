"""Executive report roll-up (1.30.1 D7, Mo 2026-12-05 ~09:15).

The executive report type rolls up ALL engines in one place: config
drift (open findings by severity + devices with open findings),
patch (patch-state counts), syslog ingest (sources up/down + alerts
in range) and flow (records in range + top talkers), alongside what
executive already carried. Counts and plain words only — no CVE ids
leak into the executive tier.

Seeds one of each engine's data, generates the executive report at
the executive tier (PDF + CSV), and asserts each engine's section is
present with the right counts. Also covers the empty state, the
senior tier (unchanged — no roll-up), the scheduled path (sections
None resolves to the roll-up defaults), and the no-CVE-ids rule.
"""
import shutil
import subprocess
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    ConfigDriftFinding, Device, FlowRecord, Port, Report,
    SyslogAlert, SyslogIngestSource, SyslogMinuteRollup,
)
from backend.app.services import patch as patch_svc
from backend.app.services.reports import (
    _resolve_sections, generate_report_file,
)

pdftotext = shutil.which("pdftotext")
pdfinfo = shutil.which("pdfinfo")

# Canned CVE id (fictional, never a real NVD record) — the patch seed
# below judges one device vulnerable on it; it must never appear in
# an executive-tier artefact.
HIGH_CVE = "CVE-2024-90002"
DEVICE_A_IP = "192.168.99.10"
DEVICE_B_IP = "192.168.99.11"


def _db():
    return SessionLocal()


@pytest.fixture(autouse=True)
def _scratch_cache(monkeypatch, tmp_path):
    """Scratch patch cache (mirrors test_patch_tracking_1280.py) plus
    a fresh schema per test."""
    monkeypatch.setenv("PATCH_CACHE_PATH", str(tmp_path / "patch_cache.json"))
    monkeypatch.setenv("PATCH_ALERTS_PATH", str(tmp_path / "patch_alerts.json"))
    monkeypatch.setenv("KEV_CACHE_PATH", str(tmp_path / "kev_cache.json"))
    from backend.app.database import Base, engine
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield


def _pdf_text(pdf_bytes):
    return subprocess.run([pdftotext, "-", "-"], input=pdf_bytes,
                          capture_output=True, check=True).stdout.decode()


def _seed_all():
    """Two devices + one of each engine's data. Returns the ids the
    assertions need (the ok syslog source id, for the alert/rollup)."""
    s = _db()
    now = datetime.utcnow()
    a = Device(ip=DEVICE_A_IP, hostname="rollup-a.local", status="active")
    b = Device(ip=DEVICE_B_IP, hostname="rollup-b.local", status="active")
    s.add_all([a, b])
    s.flush()
    # Patch: A runs OpenSSH 8.9p1, judged vulnerable by the cache
    # below; B has no version signals (could not be judged).
    s.add(Port(device_id=a.id, port=22, state="open",
               service_name="ssh", service_product="openssh",
               service_version="OpenSSH_8.9p1"))
    # Drift: A critical + high open, A critical approved (not open);
    # B medium open. Open: 3 (critical 1, high 1, medium 1) across
    # 2 devices.
    s.add_all([
        ConfigDriftFinding(device_id=a.id, severity="critical",
                           change_summary="Firewall rule added",
                           status="open"),
        ConfigDriftFinding(device_id=a.id, severity="high",
                           change_summary="New admin user created",
                           status="open"),
        ConfigDriftFinding(device_id=a.id, severity="critical",
                           change_summary="Old approved change",
                           status="approved"),
        ConfigDriftFinding(device_id=b.id, severity="medium",
                           change_summary="VLAN moved to another port",
                           status="open"),
    ])
    # Syslog: one source reporting, one silent, one disabled.
    ok_src = SyslogIngestSource(
        name="ok-source", kind="opnsense", host="192.168.1.1",
        allowed_sender="192.168.1.1", enabled=True, status="ok")
    silent_src = SyslogIngestSource(
        name="silent-source", kind="generic", host="192.168.1.2",
        allowed_sender="192.168.1.2", enabled=True, status="silent")
    off_src = SyslogIngestSource(
        name="off-source", kind="generic", host="192.168.1.3",
        allowed_sender="192.168.1.3", enabled=False, status="never")
    s.add_all([ok_src, silent_src, off_src])
    s.flush()
    # One alert in range + 5 messages in range, both on the ok source.
    s.add(SyslogAlert(source_id=ok_src.id, kind="rate", observed=9,
                      status="active", started_at=now - timedelta(hours=1)))
    s.add(SyslogMinuteRollup(
        source_id=ok_src.id, minute=now - timedelta(hours=1),
        src_ip=DEVICE_A_IP, ownership="owned", count=5,
        first_seen=now - timedelta(hours=1),
        last_seen=now - timedelta(hours=1)))
    # Flow: 3 records in range (2 from A, 1 from an external talker)
    # + 1 stale record 3 days old (outside the 24 h window).
    for src_ip, nbytes in ((DEVICE_A_IP, 100), (DEVICE_A_IP, 200),
                           ("10.9.9.9", 50)):
        s.add(FlowRecord(src_ip=src_ip, dst_ip="8.8.8.8", src_port=12345,
                         dst_port=53, protocol=17, bytes=nbytes, packets=1,
                         exporter_ip="192.168.1.1",
                         flow_version="netflow5"))
    s.add(FlowRecord(src_ip=DEVICE_A_IP, dst_ip="8.8.8.8", src_port=12345,
                     dst_port=53, protocol=17, bytes=999, packets=9,
                     exporter_ip="192.168.1.1", flow_version="netflow5",
                     created_at=now - timedelta(days=3)))
    s.commit()
    s.close()
    # Patch cache: OpenSSH 8.0–9.0 vulnerable to HIGH_CVE.
    patch_svc.save_patch_cache({"products": {"openssh": {
        "product": "openssh", "fetched_at": time.time(), "status": "ok",
        "total_results": 1, "stored": 1, "truncated": False,
        "cves": [{"id": HIGH_CVE, "published": "2024-01-01T00:00:00.000",
                  "lastModified": "2024-01-02T00:00:00.000",
                  "ranges": [{"cpe": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                              "version": "*",
                              "versionStartIncluding": "8.0",
                              "versionEndExcluding": "9.0"}],
                  "score": 9.8, "band": "critical"}]}}})


def _make_report(fmt="pdf"):
    s = _db()
    rep = Report(title="exec rollup", report_type="executive",
                 format=fmt, status="completed")
    s.add(rep)
    s.commit()
    rid = str(rep.id)
    s.close()
    return rid


def _generate(fmt, tier="executive", sections=None):
    rid = _make_report(fmt)
    s = _db()
    rep = s.query(Report).filter(Report.id == uuid.UUID(rid)).first()
    opts = {"tier": tier}
    if sections is not None:
        opts["sections"] = sections
    path = generate_report_file(s, rep, opts)
    s.close()
    return Path(path)


def test_resolve_sections_executive_defaults_include_rollup():
    """The scheduled path (sections None) resolves to the roll-up:
    scheduled executive reports share generate_report_file, so this
    is what a scheduled run gets without any stored section list."""
    sections = _resolve_sections("executive", "executive", None)
    for key in ("log_ingest", "config_drift_summary", "patch_summary",
                "flow_summary"):
        assert key in sections, sections


@pytest.mark.skipif(not pdftotext, reason="pdftotext not installed")
def test_executive_pdf_rolls_up_all_engines():
    _seed_all()
    text = _pdf_text(_generate("pdf").read_bytes())
    # pdftotext wraps long lines mid-phrase; normalise whitespace so
    # sentence assertions are not line-break-sensitive.
    flat = " ".join(text.split())
    # One section per engine family.
    assert "Config drift" in text
    assert "Patch status" in text
    assert "Network flows" in text
    assert "Log ingest" in text
    # Drift: 3 open (critical 1, high 1, medium 1) across 2 devices.
    assert "3 open drift finding(s) across 2 device(s)" in text
    assert "Critical: 1" in text
    # Patch: 1 vulnerable of 2 judged.
    assert "Devices judged: 2" in text
    assert "Vulnerable: 1" in text
    # Flow: 3 records in range (the 3-day-old record is excluded),
    # 350 bytes, 1 exporter, A the top talker with 2 records.
    assert "3 flow records from 1 exporter(s), 350 bytes in total" in text
    assert DEVICE_A_IP in text  # top talker, like log_ingest's table
    # Syslog: 1 alert fired; 5 messages ingested; 3 sources (1 up,
    # 1 down, 1 disabled).
    assert "1 alert(s) fired" in text
    assert "5 log messages ingested" in text
    assert "Sources: 3 configured" in flat
    assert "1 up, 1 down, 1 disabled" in flat
    # Executive tier rule: no CVE ids anywhere.
    assert HIGH_CVE not in text
    assert "CVE-" not in text
    # No version strings / config text either.
    assert "8.9p1" not in text


def test_executive_csv_rolls_up_all_engines():
    _seed_all()
    csv_text = _generate("csv").read_text()
    # Drift.
    assert "drift_open,3" in csv_text
    assert "drift_open_critical,1" in csv_text
    assert "drift_open_high,1" in csv_text
    assert "drift_open_medium,1" in csv_text
    assert "drift_open_low,0" in csv_text
    assert "drift_devices_with_open,2" in csv_text
    # Patch.
    assert "patch_devices_total,2" in csv_text
    assert "patch_devices_vulnerable,1" in csv_text
    # Syslog (the pre-existing log_ingest leg).
    assert "log_ingest_alerts,1" in csv_text
    assert "total_messages,5" in csv_text
    assert "log_ingest_sources_total,3" in csv_text
    assert "log_ingest_sources_up,1" in csv_text
    assert "log_ingest_sources_down,1" in csv_text
    assert "log_ingest_sources_disabled,1" in csv_text
    # Flow.
    assert "flow_records,3" in csv_text
    assert "flow_bytes,350" in csv_text
    assert "flow_exporters,1" in csv_text
    assert DEVICE_A_IP in csv_text  # top talker row
    # No CVE ids.
    assert HIGH_CVE not in csv_text
    assert "CVE-" not in csv_text


def test_executive_rollup_empty_state():
    """No seeded data: the roll-up sections still render, with zeros
    and honest empty sentences — never a crash, never invented rows."""
    csv_text = _generate("csv").read_text()
    assert "drift_open,0" in csv_text
    assert "drift_devices_with_open,0" in csv_text
    assert "patch_devices_total,0" in csv_text
    assert "flow_records,0" in csv_text
    assert "log_ingest_alerts,0" in csv_text
    assert "log_ingest_sources_total,0" in csv_text
    assert "log_ingest_sources_up,0" in csv_text


@pytest.mark.skipif(not pdfinfo, reason="pdfinfo not installed")
def test_executive_rollup_pdf_stays_within_two_pages():
    """The executive tier's 1–2 page budget: the seeded roll-up PDF
    (all four engine blocks + charts) must fit in 2 pages."""
    _seed_all()
    out = subprocess.run([pdfinfo, str(_generate("pdf"))],
                         capture_output=True, text=True, check=True).stdout
    pages = int([ln for ln in out.splitlines()
                 if ln.startswith("Pages:")][0].split(":")[1])
    assert pages <= 2, out


@pytest.mark.skipif(not pdftotext, reason="pdftotext not installed")
def test_executive_rollup_empty_state_pdf():
    text = _pdf_text(_generate("pdf").read_bytes())
    assert "No open config drift" in text
    assert "Devices judged: 0" in text
    assert "No flow records in this period" in text
    assert "No logs were ingested in this period" in text
    assert "Sources: 0 configured" in text


@pytest.mark.skipif(not pdftotext, reason="pdftotext not installed")
def test_senior_executive_report_has_no_rollup():
    """The roll-up is an executive-tier feature: a senior-tier
    executive-type report is unchanged."""
    _seed_all()
    text = _pdf_text(_generate("pdf", tier="senior").read_bytes())
    assert "Network flows" not in text
    assert "Patch status" not in text
    assert "Config drift" not in text


def test_executive_rollup_sections_are_toggleable():
    """A caller that explicitly lists sections without a roll-up key
    drops that block (the frontend checkboxes work this way)."""
    _seed_all()
    csv_text = _generate(
        "csv", sections=["summary", "risks", "changes", "recommendations",
                         "log_ingest", "config_drift_summary"]).read_text()
    assert "drift_open,3" in csv_text
    assert "log_ingest_alerts,1" in csv_text
    assert "patch_devices_vulnerable" not in csv_text
    assert "flow_records" not in csv_text


def test_scheduled_executive_report_gets_rollup(client, auth_headers):
    """Scheduled executive reports share generate_report_file and
    carry no stored section list, so they get the roll-up defaults."""
    _seed_all()
    r = client.post("/api/v1/scheduled-reports", json={
        "name": "weekly exec", "report_type": "executive",
        "tier": "executive", "schedule_type": "weekly", "day_of_week": 0,
        "recipients": ["owner@example.com"], "format": "csv"},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    sched_id = r.json()["id"]
    from backend.app.models import ScheduledReport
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
    assert "drift_open,3" in attached
    assert "patch_devices_vulnerable,1" in attached
    assert "flow_records,3" in attached
    assert "log_ingest_alerts,1" in attached
    assert "log_ingest_sources_up,1" in attached
    assert "log_ingest_sources_down,1" in attached
    assert HIGH_CVE not in attached
