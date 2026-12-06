"""Default executive report after migration 0045 (1.30.3).

The 1.30.1 D7 roll-up code works, but the live Default branding
template pins executive to ["recommendations", "summary"] — and
`_effective_sections` REPLACES the built-in defaults with the
template list, so a default executive report (no explicit
sections) rendered Summary + Recommendations only. Migration
0045 backfills the Default row; this test proves the fix end to
end, in the app DB, with the real migration module:

1. `test_default_executive_before_migration_has_no_rollup` — with
   the pre-1.30.3 Default row, a default executive report carries
   no roll-up blocks (the defect, pinned so it cannot regress
   silently).
2. `test_default_executive_after_migration_rolls_up` — after
   running the 0045 upgrade against the same DB, the same report
   (still no explicit sections) renders all four roll-up blocks
   with 0 CVE ids, and the Default row holds the full list.
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

from backend.app.database import Base, SessionLocal, engine
from backend.app.models import (
    ConfigDriftFinding, Device, FlowRecord, Port, Report,
    ReportBrandingTemplate, SyslogAlert, SyslogIngestSource,
    SyslogMinuteRollup,
)
from backend.app.services import patch as patch_svc
from backend.app.services.reports import generate_report_file

pdftotext = shutil.which("pdftotext")
ROOT = Path(__file__).resolve().parents[1]

# Fictional CVE id (never a real NVD record) — must never appear in
# an executive-tier artefact.
HIGH_CVE = "CVE-2024-90002"
DEVICE_A_IP = "192.168.99.10"
DEVICE_B_IP = "192.168.99.11"
PRE_EXECUTIVE = ["recommendations", "summary"]
POST_EXECUTIVE = ["recommendations", "summary", "risks", "changes",
                  "log_ingest", "config_drift_summary", "patch_summary",
                  "flow_summary"]


@pytest.fixture(autouse=True)
def _scratch_cache(monkeypatch, tmp_path):
    """Scratch patch cache (mirrors test_executive_rollup_1_30_1.py)
    plus a fresh schema per test."""
    monkeypatch.setenv("PATCH_CACHE_PATH", str(tmp_path / "patch_cache.json"))
    monkeypatch.setenv("PATCH_ALERTS_PATH", str(tmp_path / "patch_alerts.json"))
    monkeypatch.setenv("KEV_CACHE_PATH", str(tmp_path / "kev_cache.json"))
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield


def _db():
    return SessionLocal()


def _pdf_text(pdf_bytes):
    return subprocess.run([pdftotext, "-", "-"], input=pdf_bytes,
                          capture_output=True, check=True).stdout.decode()


def _seed_default_template():
    """The pre-1.30.3 live Default row: executive pinned to
    recommendations + summary only."""
    s = _db()
    tpl = ReportBrandingTemplate(
        name="Default", org_name="MosNIC", header_text="",
        footer_text="MosNIC network report", accent_color="#1f2937",
        sections=json.dumps({"executive": PRE_EXECUTIVE}, sort_keys=True),
        logo_path=None, is_default=True)
    s.add(tpl)
    s.commit()
    s.close()


def _seed_all():
    """One of each engine's data (compact mirror of
    test_executive_rollup_1_30_1._seed_all)."""
    s = _db()
    now = datetime.utcnow()
    a = Device(ip=DEVICE_A_IP, hostname="rollup-a.local", status="active")
    b = Device(ip=DEVICE_B_IP, hostname="rollup-b.local", status="active")
    s.add_all([a, b])
    s.flush()
    s.add(Port(device_id=a.id, port=22, state="open",
               service_name="ssh", service_product="openssh",
               service_version="OpenSSH_8.9p1"))
    s.add_all([
        ConfigDriftFinding(device_id=a.id, severity="critical",
                           change_summary="Firewall rule added",
                           status="open"),
        ConfigDriftFinding(device_id=b.id, severity="medium",
                           change_summary="VLAN moved to another port",
                           status="open"),
    ])
    ok_src = SyslogIngestSource(
        name="ok-source", kind="opnsense", host="192.168.1.1",
        allowed_sender="192.168.1.1", enabled=True, status="ok")
    s.add(ok_src)
    s.flush()
    s.add(SyslogAlert(source_id=ok_src.id, kind="rate", observed=9,
                      status="active", started_at=now - timedelta(hours=1)))
    s.add(SyslogMinuteRollup(
        source_id=ok_src.id, minute=now - timedelta(hours=1),
        src_ip=DEVICE_A_IP, ownership="owned", count=5,
        first_seen=now - timedelta(hours=1),
        last_seen=now - timedelta(hours=1)))
    for src_ip, nbytes in ((DEVICE_A_IP, 100), (DEVICE_A_IP, 200),
                           ("10.9.9.9", 50)):
        s.add(FlowRecord(src_ip=src_ip, dst_ip="8.8.8.8", src_port=12345,
                         dst_port=53, protocol=17, bytes=nbytes, packets=1,
                         exporter_ip="192.168.1.1",
                         flow_version="netflow5"))
    s.commit()
    s.close()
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


def _generate_default_executive(fmt="csv"):
    """A DEFAULT executive report: no explicit sections, no
    template_id — the Default template decides the sections."""
    s = _db()
    rep = Report(title="default exec", report_type="executive",
                 format=fmt, status="completed")
    s.add(rep)
    s.commit()
    rid = str(rep.id)
    s.close()
    s = _db()
    rep = s.query(Report).filter(Report.id == uuid.UUID(rid)).first()
    path = generate_report_file(s, rep, {"tier": "executive"})
    s.close()
    return Path(path)


def _run_migration_0045():
    path = ROOT / "backend" / "alembic" / "versions" / (
        "0045_default_executive_rollup_1_30.py")
    spec = importlib.util.spec_from_file_location(
        "mig_0045_exec_rollup_live", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction(_per_migration=True):
            with Operations.context(ctx):
                mod.upgrade()
    return mod


def _default_executive_list():
    s = _db()
    tpl = s.query(ReportBrandingTemplate).filter(
        ReportBrandingTemplate.is_default == True).first()  # noqa: E712
    sections = json.loads(tpl.sections or "{}")
    s.close()
    return sections.get("executive")


def test_default_executive_before_migration_has_no_rollup():
    """Pre-1.30.3 Default row: the default executive report has no
    roll-up blocks — the defect 0045 fixes."""
    _seed_default_template()
    _seed_all()
    assert _default_executive_list() == PRE_EXECUTIVE
    csv_text = _generate_default_executive("csv").read_text()
    assert "drift_open" not in csv_text
    assert "patch_devices_vulnerable" not in csv_text
    assert "flow_records" not in csv_text
    assert "log_ingest_alerts" not in csv_text


def test_default_executive_after_migration_rolls_up():
    """After the 0045 upgrade on the same DB, the same default
    executive report renders all four roll-up blocks, 0 CVE ids."""
    _seed_default_template()
    _seed_all()
    _run_migration_0045()
    assert _default_executive_list() == POST_EXECUTIVE
    csv_text = _generate_default_executive("csv").read_text()
    # Drift: 2 open (critical 1, medium 1) across 2 devices.
    assert "drift_open,2" in csv_text
    assert "drift_open_critical,1" in csv_text
    assert "drift_devices_with_open,2" in csv_text
    # Patch: 1 vulnerable of 2 judged.
    assert "patch_devices_total,2" in csv_text
    assert "patch_devices_vulnerable,1" in csv_text
    # Syslog.
    assert "log_ingest_alerts,1" in csv_text
    assert "total_messages,5" in csv_text
    assert "log_ingest_sources_total,1" in csv_text
    # Flow: 3 records, 350 bytes, 1 exporter.
    assert "flow_records,3" in csv_text
    assert "flow_bytes,350" in csv_text
    assert "flow_exporters,1" in csv_text
    # Executive tier rule: no CVE ids anywhere.
    assert HIGH_CVE not in csv_text
    assert "CVE-" not in csv_text


@pytest.mark.skipif(not pdftotext, reason="pdftotext not installed")
def test_default_executive_pdf_after_migration_rolls_up():
    """Same, as PDF: the four roll-up headings render, no CVE ids."""
    _seed_default_template()
    _seed_all()
    _run_migration_0045()
    text = _pdf_text(_generate_default_executive("pdf").read_bytes())
    assert "Config drift" in text
    assert "Patch status" in text
    assert "Network flows" in text
    assert "Log ingest" in text
    assert "2 open drift finding(s) across 2 device(s)" in text
    assert "Devices judged: 2" in text
    assert "Vulnerable: 1" in text
    assert "3 flow records from 1 exporter(s), 350 bytes in total" in text
    assert HIGH_CVE not in text
    assert "CVE-" not in text
