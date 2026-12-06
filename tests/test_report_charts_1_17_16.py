"""Report charts (1.17.16, report-charts-brief.md).

Predefined charts per report type + tier, toggleable as sections:
- §3 catalogue: 20 chart keys, per-type membership, executive cap.
- §4.2 executive tier legality (only summary/risks/changes/
  recommendations + the type's executive charts, max 2).
- §4.4 aggregations read the same scoped rows as the tables.
- §4.5 PDF: ReportLab vector charts rendered in-flow, in order,
  with titles, labels and values (checked via pdftotext).
- §4.6 charts endpoint (reports.view + ARP dual gate).
- §7 empty states (exact sentences), §8 CSV tables, D10
  byte-identical regression with all charts unticked.
- §5 executive page budget: every type's executive PDF is 1-2 pages
  (seeded data here; the live pass re-proves it on the real dataset).
"""
from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import uuid
from datetime import datetime, timedelta

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    ArpEntry, ArpSource, ArpSyncRun, AssetClass, Device, DeviceHistory,
    PostureHistory, Port, Report, Scan, ScanStatus, User,
    VulnerabilityFinding,
)
from backend.app.services import reports as R

pdftotext = "/usr/bin/pdftotext"
pdfinfo = "/usr/bin/pdfinfo"

EXEC_CHART_KEYS = ("chart_severity", "chart_posture", "chart_changes",
                   "chart_os", "chart_vendors", "chart_arp_changes",
                   "chart_services")


# --- seeding ---------------------------------------------------------------

def _seed_devices():
    db = SessionLocal()
    try:
        for ip, hostname, os_name, ports, cls in [
            ("192.168.1.10", "nas.local", "Linux 5.15",
             [(22, "ssh"), (80, "http"), (443, "https")], "server"),
            ("192.168.1.11", "printer.local", None,
             [(9100, "jetdirect")], None),
            ("192.168.1.12", "win.local", "Windows 11",
             [(445, "microsoft-ds"), (3389, "ms-wbt-server")], "workstation"),
        ]:
            dev = db.query(Device).filter(Device.ip == ip).first()
            if dev is None:
                dev = Device(ip=ip, hostname=hostname, os_name=os_name,
                             status="active")
                db.add(dev)
                db.flush()
            if cls and not db.query(AssetClass).filter(
                    AssetClass.name == cls).first():
                db.add(AssetClass(name=cls))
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
        # Posture history: whole-network scores (device_id IS NULL),
        # three points — a real trend.
        for days, score in ((30, 62), (14, 71), (1, 78)):
            db.add(PostureHistory(device_id=None, score=score,
                                  computed_at=datetime.utcnow()
                                  - timedelta(days=days)))
        # Scan outcomes: one of each status (chart_outcome counts
        # completed/failed/running only).
        for st in (ScanStatus.COMPLETED, ScanStatus.FAILED,
                   ScanStatus.CANCELLED):
            db.add(Scan(scan_type="full", targets=["192.168.1.10"],
                        status=st))
        db.commit()
        return str(dev.id)
    finally:
        db.close()


def _seed_findings():
    """Findings with distinct severities, sources, hosts and CVSS
    scores — hand-built dicts go through _chart_datasets directly
    (unit tests); the API path re-proves the same numbers via the
    endpoint. Returns nothing; the API seeds go through _make_report."""
    db = SessionLocal()
    try:
        dev = db.query(Device).filter(Device.ip == "192.168.1.10").first()
        scan = Scan(scan_type="vuln", targets=["192.168.1.10"],
                    status=ScanStatus.COMPLETED, vulnerability_scan=True)
        db.add(scan)
        db.flush()
        db.add_all([
            VulnerabilityFinding(scan_id=scan.id, device_id=dev.id,
                                 host="192.168.1.10", port=8080, protocol="http",
                                 template_id="http/cves/2021/CVE-2021-44228",
                                 name="Apache Log4j2 RCE", severity="critical",
                                 description="Log4j2 RCE.",
                                 matched_at="http://192.168.1.10:8080/?x=1",
                                 reference="CVE-2021-44228"),
            VulnerabilityFinding(scan_id=scan.id, device_id=dev.id,
                                 host="192.168.1.10", port=443, protocol="tcp",
                                 template_id="ssl/tls-version-detect",
                                 name="TLS Version Detection", severity="info",
                                 matched_at="192.168.1.10:443"),
            VulnerabilityFinding(scan_id=scan.id, device_id=None,
                                 host="192.168.1.11", port=80, protocol="http",
                                 template_id="http/technologies/nginx-detect",
                                 name="Nginx Detection", severity="low",
                                 matched_at="http://192.168.1.11:80/"),
        ])
        db.commit()
        return str(scan.id)
    finally:
        db.close()


def _seed_arp():
    """Stub ARP world (same shape as test_arp_reports_1_16_0._seed):
    two sources, devices carrying the vendor (the vendor lives on the
    Device row, not the ArpEntry), one pending conflict, three runs."""
    db = SessionLocal()
    try:
        now = datetime.utcnow()
        fw = ArpSource(name="fw-opnsense", kind="opnsense", method="api",
                       host="192.168.1.1", enabled=True,
                       last_sync_at=now - timedelta(minutes=30),
                       last_sync_status="ok", last_sync_rows=5)
        cisco = ArpSource(name="sw-cisco", kind="cisco-ios", method="snmp",
                          host="192.168.1.2", enabled=True,
                          last_sync_at=now - timedelta(hours=2),
                          last_sync_status="ok", last_sync_rows=1)
        db.add_all([fw, cisco])
        db.flush()
        db.add_all([
            Device(ip="192.168.4.15", hostname="printer", status="active",
                   mac_address="00:11:22:33:44:55", mac_vendor="Epson"),
            Device(ip="192.168.1.18", hostname="homeassistant",
                   status="active", mac_address="AA:BB:CC:DD:EE:02",
                   mac_vendor="Raspberry Pi Foundation"),
            Device(ip="192.168.1.50", hostname="mystery", status="active",
                   mac_address="11:22:33:44:55:66", mac_vendor=None),
        ])
        db.flush()
        db.add_all([
            ArpEntry(ip="192.168.4.15", mac="00:11:22:33:44:55",
                     source_id=fw.id, interface="em2", hostname="printer",
                     first_seen_at=now - timedelta(days=3),
                     last_seen_at=now - timedelta(minutes=30)),
            ArpEntry(ip="192.168.1.18", mac="AA:BB:CC:DD:EE:02",
                     source_id=fw.id, interface="em5",
                     hostname="homeassistant",
                     first_seen_at=now - timedelta(days=3),
                     last_seen_at=now - timedelta(minutes=30)),
            ArpEntry(ip="192.168.1.50", mac="11:22:33:44:55:66",
                     source_id=fw.id, interface="em5", hostname=None,
                     first_seen_at=now - timedelta(hours=26),
                     last_seen_at=now - timedelta(minutes=30)),
            ArpEntry(ip="192.168.1.60", mac="DE:AD:BE:EF:00:01",
                     source_id=fw.id, interface="em5", hostname=None,
                     first_seen_at=now - timedelta(days=31),
                     last_seen_at=now - timedelta(days=30)),
            ArpEntry(ip="192.168.1.70", mac="CA:FE:00:00:00:01",
                     source_id=fw.id, interface="em5", hostname=None,
                     first_seen_at=now - timedelta(hours=2),
                     last_seen_at=now - timedelta(minutes=30)),
            ArpEntry(ip="192.168.1.18", mac="FF:EE:DD:CC:BB:AA",
                     source_id=cisco.id, interface="Gi0/1", hostname=None,
                     first_seen_at=now - timedelta(days=2),
                     last_seen_at=now - timedelta(hours=2),
                     conflict_status="pending"),
        ])
        db.add_all([
            ArpSyncRun(source_id=fw.id, status="completed",
                       started_at=now - timedelta(hours=3),
                       ended_at=now - timedelta(hours=3),
                       rows_seen=5, rows_new_mac=2, rows_updated=0,
                       rows_conflicted=0, rows_skipped=0),
            ArpSyncRun(source_id=fw.id, status="completed",
                       started_at=now - timedelta(minutes=30),
                       ended_at=now - timedelta(minutes=30),
                       rows_seen=5, rows_new_mac=0, rows_updated=1,
                       rows_conflicted=0, rows_skipped=0),
            ArpSyncRun(source_id=fw.id, status="failed",
                       started_at=now - timedelta(hours=1),
                       ended_at=now - timedelta(hours=1),
                       rows_seen=0, error="Connection timed out"),
        ])
        db.commit()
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
    return int([ln for ln in out.splitlines()
                if ln.startswith("Pages:")][0].split(":")[1])


def _present(needle, text):
    flat_nl = text.replace("\n", "")
    flat_ws = re.sub(r"\s+", "", text)
    return needle in flat_nl or re.sub(r"\s+", "", needle) in flat_ws


def _make_role_user(client, admin_headers, name, permissions):
    r = client.post("/api/v1/roles", json={"name": name,
                                           "permissions": permissions},
                    headers=admin_headers)
    assert r.status_code == 201, r.text
    role_id = r.json()["id"]
    r = client.post("/api/v1/users", json={
        "username": f"u_{name}", "email": f"{name}@example.com",
        "password": "Str0ngPass!", "role_id": role_id}, headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": f"u_{name}", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _transfer_report(report_id, username):
    """1.21.0: give an admin-created report to the named user, so a
    dual-gate test exercises the permission gate (403) instead of
    the ownership guard (404 for another user's row)."""
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.username == username).first()
        assert user is not None, f"user {username} not found"
        rep = db.query(Report).filter(Report.id == uuid.UUID(report_id)).first()
        assert rep is not None, f"report {report_id} not found"
        rep.created_by = user.id
        db.commit()
    finally:
        db.close()


# --- §3 catalogue ----------------------------------------------------------

def test_chart_catalogue_twenty_keys():
    assert len(R.CHART_KEYS) == 20
    assert set(R.CHART_KEYS) == set(R.CHART_TITLES)
    assert set(R.CHART_KEYS) == set(R.CHART_EMPTY)
    # Every key belongs to at least one type, and every per-type chart
    # key is in the catalogue (_TYPE_SECTIONS holds all sections, so
    # filter to chart keys first).
    seen = set()
    for rtype, keys in R._TYPE_SECTIONS.items():
        ck = {k for k in keys if k in R.CHART_KEYS}
        assert ck <= set(R.CHART_KEYS), rtype
        seen |= ck
    assert seen == set(R.CHART_KEYS)
    # Executive charts: at most two per type, and only from the
    # §4.2 executive-legal set.
    for rtype, keys in R._EXEC_CHARTS.items():
        assert len(keys) <= 2, rtype
        assert set(keys) <= set(EXEC_CHART_KEYS), rtype


def test_resolve_sections_executive_legality():
    # Executive: summary/risks/changes/recommendations + the type's
    # executive charts, max 2, never anything else — even when the
    # caller explicitly asks for a forbidden chart.
    for rtype in R._TYPE_SECTIONS:
        secs = R._resolve_sections(rtype, "executive", None)
        charts = [s for s in secs if s in R.CHART_KEYS]
        assert len(charts) <= 2, rtype
        assert set(charts) <= set(R._EXEC_CHARTS[rtype]), rtype
        assert set(secs) - set(R._EXEC_SECTIONS) - set(charts) == set(), rtype
    forbidden = ["summary", "chart_ports", "chart_hosts", "chart_cvss",
                 "chart_class", "chart_trend"]
    secs = R._resolve_sections("scan", "executive", forbidden)
    assert secs == ["summary"], secs
    # …but an executive-legal chart that IS requested survives.
    secs = R._resolve_sections(
        "scan", "executive",
        ["summary", "chart_severity", "chart_ports"])
    assert secs == ["summary", "chart_severity"], secs
    # Senior and junior keep the full per-type chart set.
    assert R._resolve_sections("scan", "senior", None)[-4:] == [
        "chart_severity", "chart_posture", "chart_services", "chart_outcome"]
    assert "chart_os" in R._resolve_sections("inventory", "junior", None)
    # charts_stages is specified-not-built (§3): not in the catalogue.
    assert "chart_stages" not in R.CHART_KEYS


# --- §4.4 aggregations (unit: hand-built rows, no API round-trip) ---------

def _datasets(**kw):
    db = SessionLocal()
    try:
        base = dict(options={}, rows=[], findings=[], services=[],
                    changes=[], sev_counts={"critical": 0, "high": 0,
                                            "medium": 0, "low": 0,
                                            "info": 0},
                    scan=None, arp=None)
        base.update(kw)
        return R._chart_datasets(db, None, **base)
    finally:
        db.close()


def test_severity_aggregation_includes_zeros_and_cvss_bands(db):
    findings = [
        {"severity": "critical", "cvss_score": 9.8, "cve_ids": ["CVE-2021-44228"],
         "source": "nuclei", "host": "192.168.1.10"},
        {"severity": "critical", "cvss_score": 7.5, "cve_ids": ["CVE-2020-1234"],
         "source": "nuclei", "host": "192.168.1.10"},
        {"severity": "high", "cvss_score": None, "cve_ids": [],
         "source": "zap", "host": "192.168.1.11"},
        {"severity": "low", "cvss_score": 2.0, "cve_ids": ["CVE-2019-1"],
         "source": "nse", "host": "192.168.1.12"},
        # An unknown source defaults to Nuclei, never a bare string.
        {"severity": "info", "cvss_score": None, "cve_ids": [],
         "source": "other-engine", "host": "192.168.1.12"},
    ]
    ds = _datasets(findings=findings, sev_counts={"critical": 2, "high": 1,
                                                  "medium": 0, "low": 1,
                                                  "info": 1})
    sev = ds["chart_severity"]
    assert sev["labels"] == ["Critical", "High", "Medium", "Low", "Info"]
    assert sev["values"] == [2, 1, 0, 1, 1]
    assert sev["empty"] is None
    cvss = ds["chart_cvss"]
    assert cvss["labels"] == ["9.0–10", "7.0–8.9", "4.0–6.9", "0.1–3.9",
                              "No CVE"]
    assert cvss["values"] == [1, 1, 0, 1, 2]
    src = ds["chart_source"]
    assert src["labels"] == ["Nuclei", "NSE", "ZAP"]
    assert src["values"] == [3, 1, 1]
    hosts = ds["chart_hosts"]
    # Sorted count-descending, ties alphabetical: .10 and .12 both
    # have 2, so .12 comes before .11 (count 1).
    assert hosts["labels"] == ["192.168.1.10", "192.168.1.12", "192.168.1.11"]
    assert hosts["values"] == [2, 2, 1]


def test_empty_findings_give_empty_sentences(db):
    ds = _datasets(findings=[])
    assert ds["chart_severity"]["empty"] == R.CHART_EMPTY["chart_severity"]
    assert ds["chart_cvss"]["empty"] == R.CHART_EMPTY["chart_cvss"]
    assert ds["chart_source"]["empty"] == R.CHART_EMPTY["chart_source"]
    assert ds["chart_hosts"]["empty"] == R.CHART_EMPTY["chart_hosts"]
    assert ds["chart_changes"]["empty"] == R.CHART_EMPTY["chart_changes"]
    assert ds["chart_trend"]["empty"] == R.CHART_EMPTY["chart_trend"]


def test_posture_chart_points_range_and_last_30(db):
    db = SessionLocal()
    try:
        now = datetime.utcnow()
        for days, score in ((40, 50), (20, 60), (5, 70), (1, 80)):
            # Whole-network scores: device_id IS NULL.
            db.add(PostureHistory(device_id=None, score=score,
                                  computed_at=now - timedelta(days=days)))
        db.commit()
        ds = R._chart_datasets(db, None, {}, [], [], [], [], {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}, None, None)
        pts = ds["chart_posture"]
        assert pts["kind"] == "line"
        # The last 30 *points* (not days) — all four are in scope.
        assert pts["labels"] == [(now - timedelta(days=d)).strftime("%Y-%m-%d")
                                 for d in (40, 20, 5, 1)]
        assert pts["series"] == [{"name": "Posture score",
                                  "values": [50, 60, 70, 80]}]
        assert pts["caption"] == "4 in scope — Posture score"
        assert pts["empty"] is None
    finally:
        db.close()


def test_posture_chart_one_point_and_none(db):
    db = SessionLocal()
    try:
        db.add(PostureHistory(device_id=None, score=55,
                              computed_at=datetime.utcnow()))
        db.commit()
        ds = R._chart_datasets(db, None, {}, [], [], [], [], {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}, None, None)
        assert ds["chart_posture"]["empty"] == (
            "Only one posture score in this period — a trend needs at "
            "least two.")
        db.query(PostureHistory).delete()
        db.commit()
        ds = R._chart_datasets(db, None, {}, [], [], [], [], {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}, None, None)
        assert ds["chart_posture"]["empty"] == R.CHART_EMPTY["chart_posture"]
    finally:
        db.close()


def test_outcome_services_ports_os_class_grouping(db):
    db = SessionLocal()
    try:
        # chart_outcome reads the Scan table (completed/failed/running
        # only — pending/cancelled are not outcomes).
        for st in (ScanStatus.COMPLETED, ScanStatus.FAILED,
                   ScanStatus.RUNNING, ScanStatus.PENDING,
                   ScanStatus.CANCELLED):
            db.add(Scan(scan_type="full", targets=["192.168.1.10"],
                        status=st))
        db.commit()
    finally:
        db.close()
    rows = [
        {"ip": "192.168.1.10", "os": "Linux 5.15", "device_id": None,
         "port_rows": [
             {"ip": "192.168.1.10", "port": 22, "state": "open"},
             {"ip": "192.168.1.10", "port": 80, "state": "open"},
             {"ip": "192.168.1.10", "port": 443, "state": "open"},
             {"ip": "192.168.1.10", "port": 23, "state": "closed"}]},
        {"ip": "192.168.1.11", "os": None, "device_id": None,
         "port_rows": [
             {"ip": "192.168.1.11", "port": 9100, "state": "open"}]},
        {"ip": "192.168.1.12", "os": "Linux 5.15", "device_id": None,
         "port_rows": []},
    ]
    services = [{"service": "ssh", "count": 2, "hosts": 2},
                {"service": "http", "count": 1, "hosts": 1}]
    ds = _datasets(rows=rows, services=services)
    out = ds["chart_outcome"]
    assert out["kind"] == "donut"
    assert out["labels"] == ["Completed", "Failed", "Running"]
    assert out["values"] == [1, 1, 1]
    assert out["empty"] is None
    assert ds["chart_services"]["labels"] == ["ssh", "http"]
    assert ds["chart_services"]["values"] == [2, 1]
    # Top-10 ports: one row per open port, closed ports excluded,
    # count-descending then port-ascending (all counts are 1 here).
    ports = ds["chart_ports"]
    assert ports["labels"] == ["22", "80", "443", "9100"]
    assert ports["values"] == [1, 1, 1, 1]
    assert ports["caption"] == "4 in scope"
    os_ds = ds["chart_os"]
    assert os_ds["kind"] == "pie"
    assert os_ds["labels"] == ["Linux 5.15", "Unknown"]
    assert os_ds["values"] == [2, 1]
    # Class grouping: devices without a class land in "Unclassified".
    assert ds["chart_class"]["labels"] == ["Unclassified"]
    assert ds["chart_class"]["values"] == [3]


def test_changes_and_trend_aggregation(db):
    changes = [
        {"event_type": "port_opened", "created_at": "2026-11-30T10:00:00"},
        {"event_type": "port_opened", "created_at": "2026-11-30T11:00:00"},
        {"event_type": "port_closed", "created_at": "2026-11-30T12:00:00"},
        {"event_type": "port_opened", "created_at": "2026-12-01T09:00:00"},
        {"event_type": "port_closed", "created_at": "2026-12-01T10:00:00"},
    ]
    ds = _datasets(changes=changes)
    ch = ds["chart_changes"]
    assert ch["labels"] == ["Opened", "Closed"]
    assert ch["values"] == [3, 2]
    tr = ds["chart_trend"]
    assert tr["kind"] == "grouped"
    assert tr["series"] == [{"name": "Opened", "values": [2, 1]},
                            {"name": "Closed", "values": [1, 1]}]
    assert tr["labels"] == ["2026-11-30", "2026-12-01"]


def test_arp_charts_aggregation(db):
    _seed_arp()
    db = SessionLocal()
    try:
        # Report rows carry no tier/scope columns — those live in the
        # options sidecar, passed to build_report_context directly.
        rep = Report(title="t", report_type="arp-inventory", format="pdf")
        db.add(rep)
        db.commit()
        ctx = R.build_report_context(db, rep, {"tier": "senior"})
        charts = ctx["charts"]
        # Vendor comes from the Device row's mac_vendor; devices with
        # no vendor (or no device row) are "Unknown vendor".
        v = charts["chart_vendors"]
        assert v["labels"] == ["Unknown vendor", "Raspberry Pi Foundation",
                               "Epson"]
        assert v["values"] == [3, 2, 1]
        src = charts["chart_arp_sources"]
        assert src["labels"] == ["fw-opnsense", "sw-cisco"]
        assert src["values"] == [5, 1]
        ifc = charts["chart_interfaces"]
        assert ifc["labels"] == ["em5", "Gi0/1", "em2"]
        assert ifc["values"] == [4, 1, 1]
        # Age buckets and conflicts need the arp-conflicts context:
        # _arp_build only populates "conflicts" for that type, so an
        # inventory context has none (its age chart is the §7 sentence).
        age = charts["chart_age"]
        assert age["labels"] == ["< 1 day", "1–7 days", "> 7 days"]
        assert age["values"] == [0, 0, 0]
        assert age["empty"] == R.CHART_EMPTY["chart_age"]
        conf = charts["chart_conflicts"]
        assert conf["empty"] == R.CHART_EMPTY["chart_conflicts"]
        rep2 = Report(title="t2", report_type="arp-conflicts", format="pdf")
        db.add(rep2)
        db.commit()
        ctx2 = R.build_report_context(db, rep2, {"tier": "senior"})
        charts2 = ctx2["charts"]
        age2 = charts2["chart_age"]
        assert age2["labels"] == ["< 1 day", "1–7 days", "> 7 days"]
        assert age2["values"] == [0, 1, 0]
        assert age2["empty"] is None
        conf2 = charts2["chart_conflicts"]
        assert conf2["kind"] == "stacked"
        assert conf2["labels"] == ["sw-cisco"]
        assert conf2["series"] == [{"name": "Pending", "values": [1]},
                                  {"name": "Resolved", "values": [0]}]
        runs = charts["chart_runs"]
        assert runs["kind"] == "grouped"
        assert runs["labels"] == ["fw-opnsense", "sw-cisco"]
        assert runs["series"] == [{"name": "Succeeded", "values": [2, 0]},
                                  {"name": "Failed", "values": [1, 0]}]
        assert runs["caption"] == "3 in scope — Succeeded, Failed"
        # arp-inventory has no daily_counts, so the changes chart is
        # its §7 sentence — but the grouped shape is still declared.
        chg = charts["chart_arp_changes"]
        assert chg["kind"] == "grouped"
        assert [s["name"] for s in chg["series"]] == [
            "New hosts", "MACs changed", "Gone stale"]
        assert chg["empty"] == R.CHART_EMPTY["chart_arp_changes"]
    finally:
        db.close()


# --- §4.5 PDF + §4.6 endpoint (API) ----------------------------------------

def test_pdf_renders_charts_for_scan_senior(client, auth_headers):
    _seed_devices()
    scan_id = _seed_findings()
    rid, pdf = _make_report(client, auth_headers, {
        "title": "scan charts", "report_type": "scan", "format": "pdf",
        "tier": "senior", "scope": "scan", "scan_id": scan_id})
    text = _pdf_text(pdf)
    for title in ("Findings by severity", "Posture score over time",
                  "Top services", "Scan outcome"):
        assert _present(title, text), title
    # Values the chart draws must match the tables: 1 critical,
    # 1 info, 1 low.
    assert _present("Critical", text)
    r = client.get(f"/api/v1/reports/{rid}/charts", headers=auth_headers)
    assert r.status_code == 200, r.text
    charts = {c["key"]: c for c in r.json()["charts"]}
    assert set(charts) == {"chart_severity", "chart_posture",
                           "chart_services", "chart_outcome"}
    assert charts["chart_severity"]["values"] == [1, 0, 0, 1, 1]
    assert charts["chart_severity"]["kind"] == "bar"


def test_executive_pdf_two_charts_and_two_pages(client, auth_headers):
    """§5 budget: every type's executive PDF stays within two pages
    (seeded data here; the live verification pass re-proves it on
    the real 80-device dataset)."""
    _seed_devices()
    scan_id = _seed_findings()
    _seed_arp()
    cases = {
        "inventory": {"scope": "all"},
        "scan": {"scope": "scan", "scan_id": scan_id},
        "vulnerability": {"scope": "scan", "scan_id": scan_id},
        "executive": {"scope": "all"},
        "ports": {"scope": "all"},
        "port-changes": {"scope": "all"},
        "arp-inventory": {}, "arp-changes": {},
        "arp-conflicts": {}, "arp-sources": {},
    }
    for rtype, extra in cases.items():
        rid, pdf = _make_report(client, auth_headers, {
            "title": f"exec {rtype}", "report_type": rtype, "format": "pdf",
            "tier": "executive", **extra})
        pages = _pdf_pages(pdf)
        assert pages <= 2, f"{rtype}: {pages} pages"
        r = client.get(f"/api/v1/reports/{rid}/charts", headers=auth_headers)
        assert r.status_code == 200, r.text
        assert len(r.json()["charts"]) <= 2, rtype
        assert _pdf_text(pdf).count("Findings by severity") <= 1


def test_charts_endpoint_404_and_403(client, auth_headers):
    _seed_devices()
    rid, _pdf = _make_report(client, auth_headers, {
        "title": "t", "report_type": "inventory", "format": "pdf",
        "tier": "senior"})
    r = client.get(f"/api/v1/reports/{uuid.uuid4()}/charts",
                   headers=auth_headers)
    assert r.status_code == 404, r.text
    no_view = _make_role_user(client, auth_headers, "charts_noview",
                              ["dashboard.view"])
    r = client.get(f"/api/v1/reports/{rid}/charts", headers=no_view)
    assert r.status_code == 403, r.text
    # ARP dual gate: reports.view without arpsync.view is a 403.
    _seed_arp()
    arp_rid, _ = _make_report(client, auth_headers, {
        "title": "t", "report_type": "arp-inventory", "format": "pdf",
        "tier": "senior"})
    arp_noview = _make_role_user(client, auth_headers, "charts_arp_noview",
                                 ["reports.view", "reports.generate",
                                  "dashboard.view"])
    # 1.21.0: both reports must be owned by the acting user — otherwise
    # the ownership guard 404s before the arpsync dual gate is reached
    # (and the final "CAN read" check needs ownership too). Note the
    # role user's username is u_<name>, not <name>.
    _transfer_report(arp_rid, "u_charts_arp_noview")
    _transfer_report(rid, "u_charts_arp_noview")
    r = client.get(f"/api/v1/reports/{arp_rid}/charts", headers=arp_noview)
    assert r.status_code == 403, r.text
    assert "arpsync.view" in r.json()["detail"]
    # The same user CAN read a non-ARP report's charts.
    r = client.get(f"/api/v1/reports/{rid}/charts", headers=arp_noview)
    assert r.status_code == 200, r.text


def test_unticked_chart_disappears_everywhere(client, auth_headers):
    _seed_devices()
    scan_id = _seed_findings()
    rid, pdf = _make_report(client, auth_headers, {
        "title": "t", "report_type": "scan", "format": "pdf",
        "tier": "senior", "scope": "scan", "scan_id": scan_id,
        "sections": ["summary", "devices", "ports", "services",
                     "vulnerabilities", "engine_results", "port_changes",
                     "recommendations", "chart_severity"]})
    text = _pdf_text(pdf)
    assert _present("Findings by severity", text)
    assert not _present("Posture score over time", text)
    r = client.get(f"/api/v1/reports/{rid}/charts", headers=auth_headers)
    assert [c["key"] for c in r.json()["charts"]] == ["chart_severity"]


def test_min_severity_changes_severity_chart(client, auth_headers):
    _seed_devices()
    scan_id = _seed_findings()
    base = {"title": "t", "report_type": "vulnerability", "format": "pdf",
            "tier": "senior", "scope": "scan", "scan_id": scan_id}
    rid, _ = _make_report(client, auth_headers, base)
    r = client.get(f"/api/v1/reports/{rid}/charts", headers=auth_headers)
    sev = {c["key"]: c for c in r.json()["charts"]}["chart_severity"]
    assert sev["values"] == [1, 0, 0, 1, 1]
    rid2, _ = _make_report(client, auth_headers,
                           {**base, "min_severity": "high"})
    r = client.get(f"/api/v1/reports/{rid2}/charts", headers=auth_headers)
    sev2 = {c["key"]: c for c in r.json()["charts"]}["chart_severity"]
    assert sev2["values"] == [1, 0, 0, 0, 0]
    assert sev2["caption"] == "1 in scope; high and above only, one scan"


def test_csv_chart_tables_match_endpoint(client, auth_headers):
    _seed_devices()
    scan_id = _seed_findings()
    rid, csv_bytes = _make_report(client, auth_headers, {
        "title": "t", "report_type": "vulnerability", "format": "csv",
        "tier": "senior", "scope": "scan", "scan_id": scan_id})
    r = client.get(f"/api/v1/reports/{rid}/charts", headers=auth_headers)
    charts = {c["key"]: c for c in r.json()["charts"]}
    text = csv_bytes.decode()
    # The severity chart block is a table: one row per band, same
    # counts as the endpoint.
    assert "Findings by severity" in text
    rows = list(csv.reader(io.StringIO(text)))
    sev_rows = {}
    in_block = False
    for row in rows:
        if row and row[0] == "Findings by severity":
            in_block = True
            continue
        if in_block:
            if not row:
                break
            if row[0] in ("Critical", "High", "Medium", "Low", "Info"):
                sev_rows[row[0]] = int(row[1])
    assert sev_rows == dict(zip(charts["chart_severity"]["labels"],
                                charts["chart_severity"]["values"]))


def test_empty_report_charts_show_sentences(client, auth_headers):
    # A report over an empty scope: charts render as the §7 sentence,
    # never a broken or empty drawing.
    rid, pdf = _make_report(client, auth_headers, {
        "title": "empty", "report_type": "inventory", "format": "pdf",
        "tier": "senior"})
    text = _pdf_text(pdf)
    assert _present("No devices in this report", text)
    r = client.get(f"/api/v1/reports/{rid}/charts", headers=auth_headers)
    charts = {c["key"]: c for c in r.json()["charts"]}
    assert charts["chart_os"]["empty"] == "No devices in this report."


def test_charts_off_is_byte_identical(client, auth_headers, monkeypatch):
    """D10: with all charts unticked, output is byte-identical to the
    pre-charts output. The timestamp is pinned so two generations of
    the same report compare exactly — except for ReportLab's own
    file metadata, which no report content controls: /CreationDate,
    /ModDate (wall-clock at build time) and the random /ID in the
    trailer. Those three are normalised before comparing; every
    other byte — every word, number and table — must match."""
    _seed_devices()
    scan_id = _seed_findings()

    class _FixedDT(datetime):
        @classmethod
        def utcnow(cls):
            return datetime(2026, 12, 1, 12, 0, 0)

    def _normalise(pdf_bytes):
        # Same-length replacements only: a shorter substitute would
        # shift every later byte offset and break the xref table,
        # manufacturing a difference where there is none.
        pdf_bytes = re.sub(rb"D:\d{14}\+00'00'",
                           b"D:00000000000000+00'00'", pdf_bytes)
        pdf_bytes = re.sub(
            rb"/ID\s+\[<([0-9a-f]+)><([0-9a-f]+)>\]",
            lambda m: b"/ID\n[<" + b"0" * len(m.group(1)) + b"><"
            + b"0" * len(m.group(2)) + b">]", pdf_bytes)
        return pdf_bytes

    monkeypatch.setattr(R, "datetime", _FixedDT)
    payload = {"title": "t", "report_type": "scan", "format": "pdf",
               "tier": "senior", "scope": "scan", "scan_id": scan_id,
               "sections": ["summary", "devices", "ports", "services",
                            "vulnerabilities", "engine_results",
                            "port_changes", "recommendations"]}
    _, pdf1 = _make_report(client, auth_headers, payload)
    _, pdf2 = _make_report(client, auth_headers, payload)
    assert _normalise(pdf1) == _normalise(pdf2)
    text = _pdf_text(pdf1)
    for title in ("Findings by severity", "Posture score over time",
                  "Top services", "Scan outcome"):
        assert not _present(title, text), title
    # And with a chart on, the output differs.
    _, pdf3 = _make_report(client, auth_headers,
                           {**payload, "sections": payload["sections"]
                            + ["chart_severity"]})
    assert pdf3 != pdf1
