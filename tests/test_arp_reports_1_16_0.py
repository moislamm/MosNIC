"""ARP sync reporting tests (1.16.0, arp-reports-brief.md).

Covers: the four report types (arp-inventory / arp-changes /
arp-conflicts / arp-sources) and that they genuinely differ, the tier
matrix (executive = counts and sentences only, never a raw IP/MAC/
hostname; senior = grouped; junior = every row + CSV one row per
item), the scope filters (sources, interface, date range, stale
threshold, no-MAC / unknown-vendor), the exact §7 empty-state
wording, the dual RBAC gate (reports key AND arpsync.view), scheduling
via the existing flow, and the no-engine-scope 400.

The seed below is stub ARP data (no live source in the test DB): a
live-verified OPNsense source, a stub-verified-only Cisco source, a
failed source and a never-synced source, plus the awkward cases —
a device with no MAC, a MAC with no known vendor, a stale entry, a
pending conflict and one accepted + one kept resolution in the audit
log. The live phase (brief §8.2) runs against the real OPNsense
source on the server, not here.
"""
import csv
import io
import re
import shutil
import subprocess
import uuid
from datetime import datetime, timedelta

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    ArpEntry, ArpSource, ArpSyncRun, AuditLog, Device, Report,
    ScheduledReport, User,
)
from backend.app.services.reports import (
    ALL_SECTIONS, ARP_EMPTY_ALL_MAC, ARP_EMPTY_NEVER_SYNCED,
    ARP_EMPTY_NO_CONFLICTS, ARP_EMPTY_NO_SOURCES, ARP_TYPES, REPORT_TYPES,
    _TYPE_SECTIONS, build_report_context, generate_report_file,
    load_report_options, normalise_report_type,
)

pdftotext = shutil.which("pdftotext")
pdfinfo = shutil.which("pdfinfo")
needs_tools = pytest.mark.skipif(not pdftotext or not pdfinfo,
                                 reason="pdftotext/pdfinfo not available")

NOW = datetime.utcnow()


def _seed(include_pending=True):
    """Stub ARP world. Returns the ids the tests need."""
    db = SessionLocal()
    try:
        fw = ArpSource(name="fw-opnsense", kind="opnsense", method="api",
                       host="192.168.1.1", enabled=True,
                       last_sync_at=NOW - timedelta(minutes=30),
                       last_sync_status="ok", last_sync_rows=5)
        cisco = ArpSource(name="sw-cisco", kind="cisco-ios", method="snmp",
                          host="192.168.1.2", enabled=True,
                          last_sync_at=NOW - timedelta(hours=2),
                          last_sync_status="ok", last_sync_rows=1)
        dead = ArpSource(name="dead-fw", kind="opnsense", method="api",
                         host="192.168.1.3", enabled=True,
                         last_sync_at=NOW - timedelta(days=2),
                         last_sync_status="failed", last_sync_rows=0,
                         last_error="Connection timed out after 10 seconds")
        never = ArpSource(name="never-box", kind="cisco-nxos", method="ssh",
                          host="192.168.1.4", enabled=True,
                          last_sync_at=None, last_sync_status="never")
        db.add_all([fw, cisco, dead, never])
        db.flush()
        printer = Device(ip="192.168.4.15", hostname="printer",
                         status="active", mac_address="00:11:22:33:44:55",
                         mac_vendor="Epson")
        ha = Device(ip="192.168.1.18", hostname="homeassistant",
                    status="active", mac_address="AA:BB:CC:DD:EE:02",
                    mac_vendor="Raspberry Pi Foundation")
        novendor = Device(ip="192.168.1.50", hostname="mystery",
                          status="active", mac_address="11:22:33:44:55:66",
                          mac_vendor=None)
        nomac = Device(ip="192.168.1.99", hostname="silent-box",
                       status="active", mac_address=None, mac_vendor=None)
        db.add_all([printer, ha, novendor, nomac])
        db.flush()
        entries = [
            ArpEntry(ip="192.168.4.15", mac="00:11:22:33:44:55",
                     source_id=fw.id, interface="em2", hostname="printer",
                     first_seen_at=NOW - timedelta(days=3),
                     last_seen_at=NOW - timedelta(minutes=30)),
            ArpEntry(ip="192.168.1.18", mac="AA:BB:CC:DD:EE:02",
                     source_id=fw.id, interface="em5",
                     hostname="homeassistant",
                     first_seen_at=NOW - timedelta(days=3),
                     last_seen_at=NOW - timedelta(minutes=30),
                     conflict_status="accepted"),
            ArpEntry(ip="192.168.1.50", mac="11:22:33:44:55:66",
                     source_id=fw.id, interface="em5", hostname=None,
                     first_seen_at=NOW - timedelta(hours=26),
                     last_seen_at=NOW - timedelta(minutes=30)),
            ArpEntry(ip="192.168.1.60", mac="DE:AD:BE:EF:00:01",
                     source_id=fw.id, interface="em5", hostname=None,
                     first_seen_at=NOW - timedelta(days=31),
                     last_seen_at=NOW - timedelta(days=30)),
            ArpEntry(ip="192.168.1.70", mac="CA:FE:00:00:00:01",
                     source_id=fw.id, interface="em5", hostname=None,
                     first_seen_at=NOW - timedelta(hours=2),
                     last_seen_at=NOW - timedelta(minutes=30)),
        ]
        if include_pending:
            entries.append(
                ArpEntry(ip="192.168.1.18", mac="FF:EE:DD:CC:BB:AA",
                         source_id=cisco.id, interface="Gi0/1",
                         hostname=None,
                         first_seen_at=NOW - timedelta(days=2),
                         last_seen_at=NOW - timedelta(hours=2),
                         conflict_status="pending"))
        db.add_all(entries)
        runs = [
            ArpSyncRun(source_id=fw.id, status="completed",
                       started_at=NOW - timedelta(hours=3),
                       ended_at=NOW - timedelta(hours=3),
                       rows_seen=5, rows_new_mac=2, rows_updated=0,
                       rows_conflicted=0, rows_skipped=0),
            ArpSyncRun(source_id=fw.id, status="completed",
                       started_at=NOW - timedelta(minutes=30),
                       ended_at=NOW - timedelta(minutes=30),
                       rows_seen=5, rows_new_mac=0, rows_updated=1,
                       rows_conflicted=0, rows_skipped=0),
            ArpSyncRun(source_id=fw.id, status="failed",
                       started_at=NOW - timedelta(hours=1),
                       ended_at=NOW - timedelta(hours=1),
                       rows_seen=0, error="Connection timed out after 10 seconds"),
            ArpSyncRun(source_id=dead.id, status="failed",
                       started_at=NOW - timedelta(days=2),
                       rows_seen=0, error="Connection timed out after 10 seconds"),
        ]
        db.add_all(runs)
        db.add_all([
            AuditLog(action="arp_conflict_resolved", component="arp_sync",
                     description="Accepted ARP MAC AA:BB:CC:DD:EE:02 for "
                     "192.168.1.18 (stored MAC was AA:BB:CC:DD:EE:01)",
                     created_at=NOW - timedelta(hours=26)),
            AuditLog(action="arp_conflict_resolved", component="arp_sync",
                     description="Kept stored MAC 00:11:22:33:44:55 for "
                     "192.168.4.15; ignored ARP MAC 00:11:22:33:44:56",
                     created_at=NOW - timedelta(days=2)),
        ])
        db.commit()
        return {"fw": str(fw.id), "cisco": str(cisco.id),
                "dead": str(dead.id), "never": str(never.id)}
    finally:
        db.close()


def _ctx(report_type, tier="senior", **options):
    db = SessionLocal()
    try:
        rep = Report(title="t", report_type=report_type, format="pdf",
                     status="generating")
        opts = dict(load_report_options(rep))
        opts["tier"] = tier
        opts.update(options)
        return build_report_context(db, rep, opts)
    finally:
        db.close()


def _gen(report_type, fmt="csv", tier="senior", **options):
    """Generate a real report file through generate_report_file and
    return its bytes. The Report row is transient (never committed
    as a listed report) — the file is what the test reads."""
    db = SessionLocal()
    try:
        rep = Report(title="t", report_type=report_type, format=fmt,
                     status="generating")
        db.add(rep)
        db.flush()
        opts = dict(load_report_options(rep))
        opts["tier"] = tier
        opts.update(options)
        path = generate_report_file(db, rep, opts)
        with open(path, "rb") as f:
            return f.read()
    finally:
        db.close()


def _pdf_text(pdf_bytes):
    return subprocess.run([pdftotext, "-", "-"], input=pdf_bytes,
                          capture_output=True, check=True).stdout.decode()


def _pdf_pages(pdf_bytes):
    out = subprocess.run([pdfinfo, "-"], input=pdf_bytes,
                         capture_output=True, check=True).stdout.decode()
    return int([ln for ln in out.splitlines()
                if ln.startswith("Pages:")][0].split(":")[1])


def _present(needle, text):
    """True if needle appears in text modulo line-wrap newlines."""
    flat_nl = text.replace("\n", "")
    flat_ws = re.sub(r"\s+", "", text)
    return needle in flat_nl or re.sub(r"\s+", "", needle) in flat_ws


def _csv_blocks(text):
    """Split a sectioned CSV into {block title: [row dicts]} using the
    DictWriter headers the report writes."""
    lines = text.splitlines()
    blocks = {}
    current = None
    header = None
    for line in lines:
        if not line.strip():
            continue
        row = next(csv.reader(io.StringIO(line)))
        if len(row) == 1 and not line.startswith(("title,", "type,", "tier,",
                                                 "scope,", "generated,",
                                                 "data_as_of,", "verification,",
                                                 "organisation,", "header_text,")):
            current = row[0]
            blocks[current] = {"header": None, "rows": []}
            header = None
            continue
        if current is not None and header is None and len(row) > 1:
            header = row
            blocks[current]["header"] = header
            continue
        if current is not None and header is not None:
            blocks[current]["rows"].append(dict(zip(header, row)))
    return blocks


# --- Registration -----------------------------------------------------------

def test_arp_types_registered():
    from backend.app.schemas import REPORT_SECTIONS, REPORT_TYPES as SCHEMA_TYPES
    assert ARP_TYPES == {"arp-inventory", "arp-changes", "arp-conflicts",
                         "arp-sources"}
    assert ARP_TYPES <= REPORT_TYPES
    assert ARP_TYPES <= SCHEMA_TYPES
    assert {"arp_entries", "arp_changes", "arp_conflicts", "arp_sources",
            "arp_vendors"} <= set(ALL_SECTIONS)
    assert {"arp_entries", "arp_changes", "arp_conflicts", "arp_sources",
            "arp_vendors"} <= REPORT_SECTIONS
    assert _TYPE_SECTIONS["arp-inventory"] == [
        "summary", "arp_entries", "arp_vendors", "recommendations",
        "chart_vendors", "chart_arp_sources", "chart_interfaces"]
    assert _TYPE_SECTIONS["arp-changes"] == [
        "summary", "arp_changes", "recommendations",
        "chart_arp_changes", "chart_arp_change_sources"]
    assert _TYPE_SECTIONS["arp-conflicts"] == [
        "summary", "arp_conflicts", "recommendations",
        "chart_conflicts", "chart_age"]
    assert _TYPE_SECTIONS["arp-sources"] == [
        "summary", "arp_sources", "recommendations",
        "chart_arp_sources", "chart_runs"]


def test_normalise_arp_underscore_spelling():
    assert normalise_report_type("arp_inventory") == "arp-inventory"
    assert normalise_report_type("arp-changes") == "arp-changes"


def test_arp_options_survive_sidecar_round_trip(db, tmp_path):
    db = SessionLocal()
    try:
        rep = Report(title="t", report_type="arp-inventory", format="pdf",
                     status="generating")
        db.add(rep)
        db.flush()
        from backend.app.services.reports import (
            options_sidecar_path, write_report_options)
        import json
        write_report_options(rep, {
            "tier": "senior", "arp_source_ids": ["11111111-1111-1111-1111-111111111111"],
            "arp_interface": "em5", "arp_stale_days": 14,
            "arp_no_mac_only": True, "arp_unknown_vendor_only": False,
            "arp_group_by": "vendor", "arp_sort_by": "vendor"})
        with open(options_sidecar_path(rep)) as f:
            stored = json.load(f)
        assert stored["arp_source_ids"] == ["11111111-1111-1111-1111-111111111111"]
        assert stored["arp_interface"] == "em5"
        assert stored["arp_stale_days"] == 14
        assert stored["arp_no_mac_only"] is True
        assert stored["arp_group_by"] == "vendor"
        opts = load_report_options(rep)
        assert opts["arp_interface"] == "em5"
        assert opts["arp_stale_days"] == 14
        assert opts["arp_group_by"] == "vendor"
        # An unknown group_by in a stored sidecar falls back to the
        # per-type default, never fails the report.
        write_report_options(rep, {"tier": "senior", "arp_group_by": "nonsense"})
        assert load_report_options(rep)["arp_group_by"] == "source"
    finally:
        db.close()


# --- Context: inventory -----------------------------------------------------

def test_inventory_context_census_vendors_no_mac(db):
    _seed()
    ctx = _ctx("arp-inventory")
    arp = ctx["arp"]
    # One row per (IP, source) pair — the HA host appears twice (one
    # row per source), never merged.
    assert len(arp["entries"]) == 6
    assert [e["ip"] for e in arp["entries"]].count("192.168.1.18") == 2
    assert {e["vendor"] for e in arp["entries"]} == {
        "Epson", "Raspberry Pi Foundation", "Unknown vendor"}
    vendors = {v["vendor"]: v["count"] for v in arp["vendors"]}
    assert vendors["Epson"] == 1
    assert vendors["Unknown vendor"] == 3
    assert [d["ip"] for d in arp["no_mac_devices"]] == ["192.168.1.99"]
    assert arp["as_of"] is not None
    assert any("live-verified" in line for line in arp["verification"])
    assert any("stub-verified only" in line for line in arp["verification"])
    assert "All enabled ARP sources" in arp["scope_note"]
    counts = ctx["arp_counts"]
    assert counts["hosts_known"] == 6
    assert counts["no_mac_devices"] == 1
    assert counts["unknown_vendors"] == 3
    assert counts["stale_entries"] == 1  # .60, last seen 30 days ago


def test_inventory_no_mac_only_and_unknown_vendor_only(db):
    _seed()
    ctx = _ctx("arp-inventory", arp_no_mac_only=True)
    assert ctx["arp"]["entries"] == []
    assert [d["ip"] for d in ctx["arp"]["no_mac_devices"]] == ["192.168.1.99"]
    ctx = _ctx("arp-inventory", arp_unknown_vendor_only=True)
    assert {e["ip"] for e in ctx["arp"]["entries"]} == {
        "192.168.1.50", "192.168.1.60", "192.168.1.70"}


def test_inventory_source_filter_changes_output(db):
    ids = _seed()
    ctx = _ctx("arp-inventory", arp_source_ids=[ids["fw"]])
    assert len(ctx["arp"]["entries"]) == 5
    assert all(e["source_name"] == "fw-opnsense" for e in ctx["arp"]["entries"])
    ctx = _ctx("arp-inventory", arp_source_ids=[ids["cisco"]])
    assert len(ctx["arp"]["entries"]) == 1
    assert ctx["arp"]["entries"][0]["ip"] == "192.168.1.18"


def test_inventory_interface_filter(db):
    _seed()
    ctx = _ctx("arp-inventory", arp_interface="em2")
    assert [e["ip"] for e in ctx["arp"]["entries"]] == ["192.168.4.15"]


# --- Context: changes / conflicts / sources ---------------------------------

def test_changes_context_new_changed_stale(db):
    _seed()
    ctx = _ctx("arp-changes")
    arp = ctx["arp"]
    kinds = {}
    for c in arp["changes"]:
        kinds.setdefault(c["kind"], []).append(c["ip"])
    # First seen in the last 7 days: .15, .18 (fw), .50, .70, .18 (cisco).
    assert sorted(kinds["new"]) == [
        "192.168.4.15", "192.168.1.18", "192.168.1.18",
        "192.168.1.50", "192.168.1.70"]
    assert sorted(kinds["changed"]) == ["192.168.4.15", "192.168.1.18"]
    assert kinds["stale"] == ["192.168.1.60"]
    assert sum(d["new"] + d["changed"] + d["stale"]
               for d in arp["daily_counts"]) == len(arp["changes"])
    counts = ctx["arp_counts"]
    assert (counts["new_hosts"], counts["macs_changed"],
            counts["went_stale"]) == (5, 2, 1)


def test_changes_narrow_range(db):
    _seed()
    ctx = _ctx("arp-changes",
               date_from=(NOW - timedelta(days=1)).isoformat(),
               date_to=NOW.isoformat())
    kinds = {}
    for c in ctx["arp"]["changes"]:
        kinds.setdefault(c["kind"], []).append(c["ip"])
    assert kinds.get("new") == ["192.168.1.70"]
    assert kinds.get("changed", []) == []
    assert kinds.get("stale") == ["192.168.1.60"]


def test_conflicts_context_queue_and_history(db):
    _seed()
    ctx = _ctx("arp-conflicts")
    arp = ctx["arp"]
    assert len(arp["conflicts"]) == 1
    row = arp["conflicts"][0]
    assert row["ip"] == "192.168.1.18"
    assert row["stored_mac"] == "AA:BB:CC:DD:EE:02"
    assert row["stored_origin"] == "Origin not recorded"
    assert row["new_mac"] == "FF:EE:DD:CC:BB:AA"
    assert row["source_name"] == "sw-cisco"
    assert len(arp["resolved"]) == 2
    decisions = {h["decision"] for h in arp["resolved"]}
    assert decisions == {"accepted", "kept"}


def test_sources_context(db):
    _seed()
    ctx = _ctx("arp-sources", tier="junior")
    rows = {r["name"]: r for r in ctx["arp"]["source_rows"]}
    assert set(rows) == {"fw-opnsense", "sw-cisco", "dead-fw", "never-box"}
    assert rows["fw-opnsense"]["entries_count"] == 5
    assert rows["fw-opnsense"]["failed_last_10"] == 1
    assert rows["fw-opnsense"]["interfaces"] == ["em2", "em5"]
    assert len(rows["fw-opnsense"]["runs"]) == 3
    assert rows["never-box"]["last_sync_status"] == "never"
    assert rows["never-box"]["last_sync_at"] is None
    assert rows["dead-fw"]["last_error"] == "Connection timed out after 10 seconds"
    assert rows["dead-fw"]["last_good_sync"] is None
    assert ctx["arp_counts"]["sources_failing"] == 1


# --- Tiers ------------------------------------------------------------------

def test_executive_tier_drops_detail_sections(db):
    _seed()
    # 1.17.16: the executive tier also keeps the type's executive
    # charts (at most two) — counts and plain words only, so a chart
    # is not a detail section. arp-conflicts / arp-sources have no
    # executive chart, so their lists are unchanged.
    want = {
        "arp-inventory": ["summary", "risks", "changes", "recommendations",
                          "log_ingest", "chart_vendors"],
        "arp-changes": ["summary", "risks", "changes", "recommendations",
                        "log_ingest", "chart_arp_changes"],
        "arp-conflicts": ["summary", "risks", "changes", "recommendations",
                          "log_ingest"],
        "arp-sources": ["summary", "risks", "changes", "recommendations",
                        "log_ingest"],
    }
    for rt in ("arp-inventory", "arp-changes", "arp-conflicts", "arp-sources"):
        ctx = _ctx(rt, tier="executive")
        assert ctx["sections"] == want[rt], ctx["sections"]
        assert not any(s.startswith("arp_") for s in ctx["sections"])


@needs_tools
def test_executive_pdf_has_no_identifiers_and_fits_two_pages(db):
    _seed()
    for rt in ("arp-inventory", "arp-changes", "arp-conflicts", "arp-sources"):
        pdf = _gen(rt, fmt="pdf", tier="executive")
        text = _pdf_text(pdf)
        for token in ("00:11:22:33:44:55", "AA:BB:CC:DD:EE:02",
                      "192.168.4.15", "192.168.1.18", "printer",
                      "homeassistant", "FF:EE:DD:CC:BB:AA"):
            assert token not in text, f"{rt} executive PDF leaks {token}"
        assert _pdf_pages(pdf) <= 2, f"{rt} executive PDF is over 2 pages"


@needs_tools
def test_senior_pdf_has_entries_and_vendors(db):
    _seed()
    pdf = _gen("arp-inventory", fmt="pdf", tier="senior")
    text = _pdf_text(pdf)
    assert _present("00:11:22:33:44:55", text)
    assert _present("Epson", text)
    assert _present("Unknown vendor", text)
    # Senior gets the no-MAC count only, not the device list (brief §3).
    assert "192.168.1.99" not in text
    assert _present("1 device(s) have no MAC seen yet", text)
    # Junior lists every device without a MAC.
    pdf_j = _gen("arp-inventory", fmt="pdf", tier="junior")
    assert _present("192.168.1.99", _pdf_text(pdf_j))


def test_csv_inventory_one_row_per_entry(db):
    _seed()
    text = _gen("arp-inventory", fmt="csv", tier="junior").decode()
    blocks = _csv_blocks(text)
    assert "data as of" in text.lower()
    assert "live-verified" in text
    assert "stub-verified only" in text
    entries = blocks["ARP entries"]["rows"]
    assert len(entries) == 6
    assert {r["ip"] for r in entries} == {
        "192.168.4.15", "192.168.1.18", "192.168.1.50",
        "192.168.1.60", "192.168.1.70"}
    assert [r for r in entries if r["ip"] == "192.168.1.60"][0]["stale"] == "yes"
    assert len(blocks["Devices without a MAC"]["rows"]) == 1


def test_csv_executive_has_no_identifiers(db):
    _seed()
    for rt in ("arp-inventory", "arp-changes", "arp-conflicts", "arp-sources"):
        text = _gen(rt, fmt="csv", tier="executive").decode()
        for token in ("00:11:22:33:44:55", "AA:BB:CC:DD:EE:02",
                      "192.168.4.15", "192.168.1.18", "FF:EE:DD:CC:BB:AA"):
            assert token not in text, f"{rt} executive CSV leaks {token}"


def test_four_types_differ(db):
    _seed()
    texts = {}
    for rt in ("arp-inventory", "arp-changes", "arp-conflicts", "arp-sources"):
        texts[rt] = _gen(rt, fmt="csv", tier="senior").decode()
    assert len(set(texts.values())) == 4, "two ARP types render the same table"


def test_csv_sources_junior_has_runs_senior_does_not(db):
    _seed()
    senior = _gen("arp-sources", fmt="csv", tier="senior").decode()
    junior = _gen("arp-sources", fmt="csv", tier="junior").decode()
    # The per-run TABLE ("Sync runs") is junior-only — the block
    # keys are exact headings, so the chart block ("Sync runs per
    # source") does not collide with it.
    assert "Sync runs" not in _csv_blocks(senior)
    assert "Sync runs" in _csv_blocks(junior)
    blocks = _csv_blocks(junior)
    assert len(blocks["Sync runs"]["rows"]) == 4  # 3 fw runs + 1 dead run
    # …but the runs CHART is a chart section, so it is in both tiers.
    assert "Sync runs per source" in _csv_blocks(senior)
    assert "Sync runs per source" in _csv_blocks(junior)


# --- Empty states (brief §7, exact wording) ---------------------------------

def test_empty_no_sources_exact_wording(db):
    ctx = _ctx("arp-inventory")
    assert ctx["arp"]["empty_cause"] == "no_sources"
    assert ctx["arp"]["empty_state"] == ARP_EMPTY_NO_SOURCES
    # Still generates successfully — never failed, never invented rows.
    assert _gen("arp-inventory", fmt="csv").decode().count("No ARP sources") == 1


def test_empty_never_synced_exact_wording(db):
    db = SessionLocal()
    try:
        db.add(ArpSource(name="never-box", kind="cisco-nxos", method="ssh",
                         host="192.168.1.4", enabled=True,
                         last_sync_at=None, last_sync_status="never"))
        db.commit()
    finally:
        db.close()
    ctx = _ctx("arp-sources")
    assert ctx["arp"]["empty_cause"] == "never_synced"
    assert ctx["arp"]["empty_state"] == ARP_EMPTY_NEVER_SYNCED
    assert ctx["arp"]["source_rows"][0]["last_sync_status"] == "never"


def test_empty_no_conflicts_exact_wording(db):
    _seed(include_pending=False)
    ctx = _ctx("arp-conflicts")
    assert ctx["arp"]["conflicts"] == []
    assert ctx["arp"]["empty_state"] == ARP_EMPTY_NO_CONFLICTS
    assert len(ctx["arp"]["resolved"]) == 2  # history still shown


def test_empty_filter_matches_nothing(db):
    _seed()
    ctx = _ctx("arp-inventory", arp_interface="no-such-vlan")
    assert ctx["arp"]["entries"] == []
    assert ctx["arp"]["empty_cause"] == "filter_empty"
    assert ctx["arp"]["empty_state"].startswith(
        "No entries match the selected filters (")
    assert "Try widening the sources, interface, or date range." in ctx["arp"]["empty_state"]


def test_empty_all_devices_have_mac(db):
    _seed()
    db = SessionLocal()
    try:
        dev = db.query(Device).filter(Device.ip == "192.168.1.99").first()
        dev.mac_address = "00:00:00:00:00:99"
        db.commit()
    finally:
        db.close()
    ctx = _ctx("arp-inventory", arp_no_mac_only=True)
    assert ctx["arp"]["empty_state"] == ARP_EMPTY_ALL_MAC


# --- API: RBAC dual gate, engine 400, interfaces, scheduling ---------------

def _make_role_user(client, admin_headers, username, permissions):
    r = client.post("/api/v1/roles", json={
        "name": f"role-{username}", "permissions": permissions},
        headers=admin_headers)
    assert r.status_code == 201, r.text
    role_id = r.json()["id"]
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role_id": role_id}, headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _transfer_report(report_id, username):
    """1.21.0: give an admin-created report to the named user, so a
    dual-gate test exercises the permission gate (403) instead of
    the ownership guard (404 for another user's row)."""
    import uuid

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


def _make_user(client, admin_headers, username, role):
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_rbac_dual_gate_reports_generate_without_arpsync_view_is_403(
        client, auth_headers):
    _seed()
    headers = _make_role_user(
        client, auth_headers, "arp_noview",
        ["reports.view", "reports.generate", "dashboard.view"])
    r = client.post("/api/v1/reports", json={
        "title": "t", "report_type": "arp-inventory", "format": "csv"},
        headers=headers)
    assert r.status_code == 403, r.text
    assert "arpsync.view" in r.json()["detail"]
    # The same role CAN generate a non-ARP report.
    r = client.post("/api/v1/reports", json={
        "title": "t", "report_type": "inventory", "format": "csv"},
        headers=headers)
    assert r.status_code == 201, r.text


def test_rbac_dual_gate_download_without_arpsync_view_is_403(
        client, auth_headers):
    _seed()
    r = client.post("/api/v1/reports", json={
        "title": "t", "report_type": "arp-inventory", "format": "csv"},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    report_id = r.json()["id"]
    headers = _make_role_user(
        client, auth_headers, "arp_noview2",
        ["reports.view", "reports.generate", "dashboard.view"])
    # 1.21.0: the report must be owned by the acting user — otherwise
    # the ownership guard 404s before the arpsync dual gate is reached.
    _transfer_report(report_id, "arp_noview2")
    dl = client.get(f"/api/v1/reports/{report_id}/download", headers=headers)
    assert dl.status_code == 403, dl.text
    assert "arpsync.view" in dl.json()["detail"]


def test_junior_can_generate_arp_report(client, auth_headers):
    _seed()
    headers = _make_user(client, auth_headers, "arp_junior", "junior")
    r = client.post("/api/v1/reports", json={
        "title": "t", "report_type": "arp-inventory", "format": "csv"},
        headers=headers)
    assert r.status_code == 201, r.text


def test_engine_on_arp_report_is_400(client, auth_headers):
    _seed()
    # With scope 'engine' the request reaches the ARP rule: a 400.
    r = client.post("/api/v1/reports", json={
        "title": "t", "report_type": "arp-inventory", "format": "csv",
        "scope": "engine", "engine": "masscan",
        "engine_run_id": str(uuid.uuid4())},
        headers=auth_headers)
    assert r.status_code == 400, r.text
    # Without scope 'engine' the existing scope validator rejects it
    # first (422) — the same as an inventory report with an engine
    # value today, not an ARP-specific behaviour.
    r = client.post("/api/v1/reports", json={
        "title": "t", "report_type": "arp-inventory", "format": "csv",
        "engine": "masscan", "engine_run_id": str(uuid.uuid4())},
        headers=auth_headers)
    assert r.status_code == 422, r.text


def test_interfaces_endpoint(client, auth_headers):
    ids = _seed()
    r = client.get("/api/v1/arp-sources/interfaces", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["interfaces"] == ["Gi0/1", "em2", "em5"]
    r = client.get(f"/api/v1/arp-sources/interfaces?source_id={ids['fw']}",
                   headers=auth_headers)
    assert r.json()["interfaces"] == ["em2", "em5"]
    r = client.get("/api/v1/arp-sources/interfaces?source_id=not-a-uuid",
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.get(
        f"/api/v1/arp-sources/interfaces?source_id={uuid.uuid4()}",
        headers=auth_headers)
    assert r.status_code == 404, r.text


def test_scheduled_arp_report_sends_with_data_as_of(client, auth_headers):
    _seed()
    headers = _make_user(client, auth_headers, "arp_senior", "senior")
    r = client.post("/api/v1/scheduled-reports", json={
        "name": "weekly arp", "report_type": "arp-inventory",
        "tier": "senior", "schedule_type": "weekly", "day_of_week": 0,
        "recipients": ["owner@example.com"], "format": "csv"},
        headers=headers)
    assert r.status_code == 201, r.text
    sched_id = r.json()["id"]
    from backend.app.services.scheduled_reports import run_scheduled_report
    sent = {}

    def fake_mail(*, to, subject, body_text, db=None, attachments=None, **kw):
        sent["to"] = to
        sent["body"] = body_text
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
    assert "data as of" in sent["body"].lower()
    assert len(sent["attachments"]) == 1
    attached = sent["attachments"][0][1].decode()
    assert "ARP entries" in attached
    assert "192.168.4.15" in attached


def test_scheduled_patch_report_sends_with_data_as_of(
        client, auth_headers, monkeypatch, tmp_path):
    # 1.28.0 reconciliation (item 7): a scheduled patch report's
    # email carries the same "data as of" line as the ARP one — the
    # advisory freshness, or the plain "no advisories fetched yet"
    # line when the cache is empty (never a bare date, never a crash).
    # The "no advisories" line only holds against a scratch
    # cache: patch_cache.json lives in the shared REPORTS_DIR, and
    # other patch tests in the same run populate it — without this
    # the test passes in isolation and fails in the full suite.
    monkeypatch.setenv("PATCH_CACHE_PATH",
                       str(tmp_path / "patch_cache.json"))
    headers = _make_user(client, auth_headers, "patch_senior", "senior")
    r = client.post("/api/v1/scheduled-reports", json={
        "name": "weekly patch", "report_type": "patch",
        "tier": "senior", "schedule_type": "weekly", "day_of_week": 0,
        "recipients": ["owner@example.com"], "format": "csv"},
        headers=headers)
    assert r.status_code == 201, r.text
    sched_id = r.json()["id"]
    from backend.app.services.scheduled_reports import run_scheduled_report
    sent = {}

    def fake_mail(*, to, subject, body_text, db=None, attachments=None, **kw):
        sent["to"] = to
        sent["body"] = body_text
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
    assert "Data as of \u2014 no advisories fetched yet" in sent["body"]
    assert len(sent["attachments"]) == 1


def test_scheduled_arp_report_without_arpsync_view_is_403(
        client, auth_headers):
    # reports.schedule but no arpsync.view: the dual gate applies to
    # scheduling too (brief §6.4).
    headers = _make_role_user(
        client, auth_headers, "arp_sched_noview",
        ["reports.view", "reports.generate", "reports.schedule",
         "dashboard.view"])
    r = client.post("/api/v1/scheduled-reports", json={
        "name": "weekly arp", "report_type": "arp-inventory",
        "tier": "senior", "schedule_type": "weekly", "day_of_week": 0,
        "recipients": ["owner@example.com"], "format": "csv"},
        headers=headers)
    assert r.status_code == 403, r.text
    assert "arpsync.view" in r.json()["detail"]


def test_arp_report_options_change_output_via_api(client, auth_headers):
    """A source filter sent through the API changes the generated
    file — a filter that does not change the output is a bug."""
    ids = _seed()
    r = client.post("/api/v1/reports", json={
        "title": "fw only", "report_type": "arp-inventory", "format": "csv",
        "arp_source_ids": [ids["fw"]]}, headers=auth_headers)
    assert r.status_code == 201, r.text
    dl = client.get(f"/api/v1/reports/{r.json()['id']}/download",
                    headers=auth_headers)
    assert dl.status_code == 200, dl.text
    text = dl.content.decode()
    assert "FF:EE:DD:CC:BB:AA" not in text  # the cisco row is gone
    assert "00:11:22:33:44:55" in text
    # The other format regenerates from the same sidecar options.
    dl2 = client.get(
        f"/api/v1/reports/{r.json()['id']}/download?format=pdf",
        headers=auth_headers)
    assert dl2.status_code == 200, dl2.text
    assert dl2.content.startswith(b"%PDF")
