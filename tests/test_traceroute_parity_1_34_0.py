"""Traceroute parity surfaces (MosNIC 1.34.0, traceroute brief §10).

Reports (executive traceroute_summary counts only — no hop IPs, no
destination names), dashboard widget/tab, global-search registries
and the Updates row for the native tool. Engine core (registry,
models, runner) is a parallel workstream: these tests seed the
generic traceroute_runs shape directly and must keep passing when
the core model registration lands.
"""
import json
import shutil
import subprocess
import uuid

import pytest
from sqlalchemy import Boolean, Column, JSON, String, create_engine
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import sessionmaker

from backend.app.database import SessionLocal
from backend.app.models import ENGINE_RUN_MODELS, Base, Report
from backend.app.services.branding import BRANDING_ALL_SECTIONS
from backend.app.services.dashboard_widgets import (
    TAB_LABELS, TAB_ORDER, WIDGET_BY_KEY, default_layout, tab_permission,
    widget_scope,
)
from backend.app.services.reports import (
    ALL_SECTIONS, _engine_device_ips, _engine_result_detail,
    _exec_rollup, _resolve_sections, _traceroute_rollup,
    engine_discovered, generate_report_file,
)
from backend.app.services.search import PAGE_REGISTRY, SETTINGS_REGISTRY
from backend.app.services.vuln_updates import (
    _ENGINE_VERSION_SOURCES, _data_sources,
)

pdftotext = shutil.which("pdftotext")

DEST = "secret-destination.example"
HOP_IP = "203.0.113.99"


def _run_model():
    """The generic traceroute run model: core's registration when it
    exists, else a same-shape stand-in so parity can be tested
    before the core lands."""
    if "traceroute" in ENGINE_RUN_MODELS:
        return ENGINE_RUN_MODELS["traceroute"]
    if "traceroute_runs" in Base.metadata.tables:
        return Base.metadata.tables["traceroute_runs"].__dict__.get(
            "_parity_model") or _define_model()
    return _define_model()


def _define_model():
    cls = type("TracerouteParityRun", (Base,), {
        "__tablename__": "traceroute_runs",
        "__table_args__": {"extend_existing": True},
        "id": Column(PGUUID(as_uuid=True), primary_key=True,
                     default=uuid.uuid4),
        "target": Column(String, nullable=False),
        "options": Column(JSON, nullable=False, default=dict),
        "status": Column(String(20), default="pending", nullable=False),
        "archived": Column(Boolean, default=False, nullable=False),
    })
    Base.metadata.tables["traceroute_runs"]._parity_model = cls
    return cls


def _seed_runs(s):
    model = _run_model()
    model.__table__.create(bind=s.get_bind(), checkfirst=True)
    s.add_all([
        model(target=DEST, status="completed", archived=False, options={
            "destination_scope": "public",
            "summary": {"reached": True, "final_avg_ms": 20.0,
                        "silent_hops": 2, "hop_count": 9}}),
        model(target=DEST, status="completed", archived=False, options={
            "destination_scope": "public",
            "summary": {"reached": False, "final_avg_ms": 40.0,
                        "silent_hops": [3, 4]}}),
        model(target="192.168.1.1", status="running", archived=False,
              options={"destination_scope": "private", "summary": {}}),
        model(target="archived.example", status="completed",
              archived=True,
              options={"destination_scope": "public",
                       "summary": {"reached": True,
                                   "final_avg_ms": 999.0}}),
    ])
    s.commit()


# --- Reports: section registration -------------------------------------

def test_traceroute_summary_section_registered():
    assert "traceroute_summary" in ALL_SECTIONS
    assert "traceroute_summary" in BRANDING_ALL_SECTIONS
    # Executive report type at executive tier: included by default.
    assert "traceroute_summary" in _resolve_sections(
        "executive", "executive", None)
    # Every other type's executive tier: stripped (roll-up only).
    assert "traceroute_summary" not in _resolve_sections(
        "inventory", "executive", None)
    # Explicitly requested on a senior report: honoured.
    assert _resolve_sections(
        "executive", "senior", ["traceroute_summary"]) == [
            "traceroute_summary"]


def test_traceroute_rollup_missing_table_is_zeros():
    engine = create_engine("sqlite://")
    s = sessionmaker(bind=engine)()
    try:
        out = _traceroute_rollup(s)
    finally:
        s.close()
    assert out["runs_total"] == 0
    assert out["avg_final_latency_ms"] is None


def test_traceroute_rollup_counts_only(db):
    s = SessionLocal()
    try:
        _seed_runs(s)
        out = _traceroute_rollup(s)
        assert out == {
            "runs_total": 3, "completed": 2, "reached": 1,
            "not_reached": 1, "public_destinations": 1,
            "silent_hops": 4, "avg_final_latency_ms": 30.0}
        blob = json.dumps(out)
        assert DEST not in blob and HOP_IP not in blob
        assert "192.168" not in blob
        # And through the full executive roll-up.
        rollup = _exec_rollup(s, {})
        assert rollup["traceroute"]["reached"] == 1
        assert DEST not in json.dumps(rollup["traceroute"])
    finally:
        s.close()


def _generate(fmt):
    s = SessionLocal()
    try:
        rep = Report(title="exec", report_type="executive", format=fmt,
                     status="pending")
        s.add(rep)
        s.commit()
        path = generate_report_file(s, rep, {"tier": "executive"})
        return path
    finally:
        s.close()


def test_executive_csv_traceroute_counts_no_names(db):
    s = SessionLocal()
    try:
        _seed_runs(s)
    finally:
        s.close()
    text = open(_generate("csv")).read()
    assert "Traceroute (traffic path)" in text
    assert "traceroute_runs_total,3" in text
    assert "traceroute_reached,1" in text
    assert "traceroute_public_destinations,1" in text
    assert DEST not in text and HOP_IP not in text


@pytest.mark.skipif(not pdftotext, reason="pdftotext not installed")
def test_executive_pdf_traceroute_counts_no_names(db):
    s = SessionLocal()
    try:
        _seed_runs(s)
    finally:
        s.close()
    raw = open(_generate("pdf"), "rb").read()
    text = subprocess.run([pdftotext, "-", "-"], input=raw,
                          capture_output=True, check=True).stdout.decode()
    flat = " ".join(text.split())
    assert "Traceroute (traffic path)" in flat
    assert "3 path check(s): 1 reached the destination, 1 did not" in flat
    assert DEST not in text and HOP_IP not in text


# --- Reports: engine-scoped handling ------------------------------------

def test_engine_report_hops_not_devices_or_discovered(db):
    results = [
        {"kind": "hop", "value": HOP_IP, "source": "icmp",
         "extra": {"ttl": 5, "host": HOP_IP, "ips": [HOP_IP]}},
        {"kind": "ip", "value": HOP_IP, "source": "icmp", "extra": {}},
    ]
    # Only an IP destination links; hop IPs never do.
    assert _engine_device_ips("traceroute", DEST, results) == []
    assert _engine_device_ips(
        "traceroute", "192.168.1.1", results) == ["192.168.1.1"]
    s = SessionLocal()
    try:
        assert engine_discovered(s, "traceroute", DEST, results) == []
    finally:
        s.close()


def test_engine_result_detail_hop_and_silent():
    hop = {"kind": "hop", "value": HOP_IP, "source": "https",
           "extra": {"ttl": 4, "responder_ip": HOP_IP,
                     "responder_name": "router.example", "asn": 64500,
                     "asn_org": "Example ISP", "city": "London",
                     "country_code": "GB", "sent": 10, "received": 9,
                     "loss_pct": 10.0, "avg_ms": 12.5, "jitter_ms": 1.2}}
    detail = _engine_result_detail("traceroute", hop)
    assert "Hop 4" in detail and "router.example" in detail
    assert "AS64500 Example ISP" in detail and "London" in detail
    assert "9/10 replies" in detail and "loss 10.0%" in detail
    assert "avg 12.5 ms" in detail and "jitter 1.2 ms" in detail
    silent = {"kind": "hop", "value": "*", "source": "icmp",
              "extra": {"ttl": 5, "sent": 10, "received": 0,
                        "loss_pct": 100.0, "jitter_ms": None}}
    detail = _engine_result_detail("traceroute", silent)
    assert "Hop 5" in detail and "No reply" in detail
    assert "jitter" not in detail  # unmeasured, never zero


# --- Dashboard widget / tab ----------------------------------------------

def test_dashboard_widget_hidden_default_permission_scope():
    assert "traceroute" in TAB_ORDER
    assert TAB_ORDER[-1] == "deep-discovery"
    assert TAB_LABELS["traceroute"] == "Traceroute"
    assert tab_permission("traceroute") == "traceroute.view"
    w = WIDGET_BY_KEY["engine-traceroute-summary"]
    assert w["permission"] == "traceroute.view"
    assert w["default"] == "off"
    assert widget_scope(w) == "traceroute"
    assert "engine-traceroute-summary" in default_layout()["hidden"]


# --- Global search --------------------------------------------------------

def test_search_registries_traceroute():
    pages = {e["to"]: e for e in PAGE_REGISTRY}
    assert pages["/traceroute"]["perm"] == "traceroute.view"
    assert pages["/traceroute"]["disabled_when_off"] == "traceroute"
    assert pages["/dashboard/traceroute"]["perm"] == "traceroute.view"
    assert pages["/dashboard/traceroute"]["hide_when_off"] == "traceroute"
    settings = {e["id"]: e for e in SETTINGS_REGISTRY}
    entry = settings["engine-traceroute"]
    assert entry["keys"] == [
        "traceroute_enabled", "traceroute_public_enabled",
        "traceroute_default_probe_type", "traceroute_default_max_hops",
        "traceroute_default_probes_per_hop",
        "traceroute_default_timeout_seconds",
        "traceroute_default_interval_ms",
        "traceroute_default_packet_size", "traceroute_paris_mode",
        "traceroute_reverse_dns"]
    assert "traceroute" in entry["keywords"]


# --- Updates row ------------------------------------------------------------

def test_updates_row_native_tool(monkeypatch):
    # No upstream release check for a native scanner-image binary.
    assert "traceroute" not in {s[0] for s in _ENGINE_VERSION_SOURCES}
    # The row itself comes from ENGINE_SPECS (core registration);
    # stand in for it here so the row shape is pinned either way.
    from backend.app import engines as engines_mod
    monkeypatch.setitem(engines_mod.ENGINE_SPECS, "traceroute", {
        "label": "Traceroute", "version": "native-1.34.0", "kind": "table",
        "note": "Traffic-path checks."})
    monkeypatch.setattr(
        "backend.app.services.vuln_updates.image_info_for_container",
        lambda name: None)
    rows = _data_sources(None, None, {})
    row = next(r for r in rows if r["key"] == "traceroute")
    assert row["label"] == "Traceroute"
    assert row["status"] == "never_run"
    assert "scanner image" in row["note"]

def test_widget_data_and_hop_ordering(db):
    """Dashboard engine-summary data (results_by_kind) and the
    engine report's hop ordering by TTL, on the generic tables."""
    from backend.app.api.v1.dashboard import (
        KIND_SLUGS, _table_engine_summary)
    from backend.app.models import ENGINE_RESULT_MODELS
    from backend.app.services.reports import engine_results
    assert "traceroute" in KIND_SLUGS
    if "traceroute" not in ENGINE_RESULT_MODELS:
        pytest.skip("core traceroute model not registered yet")
    run_model = _run_model()
    hop_model = ENGINE_RESULT_MODELS["traceroute"]
    s = SessionLocal()
    try:
        run = run_model(target=DEST, status="completed", archived=False,
                        options={"summary": {"reached": True}})
        s.add(run)
        s.flush()
        for ttl in (3, 1, 2):
            s.add(hop_model(run_id=run.id, kind="hop",
                            value=f"{ttl}:192.168.1.{ttl}",
                            source="https",
                            extra={"ttl": ttl,
                                   "responder_ip": f"192.168.1.{ttl}"}))
        s.commit()
        body = _table_engine_summary(s, "traceroute", None, None)
        assert body["runs"]["total"] == 1
        assert body["runs"]["completed"] == 1
        assert body["results_by_kind"] == {"hop": 3}
        rows = engine_results(s, "traceroute", run.id)
        assert [r["extra"]["ttl"] for r in rows] == [1, 2, 3]
    finally:
        s.close()
