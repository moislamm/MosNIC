"""Syslog ownership filter (1.19.2) — regression test.

1.19.1 shipped a 500 on the list endpoint whenever `ownership=` was
sent: `list_rollups` validated against `si.SYSLOG_INGEST_OWNERSHIPS`,
but that constant lives on `backend.app.models`, not on the services
module — so ANY ownership value raised AttributeError before the 400
validation could run. The 1.19.0 filters tests only ever set ownership
as a model field on seeded rows, never as a list query param, so the
suite missed it entirely.

Seeds one rollup per ownership class (owned / external / unknown /
blocked) and proves the list endpoint returns 200 and only matching
rows for each value, 400 for an invalid value, and that the export
endpoint filters by ownership the same way.
"""
from __future__ import annotations

import json
from datetime import datetime

from backend.app.database import SessionLocal
from backend.app.models import SyslogIngestSource, SyslogMinuteRollup


def _session():
    return SessionLocal()


def _seed(db):
    """One source, four rollups — one per ownership class."""
    s = _session()
    try:
        src = SyslogIngestSource(
            name="fw", kind="opnsense", host="192.168.1.1",
            allowed_sender="192.168.1.1", protocol="udp",
            format="auto", enabled=True, status="ok")
        s.add(src)
        s.commit()
        s.refresh(src)
        minute = datetime(2026, 12, 1, 12, 0, 0)
        ids = {}
        for i, (ownership, src_ip) in enumerate((
                ("owned", "192.168.1.5"),
                ("external", "8.8.8.8"),
                ("unknown", "10.0.0.9"),
                ("blocked", "127.0.0.1"))):
            row = SyslogMinuteRollup(
                source_id=src.id, minute=minute, src_ip=src_ip,
                dst_ip="8.8.8.8", dst_port=443, action="pass",
                protocol="tcp", ownership=ownership,
                count=1, bytes=100, first_seen=minute,
                last_seen=minute, sample_msg=f"{ownership} line",
                imported=False)
            s.add(row)
            s.commit()
            s.refresh(row)
            ids[ownership] = str(row.id)
        return {"source_id": str(src.id), "ids": ids}
    finally:
        s.close()


def _list(client, auth_headers, query=""):
    r = client.get(f"/api/v1/syslog-ingest/rollups{query}",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    return r.json()


def _ids(rows):
    return {row["id"] for row in rows}


def test_ownership_each_value_returns_only_matching_rows(
        client, auth_headers, db):
    seed = _seed(db)
    for ownership in ("owned", "external", "unknown", "blocked"):
        rows = _list(client, auth_headers, f"?ownership={ownership}")
        assert _ids(rows) == {seed["ids"][ownership]}, ownership
        assert all(row["ownership"] == ownership for row in rows)


def test_ownership_invalid_value_is_400(client, auth_headers, db):
    _seed(db)
    r = client.get("/api/v1/syslog-ingest/rollups?ownership=bogus",
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "owned" in r.text and "blocked" in r.text, r.text


def test_ownership_no_param_returns_everything(client, auth_headers, db):
    seed = _seed(db)
    rows = _list(client, auth_headers)
    assert _ids(rows) == set(seed["ids"].values())


def test_export_filters_by_ownership(client, auth_headers, db):
    seed = _seed(db)
    r = client.get("/api/v1/syslog-ingest/rollups/export?format=json"
                   "&ownership=external", headers=auth_headers)
    assert r.status_code == 200, r.text
    rows = json.loads(r.content)
    assert _ids(rows) == {seed["ids"]["external"]}
    r = client.get("/api/v1/syslog-ingest/rollups/export?format=json"
                   "&ownership=blocked", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert _ids(json.loads(r.content)) == {seed["ids"]["blocked"]}
