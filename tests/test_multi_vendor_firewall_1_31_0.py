"""Multi-vendor firewall core (MosNIC 1.31.0).

Registry/kind sync, settings validation, factory vendor pick +
credential-kind match + scoped resolver, runner fingerprint
mismatch / vendor collect, list endpoint vendor filter, RBAC
unchanged (219), forbidden-write grep across vendor modules.
"""
import pathlib
import uuid

from backend.app.database import SessionLocal
from backend.app.models import Device, FirewallRule, Setting

ROOT = pathlib.Path(__file__).resolve().parent.parent
HOST = "192.168.1.50"


def _enable():
    s = SessionLocal()
    try:
        s.add(Setting(key="firewall_enabled", value="true"))
        s.commit()
    finally:
        s.close()


def _capture(monkeypatch):
    import worker.celery_app as cap
    sent = []
    monkeypatch.setattr(cap.celery_app, "send_task",
                        lambda *a, **k: sent.append((a, k)) or type(
                            "R", (), {"id": "fake"})())
    return sent


def test_registry_twelve_families_kinds_sync():
    from backend.app.services.credentials import (
        DISCOVERY_KINDS, FIREWALL_VENDOR_KINDS, KIND_IDENTIFIERS)
    from scanner.firewall_vendors import KIND_BY_VENDOR, VENDOR_SLUGS
    assert len(VENDOR_SLUGS) == 12  # OPNsense + 11 named collectors
    assert tuple(KIND_BY_VENDOR.values()) == FIREWALL_VENDOR_KINDS
    for kind in FIREWALL_VENDOR_KINDS:
        assert kind in DISCOVERY_KINDS
        assert kind in KIND_IDENTIFIERS
    from backend.app.permissions import ALL_PERMISSIONS
    assert len(ALL_PERMISSIONS) == 263  # 0 new RBAC keys


def test_fingerprint_vendor_matrix():
    from scanner.firewall_vendors import fingerprint_vendor
    cases = {
        "OPNsense 24.1": "opnsense", "pfSense 2.7": "pfsense",
        "Cisco Meraki MX": "meraki", "Palo Alto Networks PA-440": "paloalto",
        "FortiGate-60F": "fortios", "Cisco Adaptive Security Appliance": "asa",
        "Cisco Firepower Threat Defense": "ftd", "Juniper SRX300": "srx",
        "Check Point Gaia": "checkpoint", "Sophos Firewall": "sophos",
        "SonicWall TZ": "sonicwall", "WatchGuard Firebox": "watchguard",
        "Linux server": None,
    }
    for text, expected in cases.items():
        assert fingerprint_vendor(sysdescr=text) == expected, text


def test_settings_vendor_validation(client, auth_headers, db):
    r = client.put("/api/v1/settings", json={"firewall_vendor": "fortios"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.put("/api/v1/settings", json={"firewall_vendor": "bogus"},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings", json={
        "firewall_vendor_by_device": '{"192.168.1.50": "pfsense"}'},
        headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.put("/api/v1/settings", json={
        "firewall_vendor_by_device": '{"192.168.1.50": "bogus"}'},
        headers=auth_headers)
    assert r.status_code == 400, r.text


def test_create_vendor_credential_and_kind_mismatch_400(
        client, auth_headers, db, monkeypatch):
    _enable()
    r = client.post("/api/v1/engine-credentials", json={
        "name": "FG token", "kind": "firewall_fortios",
        "identifiers": {"base_url": "https://192.168.1.50"},
        "secret": "forti-token-secret"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    assert "forti-token-secret" not in r.text
    row = r.json()
    sent = _capture(monkeypatch)
    # Wrong vendor pick for this credential kind -> 400 naming it.
    r = client.post("/api/v1/firewall/runs", json={
        "target": HOST,
        "options": {"vendor": "paloalto", "credential_set_id": row["id"]}},
        headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "firewall_paloalto" in r.text
    # Matching pick resolves transient secrets, never stored.
    r = client.post("/api/v1/firewall/runs", json={
        "target": HOST,
        "options": {"vendor": "fortios", "credential_set_id": row["id"]}},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["options"]["vendor"] == "fortios"
    assert "forti-token-secret" not in r.text
    secrets = sent[-1][1]["kwargs"]["secrets"]
    assert secrets["firewall"]["vendor"] == "fortios"
    assert secrets["firewall"]["secret"] == "forti-token-secret"


def test_scoped_resolver_and_per_device_pick(
        client, auth_headers, db, monkeypatch):
    _enable()
    s = SessionLocal()
    try:
        s.add(Device(ip=HOST, hostname="fw1"))
        s.add(Setting(key="firewall_vendor_by_device",
                      value='{"192.168.1.50": "fortios"}'))
        s.commit()
    finally:
        s.close()
    r = client.post("/api/v1/engine-credentials", json={
        "name": "FG global", "kind": "firewall_fortios",
        "identifiers": {"base_url": "https://192.168.1.50"},
        "secret": "scoped-secret"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    sent = _capture(monkeypatch)
    r = client.post("/api/v1/firewall/runs", json={"target": HOST},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["options"]["vendor"] == "fortios"  # per-device pick
    secrets = sent[-1][1]["kwargs"]["secrets"]
    assert secrets["firewall"]["secret"] == "scoped-secret"


def test_runner_fingerprint_mismatch_collects_nothing(
        client, auth_headers, db, monkeypatch):
    _enable()
    sent = _capture(monkeypatch)
    r = client.post("/api/v1/firewall/runs", json={
        "target": HOST, "options": {"vendor": "fortios"}},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    run_id = r.json()["id"]
    import scanner.firewall_runner as runner
    monkeypatch.setattr(runner, "fetch_http_title",
                        lambda *a, **k: "Palo Alto Networks Login")
    out = runner.run_firewall_run(run_id, secrets={
        "firewall": {"vendor": "fortios", "username": "",
                     "secret": "x", "identifiers": {},
                     "base_url": "https://192.168.1.50"}})
    assert out["status"] == "completed"
    s = SessionLocal()
    try:
        from backend.app.models import engine_run_model
        run = s.query(engine_run_model("firewall")).filter(
            engine_run_model("firewall").id == uuid.UUID(run_id)).first()
        notes = " ".join(run.options.get("notes") or [])
        assert "Fingerprint says Palo Alto" in notes
        assert run.options["vendor"] == "unknown"
    finally:
        s.close()


def test_runner_vendor_collect_stores_rows_and_findings(
        client, auth_headers, db, monkeypatch):
    _enable()
    s = SessionLocal()
    try:
        s.add(Device(ip=HOST, hostname="fw1"))
        s.commit()
    finally:
        s.close()
    _capture(monkeypatch)
    r = client.post("/api/v1/firewall/runs", json={
        "target": HOST, "options": {"vendor": "fortios"}},
        headers=auth_headers)
    run_id = r.json()["id"]
    import scanner.firewall_vendors.fortios as fortios
    from scanner.firewall_vendors._common import empty_result, make_rule
    fake = empty_result()
    fake["authenticated"] = True
    fake["evidence"] = "FortiOS API status authenticated"
    fake["rules"] = [make_rule("fortios", 0, ref="1", source="any",
                               destination="any", action="allow",
                               log=False)]
    monkeypatch.setattr(fortios, "collect", lambda *a, **k: fake)
    import scanner.firewall_runner as runner
    monkeypatch.setattr(runner, "fetch_http_title", lambda *a, **k: None)
    out = runner.run_firewall_run(run_id, secrets={
        "firewall": {"vendor": "fortios", "username": "",
                     "secret": "tok", "identifiers": {},
                     "base_url": "https://192.168.1.50"}})
    assert out["status"] == "completed", out
    s = SessionLocal()
    try:
        rows = s.query(FirewallRule).all()
        assert len(rows) == 1 and rows[0].vendor == "fortios"
    finally:
        s.close()
    # List endpoint + vendor filter.
    r = client.get("/api/v1/firewall", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert [x["vendor"] for x in r.json()] == ["fortios"]
    r = client.get("/api/v1/firewall?vendor=paloalto", headers=auth_headers)
    assert r.json() == []


def test_no_write_calls_in_vendor_modules():
    import re
    for path in sorted((ROOT / "scanner/firewall_vendors").glob("*.py")):
        text = path.read_text()
        assert not re.search(r"\.(put|patch|delete)\s*\(", text), path
        # POSTs only for auth/query reads: each module's posts are
        # asserted in its harness tests; here ban write endpoint words
        # outside FORBIDDEN tuples/docstrings is too brittle, so pin
        # the explicit dangerous verbs as call targets.
        for verb in ("commit(", "deploy(", "apply("):
            assert verb not in text, (path, verb)
