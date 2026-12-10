"""BloodHound backend (1.33.0, migration 0050).

RBAC 239 / role counts, engine spec + settings validation, domains
CRUD, factory gates (domain-in-table, sensitive/collect 403, deep
confirmation 422, credential kind, secrets never stored), import
ZIP, sensitive results filtering, executive counts-only roll-up,
Master Scan R20, compose/Dockerfile shape.
"""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from backend.app.database import SessionLocal
from backend.app.engines import ENGINE_SETTINGS, ENGINE_SPECS
from backend.app.models import BloodhoundDomain, engine_run_model
from backend.app.permissions import ALL_PERMISSIONS, BASE_ROLES
from tests.test_bloodhound_runner import make_zip

ROOT = Path(__file__).resolve().parents[1]
SECRET = "BhTestSecret!42"


@pytest.fixture()
def captured_enqueue(monkeypatch):
    captured = {}

    def fake_enqueue(slug, run_id, db, secrets=None):
        captured.update(slug=slug, run_id=str(run_id), secrets=secrets)
        return "fake-task-id"

    from backend.app.api.v1 import _engine_factory
    monkeypatch.setattr(_engine_factory, "_enqueue_engine_run",
                        fake_enqueue)
    return captured


def _enable(client, headers):
    r = client.put("/api/v1/settings",
                   json={"bloodhound_enabled": True}, headers=headers)
    assert r.status_code == 200, r.text


def _make_user(client, headers, username, role):
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username,
                          "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _add_domain(client, headers, **over):
    payload = {"domain": "corp.local", "dc_ip": "192.168.1.10",
               **over}
    r = client.post("/api/v1/bloodhound/domains", json=payload,
                    headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


# --- RBAC / spec / settings -------------------------------------------

def test_rbac_counts_and_roles():
    assert len(ALL_PERMISSIONS) == 263
    assert len(set(ALL_PERMISSIONS)) == 263
    assert len(BASE_ROLES["junior"]["permissions"]) == 48
    assert len(BASE_ROLES["senior"]["permissions"]) == 225
    assert len(BASE_ROLES["manager"]["permissions"]) == 246
    assert len(BASE_ROLES["superadmin"]["permissions"]) == 263
    junior = [k for k in BASE_ROLES["junior"]["permissions"]
              if k.startswith("bloodhound.")]
    assert junior == ["bloodhound.view"]
    for role in ("senior", "manager", "superadmin"):
        keys = [k for k in BASE_ROLES[role]["permissions"]
                if k.startswith("bloodhound.")]
        assert len(keys) == 10, role


def test_engine_spec_and_settings_defaults():
    spec = ENGINE_SPECS["bloodhound"]
    assert spec["kind"] == "table"
    assert spec["run_table"] == "bloodhound_runs"
    assert spec["result_table"] == "bloodhound_results"
    settings = ENGINE_SETTINGS["bloodhound"]
    assert settings["bloodhound_enabled"] == "false"
    assert settings["bloodhound_default_scope"] == "dc_only"
    assert settings["bloodhound_schedule"] == "off"
    assert settings["bloodhound_neo4j_heap"] == "512m"
    assert settings["bloodhound_timeout_seconds"] == "0"
    assert settings["bloodhound_collect_throttle_ms"] == "0"
    assert (ROOT / "VERSION").read_text().strip() == "1.38.0"


def test_settings_validation(client, auth_headers):
    for payload in ({"bloodhound_default_scope": "bogus"},
                    {"bloodhound_schedule": "hourly"},
                    {"bloodhound_neo4j_heap": "lots"},
                    {"bloodhound_timeout_seconds": -1},
                    {"bloodhound_collect_throttle_ms": -5}):
        r = client.put("/api/v1/settings", json=payload,
                       headers=auth_headers)
        assert r.status_code == 400, (payload, r.text)
    r = client.put("/api/v1/settings", json={
        "bloodhound_default_scope": "standard",
        "bloodhound_schedule": "nightly",
        "bloodhound_neo4j_heap": "1g",
        "bloodhound_timeout_seconds": 600}, headers=auth_headers)
    assert r.status_code == 200, r.text


# --- domains CRUD -------------------------------------------------------

def test_domains_crud_and_validation(client, auth_headers):
    # Disabled by default: 403.
    r = client.get("/api/v1/bloodhound/domains", headers=auth_headers)
    assert r.status_code == 403, r.text
    _enable(client, auth_headers)
    row = _add_domain(client, auth_headers)
    assert row["domain"] == "corp.local"
    assert row["dc_ip"] == "192.168.1.10"
    assert row["scope_default"] == "dc_only"
    # Duplicate, public DC, Azure GUID all refused naming it.
    for payload in ({"domain": "corp.local", "dc_ip": "192.168.1.11"},
                    {"domain": "other.local", "dc_ip": "8.8.8.8"},
                    {"domain": "12345678-1234-1234-1234-123456789abc",
                     "dc_ip": "192.168.1.10"}):
        r = client.post("/api/v1/bloodhound/domains", json=payload,
                        headers=auth_headers)
        assert r.status_code == 400, (payload, r.text)
    r = client.patch(f"/api/v1/bloodhound/domains/{row['id']}",
                     json={"schedule": "weekly",
                           "scope_default": "standard"},
                     headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["schedule"] == "weekly"
    # Junior: view only.
    junior = _make_user(client, auth_headers, "bhjunior", "junior")
    r = client.get("/api/v1/bloodhound/domains", headers=junior)
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/bloodhound/domains", json={
        "domain": "x.local", "dc_ip": "192.168.1.12"}, headers=junior)
    assert r.status_code == 403, r.text
    r = client.delete(f"/api/v1/bloodhound/domains/{row['id']}",
                      headers=junior)
    assert r.status_code == 403, r.text
    # Delete: table row only, graph note, history kept.
    r = client.delete(f"/api/v1/bloodhound/domains/{row['id']}",
                      headers=auth_headers)
    assert r.status_code == 200, r.text
    assert "not purged" in r.json()["note"]


# --- factory gates ------------------------------------------------------

def test_validate_options_permission_gates(db):
    from backend.app.api.v1._engine_factory import _validate_options
    s = SessionLocal()
    try:
        def user(*perms):
            return SimpleNamespace(
                role=SimpleNamespace(permissions=list(perms)))
        # Sensitive question without query.sensitive -> 403 naming it.
        with pytest.raises(HTTPException) as exc:
            _validate_options(
                "bloodhound",
                {"scope": "dc_only", "questions": ["Q4"]},
                s, user=user("bloodhound.run",
                             "bloodhound.collect.scoped"),
                targets=["corp.local"])
        assert exc.value.status_code == 403
        assert "bloodhound.query.sensitive" in exc.value.detail
        # Facts question without collect.scoped -> 403 naming it.
        with pytest.raises(HTTPException) as exc:
            _validate_options(
                "bloodhound",
                {"scope": "dc_only", "questions": ["Q6"]},
                s, user=user("bloodhound.run"), targets=["corp.local"])
        assert exc.value.status_code == 403
        assert "bloodhound.collect.scoped" in exc.value.detail
        # Deep without collect.full -> 403; with it but no exact
        # confirmation -> 422.
        with pytest.raises(HTTPException) as exc:
            _validate_options(
                "bloodhound",
                {"scope": "deep", "questions": ["Q11"]},
                s, user=user("bloodhound.run",
                             "bloodhound.collect.scoped",
                             "bloodhound.query.sensitive"),
                targets=["corp.local"])
        assert exc.value.status_code == 403
        assert "bloodhound.collect.full" in exc.value.detail
        with pytest.raises(HTTPException) as exc:
            _validate_options(
                "bloodhound",
                {"scope": "deep", "questions": ["Q11"]},
                s, user=user("bloodhound.run",
                             "bloodhound.collect.full",
                             "bloodhound.query.sensitive"),
                targets=["corp.local"])
        assert exc.value.status_code == 422
    finally:
        s.close()


def test_run_creation_domain_and_secret(client, auth_headers,
                                        captured_enqueue):
    _enable(client, auth_headers)
    # Domain not in table -> 400 naming it.
    r = client.post("/api/v1/bloodhound/runs", json={
        "target": "corp.local",
        "options": {"scope": "dc_only", "questions": ["Q6"],
                    "username": "reader", "password": SECRET}},
        headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "domains table" in r.text
    _add_domain(client, auth_headers)
    r = client.post("/api/v1/bloodhound/runs", json={
        "target": "corp.local",
        "options": {"scope": "dc_only", "questions": ["Q6"],
                    "username": "reader", "password": SECRET}},
        headers=auth_headers)
    assert r.status_code in (200, 201), r.text
    assert SECRET not in r.text
    assert captured_enqueue["slug"] == "bloodhound"
    cred = captured_enqueue["secrets"]["bloodhound_credential"]
    assert cred["password"] == SECRET
    s = SessionLocal()
    try:
        run = s.query(engine_run_model("bloodhound")).first()
        assert SECRET not in json.dumps(run.options)
    finally:
        s.close()


def test_credential_vault_kind(client, auth_headers,
                               captured_enqueue):
    _enable(client, auth_headers)
    r = client.post("/api/v1/engine-credentials", json={
        "name": "bh-reader", "kind": "bloodhound",
        "identifiers": {"username": "reader", "domain": "corp.local"},
        "secret": SECRET}, headers=auth_headers)
    assert r.status_code == 201, r.text
    cred_id = r.json()["id"]
    assert SECRET not in r.text
    r = client.get("/api/v1/engine-credentials", headers=auth_headers)
    assert SECRET not in r.text
    domain = _add_domain(client, auth_headers,
                         credential_set_id=cred_id)
    assert domain["credential_set_id"] == cred_id
    # Saved credential resolves at run creation (no typed password).
    r = client.post("/api/v1/bloodhound/runs", json={
        "target": "corp.local",
        "options": {"scope": "dc_only", "questions": ["Q6"]}},
        headers=auth_headers)
    assert r.status_code in (200, 201), r.text
    cred = captured_enqueue["secrets"]["bloodhound_credential"]
    assert cred["username"] == "reader"
    assert cred["password"] == SECRET
    # Wrong kind refused.
    r = client.post("/api/v1/engine-credentials", json={
        "name": "nx-cred", "kind": "netexec",
        "identifiers": {"username": "u"}, "secret": "x"},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/bloodhound/runs", json={
        "target": "corp.local",
        "options": {"scope": "dc_only", "questions": ["Q6"],
                    "credential_set_id": r.json()["id"]}},
        headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "bloodhound" in r.text


# --- import + sensitive filtering ---------------------------------------

def test_import_zip_and_sensitive_filter(client, auth_headers,
                                         monkeypatch):
    monkeypatch.delenv("BLOODHOUND_API_URL", raising=False)
    monkeypatch.delenv("BLOODHOUND_ADMIN_PASSWORD", raising=False)
    _enable(client, auth_headers)
    # Domain must be in the table first.
    r = client.post(
        "/api/v1/bloodhound/import",
        files={"file": ("collect.zip", make_zip(),
                        "application/zip")},
        headers=auth_headers)
    assert r.status_code == 400, r.text
    _add_domain(client, auth_headers)
    r = client.post(
        "/api/v1/bloodhound/import",
        files={"file": ("collect.zip", make_zip(),
                        "application/zip")},
        headers=auth_headers)
    assert r.status_code in (200, 201), r.text
    run_id = r.json()["id"]
    # Senior/admin sees sensitive rows; junior facts only.
    r = client.get(f"/api/v1/bloodhound/runs/{run_id}/results",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    admin_kinds = {row["kind"] for row in r.json()}
    assert "path" in admin_kinds
    assert "drift_snapshot" not in r.text
    # Sensitive filtering (unit: junior also cannot see another
    # user's run at all under the visibility model).
    from backend.app.api.v1._engine_factory import _filter_bloodhound_rows
    from backend.app.models import engine_result_model
    s = SessionLocal()
    try:
        rows = s.query(engine_result_model("bloodhound")).all()
        junior_user = SimpleNamespace(role=SimpleNamespace(
            permissions=["bloodhound.view"]))
        kept = _filter_bloodhound_rows(rows, junior_user)
        assert kept and len(kept) < len(rows)
        assert all(row.kind != "path" for row in kept)
        assert all((row.extra or {}).get("sensitivity") != "sensitive"
                   for row in kept)
    finally:
        s.close()
    # Export safe: no drift snapshot, no credential.
    r = client.get(
        f"/api/v1/bloodhound/runs/{run_id}/export?format=json",
        headers=auth_headers)
    assert r.status_code == 200, r.text
    assert "drift_snapshot" not in r.text


def test_executive_rollup_counts_only(db):
    from backend.app.models import VulnerabilityFinding
    from backend.app.services.reports import _exec_rollup
    s = SessionLocal()
    try:
        s.add(VulnerabilityFinding(
            source="bloodhound", template_id="bloodhound-path-to-da",
            host="SARAH@CORP.LOCAL", severity="high",
            name="Path to Domain Admin"))
        s.commit()
        rollup = _exec_rollup(s, {})
        bh = rollup["bloodhound"]
        assert bh["paths_to_da"] == 1
        assert bh["findings_total"] == 1
        assert "SARAH" not in json.dumps(bh)
    finally:
        s.close()


def test_master_r20_plan_rules(db):
    from backend.app.engines import (
        MASTER_SCAN_HANDOFF_DEFAULTS, MASTER_SCAN_UNWIRED_RULES)
    from backend.app.services.master_scan import (
        _RULE_NAMES, validate_plan)
    assert MASTER_SCAN_HANDOFF_DEFAULTS["R20"] is False
    assert "R20" not in MASTER_SCAN_UNWIRED_RULES
    assert "R20" in _RULE_NAMES
    s = SessionLocal()
    try:
        from backend.app.models import Setting
        s.add(Setting(key="bloodhound_enabled", value="true"))
        s.commit()
        user = SimpleNamespace(role=SimpleNamespace(permissions=[
            "bloodhound.run", "bloodhound.collect.scoped",
            "bloodhound.query.sensitive", "masterscan.run"]))
        # Credential in plan refused; standard scope refused.
        for opts in ({"password": "x"}, {"scope": "standard"}):
            with pytest.raises(HTTPException) as exc:
                validate_plan(s, {
                    "targets": ["192.168.1.10"],
                    "engines": ["bloodhound"],
                    "engine_options": {"bloodhound": opts}}, user)
            assert exc.value.status_code == 400
        plan = validate_plan(s, {
            "targets": ["192.168.1.10"], "engines": ["bloodhound"],
            "handoffs": {"R20": True},
            "engine_options": {"bloodhound": {"scope": "dc_only"}}},
            user)
        assert plan["engine_options"]["bloodhound"]["scope"] == "dc_only"
        assert "password" not in json.dumps(plan)
    finally:
        s.close()


def test_compose_and_dockerfile_shape():
    import yaml
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    services = compose["services"]
    ce = services["mosnic-bloodhound"]
    assert ce["image"] == "specterops/bloodhound:9.10.1"
    assert "ports" not in ce
    assert ce["environment"]["bhe_enable_cypher_mutations"] == "false"
    assert ce["deploy"]["resources"]["limits"]["memory"] == "1280M"
    graph = services["mosnic-bloodhound-graph"]
    assert graph["image"] == "neo4j:4.4.42"
    assert "ports" not in graph
    assert graph["deploy"]["resources"]["limits"]["memory"] == "896M"
    assert any("nnic_bloodhound_graph" in str(v)
               for v in graph["volumes"])
    appdb = services["mosnic-bloodhound-db"]
    assert appdb["image"] == "postgres:18"
    assert "ports" not in appdb
    assert appdb["deploy"]["resources"]["limits"]["memory"] == "256M"
    assert any("nnic_bloodhound_appdb:/var/lib/postgresql" in str(v)
               for v in appdb["volumes"])
    assert "nnic_bloodhound_graph" in compose["volumes"]
    assert "nnic_bloodhound_appdb" in compose["volumes"]
    dockerfile = (ROOT / "scanner" / "Dockerfile").read_text()
    assert "bloodhound-ce==1.9.1" in dockerfile
    assert "bloodhound-ce-python" in dockerfile
