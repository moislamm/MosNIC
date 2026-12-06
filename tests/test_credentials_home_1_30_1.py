"""Credentials home (1.30.1 audit follow-up D4, Mo 2026-12-05 ~09:15).

One home for credentials with scope options (per-device, per-group,
global, per-engine). The vault (engine_credentials) is the store;
the legacy settings homes (snmp_community / snmp_communities /
wmi_username / wmi_password / wmi_domain) are inert rows, migrated
once at startup by backfill_legacy_credentials.

Group grounding: there is NO device-group entity in this codebase.
"Group" is a Tag (tags table, many-to-many device_tags, Alembic
0023) — the same grouping the Inventory page groups by. A
group-scoped row applies to every device carrying that tag.

Tests:
1. `test_resolve_precedence_device_group_engine_global` — the
   most-specific-wins order, per host, incl. the tag tier.
2. `test_unknown_scope_ref_falls_back_never_errors` — dangling
   device/tag refs and an unknown engine slug never match and
   never raise; deleting the tag drops the group tier.
3. `test_run_form_transient_beats_vault` — neighbours (transient
   community first), SSH (transient login first), WMI (a real
   run: the transient login is the one the collector uses, the
   device-scoped vault row is never tried).
4. `test_backfill_no_loss_snmp_public_os1_untouched` — the live
   shape (snmp_community + snmp_communities both 'public', one
   OS1 firewall_api row): backfill creates exactly one global
   snmp_v1v2c row holding 'public', OS1 survives byte-for-byte,
   the legacy rows stay put, and a second backfill creates
   nothing.
5. `test_backfill_skips_when_vault_row_exists` + legacy fallback
   — a vault row always beats the legacy settings, and the
   legacy values are only read when the vault holds no row of
   that kind at all.
6. `test_seed_discovery_uses_vault_first` — vault community beats
   the legacy community; the default-public switch still works
   with nothing stored.
7. `test_api_four_scopes` — the vault API accepts all four scopes
   (and the three new kinds) and still 400s on bad refs.
8. `test_migration_0044_adds_scope_ref_text` — upgrade adds the
   column + indexes (idempotent), downgrade removes them.
9. `test_credentials_home_ui` — Settings.tsx is the single home:
   the Credentials section, the four-way scope picker, the new
   kinds, the legacy inputs gone, the new precedence text in
   place of the 1.30.0 G15 help-lines.
"""
from __future__ import annotations

import importlib.util
import uuid
from pathlib import Path

import pytest

from backend.app.database import Base, SessionLocal, engine
from backend.app.models import Device, DeviceTag, EngineCredential, Setting, Tag

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _session():
    Base.metadata.create_all(bind=engine)
    return SessionLocal()


def _device(s, ip, hostname=None):
    dev = Device(ip=ip, hostname=hostname or ip, status="active")
    s.add(dev)
    s.commit()
    return dev


def _tag(s, name):
    tag = Tag(name=name)
    s.add(tag)
    s.commit()
    return tag


def _link(s, device, tag):
    s.add(DeviceTag(device_id=device.id, tag_id=tag.id))
    s.commit()


def _vault(s, name, kind, secret, *, scope="global", scope_ref=None,
           scope_ref_text=None, identifiers=None):
    from backend.app.services.credentials import create_discovery_credential
    return create_discovery_credential(
        s, name=name, kind=kind, secret=secret,
        identifiers=identifiers or {}, scope=scope, scope_ref=scope_ref,
        scope_ref_text=scope_ref_text)


def _setting(s, key, value):
    row = s.query(Setting).filter(Setting.key == key).first()
    if row is None:
        s.add(Setting(key=key, value=value))
    else:
        row.value = value
    s.commit()


# ---------------------------------------------------------------------------
# 1. Precedence
# ---------------------------------------------------------------------------

def test_resolve_precedence_device_group_engine_global(db):
    from backend.app.services.credentials import (
        resolve_vault_credentials, snmp_communities_for_host)
    s = _session()
    try:
        a = _device(s, "192.168.1.10", "host-a")
        b = _device(s, "192.168.1.11", "host-b")
        c = _device(s, "192.168.1.12", "host-c")
        tag = _tag(s, "switches")
        _link(s, a, tag)
        _link(s, b, tag)
        _vault(s, "g-comm", "snmp_v1v2c", "global-comm")
        _vault(s, "e-comm", "snmp_v1v2c", "engine-comm",
               scope="engine", scope_ref_text="snmp")
        _vault(s, "grp-comm", "snmp_v1v2c", "group-comm",
               scope="group", scope_ref=tag.id)
        _vault(s, "dev-comm", "snmp_v1v2c", "device-comm",
               scope="device", scope_ref=a.id)
        # A different engine's row never applies to snmp.
        _vault(s, "other-engine", "snmp_v1v2c", "other-comm",
               scope="engine", scope_ref_text="neighbours")

        names_a = [r.name for r in resolve_vault_credentials(
            s, "snmp_v1v2c", device_id=a.id, engine="snmp")]
        assert names_a == ["dev-comm", "grp-comm", "e-comm", "g-comm"], names_a
        names_b = [r.name for r in resolve_vault_credentials(
            s, "snmp_v1v2c", device_id=b.id, engine="snmp")]
        assert names_b == ["grp-comm", "e-comm", "g-comm"], names_b
        names_c = [r.name for r in resolve_vault_credentials(
            s, "snmp_v1v2c", device_id=c.id, engine="snmp")]
        assert names_c == ["e-comm", "g-comm"], names_c
        # The decrypted communities follow the same order.
        assert snmp_communities_for_host(
            s, host="192.168.1.10", engine="snmp") == [
            "device-comm", "group-comm", "engine-comm", "global-comm"]
        assert snmp_communities_for_host(
            s, host="192.168.1.12", engine="snmp") == [
            "engine-comm", "global-comm"]
    finally:
        s.close()


def test_resolve_oldest_first_within_a_tier(db):
    from backend.app.services.credentials import resolve_vault_credentials
    s = _session()
    try:
        _vault(s, "g1", "snmp_v1v2c", "first")
        _vault(s, "g2", "snmp_v1v2c", "second")
        names = [r.name for r in resolve_vault_credentials(s, "snmp_v1v2c")]
        assert names == ["g1", "g2"], names
    finally:
        s.close()


# ---------------------------------------------------------------------------
# 2. Unknown scope_ref falls back, never errors
# ---------------------------------------------------------------------------

def test_unknown_scope_ref_falls_back_never_errors(db):
    from backend.app.services.credentials import resolve_vault_credentials
    s = _session()
    try:
        ghost_device = uuid.uuid4()
        ghost_tag = uuid.uuid4()
        _vault(s, "g-comm", "snmp_v1v2c", "global-comm")
        _vault(s, "ghost-device", "snmp_v1v2c", "ghost-comm",
               scope="device", scope_ref=ghost_device)
        _vault(s, "ghost-group", "snmp_v1v2c", "ghost-group-comm",
               scope="group", scope_ref=ghost_tag)
        # An engine slug no runner passes: inserted directly (the
        # API and create_discovery_credential both validate slugs,
        # so a bad slug can only arrive from an old row or a raw
        # write — it must still never break resolution).
        row = EngineCredential(
            name="ghost-engine", kind="snmp_v1v2c", provider="snmp",
            identifiers={}, scope="engine", scope_ref_text="no-such-engine")
        from backend.app.services.secrets import encrypt_secret, secret_fingerprint
        row.secret_encrypted = encrypt_secret("ghost-engine-comm")
        row.fingerprint = secret_fingerprint("ghost-engine-comm")
        s.add(row)
        s.commit()
        # An unknown scope value is ignored, not an error.
        weird = EngineCredential(
            name="weird-scope", kind="snmp_v1v2c", provider="snmp",
            identifiers={}, scope="site")
        weird.secret_encrypted = encrypt_secret("weird-comm")
        weird.fingerprint = secret_fingerprint("weird-comm")
        s.add(weird)
        s.commit()
        names = [r.name for r in resolve_vault_credentials(
            s, "snmp_v1v2c", device_id=uuid.uuid4(), engine="snmp")]
        assert names == ["g-comm"], names
        # Deleting the tag drops the group tier for its devices.
        tag = _tag(s, "doomed")
        dev = _device(s, "192.168.1.20", "host-doomed")
        _link(s, dev, tag)
        _vault(s, "grp", "snmp_v1v2c", "grp-comm",
               scope="group", scope_ref=tag.id)
        assert "grp" in [r.name for r in resolve_vault_credentials(
            s, "snmp_v1v2c", device_id=dev.id, engine="snmp")]
        s.delete(tag)
        s.commit()
        assert "grp" not in [r.name for r in resolve_vault_credentials(
            s, "snmp_v1v2c", device_id=dev.id, engine="snmp")]
    finally:
        s.close()


# ---------------------------------------------------------------------------
# 3. Run-form transient beats vault
# ---------------------------------------------------------------------------

def test_neighbours_transient_community_beats_vault():
    import scanner.neighbours_runner as nb
    creds = nb._credentials_from_options_and_secrets(
        {"use_saved_communities": True},
        {"communities": ["runform-comm"]}, ["vault-comm"])
    got = [c.get("community") for c in creds]
    assert got == ["runform-comm", "vault-comm"], got


def test_ssh_transient_login_beats_vault(db):
    from backend.app.services.credentials import select_ssh_credential_row
    from scanner.ssh_runner import resolve_ssh_credential
    s = _session()
    try:
        dev = _device(s, "192.168.1.30", "host-ssh")
        _vault(s, "global-ssh", "ssh_password", "global-pass",
               identifiers={"username": "global-user"})
        _vault(s, "device-ssh", "ssh_password", "device-pass",
               scope="device", scope_ref=dev.id,
               identifiers={"username": "device-user"})
        # Vault alone: the device row wins.
        row = select_ssh_credential_row(s, host="192.168.1.30")
        assert row is not None and row.name == "device-ssh"
        # With a transient login the vault is never consulted.
        username, password, row = resolve_ssh_credential(
            s, "192.168.1.30", {},
            secrets={"ssh": {"username": "runform", "password": "runform-pass"}})
        assert (username, password) == ("runform", "runform-pass")
        assert row is None
    finally:
        s.close()


def test_ssh_group_and_engine_tiers(db):
    from backend.app.services.credentials import select_ssh_credential_row
    s = _session()
    try:
        dev = _device(s, "192.168.1.31", "host-ssh2")
        tag = _tag(s, "linux")
        _link(s, dev, tag)
        _vault(s, "global-ssh", "ssh_password", "global-pass",
               identifiers={"username": "global-user"})
        _vault(s, "engine-ssh", "ssh_password", "engine-pass",
               scope="engine", scope_ref_text="ssh",
               identifiers={"username": "engine-user"})
        _vault(s, "group-ssh", "ssh_password", "group-pass",
               scope="group", scope_ref=tag.id,
               identifiers={"username": "group-user"})
        assert select_ssh_credential_row(
            s, host="192.168.1.31").name == "group-ssh"
        s.delete(tag)
        s.commit()
        assert select_ssh_credential_row(
            s, host="192.168.1.31").name == "engine-ssh"
    finally:
        s.close()


def test_wmi_run_uses_transient_login_not_vault(db, monkeypatch):
    """A real WMI run: the transient login is the one the collector
    uses, even though a device-scoped vault row exists for the host."""
    import scanner.wmi_runner as wmi
    from backend.app.models import engine_run_model
    s = _session()
    try:
        dev = _device(s, "192.168.1.40", "winhost")
        _vault(s, "device-wmi", "wmi", "vault-pass",
               scope="device", scope_ref=dev.id,
               identifiers={"username": "vault-user", "domain": "VAULT"})
        run_model = engine_run_model("wmi")
        run = run_model(target="192.168.1.40",
                        options={"transport_preference": "winrm"},
                        status="pending")
        s.add(run)
        s.commit()
        run_id = str(run.id)
    finally:
        s.close()

    seen: list = []

    def fake_collect(host, username, password, domain, timeout):
        seen.append((host, username, password, domain))
        return ({"os": [{"Caption": "Microsoft Windows 11 Pro"}]}, None)

    monkeypatch.setattr(wmi, "_winrm_collect", fake_collect)
    result = wmi.run_wmi_run(
        run_id, db_factory=SessionLocal,
        secrets={"wmi": {"username": "runform", "password": "runform-pass",
                         "domain": "RUNFORM"}})
    assert result["status"] == "completed", result
    assert seen == [("192.168.1.40", "runform", "runform-pass", "RUNFORM")], seen


# ---------------------------------------------------------------------------
# 4-5. Backfill: no loss, OS1 untouched, vault beats legacy
# ---------------------------------------------------------------------------

def test_backfill_no_loss_snmp_public_os1_untouched(db):
    """The live shape, verified 2026-12-05 ~09:46: vault holds only
    OS1 (firewall_api, global); settings hold snmp_community and
    snmp_communities both 'public'; wmi empty; no netbox row."""
    from backend.app.services.credentials import backfill_legacy_credentials
    from backend.app.services.secrets import decrypt_secret
    s = _session()
    try:
        _setting(s, "snmp_community", "public")
        _setting(s, "snmp_communities", "public")
        _setting(s, "wmi_username", "")
        _setting(s, "wmi_domain", "")
        # OS1, as live: created 2026-12-04 21:41 by Mo.
        from backend.app.services.secrets import encrypt_secret, secret_fingerprint
        os1_secret = "os1-api-secret-value"
        os1 = EngineCredential(
            name="OS1", kind="firewall_api", provider="firewall",
            identifiers={"username": "os1-key-id",
                         "base_url": "https://192.168.1.1"},
            secret_encrypted=encrypt_secret(os1_secret),
            fingerprint=secret_fingerprint(os1_secret),
            scope="global", scope_ref=None)
        s.add(os1)
        s.commit()
        os1_before = (str(os1.id), os1.name, os1.kind, os1.provider,
                      dict(os1.identifiers), os1.secret_encrypted,
                      os1.fingerprint, os1.scope, os1.scope_ref)
        created = backfill_legacy_credentials(s)
        assert created == ["SNMP community (migrated from Settings)"], created
        # Exactly one snmp_v1v2c row, holding 'public'.
        rows = s.query(EngineCredential).filter(
            EngineCredential.kind == "snmp_v1v2c").all()
        assert len(rows) == 1
        assert decrypt_secret(rows[0].secret_encrypted) == "public"
        assert rows[0].scope == "global" and rows[0].scope_ref is None
        # OS1 byte-identical.
        after = s.query(EngineCredential).filter(
            EngineCredential.name == "OS1").first()
        assert after is not None
        os1_after = (str(after.id), after.name, after.kind, after.provider,
                     dict(after.identifiers), after.secret_encrypted,
                     after.fingerprint, after.scope, after.scope_ref)
        assert os1_after == os1_before
        # Legacy rows still present, values unchanged (inert, not deleted).
        legacy = {r.key: r.value for r in s.query(Setting).filter(
            Setting.key.in_(("snmp_community", "snmp_communities",
                             "wmi_username", "wmi_domain"))).all()}
        assert legacy == {"snmp_community": "public",
                          "snmp_communities": "public",
                          "wmi_username": "", "wmi_domain": ""}
        # No WMI row (nothing stored to migrate) and no netbox row.
        assert s.query(EngineCredential).filter(
            EngineCredential.kind == "wmi").count() == 0
        assert s.query(EngineCredential).filter(
            EngineCredential.name == "netbox").count() == 0
        # Second backfill creates nothing.
        assert backfill_legacy_credentials(s) == []
        assert s.query(EngineCredential).count() == 2
    finally:
        s.close()


def test_backfill_skips_when_vault_row_exists_and_vault_beats_legacy(db):
    from backend.app.services.credentials import (
        backfill_legacy_credentials, snmp_communities_for_host,
        wmi_credential_for_host)
    s = _session()
    try:
        _setting(s, "snmp_community", "public")
        _setting(s, "snmp_communities", "public,private")
        _setting(s, "wmi_username", "legacy-admin")
        _setting(s, "wmi_password", "legacy-pass")
        _setting(s, "wmi_domain", "LEGACY")
        _vault(s, "custom-comm", "snmp_v1v2c", "custom")
        _vault(s, "custom-wmi", "wmi", "vault-pass",
               identifiers={"username": "vault-admin", "domain": "VAULT"})
        assert backfill_legacy_credentials(s) == []
        assert s.query(EngineCredential).count() == 2
        # The vault value wins; the legacy values are never read.
        assert snmp_communities_for_host(s) == ["custom"]
        cred = wmi_credential_for_host(s)
        assert cred is not None
        assert (cred["username"], cred["password"], cred["domain"]) == (
            "vault-admin", "vault-pass", "VAULT")
    finally:
        s.close()


def test_legacy_fallback_when_no_vault_row(db):
    """No vault row of that kind: the legacy settings are the
    fallback, so a run cannot lose its community if the backfill
    has not run yet."""
    from backend.app.services.credentials import (
        snmp_communities_for_host, wmi_credential_for_host)
    s = _session()
    try:
        _setting(s, "snmp_community", "public")
        _setting(s, "snmp_communities", "public,private")
        _setting(s, "wmi_username", "legacy-admin")
        _setting(s, "wmi_password", "legacy-pass")
        _setting(s, "wmi_domain", "LEGACY")
        assert snmp_communities_for_host(s) == ["public", "private"]
        cred = wmi_credential_for_host(s)
        assert cred is not None and cred["cred"] is None
        assert (cred["username"], cred["password"], cred["domain"]) == (
            "legacy-admin", "legacy-pass", "LEGACY")
    finally:
        s.close()


def test_backfill_migrates_wmi_and_dedupes_communities(db):
    from backend.app.services.credentials import backfill_legacy_credentials
    from backend.app.services.secrets import decrypt_secret
    s = _session()
    try:
        _setting(s, "snmp_community", "private")
        _setting(s, "snmp_communities", "public,private,public")
        _setting(s, "wmi_username", "admin")
        _setting(s, "wmi_password", "wmi-pass")
        _setting(s, "wmi_domain", "HOME")
        created = backfill_legacy_credentials(s)
        assert created == ["SNMP community (migrated from Settings)",
                           "SNMP community (migrated from Settings) #2",
                           "WMI login (migrated from Settings)"], created
        comms = sorted(decrypt_secret(r.secret_encrypted) for r in
                       s.query(EngineCredential).filter(
                           EngineCredential.kind == "snmp_v1v2c").all())
        assert comms == ["private", "public"]
        wmi = s.query(EngineCredential).filter(
            EngineCredential.kind == "wmi").first()
        assert decrypt_secret(wmi.secret_encrypted) == "wmi-pass"
        assert wmi.identifiers == {"username": "admin", "domain": "HOME"}
    finally:
        s.close()


# ---------------------------------------------------------------------------
# 6. Seed discovery uses the vault first
# ---------------------------------------------------------------------------

def test_seed_discovery_uses_vault_first(db):
    from backend.app.services.credentials import resolve_seed_snmp_community
    s = _session()
    try:
        _setting(s, "snmp_community", "public")
        _setting(s, "snmp_use_default_community", "false")
        assert resolve_seed_snmp_community(s) == "public"
        _vault(s, "vault-comm", "snmp_v1v2c", "vault-secret")
        assert resolve_seed_snmp_community(s) == "vault-secret"
    finally:
        s.close()


def test_seed_discovery_default_public_switch_still_works(db):
    from backend.app.services.credentials import resolve_seed_snmp_community
    s = _session()
    try:
        _setting(s, "snmp_use_default_community", "true")
        assert resolve_seed_snmp_community(s) == "public"
        _setting(s, "snmp_use_default_community", "false")
        assert resolve_seed_snmp_community(s) is None
    finally:
        s.close()


# ---------------------------------------------------------------------------
# 7. API: four scopes + new kinds
# ---------------------------------------------------------------------------

def _make_device_api():
    s = SessionLocal()
    try:
        dev = Device(ip="192.168.1.44", hostname="lab-linux", status="up")
        s.add(dev)
        s.commit()
        return str(dev.id)
    finally:
        s.close()


def _make_tag_api(name="switches"):
    s = SessionLocal()
    try:
        tag = Tag(name=name)
        s.add(tag)
        s.commit()
        return str(tag.id)
    finally:
        s.close()


def test_api_four_scopes_and_new_kinds(client, auth_headers):
    device_id = _make_device_api()
    tag_id = _make_tag_api()
    # New kinds are creatable.
    for name, kind, extra in [
            ("snmp-one", "snmp_v1v2c", {}),
            ("snmp-v3-one", "snmp_v3", {"identifiers": {"username": "v3user"}}),
            ("wmi-one", "wmi", {"identifiers": {"username": "admin", "domain": "HOME"}})]:
        payload = {"name": name, "kind": kind, "secret": "s3cret-value", **extra}
        r = client.post("/api/v1/engine-credentials", json=payload,
                        headers=auth_headers)
        assert r.status_code == 201, (kind, r.text)
        assert r.json()["secret"] == "********"
        assert "s3cret-value" not in r.text
    # Group scope with a real tag.
    r = client.post("/api/v1/engine-credentials",
                    json={"name": "grp-comm", "kind": "snmp_v1v2c",
                          "secret": "group-comm", "scope": "group",
                          "scope_ref": tag_id},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["scope"] == "group"
    assert r.json()["scope_ref"] == tag_id
    # Engine scope with a real slug.
    r = client.post("/api/v1/engine-credentials",
                    json={"name": "eng-comm", "kind": "snmp_v1v2c",
                          "secret": "engine-comm", "scope": "engine",
                          "scope_ref_text": "neighbours"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["scope"] == "engine"
    assert r.json()["scope_ref_text"] == "neighbours"
    assert r.json()["scope_ref"] is None
    # Still 400s: unknown scope, ghost device/tag, unknown engine slug.
    for bad in [
            {"name": "bad-scope", "scope": "site"},
            {"name": "ghost-dev", "scope": "device",
             "scope_ref": str(uuid.uuid4())},
            {"name": "ghost-tag", "scope": "group",
             "scope_ref": str(uuid.uuid4())},
            {"name": "ghost-eng", "scope": "engine",
             "scope_ref_text": "no-such-engine"},
            {"name": "global-ref", "scope": "global",
             "scope_ref": device_id},
            {"name": "eng-ref", "scope": "engine",
             "scope_ref": device_id, "scope_ref_text": "snmp"},
            {"name": "no-user", "kind": "wmi", "identifiers": {}},
            {"name": "no-user-v3", "kind": "snmp_v3", "identifiers": {}}]:
        payload = {"name": bad.pop("name"), "kind": bad.pop("kind", "snmp_v1v2c"),
                   "secret": "x", **bad}
        r = client.post("/api/v1/engine-credentials", json=payload,
                        headers=auth_headers)
        assert r.status_code == 400, (payload, r.text)


def test_api_update_scope_engine_to_global_drops_slug(client, auth_headers):
    r = client.post("/api/v1/engine-credentials",
                    json={"name": "eng", "kind": "snmp_v1v2c", "secret": "s",
                          "scope": "engine", "scope_ref_text": "snmp"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    cred_id = r.json()["id"]
    r = client.put(f"/api/v1/engine-credentials/{cred_id}",
                   json={"scope": "global"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["scope"] == "global"
    assert r.json()["scope_ref"] is None
    assert r.json()["scope_ref_text"] is None


# ---------------------------------------------------------------------------
# 8. Migration 0044
# ---------------------------------------------------------------------------

def _load_migration_0044():
    path = ROOT / "backend" / "alembic" / "versions" / (
        "0044_credential_scopes_1_30.py")
    spec = importlib.util.spec_from_file_location("mig_0044_d4", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _stub_engine_credentials():
    from sqlalchemy import create_engine, text as sa_text
    engine_ = create_engine("sqlite://")
    with engine_.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE engine_credentials ("
            "id VARCHAR(36) PRIMARY KEY, name VARCHAR(255), "
            "kind VARCHAR(50), provider VARCHAR(50), "
            "identifiers TEXT, secret_encrypted TEXT, "
            "fingerprint VARCHAR(12), scope VARCHAR(20), "
            "scope_ref VARCHAR(36), last_used_at DATETIME, "
            "last_used_ok BOOLEAN, created_by VARCHAR(36), "
            "created_at DATETIME)"))
    return engine_


def _run_migration(engine_, mod, direction):
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    with engine_.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction(_per_migration=True):
            with Operations.context(ctx):
                getattr(mod, direction)()


def test_migration_0044_adds_scope_ref_text_column():
    from sqlalchemy import inspect
    mod = _load_migration_0044()
    assert mod.revision == "0044" and mod.down_revision == "0043"
    engine_ = _stub_engine_credentials()
    _run_migration(engine_, mod, "upgrade")
    cols = [c["name"] for c in inspect(engine_).get_columns("engine_credentials")]
    assert "scope_ref_text" in cols
    idx = {i["name"] for i in inspect(engine_).get_indexes("engine_credentials")}
    assert "ix_engine_credentials_kind_scope_ref" in idx
    assert "ix_engine_credentials_kind_scope_ref_text" in idx
    # Idempotent: a second upgrade passes and changes nothing.
    _run_migration(engine_, mod, "upgrade")
    cols2 = [c["name"] for c in inspect(engine_).get_columns("engine_credentials")]
    assert cols2 == cols
    # Downgrade removes the column and the indexes; up again restores.
    _run_migration(engine_, mod, "downgrade")
    cols3 = [c["name"] for c in inspect(engine_).get_columns("engine_credentials")]
    assert "scope_ref_text" not in cols3
    _run_migration(engine_, mod, "upgrade")
    assert "scope_ref_text" in [
        c["name"] for c in inspect(engine_).get_columns("engine_credentials")]


# ---------------------------------------------------------------------------
# 9. UI: the single Credentials home
# ---------------------------------------------------------------------------

def test_credentials_home_ui():
    settings = (ROOT / "frontend" / "src" / "pages" / "Settings.tsx").read_text()
    # The section is the single home, renamed.
    assert '<SectionCard title="Credentials"' in settings
    assert '<SectionCard title="Engine credentials"' not in settings
    # The four-way scope picker, for every kind.
    for label in ("Global — default for everything", "One device",
                  "One group (tag)", "One engine"):
        assert label in settings, label
    assert 'id="cred-tag"' in settings
    assert 'id="cred-engine"' in settings
    # The new kinds are offered.
    assert "snmp_v1v2c: 'SNMP — community (v2c)'" in settings
    assert "snmp_v3: 'SNMP — user (v3)'" in settings
    assert "wmi: 'WMI — Windows login'" in settings
    # The legacy inputs are gone from the UI (their rows stay in
    # the DB + SECTION_KEYS, echoed unchanged by saves — the drift
    # hour/minute precedent).
    for gone in ('id="set-snmp-community"', 'id="set-wmi-username"',
                 'id="set-wmi-password"', 'id="set-wmi-domain"',
                 'id="set-ssh-username"', 'id="set-ssh-password"',
                 'id="set-snmp-communities"', 'id="set-wmi-domain2"',
                 'id="set-wmi-user2"'):
        assert gone not in settings, gone
    # The 1.30.0 G15 help-lines are replaced by the single home's
    # precedence text (most-specific-wins, run-form first).
    assert "Which credential wins: a credential entered on the run form is tried first, then a credential scoped to that device, then one scoped to the device" in settings
    assert "Which credential wins for SSH: a login entered on the run form is tried first, then a login scoped to that device, then the global login." not in settings
    assert "the community saved here wins" not in settings
    # The pointers from the old homes say where credentials live now.
    assert "Managed in" in settings
    assert "Credentials" in settings
    # The search registry title matches the renamed card (parity).
    from backend.app.services.search import SETTINGS_REGISTRY
    reg = {e["id"]: e for e in SETTINGS_REGISTRY if e["page"] == "/settings"}
    assert reg["engine-credentials"]["title"] == "Credentials"
    # The API client carries scope_ref_text.
    client = (ROOT / "frontend" / "src" / "api" / "client.ts").read_text()
    assert "scope_ref_text: string | null" in client
    assert "scope_ref_text?: string | null" in client
