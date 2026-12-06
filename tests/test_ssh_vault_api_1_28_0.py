"""SSH vault rows via the engine-credentials API (1.28.0, second
reconciliation round).

The design decision: SSH credentials are vault-only — the global
settings table holds NO ssh_username / ssh_password (PUT /settings
400s on unknown keys, and those keys are not settings keys), so the
Settings page wires its Seed-discovery SSH fields to the vault
instead. These tests pin the API side: kind ssh_password is
accepted on POST/PUT, scope global/device is validated (a device
scope must name an existing inventory device), and the secret is
never returned.
"""
import uuid

import pytest

from backend.app.database import SessionLocal
from backend.app.models import Device


def _make_device(ip="192.168.1.44", hostname="lab-linux"):
    s = SessionLocal()
    try:
        dev = Device(ip=ip, hostname=hostname, status="up")
        s.add(dev)
        s.commit()
        return str(dev.id)
    finally:
        s.close()


def _ssh_payload(name="lab-ssh", **overrides):
    payload = {
        "name": name, "kind": "ssh_password",
        "identifiers": {"username": "ops"},
        "secret": "correct-password",
    }
    payload.update(overrides)
    return payload


def test_create_global_ssh_password_row(client, auth_headers):
    r = client.post("/api/v1/engine-credentials",
                    json=_ssh_payload(), headers=auth_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["kind"] == "ssh_password"
    assert body["provider"] == "ssh"
    assert body["identifiers"] == {"username": "ops"}
    assert body["secret"] == "********"
    assert "correct-password" not in r.text
    assert body["scope"] == "global"
    assert body["scope_ref"] is None
    assert body["fingerprint"]
    # The stored secret decrypts to the password (Fernet, never plaintext).
    from backend.app.services.secrets import decrypt_secret
    s = SessionLocal()
    try:
        from backend.app.models import EngineCredential
        row = s.query(EngineCredential).filter(
            EngineCredential.id == uuid.UUID(body["id"])).first()
        assert row is not None
        assert row.secret_encrypted != "correct-password"
        assert decrypt_secret(row.secret_encrypted) == "correct-password"
    finally:
        s.close()


def test_create_device_scoped_ssh_password_row(client, auth_headers):
    device_id = _make_device()
    r = client.post("/api/v1/engine-credentials",
                    json=_ssh_payload(name="lab-ssh-device", scope="device",
                                      scope_ref=device_id),
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["scope"] == "device"
    assert body["scope_ref"] == device_id
    assert body["secret"] == "********"
    # The row auto-applies to its host: the runner's selector finds
    # it for the device IP, ahead of any global default.
    from backend.app.services.credentials import select_ssh_credential_row
    s = SessionLocal()
    try:
        row = select_ssh_credential_row(s, host="192.168.1.44")
        assert row is not None
        assert str(row.id) == body["id"]
    finally:
        s.close()


def test_rejects_wrong_kind_and_scope(client, auth_headers):
    # Unknown kind.
    r = client.post("/api/v1/engine-credentials",
                    json=_ssh_payload(name="bad-kind", kind="ssh_key"),
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Unknown scope.
    r = client.post("/api/v1/engine-credentials",
                    json=_ssh_payload(name="bad-scope", scope="site"),
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Device scope without a device.
    r = client.post("/api/v1/engine-credentials",
                    json=_ssh_payload(name="no-ref", scope="device"),
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Device scope naming a device that does not exist.
    r = client.post("/api/v1/engine-credentials",
                    json=_ssh_payload(name="ghost-ref", scope="device",
                                      scope_ref=str(uuid.uuid4())),
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Malformed scope_ref.
    r = client.post("/api/v1/engine-credentials",
                    json=_ssh_payload(name="junk-ref", scope="device",
                                      scope_ref="not-a-uuid"),
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Global scope must not carry a scope_ref.
    device_id = _make_device()
    r = client.post("/api/v1/engine-credentials",
                    json=_ssh_payload(name="global-ref", scope="global",
                                      scope_ref=device_id),
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # ssh_password needs the username identifier and a secret.
    r = client.post("/api/v1/engine-credentials",
                    json=_ssh_payload(name="no-user", identifiers={}),
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.post("/api/v1/engine-credentials",
                    json=_ssh_payload(name="no-secret", secret=""),
                    headers=auth_headers)
    assert r.status_code == 400, r.text


def test_update_scope_and_username(client, auth_headers):
    r = client.post("/api/v1/engine-credentials",
                    json=_ssh_payload(), headers=auth_headers)
    assert r.status_code == 201, r.text
    cred_id = r.json()["id"]
    # Move global -> device, and change the username.
    device_id = _make_device()
    r = client.put(f"/api/v1/engine-credentials/{cred_id}",
                   json={"identifiers": {"username": "root"},
                         "scope": "device", "scope_ref": device_id},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["scope"] == "device"
    assert r.json()["scope_ref"] == device_id
    assert r.json()["identifiers"] == {"username": "root"}
    assert r.json()["secret"] == "********"
    # Moving to a device that does not exist is a 400.
    r = client.put(f"/api/v1/engine-credentials/{cred_id}",
                   json={"scope": "device", "scope_ref": str(uuid.uuid4())},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    # Moving back to global drops the scope_ref.
    r = client.put(f"/api/v1/engine-credentials/{cred_id}",
                   json={"scope": "global"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["scope"] == "global"
    assert r.json()["scope_ref"] is None


def test_list_shows_scope_fields(client, auth_headers):
    device_id = _make_device()
    r = client.post("/api/v1/engine-credentials",
                    json=_ssh_payload(name="scoped-one", scope="device",
                                      scope_ref=device_id),
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.get("/api/v1/engine-credentials", headers=auth_headers)
    assert r.status_code == 200, r.text
    rows = r.json()
    assert len(rows) == 1
    assert rows[0]["scope"] == "device"
    assert rows[0]["scope_ref"] == device_id


def test_settings_rejects_ssh_keys_vault_only(client, auth_headers):
    """Pin the design decision: ssh_username / ssh_password are NOT
    settings keys — PUT /settings 400s on them, so the vault is the
    only store for the SSH login."""
    r = client.put("/api/v1/settings",
                   json={"ssh_username": "ops", "ssh_password": "x"},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "ssh_username" in r.text


def test_settings_validates_ssh_engine_keys(client, auth_headers):
    """1.28.0 gap found by this round: ENGINE_SETTINGS gained the
    ssh keys but _validate had no branch for them, so every global
    Settings save (which sends all engine keys) 400d with
    "Unknown setting: 'ssh_connect_timeout_seconds'" — and the SSH
    engine section save with it. Good values save; bad ones 400.
    1.30.1 D3: ssh_accepted_host_keys was deleted — it is no
    longer a setting at all (see test_settings_ssh_host_keys_*
    below)."""
    r = client.put("/api/v1/settings", json={
        "ssh_enabled": "true",
        "ssh_connect_timeout_seconds": "15",
        "ssh_command_timeout_seconds": "60",
    }, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["ssh_connect_timeout_seconds"] == "15"
    assert r.json()["ssh_command_timeout_seconds"] == "60"
    for key, bad in [
        ("ssh_connect_timeout_seconds", "0"),
        ("ssh_connect_timeout_seconds", "301"),
        ("ssh_connect_timeout_seconds", "soon"),
        ("ssh_command_timeout_seconds", "-1"),
    ]:
        r = client.put("/api/v1/settings", json={key: bad},
                       headers=auth_headers)
        assert r.status_code == 400, f"{key}={bad}: {r.text}"


def test_ssh_runner_never_reads_host_keys_store():
    """1.30.1 D3: no code path consults the deleted store — the
    runner never read ssh_accepted_host_keys (settings) or
    accepted_host_keys (run options); the only mentions left are
    comments explaining the deletion. The §0.5 override (ignore
    host checks) is the live behaviour, proven by the runner
    tests in test_ssh_1280.py."""
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    runner = (root / "scanner" / "ssh_runner.py").read_text()
    # Strip the module docstring and # comments: the only remaining
    # mentions of the deleted store are the two explanatory comments
    # (docstring + one inline comment), never a read.
    code = re.sub(r'"""[\s\S]*?"""', '""', runner, count=1)
    code_lines = [ln for ln in code.splitlines()
                  if ln.strip() and not ln.strip().startswith("#")]
    code = "\n".join(code_lines)
    assert 'engine_setting(db, "ssh_accepted_host_keys"' not in code
    assert "accepted_host_keys" not in code
    assert "ssh_accepted_host_keys" not in code
    from backend.app.api.v1.settings import DEFAULT_SETTINGS
    from backend.app.engines import ENGINE_SETTINGS
    assert "ssh_accepted_host_keys" not in DEFAULT_SETTINGS
    assert "ssh_accepted_host_keys" not in ENGINE_SETTINGS["ssh"]
    # The timeouts that share the engine section are untouched.
    assert ENGINE_SETTINGS["ssh"]["ssh_connect_timeout_seconds"] == "10"
    assert ENGINE_SETTINGS["ssh"]["ssh_command_timeout_seconds"] == "30"


def test_settings_ssh_host_keys_store_is_deleted(client, auth_headers):
    """1.30.1 D3 (Mo 2026-12-05): the ssh_accepted_host_keys
    setting is gone — PUT rejects it as an unknown key (even a
    well-formed JSON object, which 1.28.0 accepted) and GET never
    returns it. The collector ignores host checks per the §0.5
    override and never read this store."""
    r = client.put("/api/v1/settings", json={
        "ssh_accepted_host_keys": '{"192.168.1.44": "SHA256:abc"}',
    }, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "ssh_accepted_host_keys" in r.text
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert "ssh_accepted_host_keys" not in r.json()
