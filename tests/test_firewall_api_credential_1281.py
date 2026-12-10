"""Firewall API credential (1.28.1, authenticated-deep-scan brief §0.4).

The firewall engine shipped in 1.27.0 but its OPNsense API credential
had no working path into a run: the Settings form offered no
firewall_api kind, and run creation resolved secrets only for the snmp
slug. This file pins the fix:

- kind firewall_api is accepted on POST/PUT (username = API key id,
  secret = API secret, base_url in identifiers — required, and it must
  look like a URL);
- run creation with a valid credential_set_id resolves the vault row
  into the transient Celery secrets the runner consumes
  ({"firewall_api": {"api_key", "api_secret", "base_url"}}) and never
  stores the secret on the run row;
- an unknown id or a wrong-kind row fails at creation (400 naming it);
- a wrong-credential run records the login failure with the row name,
  never the value;
- the vault rules (secret never in a response, export or log — masked
  display only) hold for this kind too.
"""
import uuid

import pytest

from backend.app.database import SessionLocal
from backend.app.models import EngineCredential, Setting

KEY_ID = "opnsense-key-id-1234"
SECRET = "opnsense-api-secret-do-not-leak"
BASE_URL = "https://192.168.1.1"
ROW_NAME = "OPNsense API"
HOST = "192.168.1.1"


def _fw_payload(name=ROW_NAME, **overrides):
    payload = {
        "name": name, "kind": "firewall_api",
        "identifiers": {"username": KEY_ID, "base_url": BASE_URL},
        "secret": SECRET,
    }
    payload.update(overrides)
    return payload


def _enable_firewall():
    s = SessionLocal()
    try:
        s.add(Setting(key="firewall_enabled", value="true"))
        s.commit()
    finally:
        s.close()


def _create_row(client, auth_headers, **overrides):
    r = client.post("/api/v1/engine-credentials",
                    json=_fw_payload(**overrides), headers=auth_headers)
    assert r.status_code == 201, r.text
    return r.json()


class _FakeResult:
    id = "fake-task-id"


def _capture_send(monkeypatch):
    """Capture Celery send_task calls (the Deep Discovery pattern)."""
    import worker.celery_app as cap
    sent = []

    def _fake_send(*args, **kwargs):
        sent.append((args, kwargs))
        return _FakeResult()

    monkeypatch.setattr(cap.celery_app, "send_task", _fake_send)
    return sent


# --- Credential creation / validation -------------------------------------


def test_create_firewall_api_row_valid(client, auth_headers, db):
    r = client.post("/api/v1/engine-credentials",
                    json=_fw_payload(), headers=auth_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["kind"] == "firewall_api"
    assert body["provider"] == "firewall"
    assert body["identifiers"] == {"username": KEY_ID, "base_url": BASE_URL}
    assert body["secret"] == "********"
    assert SECRET not in r.text
    assert body["scope"] == "global"
    assert body["scope_ref"] is None
    assert body["fingerprint"]
    # The stored secret decrypts to the API secret (Fernet, never
    # plaintext) and the audit row names the credential, not the value.
    from backend.app.models import AuditLog
    from backend.app.services.secrets import decrypt_secret
    s = SessionLocal()
    try:
        row = s.query(EngineCredential).filter(
            EngineCredential.name == ROW_NAME).first()
        assert row is not None
        assert decrypt_secret(row.secret_encrypted) == SECRET
        audit = s.query(AuditLog).filter(
            AuditLog.action == "engine_credential_created").all()
        assert audit, "no audit row for the credential creation"
        assert all(SECRET not in (a.description or "") for a in audit)
    finally:
        s.close()


def test_create_firewall_api_row_missing_username(client, auth_headers, db):
    r = client.post("/api/v1/engine-credentials", json=_fw_payload(
        identifiers={"base_url": BASE_URL}), headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "username" in r.text


def test_create_firewall_api_row_missing_base_url(client, auth_headers, db):
    r = client.post("/api/v1/engine-credentials", json=_fw_payload(
        identifiers={"username": KEY_ID}), headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "base_url" in r.text


@pytest.mark.parametrize("bad_url", [
    "not-a-url",
    "ftp://192.168.1.1",
    "https://",
    "192.168.1.1",
])
def test_create_firewall_api_row_bad_base_url(client, auth_headers, db, bad_url):
    r = client.post("/api/v1/engine-credentials", json=_fw_payload(
        identifiers={"username": KEY_ID, "base_url": bad_url}),
        headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "base_url" in r.text


def test_update_firewall_api_row_bad_base_url(client, auth_headers, db):
    row = _create_row(client, auth_headers)
    r = client.put(f"/api/v1/engine-credentials/{row['id']}",
                   json={"identifiers": {"username": KEY_ID,
                                         "base_url": "not-a-url"}},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "base_url" in r.text


def test_firewall_api_row_listed_masked(client, auth_headers, db):
    _create_row(client, auth_headers)
    r = client.get("/api/v1/engine-credentials", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert SECRET not in r.text
    rows = [c for c in r.json() if c["kind"] == "firewall_api"]
    assert len(rows) == 1
    assert rows[0]["secret"] == "********"
    assert rows[0]["identifiers"]["base_url"] == BASE_URL


# --- Run creation: secrets resolution --------------------------------------


def test_firewall_run_resolves_credential_into_celery_secrets(
        client, auth_headers, db, monkeypatch):
    row = _create_row(client, auth_headers)
    _enable_firewall()
    sent = _capture_send(monkeypatch)
    r = client.post("/api/v1/firewall/runs", json={
        "target": HOST,
        "options": {"credential_set_id": row["id"]}},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["options"]["credential_set_id"] == row["id"]
    assert body["options"]["credential_name"] == ROW_NAME
    # The run row carries the id + name only — never the secret.
    assert SECRET not in r.text
    s = SessionLocal()
    try:
        from backend.app.models import engine_run_model
        run = s.query(engine_run_model("firewall")).first()
        assert run is not None
        assert SECRET not in str(run.options)
        assert run.options["credential_set_id"] == row["id"]
        assert run.options["credential_name"] == ROW_NAME
    finally:
        s.close()
    # The Celery task got exactly the runner's contract, transiently.
    assert sent, "no Celery task was enqueued"
    assert sent[0][0][0] == "worker.celery_app.run_firewall"
    # 1.31.0: generic firewall secret + legacy firewall_api shape.
    secrets = sent[0][1]["kwargs"]["secrets"]
    assert secrets["firewall_api"] == {"api_key": KEY_ID, "api_secret": SECRET,
                                       "base_url": BASE_URL}
    assert secrets["firewall"]["vendor"] == "opnsense"
    assert secrets["firewall"]["kind"] == "firewall_api"


def test_firewall_run_without_credential_still_created(
        client, auth_headers, db, monkeypatch):
    # The credential is optional: without one the runner falls back
    # to SNMP/SSH collection, so creation must not demand it.
    _enable_firewall()
    sent = _capture_send(monkeypatch)
    r = client.post("/api/v1/firewall/runs", json={"target": HOST},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert sent and sent[0][1].get("kwargs") in (None, {})


def test_firewall_run_unknown_credential_is_400(client, auth_headers, db):
    _enable_firewall()
    missing = str(uuid.uuid4())
    r = client.post("/api/v1/firewall/runs", json={
        "target": HOST, "options": {"credential_set_id": missing}},
        headers=auth_headers)
    assert r.status_code == 400, r.text
    assert missing in r.text


def test_firewall_run_wrong_kind_credential_is_400(client, auth_headers, db):
    _enable_firewall()
    r = client.post("/api/v1/engine-credentials", json={
        "name": "lab-ssh", "kind": "ssh_password",
        "identifiers": {"username": "ops"}, "secret": "correct-password"},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    ssh_row = r.json()
    r = client.post("/api/v1/firewall/runs", json={
        "target": HOST, "options": {"credential_set_id": ssh_row["id"]}},
        headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "lab-ssh" in r.text
    assert "firewall_api" in r.text


def test_firewall_run_refused_while_engine_disabled(client, auth_headers, db):
    row = _create_row(client, auth_headers)
    r = client.post("/api/v1/firewall/runs", json={
        "target": HOST, "options": {"credential_set_id": row["id"]}},
        headers=auth_headers)
    assert r.status_code == 403, r.text
    assert "disabled" in r.text


# --- Wrong credential: the runner names the row, never the value ----------


def test_wrong_credential_run_records_login_failure_naming_row(
        client, auth_headers, db, monkeypatch):
    """Mock the OPNsense API to 401 on every call: the run completes
    (API collection fails, the other methods are skipped with no
    credentials) and its stored notes name the vault row — the secret
    value appears nowhere in the run output."""
    from backend.app.models import engine_run_model
    from scanner.firewall_runner import OpnsenseApi, run_firewall_run

    row = _create_row(client, auth_headers)
    _enable_firewall()
    sent = _capture_send(monkeypatch)
    r = client.post("/api/v1/firewall/runs", json={
        "target": HOST, "options": {"credential_set_id": row["id"]}},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    run_id = r.json()["id"]

    def _fake_call(self, name):
        if name == "system_status":
            # Fingerprint succeeds via the API product name, so the
            # run proceeds to the collection calls below.
            return {"product_name": "OPNsense"}, None
        return None, "API authentication failed (wrong key/secret or no API role)"

    monkeypatch.setattr(OpnsenseApi, "call", _fake_call)
    secrets = sent[0][1]["kwargs"]["secrets"]
    assert secrets["firewall_api"]["api_secret"] == SECRET
    out = run_firewall_run(run_id, secrets=secrets)
    assert out.get("status") == "completed", out

    s = SessionLocal()
    try:
        run = s.query(engine_run_model("firewall")).filter(
            engine_run_model("firewall").id == uuid.UUID(run_id)).first()
        assert run is not None
        notes = (run.options or {}).get("notes") or []
        joined = "\n".join(str(n) for n in notes)
        assert ROW_NAME in joined, notes
        assert "login failed" in joined.lower(), notes
        assert SECRET not in joined
        assert SECRET not in str(run.options)
        # No stored result row carries the value either.
        from backend.app.models import engine_result_model
        rows = s.query(engine_result_model("firewall")).filter(
            engine_result_model("firewall").run_id == uuid.UUID(run_id)).all()
        assert all(SECRET not in str(getattr(x, "extra", {}) or {})
                   for x in rows)
    finally:
        s.close()
    # And the run as the API returns it is clean too.
    r = client.get(f"/api/v1/firewall/runs/{run_id}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert SECRET not in r.text
    assert ROW_NAME in r.text
