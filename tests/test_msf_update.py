"""Automatic Metasploit image update (UPGRADER_CONTRACT.md §12).

Covers: tag comparison edge cases, the .env pin-edit helper,
the upgrader POST /msf-update auth/validation, the
POST /vuln-updates/msf-check API permission, and
maybe_update_msf_image with a stubbed Hub + stubbed upgrader
client (already-latest / deferred / updated / failed paths).
No Docker, no live server, no real Hub calls anywhere here.
"""
import http.client
import http.server
import json
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from backend.app.services import vuln_updates as vu

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "upgrader"))

import auth as upgrader_auth  # noqa: E402
import ops as upgrader_ops  # noqa: E402
import app as upgrader_app  # noqa: E402

SECRET = "test-secret-key-for-upgrader-tests-only"


# ---------------------------------------------------------------------------
# Tag comparison + validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("a,b,expected", [
    ("6.5.13", "6.5.14", -1),
    ("6.5.14", "6.5.13", 1),
    ("6.5.13", "6.5.13", 0),
    ("6.10.0", "6.9.0", 1),      # numeric, not lexicographic
    ("6.9.0", "6.10.0", -1),
    ("6.5", "6.5.0", 0),         # shorter pads with zeros
    ("6.5.0", "6.5", 0),
    ("7.0.0", "6.5.14", 1),
    ("6.5.13", "latest", None),  # non-numeric -> undecided
    ("latest", "6.5.13", None),
    # The running framework reports 6.5.13-dev for the 6.5.13
    # image: the -dev suffix is ignored, so it EQUALS 6.5.13
    # (not undecided — an undecided comparison would make the
    # automatic check never detect a newer tag).
    ("6.5.13-dev", "6.5.13", 0),
    ("6.5.13-dev", "6.5.14", -1),
    ("6.5.14-dev", "6.5.13", 1),
    ("", "6.5.13", None),
])
def test_compare_msf_tags(a, b, expected):
    assert vu.compare_msf_tags(a, b) == expected


@pytest.mark.parametrize("tag,valid", [
    ("6.5.13", True),
    ("6.5.14", True),
    ("10.0.0", True),
    ("latest", False),
    ("6.5", False),
    ("6.5.13-dev", False),
    ("6.5.13 ", True),           # surrounding space is stripped
    ("6.5.13; rm -rf /", False),  # never reaches a shell argument
    ("", False),
    (None, False),
])
def test_is_valid_msf_tag(tag, valid):
    assert vu.is_valid_msf_tag(tag) is valid


# ---------------------------------------------------------------------------
# .env pin-edit helper (mirrored by scripts/msf_update.sh set_env_tag)
# ---------------------------------------------------------------------------

def test_update_env_msf_tag_replaces_existing():
    text = "SECRET_KEY=abc\nMSF_IMAGE_TAG=6.5.13\nFOO=bar\n"
    out = vu.update_env_msf_tag(text, "6.5.14")
    assert "MSF_IMAGE_TAG=6.5.14\n" in out
    assert "MSF_IMAGE_TAG=6.5.13" not in out
    assert "SECRET_KEY=abc\n" in out  # other lines untouched
    assert "FOO=bar\n" in out


def test_update_env_msf_tag_appends_when_missing():
    assert vu.update_env_msf_tag("FOO=bar\n", "6.5.14") == \
        "FOO=bar\nMSF_IMAGE_TAG=6.5.14\n"
    assert vu.update_env_msf_tag("", "6.5.14") == "MSF_IMAGE_TAG=6.5.14\n"


def test_update_env_msf_tag_replaces_only_first_line():
    text = "MSF_IMAGE_TAG=6.5.13\nMSF_IMAGE_TAG=6.5.12\n"
    out = vu.update_env_msf_tag(text, "6.5.14")
    assert out.startswith("MSF_IMAGE_TAG=6.5.14\n")
    assert "MSF_IMAGE_TAG=6.5.12\n" in out


def test_update_env_msf_tag_rejects_bad_tag():
    with pytest.raises(ValueError):
        vu.update_env_msf_tag("MSF_IMAGE_TAG=6.5.13\n", "latest")
    with pytest.raises(ValueError):
        vu.update_env_msf_tag("", "6.5.13; echo pwned")


def test_msf_pinned_version_reads_env(monkeypatch):
    monkeypatch.setenv("MSF_IMAGE_TAG", "6.5.14")
    assert vu.msf_pinned_version() == "6.5.14"
    monkeypatch.delenv("MSF_IMAGE_TAG")
    assert vu.msf_pinned_version() == vu.MSF_PINNED_VERSION


# ---------------------------------------------------------------------------
# Docker Hub check (stubbed urlopen — no network)
# ---------------------------------------------------------------------------

class _FakeHubResponse:
    def __init__(self, payload):
        self._payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return json.dumps(self._payload).encode()


def _stub_hub(monkeypatch, tags):
    def fake_urlopen(req, timeout=None):
        return _FakeHubResponse(
            {"results": [{"name": t} for t in tags]})
    monkeypatch.setattr(vu.urllib.request, "urlopen", fake_urlopen)


def test_hub_check_newer_available(monkeypatch):
    monkeypatch.delenv("MSF_IMAGE_TAG", raising=False)
    _stub_hub(monkeypatch, ["6.5.14", "6.5.13", "latest", "6.5.13-dev"])
    out = vu.check_msf_image_update()
    assert out["pinned"] == "6.5.13"
    assert out["newest_tag"] == "6.5.14"
    assert out["update_available"] is True
    assert out["error"] is None


def test_hub_check_already_latest(monkeypatch):
    monkeypatch.delenv("MSF_IMAGE_TAG", raising=False)
    _stub_hub(monkeypatch, ["6.5.13", "6.5.12"])
    out = vu.check_msf_image_update()
    assert out["newest_tag"] == "6.5.13"
    assert out["update_available"] is False


def test_hub_check_uses_live_running_tag(monkeypatch):
    """When the caller passes the live msfrpc version, that — not
    the pin — is the comparison base (the pin may lag the image
    after a manual recreate)."""
    monkeypatch.delenv("MSF_IMAGE_TAG", raising=False)
    _stub_hub(monkeypatch, ["6.5.14", "6.5.13"])
    out = vu.check_msf_image_update(running_tag="6.5.14")
    assert out["running_tag"] == "6.5.14"
    assert out["update_available"] is False


def test_hub_check_dev_running_version_same_base(monkeypatch):
    """msfrpc reports the running framework as 6.5.13-dev for the
    6.5.13 image: the -dev suffix is ignored for the comparison,
    so the newest published 6.5.13 is already-latest."""
    monkeypatch.delenv("MSF_IMAGE_TAG", raising=False)
    _stub_hub(monkeypatch, ["6.5.13", "6.5.12"])
    out = vu.check_msf_image_update(running_tag="6.5.13-dev")
    assert out["running_tag"] == "6.5.13-dev"
    assert out["newest_tag"] == "6.5.13"
    assert out["update_available"] is False


def test_hub_check_dev_running_version_newer_exists(monkeypatch):
    """The same -dev running version against a genuinely newer
    published tag DOES offer an update — the bug this covers:
    before the fix, the unparseable -dev base made
    update_available False forever."""
    monkeypatch.delenv("MSF_IMAGE_TAG", raising=False)
    _stub_hub(monkeypatch, ["6.5.14", "6.5.13"])
    out = vu.check_msf_image_update(running_tag="6.5.13-dev")
    assert out["newest_tag"] == "6.5.14"
    assert out["update_available"] is True


def test_hub_check_ignores_non_numeric_tags(monkeypatch):
    monkeypatch.delenv("MSF_IMAGE_TAG", raising=False)
    _stub_hub(monkeypatch, ["latest", "6.5.13-dev"])
    out = vu.check_msf_image_update()
    assert out["newest_tag"] is None
    assert out["update_available"] is None
    assert "no version tags" in out["error"]


def test_hub_check_failure_is_not_a_job_failure(monkeypatch):
    def boom(req, timeout=None):
        raise RuntimeError("network down")
    monkeypatch.setattr(vu.urllib.request, "urlopen", boom)
    out = vu.check_msf_image_update()
    assert out["update_available"] is None
    assert "network down" in out["error"]


# ---------------------------------------------------------------------------
# Upgrader POST /msf-update — live HTTP against the real handler
# ---------------------------------------------------------------------------

@pytest.fixture()
def upgrader_server(tmp_path, monkeypatch):
    """Real upgrader HTTP server on 127.0.0.1:0 with a fresh
    OperationStore (so a 409 test can pre-hold the lock)."""
    store = upgrader_ops.OperationStore(tmp_path, tmp_path / "scripts")
    monkeypatch.setattr(upgrader_app, "STORE", store)
    monkeypatch.setattr(upgrader_app, "SECRET_KEY", SECRET)
    monkeypatch.setattr(upgrader_app, "PROJECT_DIR", tmp_path)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                             upgrader_app.Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server, store
    server.shutdown()


def _post(server, path, token=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1",
                                      server.server_address[1], timeout=10)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    conn.request("POST", path,
                 body=json.dumps(body or {}), headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    try:
        return resp.status, json.loads(data)
    except ValueError:
        return resp.status, {"raw": data.decode(errors="replace")}


def _superadmin_token():
    return upgrader_auth.make_token("admin", SECRET, role="superadmin")


def test_msf_update_requires_auth(upgrader_server):
    server, _store = upgrader_server
    status, _ = _post(server, "/msf-update", body={"target_tag": "6.5.14"})
    assert status == 401
    bad = upgrader_auth.make_token("admin", "wrong-secret", role="superadmin")
    status, _ = _post(server, "/msf-update", token=bad,
                      body={"target_tag": "6.5.14"})
    assert status == 401


def test_msf_update_rejects_non_superadmin(upgrader_server):
    server, _store = upgrader_server
    token = upgrader_auth.make_token("reader", SECRET, role="junior")
    status, body = _post(server, "/msf-update", token=token,
                         body={"target_tag": "6.5.14"})
    assert status == 403, body


def test_msf_update_rejects_bad_tag(upgrader_server):
    server, _store = upgrader_server
    token = _superadmin_token()
    for bad_tag in ("latest", "6.5", "6.5.13-dev", "6.5.14; rm -rf /", ""):
        status, body = _post(server, "/msf-update", token=token,
                             body={"target_tag": bad_tag})
        assert status == 400, (bad_tag, body)
    status, body = _post(server, "/msf-update", token=token, body={})
    assert status == 400, body
    assert "target_tag" in body["detail"]


def test_msf_update_conflicts_while_operation_runs(upgrader_server):
    server, store = upgrader_server
    store.create("upgrade", {"bundle_path": "x", "target_version": "1.0"})
    try:
        status, body = _post(server, "/msf-update",
                             token=_superadmin_token(),
                             body={"target_tag": "6.5.14"})
        assert status == 409, body
    finally:
        store._running = None


def test_msf_update_accepted_and_queued(upgrader_server, monkeypatch):
    """202 + operation_id; run_async is stubbed so no script runs —
    the script itself is covered by the dry-run tests below."""
    server, store = upgrader_server
    started = {}

    def fake_run_async(op, extra_env=None):
        started["op"] = op
        started["env"] = extra_env

    monkeypatch.setattr(store, "run_async", fake_run_async)
    status, body = _post(server, "/msf-update",
                         token=_superadmin_token(),
                         body={"target_tag": "6.5.14",
                               "operation_id": "op-msf-1"})
    assert status == 202, body
    assert body["operation_id"] == "op-msf-1"
    assert body["status_url"] == "/status/op-msf-1"
    assert started["op"].kind == "msf-update"
    assert started["op"].params["target_tag"] == "6.5.14"
    store._running = None


def test_ops_script_selection_for_msf_update():
    assert upgrader_ops.OperationStore._SCRIPTS["msf-update"] == \
        "msf_update.sh"
    assert upgrader_ops.OperationStore._SCRIPTS["upgrade"] == "upgrade.sh"
    assert upgrader_ops.OperationStore._SCRIPTS["rollback"] == "rollback.sh"


# ---------------------------------------------------------------------------
# scripts/msf_update.sh — dry run, validation, step order
# ---------------------------------------------------------------------------

def _run_script(*args):
    return subprocess.run(["bash", str(ROOT / "scripts" / args[0]), *args[1:]],
                          capture_output=True, text=True, timeout=60)


def test_msf_update_script_dry_run_steps():
    proc = _run_script("msf_update.sh", "--dry-run",
                       "--target-tag", "6.5.14",
                       "--operation-id", "dry-msf-1")
    assert proc.returncode == 0, proc.stderr
    steps = re.findall(r"STEP: (\S+)", proc.stdout)
    assert steps == ["check_running_scans", "disk_guard", "snapshot",
                     "record_current", "update_pin", "pull",
                     "recreate_metasploit", "verify_msfrpc"]
    assert "RESULT: succeeded" in proc.stdout
    assert "revert MSF_IMAGE_TAG" in proc.stdout


def test_msf_update_script_rejects_bad_tag():
    for bad in ("latest", "6.5", "6.5.13-dev", ""):
        proc = _run_script("msf_update.sh", "--target-tag", bad)
        assert proc.returncode == 1, bad
    proc = _run_script("msf_update.sh")
    assert proc.returncode == 1  # --target-tag required


def test_msf_update_script_only_recreates_metasploit():
    """The script must never run a bare `up -d` and never touch the
    upgrader service — the only compose up is the explicit
    metasploit one (same self-recreate rule as upgrade.sh)."""
    src = (ROOT / "scripts" / "msf_update.sh").read_text()
    assert "docker compose up -d metasploit" in src
    assert "docker compose up -d\n" not in src
    assert "up -d upgrader" not in src
    assert "docker compose pull metasploit" in src
    assert "fix_owner .env" in src
    assert "status IN ('PENDING','RUNNING')" in src
    # Same-tag recreate is ALLOWED (deploy plan: same-tag run proves
    # the mechanics) — unlike upgrade.sh there is no same-version
    # refusal here.
    assert "refusing a no-op" not in src
    # Pin edit mirrors the Python helper (replace-or-append).
    assert 're.subn(r"(?m)^MSF_IMAGE_TAG=.*$"' in src
    # Rollback path: revert pin, recreate, report failed-rollback
    # when even the revert fails.
    assert "failed-rollback" in src
    assert "Reverting MSF_IMAGE_TAG" in src


def test_compose_pin_comes_from_env():
    compose = (ROOT / "docker-compose.yml").read_text()
    assert "metasploitframework/metasploit-framework:${MSF_IMAGE_TAG:-6.5.13}" in compose
    env_example = (ROOT / ".env.example").read_text()
    assert "MSF_IMAGE_TAG=6.5.13" in env_example


def test_contract_documents_msf_update():
    contract = (ROOT / "UPGRADER_CONTRACT.md").read_text()
    assert "`POST /msf-update`" in contract
    assert "## 12. Metasploit image update" in contract
    assert "msf_update.sh" in contract
    assert "failed-rollback" in contract.split("## 12.")[1]


# ---------------------------------------------------------------------------
# maybe_update_msf_image — stubbed Hub + stubbed upgrader client
# ---------------------------------------------------------------------------

def _stub_hub_newer(monkeypatch, newest="6.5.14"):
    monkeypatch.setattr(
        vu, "check_msf_image_update",
        lambda running_tag=None: {
            "pinned": "6.5.13", "running_tag": running_tag or "6.5.13",
            "newest_tag": newest, "update_available": True, "error": None})


def _stub_hub_latest(monkeypatch):
    monkeypatch.setattr(
        vu, "check_msf_image_update",
        lambda running_tag=None: {
            "pinned": "6.5.13", "running_tag": running_tag or "6.5.13",
            "newest_tag": "6.5.13", "update_available": False, "error": None})


def _stub_upgrader(monkeypatch, final_state, result=None, start_error=None):
    import backend.app.services.upgrader_client as uc
    calls = {}

    def fake_start(*, token, target_tag, operation_id):
        calls["start"] = {"token": token, "target_tag": target_tag,
                          "operation_id": operation_id}
        if start_error is not None:
            raise start_error
        return {"operation_id": operation_id, "state": "queued"}

    def fake_status(*, token, operation_id):
        calls["polled"] = True
        return {"operation_id": operation_id, "state": final_state,
                "result": result or {}}

    monkeypatch.setattr(uc, "start_msf_update", fake_start)
    monkeypatch.setattr(uc, "get_operation_status", fake_status)
    monkeypatch.setattr(vu.time, "sleep", lambda s: None)
    return calls


def test_maybe_update_already_latest(db, monkeypatch):
    from backend.app.database import SessionLocal
    _stub_hub_latest(monkeypatch)
    monkeypatch.setattr(vu, "_msf_version", lambda: "6.5.13")
    s = SessionLocal()
    try:
        out = vu.maybe_update_msf_image(s, token="t", trigger="manual",
                                        username="admin")
    finally:
        s.close()
    assert out["action"] == "already_latest"
    assert out["newest_tag"] == "6.5.13"
    assert out["operation_id"] is None


def test_maybe_update_deferred_while_scan_running(db, monkeypatch):
    from backend.app.database import SessionLocal
    from backend.app.models import Scan, ScanStatus
    _stub_hub_newer(monkeypatch)
    monkeypatch.setattr(vu, "_msf_version", lambda: "6.5.13")
    s = SessionLocal()
    try:
        scan = Scan(scan_type="quick", targets=["192.168.1.1"],
                    status=ScanStatus.RUNNING, stage="scanning")
        s.add(scan)
        s.commit()
        out = vu.maybe_update_msf_image(s, token="t", trigger="manual",
                                        username="admin")
    finally:
        s.close()
    assert out["action"] == "deferred"
    assert out["newest_tag"] == "6.5.14"
    assert out["operation_id"] is None  # upgrader never called
    assert "RUNNING" in (out["error"] or "")


def test_maybe_update_updated_path(db, monkeypatch):
    from backend.app.database import SessionLocal
    _stub_hub_newer(monkeypatch)
    monkeypatch.setattr(vu, "_msf_version", lambda: "6.5.13")
    calls = _stub_upgrader(monkeypatch, "succeeded",
                           result={"snapshot_id": "snap-20261128-230000"})
    s = SessionLocal()
    try:
        out = vu.maybe_update_msf_image(s, token="tok", trigger="nightly",
                                        username="system")
    finally:
        s.close()
    assert out["action"] == "updated_to 6.5.14"
    assert calls["start"]["target_tag"] == "6.5.14"
    assert calls["start"]["token"] == "tok"
    assert out["operation_id"] == calls["start"]["operation_id"]
    assert out["snapshot_id"] == "snap-20261128-230000"
    assert out["error"] is None
    # Outcome persisted to the last-run blob for the status endpoint.
    assert vu.read_status(s)["msf_last_check"]["action"] == "updated_to 6.5.14"


def test_maybe_update_failed_path(db, monkeypatch):
    from backend.app.database import SessionLocal
    _stub_hub_newer(monkeypatch)
    monkeypatch.setattr(vu, "_msf_version", lambda: "6.5.13")
    calls = _stub_upgrader(monkeypatch, "failed",
                           result={"error": "pull failed: no space"})
    s = SessionLocal()
    try:
        out = vu.maybe_update_msf_image(s, token="tok", trigger="manual",
                                        username="admin")
    finally:
        s.close()
    assert out["action"] == "failed"
    assert "pull failed" in (out["error"] or "")
    assert out["operation_id"] == calls["start"]["operation_id"]


def test_maybe_update_upgrader_refusal_is_failed_not_raise(db, monkeypatch):
    from backend.app.database import SessionLocal
    import backend.app.services.upgrader_client as uc
    _stub_hub_newer(monkeypatch)
    monkeypatch.setattr(vu, "_msf_version", lambda: "6.5.13")
    _stub_upgrader(monkeypatch, "succeeded",
                   start_error=uc.UpgraderError("upgrader 409: busy",
                                                status_code=409))
    s = SessionLocal()
    try:
        out = vu.maybe_update_msf_image(s, token="tok", trigger="manual",
                                        username="admin")
    finally:
        s.close()
    assert out["action"] == "failed"
    assert "409" in (out["error"] or "")


def test_maybe_update_check_failed_when_hub_down(db, monkeypatch):
    from backend.app.database import SessionLocal
    monkeypatch.setattr(
        vu, "check_msf_image_update",
        lambda running_tag=None: {
            "pinned": "6.5.13", "running_tag": "6.5.13",
            "newest_tag": None, "update_available": None,
            "error": "network down"})
    monkeypatch.setattr(vu, "_msf_version", lambda: "6.5.13")
    s = SessionLocal()
    try:
        out = vu.maybe_update_msf_image(s, token="tok", trigger="manual",
                                        username="admin")
    finally:
        s.close()
    assert out["action"] == "check_failed"
    assert "network down" in (out["error"] or "")


def test_read_status_msf_last_check_empty_when_never_checked(db):
    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        assert vu.read_status(s)["msf_last_check"] is None
    finally:
        s.close()


# ---------------------------------------------------------------------------
# API: POST /vuln-updates/msf-check — superadmin-only, 409 in flight
# ---------------------------------------------------------------------------

def test_msf_check_api_queues_with_caller_token(client, auth_headers,
                                                admin_token, monkeypatch):
    queued = {}

    def fake_delay(*args, **kwargs):
        queued["kwargs"] = kwargs

    import worker.tasks as _tasks
    monkeypatch.setattr(_tasks.check_msf_image_update, "delay", fake_delay)
    r = client.post("/api/v1/vuln-updates/msf-check", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "queued"
    # The caller's JWT is forwarded to the task — and it is the
    # token that was used to call the API.
    assert queued["kwargs"]["token"] == admin_token
    assert queued["kwargs"]["trigger"] == "manual-msf-check"
    assert queued["kwargs"]["username"] == "admin"


def test_msf_check_forbidden_for_junior(client, auth_headers):
    r = client.post("/api/v1/users", json={
        "username": "jun", "email": "jun@example.com",
        "password": "Str0ngPass!", "role": "junior"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": "jun", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    junior = {"Authorization": f"Bearer {r.json()['access_token']}"}
    r = client.post("/api/v1/vuln-updates/msf-check", headers=junior)
    assert r.status_code == 403, r.text


def test_msf_check_conflicts_while_run_in_flight(client, auth_headers):
    from backend.app.services import vuln_updates as _vu
    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        _vu.set_setting(s, _vu.RUNNING_KEY, _vu._now_iso())
    finally:
        s.close()
    r = client.post("/api/v1/vuln-updates/msf-check", headers=auth_headers)
    assert r.status_code == 409, r.text


def test_msf_check_task_registered_on_reports_queue():
    from worker.celery_app import celery_app
    routes = celery_app.conf.task_routes
    assert routes["worker.celery_app.check_msf_image_update"]["queue"] == "reports"
    assert "worker.celery_app.check_msf_image_update" in celery_app.tasks
