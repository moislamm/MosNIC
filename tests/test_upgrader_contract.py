"""Upgrader contract tests (workstream 2).

Stdlib-only: validates UPGRADER_CONTRACT.md against the upgrader
service implementation, the JWT auth cases, the snapshot-manifest
schema, and the --dry-run step order of the scripts.

Run with --noconftest: the repo tests/conftest.py imports the whole
backend app (FastAPI/SQLAlchemy), which is not installed on the build
VM and is irrelevant here — this file imports only upgrader/* and
the standard library.

    python3 -m pytest tests/test_upgrader_contract.py --noconftest -q
"""
import json
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "upgrader"))

import auth as upgrader_auth  # noqa: E402
import ops as upgrader_ops  # noqa: E402
from app import list_verified_snapshots  # noqa: E402

SECRET = "test-secret-key-for-upgrader-tests-only"
CONTRACT = (ROOT / "UPGRADER_CONTRACT.md").read_text()
APP_SRC = (ROOT / "upgrader" / "app.py").read_text()


# --- 1. Contract <-> implementation endpoint consistency ---------------
def _contract_endpoints() -> set[tuple[str, str]]:
    """(method, path) pairs from the contract's endpoint table.

    Only table rows (lines starting with ``| `GET`` / ``| `POST``)
    count — prose mentions such as "POST /upgrader/upgrade" in an
    example sentence are not endpoints.
    """
    found = set()
    for line in CONTRACT.splitlines():
        m = re.match(r"\|\s*`(GET|POST) (/[a-z/{}_]+)`", line)
        if m:
            found.add((m.group(1), m.group(2)))
    return found


def _implemented_endpoints() -> set[tuple[str, str]]:
    """(method, path) pairs the service actually routes."""
    found = set()
    # do_GET / do_POST route on literal path strings in app.py.
    for method, block in (("GET", "do_GET"), ("POST", "do_POST")):
        section = APP_SRC.split(f"def {block}")[1].split("def do_")[0] \
            if f"def {block}" in APP_SRC else ""
        for m in re.finditer(r'path == "(/[a-z/]+)"', section):
            found.add((method, m.group(1)))
        for m in re.finditer(r'path\.startswith\("(/[a-z/]+)"\)', section):
            found.add((method, m.group(1) + "{operation_id}"))
    return found


def test_contract_lists_every_implemented_endpoint():
    impl = _implemented_endpoints()
    assert impl, "no endpoints found in app.py — parser or code changed"
    missing = impl - _contract_endpoints()
    assert not missing, f"endpoints implemented but not in contract: {missing}"


def test_implementation_covers_every_contracted_endpoint():
    contracted = _contract_endpoints()
    assert contracted, "no endpoints found in UPGRADER_CONTRACT.md"
    missing = contracted - _implemented_endpoints()
    assert not missing, f"endpoints in contract but not implemented: {missing}"


def test_contract_documents_disk_guard_and_retention():
    assert "1 GiB" in CONTRACT
    assert "1048576" in (ROOT / "scripts" / "upgrade.sh").read_text()
    assert "last 3 verified" in CONTRACT
    assert "KEEP" in (ROOT / "scripts" / "prune-snapshots.sh").read_text()


def test_disk_guard_threshold_unified_1gib_everywhere():
    """Deploy fix 2026-11-28: 1 GiB = 1,073,741,824 bytes in the
    backend guard AND the upgrader (DISK_MIN_FREE_KB=1048576 KiB);
    the contract records the unified number."""
    backend_src = (ROOT / "backend" / "app" / "services" / "snapshots.py").read_text()
    assert "UPGRADE_MIN_FREE_BYTES = 1_073_741_824" in backend_src
    assert "1_000_000_000" not in backend_src
    assert "1,073,741,824" in CONTRACT


def test_snapshot_captures_version_file_and_rollback_restores_it():
    """Deploy fix 2026-11-28: the snapshot archive must contain the
    VERSION file itself (not just the version string in the
    manifest), and rollback.sh must restore it — otherwise the
    version endpoint keeps reporting the NEW version after a
    rollback."""
    snapshot_sh = (ROOT / "scripts" / "snapshot.sh").read_text()
    assert "VERSION" in snapshot_sh
    assert 'cp VERSION "${WORK_DIR}/VERSION"' in snapshot_sh
    assert "VERSION" in snapshot_sh.split("tar czf")[1].splitlines()[0] or \
        'ARCHIVE_MEMBERS+=(VERSION)' in snapshot_sh
    rollback_sh = (ROOT / "scripts" / "rollback.sh").read_text()
    assert 'cp "${RESTORE_DIR}/VERSION" VERSION' in rollback_sh
    assert "SNAPSHOT_VERSION" in rollback_sh
    assert "VERSION" in CONTRACT.split("## 5. Snapshots")[1].split("## 6.")[0]


def test_cancel_scans_db_check_uses_uppercase_enum():
    """Deploy fix 2026-11-28: scans.status is an enum with UPPERCASE
    values (PENDING/RUNNING). scripts/upgrade.sh's read-only count
    used lowercase literals, so psql errored, the count came back
    empty, and every upgrade refused at cancel_scans — even with
    zero scans running."""
    upgrade_sh = (ROOT / "scripts" / "upgrade.sh").read_text()
    assert "status IN ('PENDING','RUNNING')" in upgrade_sh
    assert "status IN ('pending','running')" not in upgrade_sh


def test_upgrader_forwards_jwt_as_mosnic_token():
    """Deploy fix 2026-11-28: scripts/upgrade.sh cancels running
    scans via the backend API only when MOSNIC_TOKEN is set, but the
    upgrader never passed the caller's JWT through — the token died
    at the sidecar and the API-cancel branch was unreachable. The
    upgrader must forward it as script env."""
    app_src = (ROOT / "upgrader" / "app.py").read_text()
    assert "MOSNIC_TOKEN" in app_src
    assert 'extra_env["MOSNIC_TOKEN"]' in app_src
    assert "STORE.run_async(op, extra_env)" in app_src


def test_upgrader_image_has_bash_and_compose_plugin():
    """Deploy fix 2026-11-28: the first live operation failed
    instantly — "env: can't execute 'bash': No such file or
    directory" — because the upgrader image installed only
    docker-cli + curl. The scripts need bash (shebang) and the
    `docker compose` plugin (docker-cli alone ships none:
    "unknown command: docker compose")."""
    dockerfile = (ROOT / "upgrader" / "Dockerfile").read_text()
    assert "bash" in dockerfile
    assert "docker-compose" in dockerfile


def test_disk_guard_uses_portable_df():
    """Deploy fix 2026-11-28: the first live upgrade died silently
    at disk_guard with 4.7 GiB free — `df -k --output=avail` is
    GNU-only and busybox df (Alpine upgrader container) rejects it,
    so the substitution came back empty and `set -e` killed the
    script with no RESULT line. Plain `df -k` + awk $4 works on
    both."""
    upgrade_sh = (ROOT / "scripts" / "upgrade.sh").read_text()
    # Only code lines count — the comment above the fix documents the
    # old GNU-only form by name.
    code = "\n".join(l for l in upgrade_sh.splitlines()
                     if not l.strip().startswith("#"))
    assert "--output" not in code
    assert "df -P -k" in code and "awk '{print $4}'" in code


# --- 2. JWT auth --------------------------------------------------------
def test_valid_superadmin_role_claim_accepted():
    token = upgrader_auth.make_token("admin", SECRET, role="superadmin")
    payload = upgrader_auth.require_superadmin(
        f"Bearer {token}", SECRET, "HS256")
    assert payload["sub"] == "admin"


def test_legacy_admin_role_claim_accepted():
    token = upgrader_auth.make_token("admin", SECRET, role="admin")
    assert upgrader_auth.require_superadmin(
        f"Bearer {token}", SECRET, "HS256")["sub"] == "admin"


def test_wrong_secret_rejected():
    token = upgrader_auth.make_token("admin", SECRET, role="superadmin")
    with pytest.raises(upgrader_auth.AuthError) as ei:
        upgrader_auth.require_superadmin(f"Bearer {token}", "wrong-secret", "HS256")
    assert ei.value.status == 401


def test_tampered_payload_rejected():
    token = upgrader_auth.make_token("admin", SECRET, role="superadmin")
    head, payload, sig = token.split(".")
    tampered = payload[:-2] + ("AA" if payload[-2:] != "AA" else "BB")
    with pytest.raises(upgrader_auth.AuthError) as ei:
        upgrader_auth.require_superadmin(f"Bearer {head}.{tampered}.{sig}", SECRET, "HS256")
    assert ei.value.status == 401


def test_expired_token_rejected():
    token = upgrader_auth.make_token("admin", SECRET, role="superadmin",
                                     expires_in=-60)
    with pytest.raises(upgrader_auth.AuthError) as ei:
        upgrader_auth.require_superadmin(f"Bearer {token}", SECRET, "HS256")
    assert ei.value.status == 401


def test_non_superadmin_role_rejected():
    token = upgrader_auth.make_token("reader", SECRET, role="junior")
    with pytest.raises(upgrader_auth.AuthError) as ei:
        upgrader_auth.require_superadmin(f"Bearer {token}", SECRET, "HS256")
    assert ei.value.status == 403


def test_missing_bearer_rejected():
    with pytest.raises(upgrader_auth.AuthError) as ei:
        upgrader_auth.require_superadmin(None, SECRET, "HS256")
    assert ei.value.status == 401


def test_no_role_claim_falls_back_to_db_lookup():
    # Current backend tokens carry only `sub` — the upgrader resolves
    # the role read-only from Postgres (stubbed here).
    token = upgrader_auth.make_token("admin", SECRET)
    payload = upgrader_auth.require_superadmin(
        f"Bearer {token}", SECRET, "HS256",
        db_resolver=lambda username: "superadmin" if username == "admin" else None)
    assert payload["sub"] == "admin"


def test_no_role_claim_non_superadmin_via_db_rejected():
    token = upgrader_auth.make_token("reader", SECRET)
    with pytest.raises(upgrader_auth.AuthError) as ei:
        upgrader_auth.require_superadmin(
            f"Bearer {token}", SECRET, "HS256",
            db_resolver=lambda username: "junior")
    assert ei.value.status == 403


def test_no_role_claim_db_unreachable_fails_closed():
    token = upgrader_auth.make_token("admin", SECRET)
    with pytest.raises(upgrader_auth.AuthError) as ei:
        upgrader_auth.require_superadmin(
            f"Bearer {token}", SECRET, "HS256",
            db_resolver=lambda username: None)
    assert ei.value.status == 503


# --- 3. Snapshot manifest schema + verified listing ---------------------
def _write_snapshot(tmp: Path, snap_id: str, manifest: dict, with_db=True):
    d = tmp / "snapshots"
    d.mkdir(parents=True, exist_ok=True)
    archive = d / f"{snap_id}.tar.gz"
    staging = tmp / f"stage-{snap_id}"
    staging.mkdir()
    (staging / "manifest.json").write_text(json.dumps(manifest))
    if with_db:
        (staging / "db.sql").write_text("-- dump\nSELECT 1;\n")
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(staging / "manifest.json", arcname="manifest.json")
        if with_db:
            tf.add(staging / "db.sql", arcname="db.sql")
    return archive


def test_verified_snapshot_listed(tmp_path, monkeypatch):
    manifest = {"snapshot_id": "snap-20261128-023000",
                "created_at": "2026-11-28T02:30:00Z",
                "version": "1.0.0", "alembic_revision": "0015_totp",
                "row_counts": {"devices": 8}, "db_bytes": 123}
    _write_snapshot(tmp_path, "snap-20261128-023000", manifest)
    monkeypatch.setattr("app.PROJECT_DIR", tmp_path)
    found = list_verified_snapshots()
    assert [s["snapshot_id"] for s in found] == ["snap-20261128-023000"]
    assert found[0]["alembic_revision"] == "0015_totp"
    assert found[0]["verified"] is True


def test_unverified_snapshot_excluded(tmp_path, monkeypatch):
    # Archive without db.sql / manifest fails verification.
    d = tmp_path / "snapshots"
    d.mkdir(parents=True, exist_ok=True)
    bad = d / "snap-20261128-023100.tar.gz"
    with tarfile.open(bad, "w:gz") as tf:
        p = tmp_path / "junk.txt"
        p.write_text("junk")
        tf.add(p, arcname="junk.txt")
    monkeypatch.setattr("app.PROJECT_DIR", tmp_path)
    assert list_verified_snapshots() == []


# --- 4. Operation log parsing -------------------------------------------
def test_ops_status_reads_step_and_result(tmp_path):
    store = upgrader_ops.OperationStore(tmp_path, tmp_path / "scripts")
    op = upgrader_ops.Operation("op-1", "rollback",
                                {"snapshot_id": "snap-20261128-023000"},
                                tmp_path / "snapshots" / "operations" / "op-1.log")
    op.log_path.parent.mkdir(parents=True, exist_ok=True)
    op.log_path.write_text(
        "[2026-11-28T02:30:00Z] STEP: restore_tree\n"
        "[2026-11-28T02:30:01Z] STEP: restore_db\n"
        "[2026-11-28T02:30:02Z] RESULT: succeeded "
        '{"snapshot_id": "snap-20261128-023000", "restored_via": "rebuild"}\n')
    store._finalise(op, 0)
    status = store.status(op)
    assert status["state"] == "succeeded"
    assert status["step"] == "restore_db"
    assert status["result"]["restored_via"] == "rebuild"
    assert len(status["log_lines"]) == 3


def test_ops_second_operation_conflicts_while_one_runs(tmp_path):
    store = upgrader_ops.OperationStore(tmp_path, tmp_path / "scripts")
    store.create("upgrade", {"bundle_path": "x", "target_version": "1.0"})
    with pytest.raises(RuntimeError, match="already running"):
        store.create("rollback", {"snapshot_id": "snap-1"})


# --- 5. Script dry-runs (step order, no docker executed) -----------------
def _run_script(*args):
    return subprocess.run(["bash", str(ROOT / "scripts" / args[0]), *args[1:]],
                          capture_output=True, text=True, timeout=60)


def test_snapshot_dry_run_steps():
    proc = _run_script("snapshot.sh", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    steps = re.findall(r"STEP: (\S+)", proc.stdout)
    assert steps == ["check_postgres_running", "pg_dump", "copy_config",
                     "record_images", "record_alembic", "record_row_counts",
                     "write_manifest", "archive", "verify", "prune"]
    assert "SNAPSHOT_ID=snap-" in proc.stdout


def test_upgrade_dry_run_steps():
    proc = _run_script("upgrade.sh", "--dry-run",
                       "--bundle", "releases/mosnic-9.9.9.tar.gz",
                       "--target-version", "9.9.9")
    assert proc.returncode == 0, proc.stderr
    steps = re.findall(r"STEP: (\S+)", proc.stdout)
    assert steps == ["snapshot", "disk_guard", "cancel_scans",
                     "extract_bundle", "rebuild", "migrate",
                     "restart_nginx", "health_checks"]
    assert "RESULT: succeeded" in proc.stdout
    assert "automatic rollback" in proc.stdout


def test_rollback_dry_run_steps():
    proc = _run_script("rollback.sh", "--dry-run",
                       "--snapshot-id", "snap-20261128-023000")
    assert proc.returncode == 0, proc.stderr
    steps = re.findall(r"STEP: (\S+)", proc.stdout)
    assert steps == ["restore_tree", "restore_db", "restore_images",
                     "downgrade", "restart_stack", "health_checks"]
    assert "RESULT: succeeded" in proc.stdout
    assert "do NOT loop" in proc.stdout


def test_prune_dry_run():
    proc = _run_script("prune-snapshots.sh", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert "keep last 3 verified" in proc.stdout


def test_upgrade_failure_result_is_single_line_json(tmp_path, monkeypatch):
    """Regression: a multi-line failure message must not break the
    RESULT line — ops.py parses it line-by-line, so a RESULT split
    across lines is lost (seen live 2026-11-28: snapshot.sh's
    multi-line output landed inside the error string)."""
    env = dict(os.environ)
    env["MOSNIC_PROJECT_DIR"] = str(tmp_path)
    proc = subprocess.run(
        ["bash", str(ROOT / "scripts" / "upgrade.sh"),
         "--bundle", "releases/mosnic-9.9.9.tar.gz",
         "--target-version", "9.9.9",
         "--operation-id", "test-fail-1"],
        capture_output=True, text=True, timeout=60, env=env)
    assert proc.returncode == 1
    result_lines = [ln for ln in proc.stdout.splitlines()
                    if ln.split("] ", 1)[-1].startswith("RESULT: ")]
    assert len(result_lines) == 1
    state, payload = result_lines[0].split("] ", 1)[-1].split(" ", 2)[1:]
    assert state == "failed"
    assert json.loads(payload)["failed_step"] == "snapshot"


def test_upgrade_refuses_same_version_bundle(tmp_path, monkeypatch):
    """Same-version refusal (VERSION-file rule, workstream 1): a
    bundle whose version equals the running version is refused at
    extract_bundle. Reached with a stub backend (scan-cancel API)
    and a pre-supplied snapshot archive so no docker is needed."""
    import http.server
    import shutil
    import tempfile
    import threading

    # NOTE: pytest's tmp_path lives on /tmp, which on this VM is a
    # 512 MB tmpfs with ~280 MB free — below the upgrade's 1 GiB disk
    # guard, so the test would (correctly!) fail at disk_guard. Use
    # a temp dir on the big disk instead; it is removed afterwards.
    base = Path(tempfile.mkdtemp(prefix="upgrader-test-", dir=str(ROOT)))
    tmp_path = base
    project = tmp_path / "project"
    (project / "snapshots").mkdir(parents=True)
    (project / "VERSION").write_text(
        "# header comment\n\n1.5.0\n")
    (project / "docker-compose.yml").write_text("services: {}\n")
    (project / ".env").write_text("SECRET_KEY=x\n")
    (project / "nginx").mkdir()

    # Pre-supplied snapshot: upgrade.sh only checks the archive exists.
    snap = project / "snapshots" / "snap-20261128-023000.tar.gz"
    staging = tmp_path / "staging"
    staging.mkdir()
    (staging / "manifest.json").write_text(json.dumps(
        {"snapshot_id": "snap-20261128-023000",
         "created_at": "2026-11-28T02:30:00Z", "alembic_revision": "0015_totp"}))
    (staging / "db.sql").write_text("-- dump\n")
    (staging / ".env").write_text("SECRET_KEY=x\n")
    (staging / "docker-compose.yml").write_text("services: {}\n")
    (staging / "nginx").mkdir()
    with tarfile.open(snap, "w:gz") as tf:
        for name in ("manifest.json", "db.sql", ".env", "docker-compose.yml"):
            tf.add(staging / name, arcname=name)
        tf.add(staging / "nginx", arcname="nginx")

    # Bundle whose VERSION equals the running version.
    bundle_dir = tmp_path / "bundle"
    bundle_dir.mkdir()
    (bundle_dir / "VERSION").write_text("1.5.0\n")
    (bundle_dir / "manifest.json").write_text(json.dumps(
        {"version": "1.5.0", "alembic_head": "0015_totp"}))
    bundle = tmp_path / "mosnic-1.5.0.tar.gz"
    with tarfile.open(bundle, "w:gz") as tf:
        tf.add(bundle_dir / "VERSION", arcname="VERSION")
        tf.add(bundle_dir / "manifest.json", arcname="manifest.json")

    # Stub backend: no scans running, cancel succeeds.
    class Stub(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self._send(b"[]")

        def do_POST(self):
            self._send(b"{}")

        def _send(self, body):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        env = dict(os.environ)
        env["MOSNIC_PROJECT_DIR"] = str(project)
        env["MOSNIC_BACKEND_URL"] = (
            f"http://127.0.0.1:{server.server_address[1]}")
        env["MOSNIC_TOKEN"] = "stub-token"
        proc = subprocess.run(
            ["bash", str(ROOT / "scripts" / "upgrade.sh"),
             "--bundle", str(bundle), "--target-version", "1.5.0",
             "--snapshot-id", "snap-20261128-023000",
             "--operation-id", "test-same-version"],
            capture_output=True, text=True, timeout=120, env=env)
    finally:
        server.shutdown()
    try:
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "equals the running version" in proc.stdout
        result_lines = [ln for ln in proc.stdout.splitlines()
                        if ln.split("] ", 1)[-1].startswith("RESULT: ")]
        assert result_lines, proc.stdout
        state = result_lines[-1].split("] ", 1)[-1].split(" ", 2)[1]
        # Auto-rollback was attempted against the fake snapshot and
        # failed (no docker here) — the refusal itself is what matters.
        assert state in ("failed-rollback", "failed")
    finally:
        shutil.rmtree(base, ignore_errors=True)


# --- 9. Ownership preservation (found live 2026-11-28) -----------------
def test_ownership_fix_wired_in_scripts():
    """Regression: the 05:02 auto-rollback restored .env /
    docker-compose.yml / VERSION as root-owned 640, so `docker compose`
    as the project owner failed with "permission denied". Every script that writes
    into the project tree must define fix_owner (chown to the project
    directory's owner) and call it on the files it writes:
    - snapshot.sh: chown the staging dir BEFORE tarring (busybox tar
      has no --owner flag) and chown the archive + .sha256 afterwards.
    - rollback.sh: chown the restored tree files after restore_tree.
    - upgrade.sh: chown the tree back after the bundle extract.
    - make-bundle.sh: chown the bundle file it writes.
    - upgrader/ops.py: chown the operation log when an operation ends.
    """
    scripts = {
        "snapshot.sh": ["fix_owner -R \"${WORK_DIR}\"",
                        "fix_owner \"${ARCHIVE}\""],
        "rollback.sh": ["fix_owner .env docker-compose.yml VERSION",
                        "fix_owner -R nginx"],
        "upgrade.sh": ["fix_owner -R \"${PROJECT_DIR}\""],
        "make-bundle.sh": ["fix_owner \"${BUNDLE}\""],
    }
    for name, calls in scripts.items():
        src = (ROOT / "scripts" / name).read_text()
        assert "PROJECT_OWNER=" in src, name
        assert "fix_owner() {" in src, name
        for call in calls:
            assert call in src, f"{name}: missing {call}"
    ops_src = (ROOT / "upgrader" / "ops.py").read_text()
    assert "_fix_log_owner" in ops_src
    assert "os.chown(op.log_path" in ops_src


def test_fix_owner_helper_behaves(tmp_path):
    """The fix_owner helper itself: chowns to the project dir's owner
    and never fails the script (it is called in fail() paths too)."""
    proj = tmp_path / "proj"
    proj.mkdir()
    target = proj / "somefile"
    target.write_text("x")
    helper = (
        'PROJECT_DIR="%s"\n' % proj
        + 'PROJECT_OWNER="$(stat -c \'%u:%g\' "${PROJECT_DIR}" 2>/dev/null || echo "")"\n'
        + 'fix_owner() { [[ -n "${PROJECT_OWNER}" ]] && chown "${PROJECT_OWNER}" "$@" 2>/dev/null || true; }\n'
        + 'fix_owner -R "%s"\n' % proj
        + 'fix_owner "%s"\n' % target
        + 'fix_owner /nonexistent-path-xyz\n'
        + 'echo OK\n'
    )
    proc = subprocess.run(["bash", "-c", helper], capture_output=True,
                          text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr
    assert "OK" in proc.stdout
    import os as _os
    st = target.stat()
    assert (st.st_uid, st.st_gid) == (_os.getuid(), _os.getgid())
