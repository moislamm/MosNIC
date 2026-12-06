"""HTTP client for the upgrader sidecar (safe upgrades, workstream 1).

Contract: UPGRADER_CONTRACT.md §1. The upgrader listens inside the
Docker network at http://upgrader:8899 (no host port); the backend
calls it with the CALLER's JWT forwarded unchanged (the upgrader
validates the signature with the shared SECRET_KEY and resolves the
superadmin role itself). Never log the token.

Endpoints used here:
  POST /upgrade  {bundle_path, target_version, snapshot_id, operation_id}
  POST /rollback {snapshot_id, operation_id}
  POST /msf-update {target_tag, operation_id} (contract §12 —
       Metasploit image update: pin + recreate metasploit only)
  GET  /status/{operation_id}
  GET  /health
  POST /snapshot {} (Pass 2 — on-demand snapshot; the backend/worker
       containers have no project-dir mount and no pg_dump, so the
       canonical scripts/snapshot.sh runs on the upgrader instead)
  GET  /bundles  (Pass 2 — release bundles in /project/releases; the
       backend/worker containers cannot see the releases dir at all)

If the upgrader is unreachable the caller must fail LOUDLY (status
failed, audit log, notification) — never pretend success. Every
method raises UpgraderError on transport failure or a non-2xx
response; UpgraderUnreachable is the transport subclass the Celery
task catches to record the failure distinctly.
"""
from __future__ import annotations

import logging

logger = logging.getLogger("mosnic.upgrader_client")


class UpgraderError(Exception):
    """The upgrader answered with an error (carries its status code)."""

    def __init__(self, message: str, status_code: int | None = None, payload: dict | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.payload = payload or {}


class UpgraderUnreachable(UpgraderError):
    """No answer from the upgrader at all (down / wrong URL / timeout)."""


def upgrader_base_url() -> str:
    from ..config import get_settings
    return get_settings().UPGRADER_URL.rstrip("/")


def _request(method: str, path: str, token: str, payload: dict | None = None,
             timeout: float = 30.0) -> dict:
    import httpx

    url = upgrader_base_url() + path
    # trust_env=False: this is in-cluster Docker-network traffic —
    # it must never go through an ambient HTTP(S)_PROXY.
    try:
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            resp = client.request(method, url, json=payload,
                                  headers={"Authorization": f"Bearer {token}"})
    except httpx.HTTPError as e:
        raise UpgraderUnreachable(f"upgrader unreachable at {url}: {e}")
    try:
        data = resp.json()
    except ValueError:
        data = {"detail": resp.text[:500]}
    if resp.status_code >= 400:
        raise UpgraderError(
            f"upgrader {method} {path} -> {resp.status_code}: "
            f"{data.get('detail') or data.get('error') or resp.text[:300]}",
            status_code=resp.status_code, payload=data if isinstance(data, dict) else {})
    return data if isinstance(data, dict) else {"result": data}


def upgrader_health(timeout: float = 5.0) -> dict:
    """Liveness probe (no auth). Raises UpgraderUnreachable when down."""
    import httpx

    url = upgrader_base_url() + "/health"
    try:
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            resp = client.get(url)
    except httpx.HTTPError as e:
        raise UpgraderUnreachable(f"upgrader unreachable at {url}: {e}")
    if resp.status_code != 200:
        raise UpgraderError(f"upgrader /health -> {resp.status_code}", status_code=resp.status_code)
    return resp.json()


def create_snapshot_via_upgrader(*, token: str, timeout: float = 300.0) -> dict:
    """POST /snapshot (Pass 2, 2026-11-28). Runs the canonical
    scripts/snapshot.sh on the upgrader sidecar and returns its 201
    body {snapshot_id, archive, version, alembic_revision, verified,
    manifest}. Raises UpgraderError / UpgraderUnreachable like the
    other calls — the caller fails loudly, never pretends success."""
    return _request("POST", "/snapshot", token, {}, timeout=timeout)


def list_bundles(*, token: str, timeout: float = 30.0) -> list[dict]:
    """GET /bundles (Pass 2, 2026-11-28). Release bundles the upgrader
    can see in /project/releases (the backend/worker containers cannot
    see the releases dir at all). Returns the bundle list, each with
    bundle_id/version/path/size_bytes/alembic_head/created_at/
    release_notes."""
    data = _request("GET", "/bundles", token, timeout=timeout)
    bundles = data.get("bundles")
    return bundles if isinstance(bundles, list) else []


def start_msf_update(*, token: str, target_tag: str, operation_id: str) -> dict:
    """POST /msf-update (UPGRADER_CONTRACT.md §12). Moves the pinned
    Metasploit image to ``target_tag`` and recreates only the
    metasploit service. Returns the upgrader's 202 body
    {operation_id, state, status_url}."""
    return _request("POST", "/msf-update", token, {
        "target_tag": target_tag, "operation_id": operation_id})


def start_syslog_reload(*, token: str, operation_id: str) -> dict:
    """POST /syslog/reload (1.18.0). Validates the generated receiver
    config with ``rsyslogd -N1`` and restarts ONLY the mosnic-syslog
    service; on validation failure the upgrader restores the previous
    config and restarts again. Returns the upgrader's 202 body
    {operation_id, state, status_url}."""
    return _request("POST", "/syslog/reload", token, {
        "operation_id": operation_id})


def start_upgrade(*, token: str, bundle_path: str, target_version: str,
                  snapshot_id: str | None, operation_id: str) -> dict:
    """POST /upgrade. Returns the upgrader's 202 body
    {operation_id, state, status_url}."""
    return _request("POST", "/upgrade", token, {
        "bundle_path": bundle_path, "target_version": target_version,
        "snapshot_id": snapshot_id, "operation_id": operation_id})


def start_rollback(*, token: str, snapshot_id: str, operation_id: str) -> dict:
    """POST /rollback. Returns the upgrader's 202 body."""
    return _request("POST", "/rollback", token, {
        "snapshot_id": snapshot_id, "operation_id": operation_id})


def get_operation_status(*, token: str, operation_id: str) -> dict:
    """GET /status/{operation_id}. Terminal states: succeeded, failed,
    auto_rolled_back, failed-rollback (UPGRADER_CONTRACT.md §1)."""
    return _request("GET", f"/status/{operation_id}", token, timeout=10.0)
