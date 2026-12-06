"""Safe upgrades API (workstream 1): snapshots, upgrade/rollback
orchestration, version + status.

Auth (roles coordinator has replaced role checks with permissions —
backend/app/permissions.py):
  * mutating routes (POST snapshot / upgrade / rollback): require
    permission ``settings.edit``. In the built-in roles only
    superadmin holds it, so these are superadmin-only in practice.
  * read-only GETs: require permission ``settings.view`` — held by
    manager and superadmin ("manager+").
There is no dedicated ``upgrades.*`` permission in the catalogue
yet; when the roles coordinator adds ``upgrades.manage`` /
``upgrades.view`` these dependencies swap over with a one-line
change each (the superadmin-only / manager+ mapping is unchanged).

Upgrade/rollback work itself runs in Celery (worker/tasks.py
run_upgrade / run_rollback), which hands off to the upgrader
sidecar (UPGRADER_CONTRACT.md). The API only validates, records
the attempt in upgrade_history, and enqueues — it never runs Docker
commands itself.

Release bundle format (see also UPGRADER_CONTRACT.md §3 step 4 and
scripts/make-bundle.sh): a ``.tar.gz`` produced by
``scripts/make-bundle.sh`` — top level ``VERSION`` (plain version
string) + ``manifest.json`` ({version, alembic_head, created_at,
optionally release_notes}) + the source tree (backend/, worker/,
scanner/, scheduler/, frontend/, docker-compose.yml, nginx/,
scripts/). A bundle NEVER contains .env, snapshots/, backups/,
releases/ or .git. Bundles live in the server's ``releases/``
directory (settings RELEASES_DIR, default <project>/releases), or
are described by a remote manifest at ``release_source_url``
(default empty = local bundles only). There is no remote update
server — a configured URL is only ever fetched as a manifest.
"""
from __future__ import annotations

import json
import logging
import os
import re
import tarfile
import uuid
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

logger = logging.getLogger("mosnic.upgrades")

from ...database import get_db
from ...models import AppSnapshot, UpgradeHistory, User
from ...permissions import require_permission
from ...services.audit import write_audit
from ...services.snapshots import (
    UPGRADE_MIN_FREE_BYTES, create_snapshot, disk_guard_ok, snapshots_dir,
)
from ...services.upgrade_state import get_state, is_running
from ...version import get_app_version, get_version_info
from ...config import get_settings

router = APIRouter()
settings = get_settings()

# --- permission dependencies (see module docstring) -------------------------
_require_settings_edit = require_permission("settings.edit")   # superadmin-only
_require_settings_view = require_permission("settings.view")  # manager+

_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


def _parse_semver(version: str | None) -> tuple[int, int, int] | None:
    if not version:
        return None
    m = _VERSION_RE.match(str(version).strip())
    if not m:
        return None
    return tuple(int(g) for g in m.groups())  # type: ignore[return-value]


def _releases_dir() -> Path:
    d = Path(settings.RELEASES_DIR)
    if not d.is_absolute():
        from ...services.snapshots import resolve_project_root
        d = resolve_project_root() / d
    return d


def _resolve_bundle(bundle_path: str | None, bundle_id: str | None,
                    token: str | None = None) -> Path:
    """Resolve a requested bundle to the file the UPGRADER can read.

    Two sources, in order (Pass 2, 2026-11-28 — UPGRADER_CONTRACT.md
    §1/§11.2):
    1. The local releases dir (tests, build environment, any container with a
       mount): ``bundle_id`` -> ``releases/mosnic-<id>.tar.gz`` (or
       legacy ``nnic-<id>.tar.gz``); a ``bundle_path`` must stay
       inside releases/ (path traversal rejected as before).
    2. The upgrader sidecar (``GET /bundles``): the live
       backend/worker containers have NO releases-dir mount, so a
       bundle they cannot see locally is looked up in
       ``/project/releases`` through the upgrader, and the returned
       path is the upgrader-side absolute path (e.g.
       ``/project/releases/mosnic-1.6.1.tar.gz``) — that is the path
       the Celery task hands to the upgrader, which reads it from its
       own project mount. Only bundles the upgrader itself lists are
       accepted, so no traversal is possible through this branch.
    An upgrader that cannot be reached (tests, upgrader down) is
    treated as "not found there" and the answer is 404, never a
    silent local guess and never a 502 that would mask a typo'd id.
    """
    from ...services.upgrader_client import UpgraderError, list_bundles

    releases = _releases_dir()
    if bundle_id:
        if "/" in bundle_id or "\\" in bundle_id or bundle_id.startswith("."):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                detail="Invalid bundle_id")
        candidate = releases / f"mosnic-{bundle_id}.tar.gz"
        if not candidate.is_file():
            # Pre-rebrand bundles were named nnic-<version>.tar.gz;
            # still resolvable so a rollback to one stays possible.
            legacy = releases / f"nnic-{bundle_id}.tar.gz"
            candidate = legacy if legacy.is_file() else (
                releases / bundle_id if bundle_id.endswith(".tar.gz") else candidate)
        if candidate.is_file():
            try:
                resolved = candidate.resolve()
                resolved.relative_to(releases.resolve())
            except (ValueError, OSError):
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                    detail="Bundle path must be inside the releases directory")
            return resolved
        # Local miss — ask the upgrader (live containers, branch 2).
        if token:
            try:
                for b in list_bundles(token=token, timeout=5.0):
                    if str(b.get("bundle_id") or b.get("version")) == str(bundle_id):
                        return Path(str(b["path"]))
            except UpgraderError as e:
                logger.warning("bundle lookup via upgrader failed for %s: %s",
                               bundle_id, e)
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail=f"Bundle not found: {bundle_id}")
    if bundle_path:
        candidate = Path(bundle_path)
        if not candidate.is_absolute():
            candidate = releases / candidate
        if candidate.is_file():
            try:
                resolved = candidate.resolve()
                resolved.relative_to(releases.resolve())
            except (ValueError, OSError):
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                    detail="Bundle path must be inside the releases directory")
            return resolved
        # Local miss — match by basename against the upgrader's list.
        if token:
            try:
                base = str(bundle_path).rsplit("/", 1)[-1]
                for b in list_bundles(token=token, timeout=5.0):
                    if str(b.get("path", "")).endswith("/" + base):
                        return Path(str(b["path"]))
            except UpgraderError as e:
                logger.warning("bundle lookup via upgrader failed for %s: %s",
                               bundle_path, e)
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail=f"Bundle not found: {bundle_path}")
    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Provide bundle_path or bundle_id")


def _enqueue_upgrade(*, operation_id: str, history_id: str, target_version: str,
                     bundle_path: str, snapshot_id: str | None, token: str):
    """Enqueue the Celery upgrade task (lazy import — worker.tasks
    imports the Celery app; kept lazy so the API module stays
    importable without a broker). Monkeypatched in tests."""
    from worker.tasks import run_upgrade
    return run_upgrade.delay(operation_id=operation_id, history_id=history_id,
                             target_version=target_version, bundle_path=bundle_path,
                             snapshot_id=snapshot_id, token=token)


def _enqueue_rollback(*, operation_id: str, history_id: str, snapshot_id: str, token: str):
    """Enqueue the Celery rollback task (see _enqueue_upgrade)."""
    from worker.tasks import run_rollback
    return run_rollback.delay(operation_id=operation_id, history_id=history_id,
                              snapshot_id=snapshot_id, token=token)


def _bearer_token(request: Request) -> str:
    """The caller's raw JWT (forwarded unchanged to the upgrader —
    UPGRADER_CONTRACT.md §2). Never logged."""
    auth = request.headers.get("authorization") or ""
    if not auth.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Bearer token required to start an upgrade")
    return auth[7:].strip()


def _snapshot_out(row: AppSnapshot) -> dict:
    size = None
    try:
        size = os.path.getsize(row.backup_path)
    except OSError:
        size = None
    return {
        "id": str(row.id), "snapshot_id": row.name, "name": row.name,
        "label": row.label, "app_version": row.app_version,
        "alembic_revision": row.alembic_revision,
        "backup_path": row.backup_path, "size_bytes": size,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "created_by": str(row.created_by) if row.created_by else None,
        "verified": bool(row.verified),
        "verified_at": row.verified_at.isoformat() if row.verified_at else None,
        "notes": row.notes,
    }


def _history_out(row: UpgradeHistory) -> dict:
    return {
        "id": str(row.id), "from_version": row.from_version,
        "to_version": row.to_version,
        "snapshot_id": str(row.snapshot_id) if row.snapshot_id else None,
        "status": row.status,
        "initiated_by": str(row.initiated_by) if row.initiated_by else None,
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "finished_at": row.finished_at.isoformat() if row.finished_at else None,
        "log": row.log, "error": row.error,
    }


# --- version -----------------------------------------------------------------

@router.get("/upgrades/version")
def upgrades_version(db: Session = Depends(get_db),
                     user: User = Depends(_require_settings_view)):
    """Same payload as GET /api/v1/system/version."""
    return get_version_info(db)


# --- snapshots ---------------------------------------------------------------

@router.get("/upgrades/snapshots")
def list_snapshots(db: Session = Depends(get_db),
                   user: User = Depends(_require_settings_view)):
    rows = db.query(AppSnapshot).order_by(AppSnapshot.created_at.desc()).all()
    return {"snapshots": [_snapshot_out(r) for r in rows]}


@router.post("/upgrades/snapshots", status_code=status.HTTP_201_CREATED)
def create_snapshot_endpoint(request: Request, payload: dict | None = None,
                             db: Session = Depends(get_db),
                             user: User = Depends(_require_settings_edit)):
    """Create a snapshot on demand (pg_dump of the live DB + config +
    manifest, via scripts/snapshot.sh — see services/snapshots.py).
    409 while another snapshot/upgrade is in progress."""
    if is_running():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail="An upgrade/snapshot operation is already in progress")
    label = (payload or {}).get("label") or (payload or {}).get("name")
    # The caller's JWT is forwarded to create_snapshot(): on the live
    # stack the backend has no project-dir mount, so the snapshot is
    # routed through the upgrader sidecar (Pass 2, 2026-11-28).
    token = _bearer_token(request)
    try:
        row = create_snapshot(db, created_by=user, label=label, token=token)
    except Exception as e:
        write_audit(db, action="snapshot_failed", component="upgrades",
                    description=f"Snapshot failed: {e}", user=user,
                    severity="error",
                    ip_address=request.client.host if request and request.client else None)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY,
                            detail=f"Snapshot failed: {e}")
    write_audit(db, action="snapshot_created", component="upgrades",
                description=f"Snapshot {row.name} created (version {row.app_version}, "
                            f"verified={row.verified})",
                user=user, ip_address=request.client.host if request and request.client else None)
    return _snapshot_out(row)


# --- history / status --------------------------------------------------------

@router.get("/upgrades/history")
def list_history(db: Session = Depends(get_db),
                 user: User = Depends(_require_settings_view)):
    rows = db.query(UpgradeHistory).order_by(UpgradeHistory.started_at.desc()).all()
    return {"history": [_history_out(r) for r in rows]}


@router.get("/upgrades/status")
def upgrade_status(db: Session = Depends(get_db),
                   user: User = Depends(_require_settings_view)):
    """Current upgrade state machine. Readable even while an upgrade
    is in progress (live state is Redis-backed; the durable truth is
    the latest upgrade_history row, used as fallback when the live
    store is empty)."""
    live = get_state()
    state = live.get("state") or "idle"
    latest = db.query(UpgradeHistory).order_by(UpgradeHistory.started_at.desc()).first()
    if state == "idle" and latest is not None and latest.status == "started":
        # Live store lost (e.g. Redis flushed) but an operation is
        # recorded as started with no finish — report it as running.
        state = "upgrading"
        live = {**live, "state": state, "operation_id": str(latest.id),
                "target_version": latest.to_version,
                "step": "upgrading",
                "log_lines": (latest.log or "").splitlines()[-20:]}
    return {
        "state": state,
        "step": live.get("step"),
        "operation_id": live.get("operation_id"),
        "target_version": live.get("target_version"),
        "current_version": get_app_version(),
        "log_lines": live.get("log_lines") or [],
        "updated_at": live.get("updated_at"),
        "last_operation": _history_out(latest) if latest is not None else None,
    }


# --- check for updates -------------------------------------------------------

@router.post("/upgrades/check")
def check_for_updates(request: Request, db: Session = Depends(get_db),
                      user: User = Depends(_require_settings_view)):
    """Check for updates.

    Local bundles (default): the releases directory is scanned for
    ``mosnic-<version>.tar.gz`` bundles, VERSION + manifest.json are
    read out of each, and the highest version newer than the running
    one is reported. On the live stack the backend container has no
    releases-dir mount, so the local scan finds nothing there — the
    bundle list is then taken from the upgrader sidecar (GET
    /bundles, Pass 2, 2026-11-28), which owns /project/releases.
    When the upgrader cannot be reached (tests, upgrader down) the
    local scan stands. ``release_notes`` comes from the bundle
    manifest when present, else null. ``bundle_path`` is the newest
    bundle's path (the upgrader-side path when it came from the
    upgrader — that is the path an upgrade hands to the upgrader),
    else null.

    Remote manifest (only when settings ``release_source_url`` is
    set): GETs that URL (it must serve a manifest JSON:
    {version, release_notes?, bundle_url?}) and reports it when its
    version is newer. A fetch failure leaves available_version null
    and reports the failure in ``check_error`` — it never raises.
    There is no remote update server by default (empty URL = local
    bundles only); the URL is only ever used as a manifest source.
    """
    current = get_app_version()
    current_parsed = _parse_semver(current)
    result = {"current_version": current, "available_version": None,
              "update_available": False,
              "release_notes": None, "bundle_path": None,
              "source": "local", "check_error": None}
    source_url = (settings.RELEASE_SOURCE_URL or "").strip()
    if source_url:
        result["source"] = "remote"
        try:
            import httpx
            with httpx.Client(timeout=10.0) as client:
                resp = client.get(source_url)
            resp.raise_for_status()
            manifest = resp.json()
            remote = str(manifest.get("version") or "")
            if _parse_semver(remote) and (current_parsed is None or _parse_semver(remote) > current_parsed):
                result["available_version"] = remote
                result["update_available"] = True
                result["release_notes"] = manifest.get("release_notes")
                result["bundle_path"] = manifest.get("bundle_url")
        except Exception as e:
            result["check_error"] = f"remote manifest fetch failed: {e}"
        return result
    # Bundle candidates: local releases dir first, then the upgrader
    # (which is authoritative on the live stack — see docstring).
    # Each candidate is (parsed_version, path, release_notes).
    candidates: list[tuple] = []
    releases = _releases_dir()
    if releases.is_dir():
        # Pre-rebrand bundles (nnic-*.tar.gz) are listed too, so a
        # rollback to one stays visible; new bundles are mosnic-*.
        for bundle in sorted([*releases.glob("mosnic-*.tar.gz"),
                              *releases.glob("nnic-*.tar.gz")]):
            try:
                with tarfile.open(bundle, "r:gz") as tf:
                    names = tf.getnames()
                    version = None
                    if "VERSION" in names:
                        with tf.extractfile("VERSION") as f:
                            version = f.read().decode().strip().splitlines()[0].strip()
                    notes = None
                    if "manifest.json" in names:
                        with tf.extractfile("manifest.json") as f:
                            manifest = json.load(f)
                        version = version or str(manifest.get("version") or "")
                        notes = manifest.get("release_notes")
            except Exception:
                continue
            parsed = _parse_semver(version)
            if parsed is None:
                continue
            if current_parsed is not None and parsed <= current_parsed:
                continue
            candidates.append((parsed, str(bundle), notes))
    if not candidates:
        # Live containers see no releases dir — ask the upgrader.
        # No bearer token (or an unreachable upgrader, e.g. in tests)
        # leaves the local scan as the answer.
        try:
            auth = request.headers.get("authorization") or ""
            if auth.lower().startswith("bearer "):
                from ...services.upgrader_client import list_bundles
                for b in list_bundles(token=auth[7:].strip(), timeout=5.0):
                    parsed = _parse_semver(str(b.get("version") or ""))
                    if parsed is None:
                        continue
                    if current_parsed is not None and parsed <= current_parsed:
                        continue
                    candidates.append((parsed, str(b.get("path")),
                                       b.get("release_notes")))
        except Exception as e:
            logger.warning("bundle list via upgrader failed, "
                           "keeping local scan: %s", e)
    best: tuple | None = None
    best_path: str | None = None
    best_notes = None
    for parsed, path, notes in candidates:
        if best is None or parsed > best:
            best, best_path, best_notes = parsed, path, notes
    if best is not None and best_path is not None:
        result["available_version"] = ".".join(str(x) for x in best)
        result["update_available"] = True
        result["release_notes"] = best_notes
        result["bundle_path"] = best_path
    return result


# --- upgrade / rollback ------------------------------------------------------

@router.post("/upgrades/upgrade", status_code=status.HTTP_202_ACCEPTED)
def start_upgrade(payload: dict, request: Request,
                  db: Session = Depends(get_db),
                  user: User = Depends(_require_settings_edit)):
    """Enqueue an upgrade. Body: {target_version, bundle_path or
    bundle_id, snapshot_id? (reuse an existing verified snapshot),
    confirm: true}. Validates: confirm, disk-space guard (409 when
    free disk on the snapshots dir is < 1 GiB), no upgrade already
    running (409), target != current version (400), bundle exists
    (404), snapshot exists when one is named (404). Then enqueues
    the Celery task and returns 202 with an operation id. The task
    creates a snapshot first when none was given, cancels running
    scans safely, hands off to the upgrader sidecar, polls it, and
    records the outcome in upgrade_history."""
    if not payload.get("confirm"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="confirm: true is required to start an upgrade")
    target_version = str(payload.get("target_version") or "").strip()
    if not target_version:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="target_version is required")
    current = get_app_version()
    if target_version == current:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail=f"target_version {target_version} is already the running version")
    if is_running():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail="An upgrade/snapshot operation is already in progress")
    snap_dir = snapshots_dir()
    ok, free = disk_guard_ok(snap_dir)
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Refusing upgrade: free disk on the snapshots dir is {free} bytes, "
                   f"below the {UPGRADE_MIN_FREE_BYTES} byte (1 GiB) minimum")
    # The caller's JWT is needed BEFORE bundle resolution: on the live
    # stack the backend cannot see releases/, so _resolve_bundle asks
    # the upgrader (GET /bundles) with this token (Pass 2, 2026-11-28).
    token = _bearer_token(request)
    bundle = _resolve_bundle(payload.get("bundle_path"), payload.get("bundle_id"), token)
    snapshot = None
    snapshot_id = payload.get("snapshot_id")
    if snapshot_id:
        snapshot = db.query(AppSnapshot).filter(
            AppSnapshot.name == str(snapshot_id)).first()
        if snapshot is None:
            try:
                snapshot = db.query(AppSnapshot).filter(
                    AppSnapshot.id == uuid.UUID(str(snapshot_id))).first()
            except (ValueError, AttributeError):
                snapshot = None
        if snapshot is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                                detail=f"Snapshot not found: {snapshot_id}")
    operation_id = str(uuid.uuid4())
    history = UpgradeHistory(
        from_version=current, to_version=target_version,
        snapshot_id=snapshot.id if snapshot else None,
        status="started", initiated_by=user.id,
        started_at=datetime.utcnow(),
        log=f"[{datetime.utcnow().isoformat()}Z] upgrade {current} -> {target_version} "
            f"enqueued (operation {operation_id}, bundle {bundle})",
    )
    db.add(history)
    db.commit()
    write_audit(db, action="upgrade_started", component="upgrades",
                description=f"Upgrade {current} -> {target_version} started "
                            f"(operation {operation_id}, bundle {bundle})",
                user=user, ip_address=request.client.host if request.client else None)
    try:
        _enqueue_upgrade(operation_id=operation_id, history_id=str(history.id),
                         target_version=target_version, bundle_path=str(bundle),
                         snapshot_id=snapshot.name if snapshot else None, token=token)
    except Exception as e:
        history.status = "failed"
        history.finished_at = datetime.utcnow()
        history.error = f"failed to enqueue upgrade task: {e}"
        db.commit()
        write_audit(db, action="upgrade_failed", component="upgrades",
                    description=f"Upgrade {current} -> {target_version} failed to enqueue: {e}",
                    user=user, severity="error",
                    ip_address=request.client.host if request.client else None)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY,
                            detail=f"Could not enqueue the upgrade task: {e}")
    return {"operation_id": operation_id, "history_id": str(history.id),
            "state": "queued", "status_url": f"/api/v1/upgrades/status",
            "target_version": target_version}


@router.post("/upgrades/rollback", status_code=status.HTTP_202_ACCEPTED)
def start_rollback(payload: dict, request: Request,
                   db: Session = Depends(get_db),
                   user: User = Depends(_require_settings_edit)):
    """Enqueue a rollback to a snapshot. Body: {snapshot_id, confirm:
    true}. The snapshot must exist (404). The Celery task hands off
    to the upgrader, which restores the DB from the snapshot's
    db.sql, alembic-downgrades to the snapshot's recorded revision,
    restores image tags from its manifest, restarts the stack and
    runs the health checks (UPGRADER_CONTRACT.md §4). Superadmin-only."""
    if not payload.get("confirm"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="confirm: true is required to roll back")
    snapshot_id = payload.get("snapshot_id")
    if not snapshot_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="snapshot_id is required")
    snapshot = db.query(AppSnapshot).filter(AppSnapshot.name == str(snapshot_id)).first()
    if snapshot is None:
        try:
            snapshot = db.query(AppSnapshot).filter(
                AppSnapshot.id == uuid.UUID(str(snapshot_id))).first()
        except (ValueError, AttributeError):
            snapshot = None
    if snapshot is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail=f"Snapshot not found: {snapshot_id}")
    if is_running():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail="An upgrade/snapshot operation is already in progress")
    operation_id = str(uuid.uuid4())
    current = get_app_version()
    history = UpgradeHistory(
        from_version=current, to_version=snapshot.app_version,
        snapshot_id=snapshot.id, status="started", initiated_by=user.id,
        started_at=datetime.utcnow(),
        log=f"[{datetime.utcnow().isoformat()}Z] rollback to snapshot {snapshot.name} "
            f"(version {snapshot.app_version}) enqueued (operation {operation_id})",
    )
    db.add(history)
    db.commit()
    write_audit(db, action="rollback_started", component="upgrades",
                description=f"Rollback to snapshot {snapshot.name} "
                            f"(version {snapshot.app_version}) started (operation {operation_id})",
                user=user, ip_address=request.client.host if request.client else None)
    token = _bearer_token(request)
    try:
        _enqueue_rollback(operation_id=operation_id, history_id=str(history.id),
                          snapshot_id=snapshot.name, token=token)
    except Exception as e:
        history.status = "failed"
        history.finished_at = datetime.utcnow()
        history.error = f"failed to enqueue rollback task: {e}"
        db.commit()
        write_audit(db, action="rollback_failed", component="upgrades",
                    description=f"Rollback to {snapshot.name} failed to enqueue: {e}",
                    user=user, severity="error",
                    ip_address=request.client.host if request.client else None)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY,
                            detail=f"Could not enqueue the rollback task: {e}")
    return {"operation_id": operation_id, "history_id": str(history.id),
            "state": "queued", "status_url": "/api/v1/upgrades/status",
            "snapshot_id": snapshot.name}
