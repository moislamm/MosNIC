"""Pre-upgrade snapshot service (safe upgrades, workstream 1).

Canonical implementation is ``scripts/snapshot.sh`` (see
UPGRADER_CONTRACT.md §5): the backend shells out to that script and
parses its output — it must NOT own a second snapshotting
implementation that can drift from the rollback path. On the live
stack the backend/worker containers have no project-dir mount and no
pg_dump, so when the script is not present :func:`create_snapshot`
routes through the upgrader sidecar (``POST /snapshot`` — Pass 2,
2026-11-28), which owns ``/project`` and runs the same canonical
script. The Python fallback in this module (:func:`create_snapshot_python`)
exists ONLY for environments with neither a script nor a reachable
upgrader (tests, the build environment): it writes archives in
the exact same layout + manifest schema so the two paths stay
interchangeable, and it is clearly labelled as the fallback.

Archive layout (both paths): ``snapshots/<snapshot_id>.tar.gz``
containing ``db.sql`` (pg_dump of the RUNNING postgres — never a
stopped DB, never ``down -v`` on real data; the otherapp lesson),
``.env``, ``docker-compose.yml``, ``nginx/``, ``VERSION`` (the file
itself — rollback restores it so the version endpoint reports the
snapshot's version again; deploy fix 2026-11-28), ``manifest.json``
(``snapshot_id``, ``created_at``, ``version``,
``alembic_revision``, ``images``, ``row_counts``, ``db_bytes``)
plus a sidecar ``.sha256``.

Manifests record env KEYS present, NEVER values — secrets must never
land in the DB or a log. Verification (archive lists cleanly,
``db.sql`` non-empty, manifest parses with all required fields)
must pass before a snapshot is marked verified; retention keeps the
last 3 verified snapshots and never prunes a protected / in-progress
one (see :func:`prune_snapshots`).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tarfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse

from sqlalchemy.orm import Session

from ..models import AppSnapshot
from ..version import get_alembic_versions, get_app_version

logger = logging.getLogger("mosnic.snapshots")

SNAPSHOT_ID_RE = re.compile(r"^snap-[A-Za-z0-9._-]+$")
MANIFEST_REQUIRED_FIELDS = ("snapshot_id", "alembic_revision", "row_counts")
ROW_COUNT_TABLES = ("devices", "scans", "users", "ports")

# Disk guard: refuse an upgrade when free disk on the snapshots dir
# is below 1 GiB (UPGRADER_CONTRACT.md §7; same threshold the
# upgrader's scripts/upgrade.sh enforces with DISK_MIN_FREE_KB).
# Unified 2026-11-28 (deploy coordinator decision): 1 GiB =
# 1,073,741,824 bytes everywhere — the backend previously used
# 1,000,000,000 (decimal GB), ~7% looser than the upgrader.
UPGRADE_MIN_FREE_BYTES = 1_073_741_824
SNAPSHOT_RETENTION_KEEP = 3


class SnapshotError(Exception):
    """A snapshot could not be created or verified (fail loudly)."""


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

def resolve_project_root() -> Path:
    """Repo root: MOSNIC_PROJECT_DIR env first, else walk up from this
    file looking for a dir containing docker-compose.yml (or
    scripts/snapshot.sh). In the backend container /app has no project
    files — then the env var is the only way; without it the script
    path is unavailable and create_snapshot() fails loudly."""
    env = os.environ.get("MOSNIC_PROJECT_DIR")
    if env:
        return Path(env)
    here = Path(__file__).resolve()
    for parent in [here.parent, *here.parents]:
        if (parent / "docker-compose.yml").is_file() or (parent / "scripts" / "snapshot.sh").is_file():
            return parent
    return here.parents[3]


def snapshots_dir() -> Path:
    """Canonical snapshot store: SNAPSHOTS_DIR env, else the
    SNAPSHOTS_DIR setting, else <project_root>/snapshots
    (UPGRADER_CONTRACT.md §5). Note this is NOT the nnic_backups
    volume (/app/backups): that holds scripts/backup.sh archives;
    upgrade snapshots live in the project snapshots/ dir so the
    upgrader (which owns the project dir) and the backend agree on
    one store."""
    env = os.environ.get("SNAPSHOTS_DIR")
    if env:
        return Path(env)
    try:
        from ..config import get_settings
        configured = (get_settings().SNAPSHOTS_DIR or "").strip()
        if configured:
            return Path(configured)
    except Exception:
        pass
    return resolve_project_root() / "snapshots"


def snapshot_script_path() -> Path:
    return resolve_project_root() / "scripts" / "snapshot.sh"


def new_snapshot_id() -> str:
    return "snap-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


# ---------------------------------------------------------------------------
# Disk guard
# ---------------------------------------------------------------------------

def disk_free_bytes(path: str | Path) -> int:
    return shutil.disk_usage(str(path)).free


def disk_guard_ok(path: str | Path, min_free_bytes: int = UPGRADE_MIN_FREE_BYTES) -> tuple[bool, int]:
    """(ok, free_bytes): True when free disk on `path` is >= the
    1 GiB upgrade threshold. Never raises — a stat failure is a
    refusal (fail closed), reported as 0 free bytes.

    Pass 2 (2026-11-28): the backend container has no
    `/app/snapshots` directory (the Dockerfile never created it —
    snapshots live on the upgrader's side), so `disk_usage` raised
    FileNotFoundError and EVERY backend upgrade 409d with "0 bytes
    free" even though the host had 19 GiB free. A missing directory
    is not a full disk: stat the nearest existing ancestor instead
    (the snapshots dir is created on demand when a snapshot is
    taken, on the same filesystem). A genuine stat failure on the
    ancestor still refuses, fail closed.
    """
    target = Path(path)
    while not target.exists():
        parent = target.parent
        if parent == target:  # reached the filesystem root
            break
        target = parent
    try:
        free = disk_free_bytes(target)
    except OSError as e:
        logger.warning("disk guard: cannot stat %s: %s", target, e)
        return False, 0
    return free >= min_free_bytes, free


# ---------------------------------------------------------------------------
# Manifest + verification (shared by both snapshot paths)
# ---------------------------------------------------------------------------

def read_manifest_from_archive(archive_path: str | Path) -> dict:
    """Parse manifest.json out of a snapshot archive."""
    with tarfile.open(str(archive_path), "r:gz") as tf:
        member = tf.getmember("manifest.json")
        with tf.extractfile(member) as f:
            return json.load(f)


def verify_snapshot_archive(archive_path: str | Path) -> tuple[bool, str]:
    """Same checks as scripts/snapshot.sh step 9: archive lists
    cleanly, db.sql inside is non-empty, manifest.json parses and
    has all required fields. Returns (ok, detail)."""
    archive_path = str(archive_path)
    if not os.path.isfile(archive_path):
        return False, f"archive missing: {archive_path}"
    try:
        with tarfile.open(archive_path, "r:gz") as tf:
            names = tf.getnames()
    except Exception as e:
        return False, f"archive does not list cleanly: {e}"
    if "db.sql" not in names or "manifest.json" not in names:
        return False, f"archive missing db.sql/manifest.json (has: {sorted(names)})"
    try:
        with tarfile.open(archive_path, "r:gz") as tf:
            db_size = tf.getmember("db.sql").size
            with tf.extractfile("manifest.json") as f:
                manifest = json.load(f)
    except Exception as e:
        return False, f"cannot read archive contents: {e}"
    if db_size == 0:
        return False, "db.sql inside the archive is empty"
    missing = [k for k in MANIFEST_REQUIRED_FIELDS if k not in manifest]
    if missing:
        return False, f"manifest.json missing fields: {missing}"
    return True, f"verified: db.sql {db_size} bytes, manifest OK"


def build_manifest(*, snapshot_id: str, version: str, alembic_revision: str,
                   images, row_counts: dict, db_bytes: int) -> dict:
    """Manifest dict in the contract schema (UPGRADER_CONTRACT.md §5).
    `images` may be a parsed list/dict or the string "unknown"
    (best-effort — never fail a snapshot over image data)."""
    return {
        "snapshot_id": snapshot_id,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds") + "Z",
        "version": version,
        "alembic_revision": alembic_revision,
        "images": images,
        "row_counts": row_counts,
        "db_bytes": db_bytes,
    }


# ---------------------------------------------------------------------------
# Canonical path: scripts/snapshot.sh
# ---------------------------------------------------------------------------

def run_snapshot_script(*, snapshot_id: str | None = None, no_prune: bool = False,
                        timeout: int = 1800) -> tuple[str, Path]:
    """Run scripts/snapshot.sh and parse its SNAPSHOT_ID=/SNAPSHOT_PATH=
    output. Raises SnapshotError on any failure (non-zero exit, missing
    output lines, bad id). The script itself verifies the archive and
    exits non-zero when verification fails."""
    script = snapshot_script_path()
    if not script.is_file():
        raise SnapshotError(f"snapshot script not found: {script} — the backend "
                            "container has no project dir mounted; snapshot.sh "
                            "is the canonical path on the server")
    cmd = ["bash", str(script)]
    if snapshot_id:
        if not SNAPSHOT_ID_RE.match(snapshot_id):
            raise SnapshotError(f"bad snapshot id: {snapshot_id!r}")
        cmd += ["--id", snapshot_id]
    if no_prune:
        cmd += ["--no-prune"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise SnapshotError(f"snapshot.sh timed out after {timeout}s")
    out = proc.stdout or ""
    sid = path = None
    for line in out.splitlines():
        if line.startswith("SNAPSHOT_ID="):
            sid = line.split("=", 1)[1].strip()
        elif line.startswith("SNAPSHOT_PATH="):
            path = line.split("=", 1)[1].strip()
    if proc.returncode != 0 or not sid or not path:
        raise SnapshotError(
            f"snapshot.sh failed (rc={proc.returncode}): "
            f"{(proc.stderr or '').strip()[-500:] or out.strip()[-500:]}")
    return sid, Path(path)


# ---------------------------------------------------------------------------
# Fallback path: pure-Python snapshot (tests / build environment / no script)
# ---------------------------------------------------------------------------

def _parse_database_url(url: str) -> dict:
    """Split a DATABASE_URL into pg_dump parts. Password is returned
    only to be passed via the PGPASSWORD environment variable — it is
    never logged and never put on a command line."""
    parsed = urlparse(url)
    return {
        "host": parsed.hostname or "localhost",
        "port": str(parsed.port or 5432),
        "user": unquote(parsed.username or ""),
        "password": unquote(parsed.password or ""),
        "database": (parsed.path or "").lstrip("/") or "nnic",
    }


def _pg_dump(db_url: str, dest: Path, timeout: int = 900) -> int:
    """pg_dump the LIVE running database to `dest`. Never pg_dumpall,
    never on a stopped DB (the otherapp lesson: pg_dumpall while
    postgres was down + `down -v` deleted the volume and the data).
    Raises SnapshotError when pg_dump is missing or fails."""
    pg_dump = shutil.which("pg_dump")
    if not pg_dump:
        raise SnapshotError("pg_dump binary not found in this image — "
                            "snapshots on the server go through "
                            "scripts/snapshot.sh (docker compose exec "
                            "postgres pg_dump)")
    parts = _parse_database_url(db_url)
    env = dict(os.environ)
    if parts["password"]:
        env["PGPASSWORD"] = parts["password"]
    cmd = [pg_dump, "-h", parts["host"], "-p", parts["port"],
           "-U", parts["user"], "-d", parts["database"]]
    with open(dest, "wb") as f:
        proc = subprocess.run(cmd, stdout=f, stderr=subprocess.PIPE, env=env, timeout=timeout)
    if proc.returncode != 0 or not dest.is_file() or dest.stat().st_size == 0:
        raise SnapshotError(f"pg_dump failed (rc={proc.returncode}): "
                            f"{proc.stderr.decode(errors='replace')[-300:]}")
    return dest.stat().st_size


def _row_counts(db: Session) -> dict:
    """Best-effort read-only row counts; a missing table is null,
    never a failure (same rule as snapshot.sh)."""
    from sqlalchemy import text

    counts: dict = {}
    for table in ROW_COUNT_TABLES:
        try:
            counts[table] = db.execute(text(f"SELECT count(*) FROM {table}")).scalar()
        except Exception:
            db.rollback()
            counts[table] = None
    return counts


def _docker_images(project_root: Path):
    """Image tags/digests via `docker compose images`, best-effort —
    "unknown" rather than failing (same rule as snapshot.sh)."""
    try:
        proc = subprocess.run(
            ["docker", "compose", "images", "--format", "json"],
            cwd=str(project_root), capture_output=True, text=True, timeout=60)
        if proc.returncode == 0 and proc.stdout.strip():
            return json.loads(proc.stdout)
    except Exception:
        pass
    return "unknown"


def create_snapshot_python(*, db: Session, snapshot_id: str, dest_dir: Path,
                           db_url: str, timeout: int = 900) -> tuple[Path, dict]:
    """Fallback snapshot writer (see module docstring): same layout +
    manifest schema as snapshot.sh, for environments where the script
    cannot run. Returns (archive_path, manifest)."""
    import tempfile

    dest_dir.mkdir(parents=True, exist_ok=True)
    archive = dest_dir / f"{snapshot_id}.tar.gz"
    if archive.exists():
        raise SnapshotError(f"snapshot already exists: {archive}")
    project_root = resolve_project_root()
    _, alembic_current = get_alembic_versions(db)
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        db_bytes = _pg_dump(db_url, work / "db.sql", timeout=timeout)
        for name in (".env", "docker-compose.yml", "VERSION"):
            src = project_root / name
            if src.is_file():
                shutil.copyfile(src, work / name)
        nginx_src = project_root / "nginx"
        if nginx_src.is_dir():
            shutil.copytree(nginx_src, work / "nginx")
        manifest = build_manifest(
            snapshot_id=snapshot_id, version=get_app_version(),
            alembic_revision=alembic_current or "unknown",
            images=_docker_images(project_root), row_counts=_row_counts(db),
            db_bytes=db_bytes)
        (work / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        members = ["db.sql", "manifest.json"]
        for name in (".env", "docker-compose.yml", "nginx", "VERSION"):
            if (work / name).exists():
                members.append(name)
        with tarfile.open(archive, "w:gz") as tf:
            for name in members:
                tf.add(work / name, arcname=name)
        (Path(str(archive) + ".sha256")).write_text(
            hashlib.sha256(archive.read_bytes()).hexdigest() + f"  {archive.name}\n",
            encoding="utf-8")
    ok, detail = verify_snapshot_archive(archive)
    if not ok:
        archive.unlink(missing_ok=True)
        raise SnapshotError(f"snapshot verification failed: {detail}")
    return archive, manifest


# ---------------------------------------------------------------------------
# Public entry point + retention
# ---------------------------------------------------------------------------

def _protected_ids(snap_dir: Path) -> set[str]:
    """Ids in snapshots/.protected (written when an upgrade starts) —
    never pruned (UPGRADER_CONTRACT.md §5)."""
    protected = snap_dir / ".protected"
    try:
        return {l.strip() for l in protected.read_text(encoding="utf-8").splitlines() if l.strip()}
    except OSError:
        return set()


def prune_snapshots(db: Session, *, keep: int = SNAPSHOT_RETENTION_KEEP,
                    snapshots_dir_: Path | None = None,
                    exclude_ids: tuple[str, ...] = ()) -> dict:
    """Retention: keep the last `keep` VERIFIED snapshots; prune older
    ones ONLY after a newer snapshot has verified good. Never prunes a
    protected id (snapshots/.protected) or an id in `exclude_ids`
    (e.g. the snapshot an upgrade is about to roll back to). Deletes
    both the archive file and its DB row. Returns counts."""
    snap_dir = Path(snapshots_dir_) if snapshots_dir_ else snapshots_dir()
    protected = _protected_ids(snap_dir) | set(exclude_ids)
    rows = (db.query(AppSnapshot).order_by(AppSnapshot.created_at.desc()).all())
    keep_ids: set[str] = set()
    kept_verified = 0
    for row in rows:
        if row.name in protected:
            keep_ids.add(row.name)
        elif row.verified and kept_verified < keep:
            keep_ids.add(row.name)
            kept_verified += 1
    pruned = kept = 0
    for row in rows:
        if row.name in keep_ids:
            kept += 1
            continue
        try:
            Path(row.backup_path).unlink(missing_ok=True)
            sidecar = Path(row.backup_path + ".sha256")
            sidecar.unlink(missing_ok=True)
        except OSError:
            pass
        db.delete(row)
        pruned += 1
    if pruned:
        db.commit()
    return {"kept": kept, "pruned": pruned}


def create_snapshot(db: Session, *, created_by=None, name: str | None = None,
                    label: str | None = None, snapshots_dir_: Path | None = None,
                    db_url: str | None = None, token: str | None = None) -> AppSnapshot:
    """Create a snapshot on demand and store its row.

    Three paths, in order (Pass 2, 2026-11-28 — see UPGRADER_CONTRACT.md
    §5 / §11.3 for why the order is what it is):
    1. Canonical path: scripts/snapshot.sh runs locally, whenever the
       script is present (dev / tests with a project mount).
    2. Upgrader path: when the script is NOT present but a caller JWT
       (`token`) was supplied — the live backend/worker containers
       have no project-dir mount and no pg_dump, so the snapshot is
       routed through the upgrader sidecar (POST /snapshot), which
       owns /project and runs the canonical script itself. The
       upgrader verifies the archive before answering 201, so
       verified=True here is its verdict; the backend cannot
       re-verify an archive it cannot see. The returned manifest is
       what the row records.
    3. Python fallback: only when there is neither a script nor a
       token (tests / build environment with no upgrader either) — it needs a
       pg_dump binary and fails loudly without one.
    The row is inserted unverified and only marked verified=True after
    the archive check passes. Retention pruning runs afterwards (never
    prunes this snapshot). Raises SnapshotError on any failure — a
    snapshot is never recorded as verified unless the check passed.
    """
    from ..config import get_settings

    snap_dir = Path(snapshots_dir_) if snapshots_dir_ else snapshots_dir()
    snap_dir.mkdir(parents=True, exist_ok=True)
    snapshot_id = new_snapshot_id()
    settings = get_settings()
    db_url = db_url or settings.DATABASE_URL

    script = snapshot_script_path()
    if script.is_file():
        sid, archive = run_snapshot_script(snapshot_id=snapshot_id)
        manifest = read_manifest_from_archive(archive)
        archive_path = str(archive)
        ok, detail = verify_snapshot_archive(archive)
    elif token:
        from .upgrader_client import create_snapshot_via_upgrader
        try:
            result = create_snapshot_via_upgrader(token=token)
        except Exception as e:
            raise SnapshotError(f"snapshot via upgrader failed: {e}")
        manifest = result.get("manifest") or {}
        missing = [k for k in MANIFEST_REQUIRED_FIELDS if k not in manifest]
        if missing or not result.get("verified"):
            raise SnapshotError(
                f"upgrader snapshot missing manifest fields: {missing} "
                f"(verified={result.get('verified')})")
        sid = str(result.get("snapshot_id") or snapshot_id)
        # Upgrader-side path (/project/snapshots/...): the archive
        # lives in the project dir the upgrader owns; the backend
        # never reads it directly (rollback resolves by snapshot_id
        # through the upgrader).
        archive_path = str(result.get("archive") or "")
        ok, detail = True, "verified by upgrader (scripts/snapshot.sh)"
    else:
        archive, manifest = create_snapshot_python(
            db=db, snapshot_id=snapshot_id, dest_dir=snap_dir, db_url=db_url)
        sid = snapshot_id
        archive_path = str(archive)
        ok, detail = verify_snapshot_archive(archive)
    row = AppSnapshot(
        name=sid, label=label or name,
        app_version=str(manifest.get("version") or get_app_version()),
        alembic_revision=str(manifest.get("alembic_revision") or "unknown"),
        backup_path=archive_path, manifest=manifest,
        created_by=getattr(created_by, "id", None),
        verified=bool(ok),
        verified_at=datetime.utcnow() if ok else None,
        notes=None if ok else f"verification failed: {detail}",
    )
    db.add(row)
    db.commit()
    if not ok:
        raise SnapshotError(f"snapshot {sid} failed verification: {detail}")
    logger.info("Snapshot %s created at %s (verified)", sid, archive_path)
    try:
        prune_snapshots(db, snapshots_dir_=snap_dir, exclude_ids=(sid,))
    except Exception as e:  # pruning must never fail a good snapshot
        logger.warning("snapshot prune failed after %s: %s", sid, e)
    return row
