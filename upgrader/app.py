# MosNIC upgrader — app.py
"""Tiny HTTP service for safe upgrades + rollback. Stdlib only.

Endpoints (see UPGRADER_CONTRACT.md for the full contract):
    GET  /health                  — no auth, liveness
    POST /upgrade                 — superadmin JWT, async, 202
    POST /rollback                — superadmin JWT, async, 202
    POST /msf-update              — superadmin JWT, async, 202
                                   (Metasploit image update — see
                                   UPGRADER_CONTRACT.md §12)
    POST /syslog/reload            — superadmin JWT, async, 202
                                   (Syslog receiver config reload —
                                   validate with rsyslogd -N1 and
                                   restart only mosnic-syslog, 1.18.0)
    GET  /status/{operation_id}   — superadmin JWT
    GET  /snapshots               — superadmin JWT, verified snapshots
    POST /snapshot                — superadmin JWT, sync, 201
                                   (runs scripts/snapshot.sh; the
                                   backend's on-demand snapshot route)
    GET  /bundles                 — superadmin JWT, release bundles
                                   in /project/releases (the backend's
                                   bundle-resolution route — the
                                   backend/worker containers cannot
                                   see the releases dir at all)

The service never touches the backend and never writes to the DB.
All heavy work is done by scripts/upgrade.sh / scripts/rollback.sh /
scripts/msf_update.sh / scripts/snapshot.sh, invoked as subprocesses — the same scripts a
human can run by hand on the server, so the HTTP path and the manual
path cannot drift apart.

Run:  python3 /app/app.py   (listens 0.0.0.0:8899, internal only)
Env:  SECRET_KEY (required), JWT_ALGORITHM (default HS256),
      MOSNIC_PROJECT_DIR (default /project),
      POSTGRES_USER / POSTGRES_DB / MOSNIC_POSTGRES_CONTAINER
      (read-only role/scan lookups, see auth.py).
"""
from __future__ import annotations

import json
import os
import subprocess
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from auth import AuthError, require_superadmin
from ops import OperationStore

PROJECT_DIR = Path(os.environ.get("MOSNIC_PROJECT_DIR", "/project"))
SCRIPTS_DIR = PROJECT_DIR / "scripts"
SECRET_KEY = os.environ.get("SECRET_KEY", "")
JWT_ALGORITHM = os.environ.get("JWT_ALGORITHM", "HS256")
PORT = int(os.environ.get("UPGRADER_PORT", "8899"))

STORE = OperationStore(PROJECT_DIR, SCRIPTS_DIR)


def _snapshots_dir() -> Path:
    return PROJECT_DIR / "snapshots"


# 1.35.3: archive-metadata cache. list_verified_snapshots() /
# list_bundles() used tf.getnames() + tf.extractfile("manifest.json")
# on EVERY call: getnames() decompresses the whole gzip stream, then
# extractfile() seeks back and decompresses it again — with snapshot
# db.sql members and full release trees that was ~104 GB of repeated
# reads and a sustained 25% CPU (the upgrader's whole cap). Now each
# archive is read in ONE sequential pass (stopping as soon as the
# wanted members are found — bundle VERSION/manifest sit at the front)
# and the parsed entry is cached keyed by (kind, path, inode, size,
# mtime_ns), so repeat listings stat files only. A replaced archive
# gets a new signature and is re-read; failures are cached too, so a
# corrupt archive is not re-decompressed on every listing either.
_ARCHIVE_CACHE: dict[tuple, dict | None] = {}
_ARCHIVE_CACHE_LOCK = threading.Lock()
_ARCHIVE_CACHE_MAX = 256
# manifest.json / VERSION are tiny; refuse absurd member sizes rather
# than reading them into memory.
_MAX_METADATA_MEMBER_BYTES = 1024 * 1024


def _read_tar_members(archive: Path, read_names: set[str],
                      present_names: set[str] = frozenset()):
    """One sequential pass over a .tar.gz.

    Returns (contents, present): bytes for members in read_names,
    names seen for members in present_names (presence only — e.g.
    db.sql is never read into memory). Stops early once everything
    wanted has been found; never seeks (gzip seeks re-decompress).
    """
    contents: dict[str, bytes] = {}
    present: set[str] = set()
    wanted = read_names | present_names
    with tarfile.open(archive, "r:gz") as tf:
        for member in tf:
            if member.name not in wanted:
                continue
            if member.name in present_names:
                present.add(member.name)
            if member.name in read_names and member.name not in contents:
                if member.size > _MAX_METADATA_MEMBER_BYTES:
                    raise ValueError(
                        f"{member.name} too large: {member.size} bytes")
                fh = tf.extractfile(member)
                contents[member.name] = fh.read() if fh is not None else b""
            if len(contents) == len(read_names) and \
                    len(present) == len(present_names):
                break
    return contents, present


def _cached_archive_entry(kind: str, archive: Path, build) -> dict | None:
    """Parsed archive entry, cached by file signature (see above).

    The build runs under the lock on a miss so concurrent listings
    cannot stampede into duplicate decompression of the same archive.
    """
    try:
        st = archive.stat()
    except OSError:
        return None
    signature = (kind, str(archive), st.st_ino, st.st_size, st.st_mtime_ns)
    with _ARCHIVE_CACHE_LOCK:
        if signature in _ARCHIVE_CACHE:
            cached = _ARCHIVE_CACHE[signature]
            return dict(cached) if cached is not None else None
        entry = build(archive)
        # Cache only if the file did not change while we read it.
        try:
            st2 = archive.stat()
            unchanged = (st2.st_ino, st2.st_size, st2.st_mtime_ns) == \
                (st.st_ino, st.st_size, st.st_mtime_ns)
        except OSError:
            unchanged = False
        if unchanged:
            if len(_ARCHIVE_CACHE) >= _ARCHIVE_CACHE_MAX:
                _ARCHIVE_CACHE.clear()
            # Drop stale signatures for this same archive.
            for key in [k for k in _ARCHIVE_CACHE
                        if k[0] == kind and k[1] == str(archive)]:
                del _ARCHIVE_CACHE[key]
            _ARCHIVE_CACHE[signature] = dict(entry) if entry else None
        return dict(entry) if entry is not None else None


def _snapshot_entry(archive: Path) -> dict | None:
    try:
        contents, present = _read_tar_members(
            archive, {"manifest.json"}, {"db.sql"})
        if "manifest.json" not in contents or "db.sql" not in present:
            return None
        manifest = json.loads(contents["manifest.json"].decode())
        for key in ("snapshot_id", "created_at", "alembic_revision"):
            if key not in manifest:
                raise ValueError(f"manifest missing {key}")
    except Exception:
        return None
    return {
        "snapshot_id": manifest["snapshot_id"],
        "created_at": manifest["created_at"],
        "version": manifest.get("version", "unknown"),
        "alembic_revision": manifest["alembic_revision"],
        "archive": str(archive),
        "verified": True,
    }


def list_verified_snapshots() -> list[dict]:
    """Verified snapshots, newest first.

    An archive counts as verified only if it contains db.sql and its
    manifest.json parses with the required fields (same checks as
    snapshot.sh verification — see scripts/snapshot.sh). Parsed
    metadata is cached by file signature (see _ARCHIVE_CACHE), so
    repeat calls do not re-decompress archives. Note the manifest
    sits after db.sql in snapshot archives, so a first (uncached)
    read still streams past the dump; the cache is what makes
    repeat listings cheap.
    """
    out = []
    d = _snapshots_dir()
    if not d.is_dir():
        return out
    for archive in sorted(d.glob("snap-*.tar.gz"),
                          key=lambda p: p.stat().st_mtime, reverse=True):
        entry = _cached_archive_entry("snapshot", archive, _snapshot_entry)
        if entry is not None:
            out.append(entry)
    return out


def _bundle_entry(archive: Path) -> dict | None:
    try:
        contents, _present = _read_tar_members(
            archive, {"VERSION", "manifest.json"})
        if "VERSION" not in contents or "manifest.json" not in contents:
            return None
        version = contents["VERSION"].decode().strip().splitlines()[0].strip()
        manifest = json.loads(contents["manifest.json"].decode())
    except Exception:
        return None
    return {
        "bundle_id": version,
        "version": version,
        "path": str(archive),
        "size_bytes": archive.stat().st_size,
        "alembic_head": manifest.get("alembic_head", "unknown"),
        "created_at": manifest.get("created_at"),
        "release_notes": manifest.get("release_notes"),
    }


def list_bundles() -> list[dict]:
    """Release bundles in /project/releases.

    A bundle counts only if it is a readable tar.gz containing
    VERSION + manifest.json (the same bar scripts/upgrade.sh step 4
    applies at extract time). Pre-rebrand nnic-*.tar.gz bundles are
    listed too, so a rollback to one stays visible. The backend and
    worker containers have no releases-dir mount, so this is the
    only way they can resolve a bundle (UPGRADER_CONTRACT.md §1).
    VERSION + manifest.json are the first members of a bundle, so
    the single-pass read stops before the release tree, and parsed
    metadata is cached by file signature (see _ARCHIVE_CACHE).
    """
    out = []
    d = PROJECT_DIR / "releases"
    if not d.is_dir():
        return out
    for archive in sorted(d.glob("mosnic-*.tar.gz")) + sorted(d.glob("nnic-*.tar.gz")):
        entry = _cached_archive_entry("bundle", archive, _bundle_entry)
        if entry is not None:
            out.append(entry)
    return out


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    # -- helpers --------------------------------------------------------
    def log_message(self, fmt, *args):  # keep stdout clean; ops log instead
        pass

    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        try:
            data = json.loads(self.rfile.read(length).decode())
        except Exception:
            raise AuthError(400, "Request body is not valid JSON")
        if not isinstance(data, dict):
            raise AuthError(400, "Request body must be a JSON object")
        return data

    def _auth(self) -> dict:
        try:
            return require_superadmin(
                self.headers.get("Authorization"), SECRET_KEY, JWT_ALGORITHM)
        except AuthError as exc:
            raise exc

    # -- routes ---------------------------------------------------------
    def do_GET(self):
        path = urlparse(self.path).path.rstrip("/") or "/"
        try:
            if path == "/health":
                self._send(200, {"status": "ok", "service": "upgrader"})
                return
            self._auth()
            if path == "/snapshots":
                self._send(200, {"snapshots": list_verified_snapshots()})
                return
            if path == "/bundles":
                self._send(200, {"bundles": list_bundles()})
                return
            if path.startswith("/status/"):
                op_id = path[len("/status/"):]
                op = STORE.get(op_id)
                if op is None:
                    self._send(404, {"detail": f"unknown operation_id: {op_id}"})
                    return
                self._send(200, STORE.status(op))
                return
            self._send(404, {"detail": f"unknown path: {path}"})
        except AuthError as exc:
            self._send(exc.status, {"detail": exc.detail})
        except BrokenPipeError:
            pass
        except Exception as exc:  # noqa: BLE001 - never 500 without a body
            self._send(500, {"detail": f"upgrader error: {exc}"})

    def do_POST(self):
        path = urlparse(self.path).path.rstrip("/") or "/"
        try:
            self._auth()
            body = self._read_json()
            if path == "/snapshot":
                self._create_snapshot()
                return
            if path == "/upgrade":
                self._start("upgrade", body, required=["bundle_path", "target_version"])
                return
            if path == "/rollback":
                self._start("rollback", body, required=["snapshot_id"])
                return
            if path == "/msf-update":
                self._start_msf_update(body)
                return
            if path == "/syslog/reload":
                self._start_syslog_reload(body)
                return
            self._send(404, {"detail": f"unknown path: {path}"})
        except AuthError as exc:
            self._send(exc.status, {"detail": exc.detail})
        except BrokenPipeError:
            pass
        except Exception as exc:  # noqa: BLE001
            self._send(500, {"detail": f"upgrader error: {exc}"})

    def _create_snapshot(self) -> None:
        """POST /snapshot — run the canonical scripts/snapshot.sh on
        the project dir this sidecar owns, and return the new
        snapshot's id + manifest (201).

        Pass 2 (2026-11-28): the backend/worker containers have no
        project-dir mount and no pg_dump binary, so on-demand
        snapshots (POST /api/v1/upgrades/snapshots) cannot run there
        — they are routed here (UPGRADER_CONTRACT.md §5). The script
        itself verifies the archive and exits non-zero on failure, so
        a 201 means verified; the returned manifest is what the
        backend records in its app_snapshots row. Synchronous (a
        snapshot is pg_dump + file copies, seconds on this stack),
        and refused with 409 while an upgrade/rollback holds the
        operation lock (its prune step must not race).
        """
        if STORE.is_running():
            self._send(409, {"detail": "another operation is already running"})
            return
        script = SCRIPTS_DIR / "snapshot.sh"
        env = dict(os.environ)
        env["MOSNIC_PROJECT_DIR"] = str(PROJECT_DIR)
        try:
            proc = subprocess.run(
                ["bash", str(script)], cwd=str(PROJECT_DIR), env=env,
                capture_output=True, text=True, timeout=1800)
        except Exception as exc:  # noqa: BLE001 - report, don't crash
            self._send(502, {"detail": f"snapshot.sh failed to run: {exc}"})
            return
        sid = path = None
        for line in (proc.stdout or "").splitlines():
            if line.startswith("SNAPSHOT_ID="):
                sid = line.split("=", 1)[1].strip()
            elif line.startswith("SNAPSHOT_PATH="):
                path = line.split("=", 1)[1].strip()
        if proc.returncode != 0 or not sid or not path:
            tail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[-500:]
            self._send(502, {"detail": f"snapshot.sh failed: {tail}"})
            return
        try:
            contents, _present = _read_tar_members(
                Path(path), {"manifest.json"})
            manifest = json.loads(contents["manifest.json"].decode())
            for key in ("snapshot_id", "alembic_revision", "row_counts"):
                if key not in manifest:
                    raise ValueError(f"manifest missing {key}")
        except Exception as exc:  # noqa: BLE001 - verification failure
            self._send(502, {"detail":
                             f"snapshot archive failed verification: {exc}"})
            return
        self._send(201, {
            "snapshot_id": sid,
            "archive": path,
            "version": manifest.get("version", "unknown"),
            "alembic_revision": manifest.get("alembic_revision", "unknown"),
            "verified": True,
            "manifest": manifest,
        })

    def _start_msf_update(self, body: dict) -> None:
        """POST /msf-update — Metasploit image update (contract §12).

        Body: {"target_tag": "x.y.z", "operation_id"?: string}.
        The tag must look like x.y.z (all numeric) — anything else
        is a 400, so a crafted tag can never reach the shell script
        as an argument. 409 while another operation runs (via
        STORE.create, same as upgrade/rollback)."""
        import re as _re
        target_tag = body.get("target_tag")
        if not target_tag:
            self._send(400, {"detail": "missing required field: target_tag"})
            return
        if not _re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", str(target_tag)):
            self._send(400, {"detail":
                             f"invalid target_tag (want x.y.z): {target_tag}"})
            return
        self._start("msf-update", body, required=["target_tag"])

    def _start(self, kind: str, body: dict, required: list[str]) -> None:
        for field in required:
            if not body.get(field):
                self._send(400, {"detail": f"missing required field: {field}"})
                return
        if kind == "rollback":
            # Snapshot must exist and verify BEFORE queueing the op.
            known = {s["snapshot_id"] for s in list_verified_snapshots()}
            if body["snapshot_id"] not in known:
                self._send(404, {"detail":
                    f"snapshot not found or unverified: {body['snapshot_id']}"})
                return
        try:
            op = STORE.create(kind, body,
                              operation_id=body.get("operation_id") or None)
        except RuntimeError as exc:
            self._send(409, {"detail": str(exc)})
            return
        # Forward the caller's JWT to the script as MOSNIC_TOKEN (deploy
        # fix 2026-11-28): scripts/upgrade.sh cancels running scans
        # via the backend API when MOSNIC_TOKEN is set, but nothing ever
        # passed it — the token died at this service and every upgrade
        # fell through to the read-only DB check instead. The token is
        # the caller's own superadmin JWT, used only in an
        # Authorization header by the script, never logged.
        extra_env: dict = {}
        auth_header = self.headers.get("Authorization") or ""
        if auth_header.lower().startswith("bearer "):
            extra_env["MOSNIC_TOKEN"] = auth_header[7:].strip()
        STORE.run_async(op, extra_env)
        self._send(202, {"operation_id": op.operation_id, "state": "queued",
                         "status_url": f"/status/{op.operation_id}"})

    def _start_syslog_reload(self, body: dict) -> None:
        """POST /syslog/reload — syslog receiver config reload (1.18.0).

        Body: {"operation_id"?: string}. No other fields — the backend
        regenerates rsyslog.conf into the shared config volume BEFORE
        calling this endpoint; the script validates the config with
        rsyslogd -N1 inside the container and restarts ONLY
        mosnic-syslog, restoring the previous config on failure. 409
        while another operation runs (via STORE.create, same as
        upgrade/rollback/msf-update)."""
        self._start("syslog-reload", body, required=[])


def main() -> None:
    if not SECRET_KEY:
        raise SystemExit("SECRET_KEY is not set — refusing to start "
                         "(see UPGRADER_CONTRACT.md section 2)")
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"mosnic-upgrader listening on 0.0.0.0:{PORT} "
          f"(project {PROJECT_DIR})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
