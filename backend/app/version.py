"""MosNIC version information.

The VERSION file at the repo root is the single source of truth
(started at 1.5.0 — the app has grown well past v1). Semver scheme is
documented in the VERSION file header. Fallback is "dev" when the
file is missing (e.g. a bare checkout without the repo root).

`get_version_info()` is what GET /api/v1/system/version and
GET /api/v1/upgrades/version return. Alembic head/current come from
the migration scripts on disk + the DB; git sha / image digest /
deployed_at are best-effort (None when unavailable — never a failure).
"""
from __future__ import annotations

import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path

FALLBACK_VERSION = "dev"


def _repo_root() -> Path:
    # backend/app/version.py -> parents: [0]=app, [1]=backend, [2]=repo root
    return Path(__file__).resolve().parents[2]


def _version_file() -> Path | None:
    for candidate in (_repo_root() / "VERSION", Path(__file__).resolve().parents[1] / "VERSION"):
        if candidate.is_file():
            return candidate
    return None


def get_app_version() -> str:
    """Current app version from the VERSION file, or "dev"."""
    vf = _version_file()
    if vf is None:
        return FALLBACK_VERSION
    try:
        text = vf.read_text(encoding="utf-8").strip().splitlines()
        for line in text:
            line = line.strip()
            if line and not line.startswith("#"):
                return line
    except OSError:
        pass
    return FALLBACK_VERSION


def get_git_sha() -> str | None:
    """Short git SHA of the running tree, or None (not a git checkout)."""
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(_repo_root()), capture_output=True, text=True, timeout=5,
        )
        sha = out.stdout.strip()
        return sha or None
    except Exception:
        return None


def get_image_digest() -> str | None:
    """Image digest when the deploy stamps it (MOSNIC_IMAGE_DIGEST env)."""
    return os.environ.get("MOSNIC_IMAGE_DIGEST") or None


def get_deployed_at() -> str | None:
    """Deploy time: MOSNIC_DEPLOYED_AT env, else the VERSION file mtime."""
    env = os.environ.get("MOSNIC_DEPLOYED_AT")
    if env:
        return env
    vf = _version_file()
    if vf is None:
        return None
    try:
        ts = datetime.fromtimestamp(vf.stat().st_mtime, tz=timezone.utc)
        return ts.isoformat(timespec="seconds")
    except OSError:
        return None


def get_alembic_versions(db=None):
    """(head, current) alembic revisions, best-effort (None, None) on failure.

    Head is read from the migration scripts on disk; current from the
    DB's alembic_version table (via the passed session/connection when
    given, else a fresh engine connection). Never raises.
    """
    head = current = None
    try:
        from alembic.config import Config
        from alembic.script import ScriptDirectory

        cfg = Config()
        cfg.set_main_option("script_location", str(_repo_root() / "backend" / "alembic"))
        head = ScriptDirectory.from_config(cfg).get_current_head()
    except Exception:
        head = None
    try:
        from alembic.runtime.migration import MigrationContext

        if db is not None:
            ctx = MigrationContext.configure(db.connection())
            current = ctx.get_current_revision()
        else:
            from .database import engine

            with engine.connect() as conn:
                ctx = MigrationContext.configure(conn)
                current = ctx.get_current_revision()
    except Exception:
        current = None
    return head, current


def get_version_info(db=None) -> dict:
    """Payload for GET /api/v1/system/version and /upgrades/version."""
    head, current = get_alembic_versions(db)
    return {
        "version": get_app_version(),
        "alembic_head": head,
        "alembic_current": current,
        "git_sha": get_git_sha(),
        "image_digest": get_image_digest(),
        "deployed_at": get_deployed_at(),
    }
