"""System health: real DB/Redis checks, process uptime, disk, CPU and memory.

No new dependencies (no psutil): CPU % is derived from /proc/stat deltas
between calls. On the FIRST call after a backend restart the value is
measured over a short 0.1 s window instead of returning None (fixed
2026-11-28 — the old first-call None hid the Health page's CPU card
after every restart; the UI polls every 15 s, so later calls are still
deltas over the poll interval). Load averages from /proc/loadavg,
memory from /proc/meminfo, disk from shutil.disk_usage("/").
"""
import os
import shutil
import time

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...config import get_settings
from ...database import get_db
from ...permissions import require_permission
from ...models import User
from ...services.docker_stats import collect_docker_containers

router = APIRouter()
settings = get_settings()

_STARTED_AT = time.time()
_LAST_CPU: tuple[int, int] | None = None  # (total_jiffies, idle_jiffies)


def _read_cpu() -> tuple[int, int] | None:
    """(total_jiffies, idle_jiffies) from /proc/stat, or None when
    unreadable."""
    try:
        with open("/proc/stat") as f:
            parts = f.readline().split()
        if not parts or parts[0] != "cpu":
            return None
        vals = [int(v) for v in parts[1:]]
        return sum(vals), vals[3] + vals[4]  # idle + iowait
    except Exception:
        return None


def _pct_from(prev: tuple[int, int], cur: tuple[int, int]) -> float:
    d_total = cur[0] - prev[0]
    d_idle = cur[1] - prev[1]
    if d_total <= 0:
        return 0.0
    return round(100.0 * (1 - d_idle / d_total), 1)


def _cpu_percent() -> float | None:
    """CPU utilisation % since the previous call. The FIRST call after
    a backend restart measures over a 0.1 s window (two reads 0.1 s
    apart) instead of returning None, so the Health page's CPU card
    shows a value immediately; the 0.1 s sleep happens only on that
    first call."""
    global _LAST_CPU
    cur = _read_cpu()
    if cur is None:
        return None
    if _LAST_CPU is None:
        _LAST_CPU = cur
        time.sleep(0.1)
        second = _read_cpu()
        if second is None:
            return None
        pct = _pct_from(_LAST_CPU, second)
        _LAST_CPU = second
        return pct
    pct = _pct_from(_LAST_CPU, cur)
    _LAST_CPU = cur
    return pct


def _memory() -> dict:
    info: dict[str, int] = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                k, _, v = line.partition(":")
                try:
                    info[k.strip()] = int(v.strip().split()[0]) * 1024  # kB -> bytes
                except (ValueError, IndexError):
                    pass
    except OSError:
        return {"total_bytes": 0, "available_bytes": 0, "used_bytes": 0, "percent": None}
    total = info.get("MemTotal", 0)
    avail = info.get("MemAvailable", info.get("MemFree", 0))
    used = max(total - avail, 0) if total else 0
    pct = round(used / total * 100, 1) if total else None
    return {"total_bytes": total, "available_bytes": avail, "used_bytes": used, "percent": pct}


def _loadavg() -> dict:
    try:
        l1, l5, l15 = os.getloadavg()
        return {"load1": round(l1, 2), "load5": round(l5, 2), "load15": round(l15, 2),
                "cores": os.cpu_count() or 1}
    except OSError:
        return {"load1": None, "load5": None, "load15": None, "cores": os.cpu_count() or 1}


@router.get("/system/version")
def system_version(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """App version + alembic head/current + git sha / image digest /
    deployed_at (best-effort nulls). Authenticated, any role may read.
    Same payload as GET /api/v1/upgrades/version. The VERSION file at
    the repo root is the authority (backend/app/version.py)."""
    from ...version import get_version_info
    return get_version_info(db)


@router.get("/system/docker")
def system_docker(user: User = Depends(require_permission("system.view"))):
    """Per-container status + one-shot stats for the MosNIC stack only.

    SOCKET TRADEOFF (see backend/app/services/docker_stats.py): the
    backend talks to /var/run/docker.sock (read-only mount in
    docker-compose.yml — note the mount alone does not make the socket
    read-only; the protection is that this code issues GET requests
    ONLY and never creates/starts/stops/removes/execs). The list is
    filtered to mosnic-* + nnic-zap before anything is returned, so
    unrelated containers (other projects' containers) never appear here.
    No DB access, so no db dependency. Returns 200 with
    available=False + an error string when the socket is absent or
    the daemon is unreachable — never a 500, never fake stats.
    """
    return collect_docker_containers()


@router.get("/system/health")
def system_health(db: Session = Depends(get_db), user: User = Depends(require_permission("system.view"))):
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False
    redis_ok = False
    try:
        import redis as redis_lib
        redis_ok = bool(redis_lib.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=2).ping())
    except Exception:
        redis_ok = False
    du = shutil.disk_usage("/")
    mem = _memory()
    cpu_pct = _cpu_percent()
    load = _loadavg()
    uptime = int(time.time() - _STARTED_AT)
    return {
        "status": "ok" if db_ok else "degraded",
        # Services map values carry BOTH the real ok boolean and a status
        # string, so the UI (which reads .status) and the audit (which
        # reads .ok) both work.
        "services": {"database": {"ok": db_ok, "status": "up" if db_ok else "down"},
                     "redis": {"ok": redis_ok, "status": "up" if redis_ok else "down"},
                     "api": {"ok": True, "status": "up"}},
        "database": {"ok": db_ok, "url_scheme": settings.DATABASE_URL.split("://")[0]},
        "redis": {"ok": redis_ok},
        "uptime_seconds": uptime,
        "disk": {"total_bytes": du.total, "used_bytes": du.used, "free_bytes": du.free,
                 "free_percent": round(du.free / du.total * 100, 1) if du.total else 0,
                 "used_percent": round(du.used / du.total * 100, 1) if du.total else 0},
        "cpu_percent": cpu_pct,
        "cpu": {"percent": cpu_pct, **load},
        "memory_percent": mem["percent"],
        "memory": {"percent": mem["percent"], "used_percent": mem["percent"],
                   "total_bytes": mem["total_bytes"], "available_bytes": mem["available_bytes"],
                   "used_bytes": mem["used_bytes"]},
        "version": settings.APP_VERSION,
    }
