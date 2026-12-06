"""System health: real DB/Redis checks, process uptime, disk, CPU and memory.

No new dependencies (no psutil): CPU % is derived from /proc/stat deltas
between calls. On the FIRST call after a backend restart the value is
measured over a short 0.1 s window instead of returning None (fixed
2026-11-28 — the old first-call None hid the Health page's CPU card
after every restart; the UI polls every 15 s, so later calls are still
deltas over the poll interval). Load averages from /proc/loadavg,
memory from /proc/meminfo, disk from shutil.disk_usage("/").
"""
import gc
import os
import resource
import shutil
import time
import tracemalloc

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...config import get_settings
from ...database import get_db
from ...permissions import require_permission
from ...models import User
from ...services.bulk import require_superadmin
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


def _require_superadmin(db: Session = Depends(get_db),
                        user: User = Depends(get_current_user)):
    """Superadmin-only dependency (no new RBAC key — see
    GET /system/process-metrics). require_superadmin re-reads the
    Role row from the DB (never trusts the JWT) and raises 403
    unless the role is superadmin."""
    require_superadmin(db, user)
    return user


def _proc_status_kb(field: str) -> int | None:
    """One Vm* field from /proc/self/status, in bytes (the file is
    in kB). None when unreadable."""
    try:
        with open("/proc/self/status") as f:
            for line in f:
                if line.startswith(field + ":"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def _cgroup_value(*paths: str) -> int | None:
    """First readable cgroup file's integer value, or None.
    memory.max reads "max" when uncapped — that is not a number,
    so it returns None (no cap)."""
    for path in paths:
        try:
            with open(path) as f:
                text = f.read().strip()
            return int(text)
        except (OSError, ValueError):
            continue
    return None


@router.get("/system/process-metrics")
def system_process_metrics(
        db: Session = Depends(get_db),
        user: User = Depends(_require_superadmin),
        tracemalloc_param: str | None = Query(None, alias="tracemalloc"),
        snapshot: bool = Query(False),
        gc_collect: bool = Query(False)):
    """Superadmin-only process diagnostics (1.30.9 — backend memory
    fix). Current RSS + high-water mark (VmHWM — the informative
    figure; docker stats conflates RSS with page cache), the cgroup
    cap/current (headroom to the 512 MiB limit), GC counts, and
    per-cache sizes. No secrets, no cache contents — safe to paste
    into a report.

    tracemalloc is NOT enabled at startup (it would add tens of MiB
    of trace storage to the process being measured). ?tracemalloc=1
    starts it (nframe=25); a later ?snapshot=1 returns the top-10
    allocation sites — which only covers allocations made AFTER
    tracing started, so snapshot on a fresh trace is near-empty by
    design. ?tracemalloc=0 stops it again: tracing costs ~25-50 us
    per allocation (a 25-frame traceback each), which makes the
    bulk upserts crawl, so it must not be left on after diagnosis.
    ?gc_collect=1 forces a collection first (diagnostic only; never
    on the unparameterised path)."""
    if gc_collect:
        gc.collect()
    tracemalloc_start = False
    if tracemalloc_param is not None:
        want = str(tracemalloc_param).strip().lower() in (
            "1", "true", "yes", "on")
        if want:
            tracemalloc_start = True
            if not tracemalloc.is_tracing():
                tracemalloc.start(25)
        elif tracemalloc.is_tracing():
            tracemalloc.stop()
    ru_maxrss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    mem = {
        "rss_bytes": _proc_status_kb("VmRSS"),
        "rss_peak_bytes": _proc_status_kb("VmHWM"),
        # ru_maxrss is KiB on Linux — the classic unit bug is to
        # forget the x1024.
        "ru_maxrss_bytes": int(ru_maxrss) * 1024 if ru_maxrss else None,
        "cgroup_limit_bytes": _cgroup_value(
            "/sys/fs/cgroup/memory.max",
            "/sys/fs/cgroup/memory/memory.limit_in_bytes"),
        "cgroup_usage_bytes": _cgroup_value(
            "/sys/fs/cgroup/memory.current",
            "/sys/fs/cgroup/memory/memory.usage_in_bytes"),
    }
    tm: dict = {"enabled": tracemalloc.is_tracing(),
                "current_bytes": None, "peak_bytes": None, "top": None}
    if tracemalloc.is_tracing():
        current, peak = tracemalloc.get_traced_memory()
        tm["current_bytes"] = current
        tm["peak_bytes"] = peak
        if snapshot:
            snap = tracemalloc.take_snapshot()
            tm["top"] = [{
                "trace": (f"{stat.traceback[0].filename}:"
                          f"{stat.traceback[0].lineno}")
                if stat.traceback else "?",
                "size_bytes": stat.size, "count": stat.count}
                for stat in snap.statistics("lineno")[:10]]
            tm["note"] = ("Snapshot covers allocations made since "
                          "tracing started only — a near-empty top-10 "
                          "on a fresh trace means nothing yet.")
        elif tracemalloc_start:
            tm["note"] = ("Tracing started — allocations from this "
                          "point are recorded; take a snapshot after "
                          "exercising the suspect path (e.g. load the "
                          "IOC cache, run a tick).")
    from backend.app.services import cvss as _cvss
    from backend.app.services import ioc as _ioc
    from backend.app.services import oui as _oui
    from backend.app.services import scope as _scope
    from backend.app.ratelimit import limiter as _limiter
    oui_vendors = _oui._vendors
    kev = _cvss._KEV_CACHE
    slowapi_keys = None
    try:
        storage = getattr(_limiter, "_storage", None)
        inner = getattr(storage, "storage", None)
        slowapi_keys = len(inner) if inner is not None else None
    except Exception:
        slowapi_keys = None
    return {
        "pid": os.getpid(),
        "uptime_seconds": int(time.time() - _STARTED_AT),
        "version": settings.APP_VERSION,
        "memory": mem,
        "gc": {
            "counts": list(gc.get_count()),
            "stats": [{"collections": s.get("collections", 0),
                       "collected": s.get("collected", 0),
                       "uncollectable": s.get("uncollectable", 0)}
                      for s in gc.get_stats()],
            "objects": len(gc.get_objects()),
            "collected_on_demand": bool(gc_collect),
        },
        "tracemalloc": tm,
        "caches": {
            "ioc": _ioc.cache_stats(),
            "oui_vendors": len(oui_vendors) if oui_vendors is not None else 0,
            "kev_ids": len(kev["cves"]) if isinstance(kev, dict)
            and isinstance(kev.get("cves"), (set, frozenset)) else 0,
            "allowlist_entries": len(_scope._ALLOWLIST_CACHE),
            "slowapi_entries": slowapi_keys,
        },
    }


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
    unrelated containers (otherapp / netbox) never appear here.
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
