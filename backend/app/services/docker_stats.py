"""Docker stats for MosNIC — read-only Docker API access via the Unix socket.

SECURITY TRADEOFF (read this before changing anything here):
  /var/run/docker.sock is a privileged socket: whoever can write to it
  can effectively become root on the host (start a container with the
  host root FS mounted). The backend gets the socket mounted READ-ONLY
  in docker-compose.yml, but a read-only *mount* does NOT make the
  socket read-only — the Docker API itself has no read-only mode, so
  the socket still accepts mutating calls in principle. The protection
  here is therefore CODE, not the mount:
    * This module issues GET requests ONLY (list / inspect / one-shot
      stats). There is no POST/PUT/DELETE anywhere in this file, no
      exec, no create/start/stop/remove, and no code path that could
      be steered into one — the only caller is GET /system/docker,
      which takes no parameters that reach the socket.
    * The backend is the user's own service (not exposed to the
      internet; reachable only via nginx on the LAN), and the endpoint
      is gated behind the existing `system.view` permission.
    * The container list is FILTERED to the MosNIC project before
      anything is returned: mosnic-* containers plus nnic-zap. Other
      containers on the host (otherapp / netbox and anything else)
      are never inspected, never statted, and never named in the
      response — not even as an aggregate count.
  If the socket is absent (e.g. the mount was not applied, or a dev
  machine without Docker), collect_docker_containers() returns
  available=False with an honest error string and the UI shows an
  empty state — it never 500s, and it never fabricates stats.

Stdlib only (http.client over AF_UNIX): no docker SDK dependency.
"""
from __future__ import annotations

import copy
import http.client
import json
import os
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

DOCKER_SOCK = os.environ.get("DOCKER_SOCK_PATH", "/var/run/docker.sock")

# MosNIC project containers: mosnic-* (postgres, redis, backend,
# scanner, worker, scheduler, frontend, nginx, upgrader, metasploit)
# plus the pre-rebrand nnic-zap (the ZAP service container name —
# kept for historical reasons). Nothing else is surfaced.
_MOSNIC_NAME_RE = re.compile(r"^/?(mosnic-[A-Za-z0-9_.\-]+|nnic-zap)$")


def is_mosnic_container(name: str | None) -> bool:
    """True only for a MosNIC project container name (leading '/' as
    returned by the Docker API is tolerated)."""
    if not name:
        return False
    return bool(_MOSNIC_NAME_RE.match(name.strip()))


class _UnixHTTPConnection(http.client.HTTPConnection):
    """http.client over a Unix-domain socket (Docker's /var/run/docker.sock)."""

    def __init__(self, sock_path: str, timeout: float = 3.0):
        super().__init__("localhost", timeout=timeout)
        self._sock_path = sock_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._sock_path)


def docker_get(sock_path: str, path: str, timeout: float = 3.0) -> dict | list:
    """One GET against the Docker API. GET ONLY — this module never
    issues any other method (see the module docstring). Raises
    OSError / ValueError on transport or malformed responses."""
    conn = _UnixHTTPConnection(sock_path, timeout=timeout)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read()
        if resp.status != 200:
            raise ValueError(f"Docker API {path} returned HTTP {resp.status}")
        return json.loads(body.decode("utf-8"))
    finally:
        conn.close()


def cpu_percent(stats: dict) -> float | None:
    """CPU % from a one-shot /stats payload: (cpu delta / system
    delta) * online CPUs * 100. None when the deltas are missing or
    zero (e.g. the first sample has no precpu baseline)."""
    try:
        cpu = stats["cpu_stats"]["cpu_usage"]["total_usage"]
        precpu = stats["precpu_stats"]["cpu_usage"]["total_usage"]
        system = stats["cpu_stats"]["system_cpu_usage"]
        presystem = stats["precpu_stats"]["system_cpu_usage"]
        cpu_delta = cpu - precpu
        system_delta = system - presystem
        if system_delta <= 0 or cpu_delta < 0:
            return None
        online = stats["cpu_stats"].get("online_cpus")
        if not online:
            percpu = stats["cpu_stats"]["cpu_usage"].get("percpu_usage") or []
            online = len(percpu) or 1
        return round(100.0 * cpu_delta / system_delta * online, 1)
    except (KeyError, TypeError, ZeroDivisionError):
        return None


def memory_usage(stats: dict) -> tuple[int | None, int | None, float | None]:
    """(usage_bytes, limit_bytes, percent) from a one-shot /stats
    payload. Returns Nones when the memory block is absent."""
    try:
        mem = stats["memory_stats"]
        usage = mem.get("usage")
        limit = mem.get("limit")
        pct = round(100.0 * usage / limit, 1) if usage is not None and limit else None
        return usage, limit, pct
    except (KeyError, TypeError):
        return None, None, None


def parse_started_at(started_at: str | None) -> tuple[str | None, int | None]:
    """(started_at as given, uptime_seconds) — None uptime when the
    timestamp is missing or unparseable."""
    if not started_at:
        return None, None
    try:
        # Docker returns RFC3339 with nanoseconds, e.g.
        # 2026-11-28T11:25:15.123456789Z — fromisoformat cannot take
        # >6 fractional digits, so truncate them.
        s = started_at.strip()
        if "." in s:
            head, rest = s.split(".", 1)
            digits = "".join(c for c in rest if c.isdigit())
            tz = "".join(c for c in rest if not c.isdigit())
            s = f"{head}.{digits[:6]}{tz}" if digits else head + tz
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return started_at, max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
    except (ValueError, TypeError):
        return started_at, None


def build_container_row(list_row: dict, inspect: dict | None, stats: dict | None) -> dict:
    """One row for the API response from list + inspect + stats payloads."""
    names = list_row.get("Names") or []
    raw_name = names[0] if names else (list_row.get("Id") or "")[:12]
    name = raw_name.lstrip("/")
    started_at, uptime = (None, None)
    restart_count = None
    if inspect:
        state = inspect.get("State") or {}
        started_at, uptime = parse_started_at(state.get("StartedAt"))
        # NOTE: this Docker daemon's inspect `State` has NO `RestartCount`
        # key at all (verified live 2026-11-28 — keys present: Dead /
        # Error / ExitCode / FinishedAt / Health / OOMKilled / Paused /
        # Pid / Restarting / Running / StartedAt / Status), so a plain
        # state.get("RestartCount") was None for every container. A
        # missing (or non-int) value means "never restarted as far as
        # the daemon reports", so it falls back to 0. `None` is kept
        # only when there is no inspect payload at all (unknown).
        # LIMITATION (checked 2026-11-28, FIX-2): there is no other
        # ONE-SHOT Docker API source for a restart count on this
        # daemon. GET /containers/{id}/json IS inspect (same State
        # payload, no RestartCount); the only other source is the
        # events stream (GET /events — count "restart"/"die" events),
        # which is a stream, not a one-shot read, and is only as
        # complete as the daemon's retained event history. So this
        # count is a LOWER BOUND: 0 means "no restarts reported by
        # this daemon", not "this container has never restarted" —
        # a backend that restarts still reports 0 here (seen live
        # 2026-11-28). Do not treat 0 as proof of no restart.
        rc = state.get("RestartCount")
        restart_count = rc if isinstance(rc, int) else 0
    cpu = cpu_percent(stats) if stats else None
    mem_usage, mem_limit, mem_pct = memory_usage(stats) if stats else (None, None, None)
    return {
        "id": (list_row.get("Id") or "")[:12],
        "name": name,
        "image": list_row.get("Image"),
        "state": list_row.get("State"),
        "status": list_row.get("Status"),
        "started_at": started_at,
        "uptime_seconds": uptime,
        "restart_count": restart_count,
        "cpu_percent": cpu,
        "memory_usage_bytes": mem_usage,
        "memory_limit_bytes": mem_limit,
        "memory_percent": mem_pct,
    }


# 1.35.3: inspect (StartedAt/RestartCount) changes rarely, unlike
# one-shot stats. Cache it 25 s per container so a stats refresh
# does not re-inspect every container; stats stay uncached here
# (the collect-level cache below bounds their rate).
_INSPECT_CACHE: dict = {}
_INSPECT_CACHE_TTL = 25.0
_INSPECT_LOCK = threading.Lock()


def _inspect_cached(sock_path: str, cid: str):
    key = (sock_path, cid)
    now = time.monotonic()
    with _INSPECT_LOCK:
        hit = _INSPECT_CACHE.get(key)
        if hit is not None and now - hit[0] < _INSPECT_CACHE_TTL:
            return hit[1]
    try:
        inspect = docker_get(sock_path, f"/containers/{cid}/json")
    except Exception:
        return None
    if isinstance(inspect, dict):
        with _INSPECT_LOCK:
            if len(_INSPECT_CACHE) > 256:
                _INSPECT_CACHE.clear()
            _INSPECT_CACHE[key] = (time.monotonic(), inspect)
    return inspect


def _fetch_one(sock_path: str, list_row: dict) -> dict:
    """inspect + one-shot stats for one container. Failures are
    per-container only: a missing/slow stats payload yields a row with
    cpu/memory None, never a failed endpoint."""
    cid = list_row.get("Id") or ""
    inspect = _inspect_cached(sock_path, cid)
    stats = None
    try:
        stats = docker_get(sock_path, f"/containers/{cid}/stats?stream=false")
    except Exception:
        stats = None
    if isinstance(stats, list):  # one-shot stats is an object; be safe
        stats = None
    return build_container_row(list_row,
                               inspect if isinstance(inspect, dict) else None,
                               stats if isinstance(stats, dict) else None)


def image_info_for_container(container_name: str,
                             sock_path: str | None = None) -> dict | None:
    """{image, created, repo_tags} for ONE MosNIC container's image.

    GET-only (see the module docstring). The name must match the
    MosNIC allowlist — any other name returns None without touching
    the socket, so no other container's image is ever inspected.
    Returns None when the socket is missing, the daemon is
    unreachable, or the container is not listed; when the container
    IS listed but the image inspect fails, the image ref is still
    returned with created/repo_tags None (the tag is known, the
    build time is not — never guessed).
    """
    if not is_mosnic_container(container_name):
        return None
    path = sock_path or DOCKER_SOCK
    if not os.path.exists(path):
        return None
    try:
        listed = docker_get(path, "/containers/json?all=1")
    except Exception:
        return None
    if not isinstance(listed, list):
        return None
    row = next((r for r in listed
                if container_name in [str(n).lstrip("/")
                                      for n in r.get("Names") or []]), None)
    if row is None:
        return None
    ref = row.get("Image")
    if not ref:
        return None
    try:
        import urllib.parse
        info = docker_get(path,
                          f"/images/{urllib.parse.quote(str(ref), safe='')}/json")
    except Exception:
        return {"image": ref, "created": None, "repo_tags": None}
    if not isinstance(info, dict):
        return {"image": ref, "created": None, "repo_tags": None}
    return {"image": ref, "created": info.get("Created"),
            "repo_tags": info.get("RepoTags")}


# 1.35.1: 10 s result cache — the Health page polls this and each
# collect fans out to ~30 Docker API calls; overlapping polls under
# load stacked up behind the single backend worker.
_COLLECT_CACHE: dict = {}
_COLLECT_LOCK = threading.Lock()
_COLLECT_TTL = 10.0
# Single-flight: concurrent cache misses queue on this lock and
# re-check the cache instead of each fanning out ~30 Docker calls.
_COLLECT_FLIGHT_LOCK = threading.Lock()
_DOCKER_WORKERS = 32


def collect_docker_containers(sock_path: str | None = None) -> dict:
    """List + inspect + one-shot stats for the MosNIC containers only.

    LATENCY (fixed 2026-11-28): a one-shot /stats call takes ~2 s —
    the daemon waits for a sample interval before answering — and the
    calls used to run SEQUENTIALLY, so 11 containers cost ~21 s and
    the Health page's Docker table sat on its spinner (and, under the
    UI's 15 s poll, requests queued behind each other until a poll
    hung for 90 s+). The per-container fetches now run in parallel
    (ThreadPoolExecutor, up to 32 workers), so the whole endpoint costs
    ~2 s — the single slowest call — and a slow container can only
    delay its own row (docker_get's 3 s timeout still bounds it).

    Returns {"available": bool, "socket_present": bool, "containers":
    [...], "error": str | None}. Never raises for a missing/unreachable
    socket — the endpoint must stay a 200 with an honest empty state.
    """
    path = sock_path or DOCKER_SOCK
    with _COLLECT_LOCK:
        hit = _COLLECT_CACHE.get(path)
        if hit is not None and time.monotonic() - hit[0] < _COLLECT_TTL:
            return copy.deepcopy(hit[1])
    with _COLLECT_FLIGHT_LOCK:
        # Another thread may have filled the cache while we waited.
        with _COLLECT_LOCK:
            hit = _COLLECT_CACHE.get(path)
            if hit is not None and time.monotonic() - hit[0] < _COLLECT_TTL:
                return copy.deepcopy(hit[1])
        return _collect_uncached(path)


def _collect_uncached(path: str) -> dict:
    present = os.path.exists(path)
    if not present:
        return {"available": False, "socket_present": False, "containers": [],
                "error": "Docker socket not available (is /var/run/docker.sock mounted into the backend?)"}
    try:
        listed = docker_get(path, "/containers/json?all=1")
    except Exception as e:  # socket down / daemon not responding
        return {"available": False, "socket_present": True, "containers": [],
                "error": f"Docker API unreachable: {e}"}
    if not isinstance(listed, list):
        return {"available": False, "socket_present": True, "containers": [],
                "error": "Docker API returned an unexpected response"}
    mosnic_rows = [row for row in listed
                   if any(is_mosnic_container(n) for n in row.get("Names") or [])]
    with ThreadPoolExecutor(max_workers=min(_DOCKER_WORKERS, max(1, len(mosnic_rows)))) as pool:
        rows = list(pool.map(lambda r: _fetch_one(path, r), mosnic_rows))
    rows.sort(key=lambda r: r["name"])
    result = {"available": True, "socket_present": True,
              "containers": rows, "error": None}
    with _COLLECT_LOCK:
        _COLLECT_CACHE[path] = (time.monotonic(), result)
    return copy.deepcopy(result)
