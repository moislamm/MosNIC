"""Geo-IP location lookup (MosNIC 1.30.14, topology-map-brief.md
Rev. 2 amended — DB-IP Lite).

* Source: DB-IP Lite City + ASN (+ Country as fallback) MMDB files,
  free under CC BY 4.0, no account, no licence key, no request
  limit. Attribution "IP Geolocation by DB-IP" is required wherever
  the data is shown (map footer, Updates page, README).
* The files are downloaded ON THE SERVER by a monthly Celery Beat
  job (5th of the month) plus an on-demand trigger from the Updates
  page, and automatically when missing at backend startup. They are
  never shipped with a release and never committed: ~145 MB on disk
  that changes monthly, not per release.
* Lookups are local file reads with the ``maxminddb`` reader opened
  in explicit mmap mode (MODE_MMAP — never MODE_MEMORY, which would
  hold the whole ~127 MB city file in RAM against the backend's
  512 MiB cap). No per-IP external call ever happens.
* Only public IPs are resolved: anything ``classify_ip`` does not
  call "public" is refused with ValueError (the intel.py refusal
  shape), so a private/CGNAT/blocked address can never be plotted.
* Cache: geo_cache.json in REPORTS_DIR, following the intel cache
  pattern exactly (atomic write via temp file + os.replace, no DB
  migration), 7-day TTL matching the WHOIS TTL. An answer resolved
  while the database files are absent is never cached — otherwise
  the map would stay blank for a week after the first download.
* DB-IP Lite ships no accuracy radius and no postcode, so
  ``accuracy_radius_km`` is always None and precision is stated in
  words by the UI ("Approximate — placed at the country centre" /
  "Approximate — city location may be off"). Coordinates are never
  invented: a country-only answer with no coordinates in the record
  is placement "unknown" with null latitude/longitude.
"""
from __future__ import annotations

import gzip
import ipaddress
import json
import os
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone

from ..config import get_settings
from .scope import classify_ip

settings = get_settings()

ATTRIBUTION = "IP Geolocation by DB-IP"

# kind -> file name inside the geo data dir.
GEO_FILES = {
    "city": "dbip-city-lite.mmdb",
    "country": "dbip-country-lite.mmdb",
    "asn": "dbip-asn-lite.mmdb",
}
GEO_KINDS = ("city", "country", "asn")
STATUS_FILENAME = "geo_status.json"
LOCK_FILENAME = "geo_download.lock"

DOWNLOAD_BASE = "https://download.db-ip.com/free"
USER_AGENT = "MosNIC/1.0 (geo-data-update)"
DOWNLOAD_TIMEOUT_SECONDS = 120.0
# Size sanity caps: the real editions are ~127/8/9 MB uncompressed
# (~73 MB gzipped in total). Caps are generous headroom, not targets
# — they exist so a wrong/huge response can never fill the volume.
MAX_GZIP_BYTES = 256 * 1024 * 1024
MAX_MMDB_BYTES = 512 * 1024 * 1024

CACHE_TTL_SECONDS = 7 * 24 * 3600
# A download marker older than this is stale (the worker died mid
# download); it no longer blocks a retry or reads as "downloading".
DOWNLOADING_STALE_SECONDS = 2 * 3600

MSG_PRIVATE = ("{ip} is a {label} address — location lookup only "
               "covers public addresses, and no location data exists "
               "for private ranges.")
MSG_INVALID = "{ip} is not a valid IP address."


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

def geo_data_dir() -> str:
    """Where the .mmdb files live. GEO_DATA_DIR overrides it (compose
    sets /app/data/geo, a named volume); the default is the brief's
    relative data/geo."""
    return os.environ.get("GEO_DATA_DIR") or os.path.join("data", "geo")


def geo_file_path(kind: str) -> str:
    return os.path.join(geo_data_dir(), GEO_FILES[kind])


def status_path() -> str:
    return os.path.join(geo_data_dir(), STATUS_FILENAME)


def cache_path() -> str:
    """Cache file location. GEO_CACHE_PATH overrides it (used by the
    tests so concurrent suite runs do not share one cache file)."""
    override = os.environ.get("GEO_CACHE_PATH")
    if override:
        return override
    return os.path.join(settings.REPORTS_DIR, "geo_cache.json")


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z")


def _atomic_write_json(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + f".tmp-{os.getpid()}-{threading.get_ident()}"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Status (geo_status.json next to the .mmdb files)
# ---------------------------------------------------------------------------

def _read_status_file() -> dict:
    try:
        with open(status_path()) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_status_file(data: dict) -> None:
    try:
        _atomic_write_json(status_path(), data)
    except Exception:
        pass  # status write failure must never fail a download


def _files_present() -> dict:
    out = {}
    for kind in GEO_KINDS:
        try:
            out[kind] = os.path.getsize(geo_file_path(kind)) > 0
        except OSError:
            out[kind] = False
    return out


def _edition_label(edition) -> str | None:
    """'2026-12' -> 'December 2026'; anything else -> None."""
    try:
        year, month = str(edition).split("-")
        return datetime(int(year), int(month), 1).strftime("%B %Y")
    except Exception:
        return None


def _parse_iso(value) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def is_downloading() -> bool:
    """True while a download is in flight (marker present and recent).
    A stale marker — worker died mid-download — reads as not
    downloading so a retry is never blocked forever."""
    stored = _read_status_file()
    if not stored.get("downloading"):
        return False
    started = _parse_iso(stored.get("last_attempt_at"))
    if started is None:
        return False
    age = (datetime.now(timezone.utc) - started).total_seconds()
    return age < DOWNLOADING_STALE_SECONDS


def geo_status() -> dict:
    """Read-only geo database state for the map footer + Updates page.

    state: ready (city + ASN files present — country is a fallback
    only), downloading (a download is in flight), failed (the last
    attempt failed and there are no usable files), missing (never
    downloaded). A failed refresh with a previous edition still on
    disk reads ready with last_error preserved — stale data is
    labelled by its edition, never silently served as current.
    """
    stored = _read_status_file()
    files = _files_present()
    usable = bool(files.get("city") and files.get("asn"))
    if is_downloading():
        state = "downloading"
    elif usable:
        state = "ready"
    elif stored.get("last_error") and stored.get("last_attempt_at"):
        state = "failed"
    else:
        state = "missing"
    edition = stored.get("edition")
    return {
        "state": state,
        "edition": edition,
        "edition_label": _edition_label(edition),
        "downloaded_at": stored.get("downloaded_at"),
        "last_attempt_at": stored.get("last_attempt_at"),
        "last_error": stored.get("last_error"),
        "files": files,
        "attribution": ATTRIBUTION,
    }


# ---------------------------------------------------------------------------
# MMDB readers (lazy, mmap, reopened when the file changes)
# ---------------------------------------------------------------------------

_READERS: dict = {}  # kind -> (mtime, reader)
_READERS_LOCK = threading.Lock()


def _open_reader(path: str):
    """Open one .mmdb file-backed (mmap). Separated out so tests can
    stub the reader without a real database file. The import is lazy
    so a missing maxminddb degrades to 'unknown' placements instead
    of breaking app import."""
    import maxminddb
    return maxminddb.open_database(path, mode=maxminddb.MODE_MMAP)


def _get_reader(kind: str):
    """The open reader for `kind`, or None when the file is absent /
    unreadable. Reopens when the file's mtime changes (a download
    atomically renamed a new edition into place)."""
    path = geo_file_path(kind)
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return None
    with _READERS_LOCK:
        cached = _READERS.get(kind)
        if cached is not None and cached[0] == mtime:
            return cached[1]
        if cached is not None:
            try:
                cached[1].close()
            except Exception:
                pass
            _READERS.pop(kind, None)
        try:
            reader = _open_reader(path)
        except Exception:
            return None
        _READERS[kind] = (mtime, reader)
        return reader


def _close_readers() -> None:
    with _READERS_LOCK:
        for _mtime, reader in _READERS.values():
            try:
                reader.close()
            except Exception:
                pass
        _READERS.clear()


def _lookup_record(kind: str, ip: str):
    """One raw MMDB record dict, or None. Never raises — a corrupt
    file or a missing record is 'no data', not a 500."""
    reader = _get_reader(kind)
    if reader is None:
        return None
    try:
        with _READERS_LOCK:
            record = reader.get(ip)
    except Exception:
        return None
    return record if isinstance(record, dict) else None


# ---------------------------------------------------------------------------
# Cache (JSON in the reports dir — the intel pattern)
# ---------------------------------------------------------------------------

def load_cache() -> dict:
    try:
        with open(cache_path()) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_cache(cache: dict) -> None:
    try:
        _atomic_write_json(cache_path(), cache)
    except Exception:
        pass  # cache write failure must never fail a lookup


def _clear_cache() -> None:
    """A new edition landed: drop cached answers so the map reflects
    it immediately instead of up to 7 days later."""
    try:
        os.remove(cache_path())
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Record mapping
# ---------------------------------------------------------------------------

def _dig(record, *keys):
    cur = record
    for key in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
    return cur


def _clean_str(value) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _clean_coord(value, low: float, high: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    value = float(value)
    return value if low <= value <= high else None


def _coords_from(record) -> tuple[float | None, float | None]:
    """(latitude, longitude) from a record's location block, with
    flat-key tolerance. (None, None) when the record carries no
    usable coordinates — never invented."""
    if not isinstance(record, dict):
        return None, None
    location = record.get("location")
    if isinstance(location, dict):
        lat = _clean_coord(location.get("latitude"), -90.0, 90.0)
        lon = _clean_coord(location.get("longitude"), -180.0, 180.0)
    else:
        lat = _clean_coord(record.get("latitude"), -90.0, 90.0)
        lon = _clean_coord(record.get("longitude"), -180.0, 180.0)
    if lat is None or lon is None:
        return None, None
    return lat, lon


def _country_from(record) -> tuple[str | None, str | None]:
    """(iso_code, name) tolerating the nested MaxMind/DB-IP shape and
    flat variants."""
    if not isinstance(record, dict):
        return None, None
    iso = (_clean_str(_dig(record, "country", "iso_code"))
           or _clean_str(record.get("country_code"))
           or _clean_str(record.get("country_iso_code")))
    name = (_clean_str(_dig(record, "country", "names", "en"))
            or _clean_str(record.get("country_name")))
    return (iso.upper() if iso else None), name


def _asn_from(record) -> tuple[int | None, str | None]:
    """(asn, asn_org) tolerating DB-IP/MaxMind key variants."""
    if not isinstance(record, dict):
        return None, None
    raw_asn = None
    for key in ("autonomous_system_number", "asn",
                "autonomous_system_id", "as_number"):
        if record.get(key) is not None:
            raw_asn = record.get(key)
            break
    asn = None
    if isinstance(raw_asn, bool):
        asn = None
    elif isinstance(raw_asn, int):
        asn = raw_asn
    elif isinstance(raw_asn, str) and raw_asn.strip().isdigit():
        asn = int(raw_asn.strip())
    org = None
    for key in ("autonomous_system_organization",
                "autonomous_system_organisation", "organization",
                "organisation", "asn_org", "org"):
        org = _clean_str(record.get(key))
        if org:
            break
    return asn, org


def _blocked_label(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "reserved"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    if addr.is_multicast:
        return "multicast"
    return "reserved"


def _refuse_non_public(ip: str) -> None:
    """Raise ValueError unless `ip` classifies public (intel-style
    wording naming the class)."""
    text = str(ip or "").strip()
    try:
        cls = classify_ip(text)
    except ValueError:
        raise ValueError(MSG_INVALID.format(ip=text))
    if cls != "public":
        label = {"private": "private", "cgnat": "CGNAT"}.get(cls)
        if label is None:
            label = _blocked_label(text)
        raise ValueError(MSG_PRIVATE.format(ip=text, label=label))


def _resolve_uncached(ip: str) -> dict:
    """Fresh envelope for one public IP from the local .mmdb files."""
    city_record = _lookup_record("city", ip)
    country, country_name = _country_from(city_record)
    city = _clean_str(_dig(city_record, "city", "names", "en"))
    if city is None and isinstance(city_record, dict):
        city = _clean_str(city_record.get("city_name"))
    region = None
    subdivisions = (city_record.get("subdivisions")
                    if isinstance(city_record, dict) else None)
    if isinstance(subdivisions, list) and subdivisions:
        region = _clean_str(_dig(subdivisions[0], "names", "en"))
    if region is None and isinstance(city_record, dict):
        region = _clean_str(city_record.get("region"))
    latitude, longitude = _coords_from(city_record)
    placement = "city" if latitude is not None else "unknown"

    if latitude is None:
        # Country fallback: fill country fields the city record did
        # not carry, and take coordinates ONLY if the country record
        # actually provides them.
        country_record = _lookup_record("country", ip)
        c_iso, c_name = _country_from(country_record)
        country = country or c_iso
        country_name = country_name or c_name
        latitude, longitude = _coords_from(country_record)
        if latitude is not None:
            placement = "country"

    asn, asn_org = _asn_from(_lookup_record("asn", ip))
    return {
        "ip": ip,
        "country": country,
        "country_name": country_name,
        "city": city,
        "region": region,
        "latitude": latitude,
        "longitude": longitude,
        "accuracy_radius_km": None,
        "asn": asn,
        "asn_org": asn_org,
        "placement": placement,
        "fetched_at": _iso_now(),
        "cached": False,
    }


def resolve_geo_many(ips) -> dict:
    """{ip: envelope} for many public IPs with one cache load/save.
    Non-public entries raise ValueError (callers pass public IPs
    only — the map filters through classify_ip first)."""
    unique = []
    seen = set()
    for ip in ips or []:
        text = str(ip or "").strip()
        _refuse_non_public(text)
        if text not in seen:
            seen.add(text)
            unique.append(text)
    cache = load_cache()
    now = time.time()
    # Answers resolved with no database on disk are not cached (see
    # module docstring); with a database present an 'unknown' answer
    # is a real answer and caches like any other.
    files = _files_present()
    cacheable = bool(files.get("city") or files.get("country"))
    out = {}
    dirty = False
    for ip in unique:
        entry = cache.get(ip)
        if (isinstance(entry, dict)
                and isinstance(entry.get("data"), dict)
                and entry.get("fetched_at") is not None):
            try:
                fresh = now - float(entry["fetched_at"]) < CACHE_TTL_SECONDS
            except (TypeError, ValueError):
                fresh = False
            if fresh:
                out[ip] = dict(entry["data"], ip=ip, cached=True)
                continue
        envelope = _resolve_uncached(ip)
        out[ip] = envelope
        if cacheable:
            cache[ip] = {"fetched_at": now, "data": envelope}
            dirty = True
    if dirty:
        save_cache(cache)
    return out


def resolve_geo(ip: str) -> dict:
    """Geo envelope for one public IP. Raises ValueError for a
    non-public or invalid address."""
    text = str(ip or "").strip()
    return resolve_geo_many([text])[text]


# ---------------------------------------------------------------------------
# Download (keyless HTTPS from DB-IP, atomic rename, keep previous)
# ---------------------------------------------------------------------------

_DOWNLOAD_LOCK = threading.Lock()


class _NotFound(Exception):
    """The edition file for that month does not exist (404) — try
    the previous month."""


@contextmanager
def _open_url(url: str, timeout: float = DOWNLOAD_TIMEOUT_SECONDS):
    """Stream one HTTPS GET. Separated out so tests can stub every
    upstream call; the yielded response carries status_code and
    iter_bytes()."""
    import httpx
    with httpx.stream("GET", url, timeout=timeout,
                      follow_redirects=True,
                      headers={"User-Agent": USER_AGENT}) as resp:
        yield resp


def _edition_months(now: datetime) -> list[str]:
    """[current month, previous month] as YYYY-MM — editions are
    dated by month and the current one may not be published yet."""
    current = now.strftime("%Y-%m")
    year, month = now.year, now.month - 1
    if month == 0:
        year, month = year - 1, 12
    return [current, f"{year:04d}-{month:02d}"]


def _download_one(kind: str, edition: str, dest_tmp: str, opener) -> None:
    """Download + gunzip one edition file to dest_tmp (same dir as
    the live file, so the final rename is atomic). Raises _NotFound
    on 404, RuntimeError with plain wording on anything else."""
    url = f"{DOWNLOAD_BASE}/dbip-{kind}-lite-{edition}.mmdb.gz"
    gz_tmp = dest_tmp + ".gz"
    try:
        with opener(url) as resp:
            status = getattr(resp, "status_code", None)
            if status == 404:
                raise _NotFound(url)
            if status is not None and status >= 400:
                raise RuntimeError(
                    f"DB-IP returned HTTP {status} for the {kind} "
                    f"database ({edition} edition)")
            written = 0
            with open(gz_tmp, "wb") as f:
                for chunk in resp.iter_bytes(1024 * 256):
                    if not chunk:
                        continue
                    written += len(chunk)
                    if written > MAX_GZIP_BYTES:
                        raise RuntimeError(
                            f"The {kind} database download was larger "
                            f"than expected and was discarded")
                    f.write(chunk)
        written = 0
        with gzip.open(gz_tmp, "rb") as src, open(dest_tmp, "wb") as dst:
            while True:
                chunk = src.read(1024 * 256)
                if not chunk:
                    break
                written += len(chunk)
                if written > MAX_MMDB_BYTES:
                    raise RuntimeError(
                        f"The {kind} database was larger than expected "
                        f"and was discarded")
                dst.write(chunk)
        if written == 0:
            raise RuntimeError(f"The {kind} database download was empty")
    finally:
        try:
            os.remove(gz_tmp)
        except OSError:
            pass


def _validate_mmdb(path: str, kind: str) -> None:
    """Open a downloaded file and check its metadata before it is
    renamed into place. Separated out so tests can stub validation
    with a fake .mmdb payload."""
    reader = _open_reader(path)
    try:
        # maxminddb 3.x: metadata is a method; older readers expose
        # it as an attribute. Accept both (found live 2026-12-07:
        # the real DB-IP file failed validation on the bound method).
        metadata = reader.metadata
        if callable(metadata):
            metadata = metadata()
        node_count = getattr(metadata, "node_count", None)
        if not node_count:
            raise RuntimeError(
                f"The downloaded {kind} database did not validate "
                f"(no records) and was discarded")
    finally:
        try:
            reader.close()
        except Exception:
            pass


def _acquire_lock_file() -> str | None:
    """Cross-process download guard (backend + worker share the
    volume). Returns the lock path, or None when another download
    holds it. A stale lock is taken over."""
    path = os.path.join(geo_data_dir(), LOCK_FILENAME)
    os.makedirs(geo_data_dir(), exist_ok=True)
    for _attempt in range(2):
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            with os.fdopen(fd, "w") as f:
                f.write(_iso_now())
            return path
        except FileExistsError:
            try:
                age = time.time() - os.path.getmtime(path)
            except OSError:
                age = 0
            if age < DOWNLOADING_STALE_SECONDS:
                return None
            try:
                os.remove(path)
            except OSError:
                return None
    return None


def download_geo_databases(trigger: str = "manual", opener=None,
                           now: datetime | None = None) -> dict:
    """Download the current DB-IP Lite editions (previous month on
    404) and atomically rename them into place. All three files are
    downloaded and validated BEFORE any rename, so a failure keeps
    the previous edition whole. Returns {status: ok|failed|
    already_running, edition, error, geo_status}; never raises."""
    if not _DOWNLOAD_LOCK.acquire(blocking=False):
        return {"status": "already_running", "edition": None,
                "error": "A location-data download is already in progress",
                "geo_status": geo_status()}
    lock_path = None
    tmp_paths: list[str] = []
    try:
        lock_path = _acquire_lock_file()
        if lock_path is None:
            return {"status": "already_running", "edition": None,
                    "error": "A location-data download is already in progress",
                    "geo_status": geo_status()}
        opener = opener or _open_url
        now = now or datetime.now(timezone.utc)
        stored = _read_status_file()
        stored["downloading"] = True
        stored["last_attempt_at"] = _iso_now()
        stored["last_trigger"] = trigger
        _write_status_file(stored)
        editions: dict = {}
        try:
            for kind in GEO_KINDS:
                dest_tmp = geo_file_path(kind) + f".tmp-{os.getpid()}"
                tmp_paths.append(dest_tmp)
                last_not_found = None
                for edition in _edition_months(now):
                    try:
                        _download_one(kind, edition, dest_tmp, opener)
                        editions[kind] = edition
                        break
                    except _NotFound as e:
                        last_not_found = e
                else:
                    raise RuntimeError(
                        f"DB-IP has no {kind} database for this month "
                        f"or last month yet") from last_not_found
                _validate_mmdb(dest_tmp, kind)
            # All three validated — rename into place.
            for kind in GEO_KINDS:
                os.replace(geo_file_path(kind) + f".tmp-{os.getpid()}",
                           geo_file_path(kind))
            tmp_paths = []
        except Exception as e:
            error = str(e) or "The location-data download failed"
            stored = _read_status_file()
            stored["downloading"] = False
            stored["last_error"] = error
            _write_status_file(stored)
            return {"status": "failed", "edition": stored.get("edition"),
                    "error": error, "geo_status": geo_status()}
        _close_readers()
        _clear_cache()
        stored = _read_status_file()
        stored["downloading"] = False
        stored["edition"] = editions.get("city")
        stored["file_editions"] = editions
        stored["downloaded_at"] = _iso_now()
        stored["last_error"] = None
        _write_status_file(stored)
        return {"status": "ok", "edition": editions.get("city"),
                "error": None, "geo_status": geo_status()}
    finally:
        for path in tmp_paths:
            try:
                os.remove(path)
            except OSError:
                pass
        if lock_path:
            try:
                os.remove(lock_path)
            except OSError:
                pass
        _DOWNLOAD_LOCK.release()


def ensure_geo_databases_async(trigger: str = "startup") -> bool:
    """Enqueue a download when the database files are missing (the
    auto-download-if-missing hook). Best-effort: never raises, never
    blocks startup, no DB access. Returns True when enqueued."""
    try:
        if os.environ.get("MOSNIC_GEO_AUTODOWNLOAD") == "0":
            return False
        if "PYTEST_CURRENT_TEST" in os.environ:
            return False
        files = _files_present()
        if files.get("city") and files.get("asn"):
            return False
        if is_downloading():
            return False
        from worker.celery_app import celery_app
        celery_app.send_task("worker.celery_app.refresh_geo_data",
                             kwargs={"trigger": trigger}, queue="reports")
        return True
    except Exception:
        return False
