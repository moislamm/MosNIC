"""MISP light IOC feeds (MosNIC 1.23.0, misp-brief.md).

A LIGHT CONSUMER, not a MISP server: MosNIC downloads public
MISP-format feeds (CIRCL OSINT, botvrij.eu OSINT) plus the Spamhaus
DROP list, extracts IP / domain / CIDR indicators into one JSON
cache (``ioc_cache.json`` in REPORTS_DIR — the KEV pattern), matches
them against MosNIC's own data (finding evidence, device hostnames,
engine result rows, syslog rollups) and raises plain-language
findings (``source="misp-ioc"``). It also regenerates three static
blocklist files for OPNsense / Suricata next to the cache.

Rules that matter (brief §2-§5):

* Nothing about Mo's network is ever sent to a feed provider — the
  feeds are downloaded, matching happens locally.
* A failed feed fetch NEVER wipes the previous cache; a stale cache
  is labelled with its age everywhere it is shown.
* Private / special-use addresses (RFC1918, loopback, link-local,
  multicast, reserved, documentation ranges) are NEVER matched and
  NEVER exported.
* Warning lists are applied BEFORE matching; suppressed IOCs are
  counted, never matched. The lists are pinned to MISP
  misp-warninglists tag ``v2.4.142`` (raw-file URLs verified live at
  build time). The repo has NO list named "public-dns" (404 at the
  pinned tag, as on main) — the well-known public DNS resolver IPs
  (8.8.8.8, 1.1.1.1, ...) are covered by the small built-in
  ``KNOWN_PUBLIC_DNS_IPS`` set below instead. The Tranco top-1M list
  (``tranco``, 22 MB / 1,000,000 entries, URL verified 200) is NOT
  fetched nightly — that much data for a suppression check is
  disproportionate on a home LAN; the top-1000 list
  (``cisco_top1000``) covers the realistic false-positive surface.
* Hash IOCs are parsed and dropped with a count (D4 — MosNIC holds
  no file hashes); whole URLs are decomposed to hostnames.
* Recency: only MISP events with ``timestamp`` within
  ``ioc_event_max_age_days`` (default 730) are imported; old events
  are skipped and counted. Indicators whose newest listing is older
  than the window are evicted at save time (an IP listed in 2015 is
  almost certainly reassigned by now).
* MISP feeds are pulled incrementally by event timestamp — the
  manifest is fetched, then only event files newer than the last
  import watermark (newest-first, capped per run so the first
  bootstrap does not fetch hundreds of events in one night).
"""
from __future__ import annotations

import copy
import ipaddress
import json
import logging
import os
import re
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timedelta, timezone

logger = logging.getLogger("mosnic.ioc")

USER_AGENT = "MosNIC/1.0 (vuln-data-updater)"
FETCH_TIMEOUT_SECONDS = 30

IOC_CACHE_FILENAME = "ioc_cache.json"
CVE_WATCH_CACHE_FILENAME = "cve_watch_cache.json"
BLOCKLIST_FILENAME = "blocklist.txt"
BLOCKLIST_DOMAINS_FILENAME = "blocklist-domains.txt"
SURICATA_FILENAME = "suricata.rules"

# MISP warning lists (suppression only) — pinned release tag.
# Raw-file URLs verified live 2026-12-03 at this tag (all HTTP 200):
# rfc1918, cloudflare, google, cisco_top1000, alexa, fastly, akamai,
# tranco. Fetched nightly: the four small ones below.
WARNINGLIST_TAG = "v2.4.142"
WARNINGLIST_BASE = (
    "https://raw.githubusercontent.com/MISP/misp-warninglists/"
    f"{WARNINGLIST_TAG}/lists"
)
# (list name, what it suppresses). Sizes at the pinned tag: rfc1918
# 3 CIDRs, cloudflare 22 CIDRs, google 667 domains, cisco_top1000
# ~1,000 domains. The tranco 1M list (22 MB) is deliberately NOT in
# this list — see the module docstring.
WARNING_LISTS = (
    ("rfc1918", "private network ranges"),
    ("cloudflare", "Cloudflare IP ranges"),
    ("google", "known Google domains"),
    ("cisco_top1000", "top 1000 most-visited sites"),
)

# Well-known public DNS resolver IPs. There is no "public-dns"
# warning list in the MISP repo (404 at the pinned tag), so these
# public-resolver addresses — the ones a threat feed must never turn
# into a finding — are named here, as public facts, not feed data.
KNOWN_PUBLIC_DNS_IPS = frozenset({
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1",
    "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
})

FEEDS = {
    "circl": {
        "label": "CIRCL threat feed",
        "page": "https://www.circl.lu/doc/misp/feed-osint/",
        "manifest": "https://www.circl.lu/doc/misp/feed-osint/manifest.json",
        "event_url": "https://www.circl.lu/doc/misp/feed-osint/{uuid}.json",
        "kind": "misp",
    },
    "botvrij": {
        "label": "botvrij threat feed",
        "page": "https://www.botvrij.eu/data/feed-osint/",
        "manifest": "https://www.botvrij.eu/data/feed-osint/manifest.json",
        "event_url": "https://www.botvrij.eu/data/feed-osint/{uuid}.json",
        "kind": "misp",
    },
    "drop": {
        "label": "Spamhaus hijacked-networks list",
        "page": "https://www.spamhaus.org/drop/drop.txt",
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "kind": "drop",
    },
}
FEED_ORDER = ("circl", "botvrij", "drop")
DEFAULT_FEEDS_CONFIG = {
    "circl": {"enabled": True},
    "botvrij": {"enabled": True},
    "drop": {"enabled": True},
}
# First-run bootstrap cap: the CIRCL manifest holds 1,681 events,
# 351 of them within the default 730-day window (measured 2026-12-03).
# Newest-first with this cap means the first night imports the most
# recent 150 events and the rest follow on later nights; the summary
# says so honestly instead of fetching the whole feed at once.
MAX_EVENTS_PER_FEED_PER_RUN = 150
MAX_EVENT_BYTES = 5 * 1024 * 1024
MAX_ALERTS_PER_RUN = 5
# Syslog matcher window: rollups from the last 24 h only (the matcher
# runs nightly; older rollups were already matched on their night).
# The rollups table holds ~100k rows/day on a busy firewall, so the
# cap must cover a full day: an unordered 10k LIMIT silently skipped
# ~90% of the day's flows (a seeded Spamhaus DROP-range flow was
# never examined in live verification, 2026-12-03).
SYSLOG_MATCH_WINDOW_HOURS = 24
SYSLOG_MATCH_MAX_ROWS = 200000
# 1.30.5 NetFlow (netflow-brief.md §5.1): the flow matcher is
# written the 1.23.1 way from day one — newest-first, a 200,000-row
# window, one CIDR index for the whole window.
TRAFFIC_MATCH_WINDOW_HOURS = 24
TRAFFIC_MATCH_MAX_ROWS = 200000
ENGINE_MATCH_MAX_ROWS = 5000
# A feed whose last good fetch is older than this is "stale"
# (partial, with its age named) rather than "current".
STALE_AFTER_SECONDS = 36 * 3600
# Suricata rule ids for the generated .rules file.
SURICATA_SID_BASE = 1000001

# MISP attribute types we turn into indicators. Hash types are parsed
# and then dropped with a count (D4); anything else is skipped and
# counted (email addresses, filenames, YARA rules, ...).
_IP_TYPES = {"ip-src", "ip-dst", "ip"}
_DOMAIN_TYPES = {"domain", "hostname"}
_URL_TYPES = {"url"}
_HASH_TYPES = {"md5", "sha1", "sha256", "sha512", "ssdeep", "sha224",
               "sha384", "md5|sha1", "sha1|sha256"}

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                        r"[a-z]{2,63}\b", re.IGNORECASE)
_URL_RE = re.compile(r"https?://([^/\s:]+)", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Compact in-memory store (1.30.9 — backend memory fix).
#
# The on-disk JSON stays a dict-of-dicts (unchanged format), but the
# in-memory form was ~1,400 B/record (~175 MiB at 130k indicators:
# a dict per record, a duplicated "value" string, a feeds list, two
# date strings and a context dict each). The compact form is one
# 9-tuple per record (~268 B/record, ~33 MiB): the value IS the dict
# key (never stored twice), type/feeds are small ints, dates are
# ordinals, and family/campaign/event_info live in intern pools
# (live file, 2026-12-06: 154 distinct event_info strings across
# 130,881 records — pooling collapses that field to ~0).
#
# The store is an IMMUTABLE snapshot: readers take the reference
# returned by load_cache() and never take a lock; a reload builds a
# new store and swaps the module reference atomically. Only the
# worker's nightly step mutates anything, and it works on a plain
# dict ("builder") rebuilt from the store, never on the store
# itself (see _dict_from_store / save_cache).
#
# Readers that used to take a plain dict cache still work: every
# public reader coerces its argument with _coerce_store (a dict is
# compacted on entry; a store passes through), and find_indicator
# returns a lazy _RecordView that reads like the old record dict
# (value / type / feeds / first_seen / last_seen / context /
# c2_or_botnet) without materialising anything until asked.
# ---------------------------------------------------------------------------

_FEED_BIT = {"circl": 1, "botvrij": 2, "drop": 4}
_FEED_CODE = {"circl": 0, "botvrij": 1, "drop": 2}
_TYPE_CODE = {"ip": 0, "domain": 1, "cidr": 2}
_CODE_TYPE = ("ip", "domain", "cidr")
_FLAG_C2 = 1

# One record: (type_code, feeds_mask, primary_feed_code,
#               first_seen_ord, last_seen_ord, flags,
#               family_id, campaign_id, event_id)
# flags bit 0 = c2_or_botnet. family/campaign/event are ids into the
# store's intern pools (id 0 = None); pools live on the store.
_CACHE_LOCK = threading.Lock()
_CACHE: "IocStore | None" = None


def _date_to_ord(value) -> int:
    """A "YYYY-MM-DD" string (or an ordinal already) -> ordinal int.
    Missing / unparseable -> 0 (displays as None)."""
    if not value:
        return 0
    if isinstance(value, int):
        return value
    try:
        return datetime.strptime(str(value)[:10], "%Y-%m-%d").date().toordinal()
    except (ValueError, TypeError):
        return 0


def _ord_to_date(ord_value: int) -> str | None:
    if not ord_value:
        return None
    try:
        return date.fromordinal(int(ord_value)).isoformat()
    except (ValueError, TypeError):
        return None


def _feeds_list(mask: int, primary_code: int) -> list:
    """Feed keys for a record: the feed that FIRST listed it first
    (today's feeds[0] label, preserved exactly), then any other
    feeds in FEED_ORDER order. Empty mask -> []."""
    if not mask:
        return []
    primary = FEED_ORDER[primary_code]
    out = [primary]
    for code, key in enumerate(FEED_ORDER):
        if mask & (1 << code) and key != primary:
            out.append(key)
    return out


class IocStore:
    """Immutable compact snapshot of the IOC cache. Built once per
    load by _compact_from_dict; replaced, never mutated."""

    __slots__ = ("path", "mtime", "version", "fetched_at", "feeds",
                 "warning_lists", "suppressed_count", "size_bytes",
                 "records", "cidr_index", "feed_counts",
                 "family_pool", "campaign_pool", "event_pool",
                 "__weakref__")

    def __init__(self, *, path=None, mtime=None, version=1,
                 fetched_at=None, feeds=None, warning_lists=None,
                 suppressed_count=0, size_bytes=0, records=None,
                 cidr_index=None, feed_counts=None, family_pool=None,
                 campaign_pool=None, event_pool=None):
        self.path = path
        self.mtime = mtime
        self.version = version
        self.fetched_at = fetched_at
        self.feeds = feeds or {}
        self.warning_lists = warning_lists or {}
        self.suppressed_count = int(suppressed_count or 0)
        self.size_bytes = int(size_bytes or 0)
        self.records = records or {}
        self.cidr_index = cidr_index or []
        self.feed_counts = feed_counts or {k: 0 for k in FEED_ORDER}
        self.family_pool = family_pool or [None]
        self.campaign_pool = campaign_pool or [None]
        self.event_pool = event_pool or [None]

    def __bool__(self) -> bool:
        # A store object is always truthy (even an empty one — the
        # "never fetched" check is fetched_at, not truthiness).
        return True

    def __len__(self) -> int:
        return len(self.records)

    def get(self, name, default=None):
        """Metadata-only dict-like access, for the two external
        readers that check fetched_at (scanner/flow_listener,
        cache_age_seconds). "indicators" is deliberately NOT served
        here — materialising the plain dict would defeat the
        compaction; use find_indicator / lookup_ioc / feed_statuses."""
        if name in ("version", "fetched_at", "feeds", "warning_lists",
                    "suppressed_count", "size_bytes", "path", "mtime"):
            return getattr(self, name, default)
        if name == "indicators":
            raise KeyError(
                "IocStore has no 'indicators' dict — use "
                "find_indicator / lookup_ioc / feed_statuses")
        return default

    def count_feed(self, feed_key: str) -> int:
        """Per-feed indicator count, precomputed at build time so
        GET /ioc/status never scans 130k records."""
        return int((self.feed_counts or {}).get(feed_key) or 0)


class _RecordView:
    """Lazy dict-like view of one compact record (or of a plain
    dict record — find_indicator's legacy cidr_index path). Only
    the fields a caller actually reads are materialised, so
    matching over 130k records costs nothing per non-match."""

    __slots__ = ("_store", "_key", "_rec")

    def __init__(self, store, key, rec):
        self._store = store
        self._key = key
        self._rec = rec

    def _field(self, name):
        rec = self._rec
        if isinstance(rec, dict):
            if name == "value":
                return self._key
            if name == "context":
                return rec.get("context") or {}
            return rec.get(name)
        store = self._store
        if name == "value":
            return self._key
        if name == "type":
            return _CODE_TYPE[rec[0]]
        if name == "feeds":
            return _feeds_list(rec[1], rec[2])
        if name == "first_seen":
            return _ord_to_date(rec[3])
        if name == "last_seen":
            return _ord_to_date(rec[4])
        if name == "c2_or_botnet":
            return bool(rec[5] & _FLAG_C2)
        if name == "context":
            return {"family": store.family_pool[rec[6]],
                    "campaign": store.campaign_pool[rec[7]],
                    "event_info": store.event_pool[rec[8]]}
        return None

    def get(self, name, default=None):
        if name in ("value", "type", "feeds", "first_seen", "last_seen",
                    "c2_or_botnet", "context"):
            return self._field(name)
        return default

    def __getitem__(self, name):
        if name in ("value", "type", "feeds", "first_seen", "last_seen",
                    "c2_or_botnet", "context"):
            return self._field(name)
        raise KeyError(name)

    def __contains__(self, name):
        return name in ("value", "type", "feeds", "first_seen",
                        "last_seen", "c2_or_botnet", "context")


def _compact_from_dict(data: dict, *, path=None, mtime=None) -> IocStore:
    """Plain cache dict (on-disk shape) -> compact IocStore."""
    indicators = (data or {}).get("indicators") or {}
    family_pool: list = [None]
    campaign_pool: list = [None]
    event_pool: list = [None]
    family_ids: dict = {}
    campaign_ids: dict = {}
    event_ids: dict = {}

    def _pool_id(pool, ids, value):
        if value is None:
            return 0
        ident = ids.get(value)
        if ident is None:
            ident = len(pool)
            ids[value] = ident
            pool.append(value)
        return ident

    records: dict = {}
    feed_counts = {k: 0 for k in FEED_ORDER}
    cidr_index: list = []
    for key, rec in indicators.items():
        if not isinstance(rec, dict):
            continue
        type_code = _TYPE_CODE.get(rec.get("type"), 0)
        feeds = rec.get("feeds") or []
        mask = 0
        primary_code = 0
        for i, f in enumerate(feeds):
            if f not in _FEED_BIT:
                continue
            mask |= _FEED_BIT[f]
            if i == 0:
                primary_code = _FEED_CODE[f]
        for code, fkey in enumerate(FEED_ORDER):
            if mask & (1 << code):
                feed_counts[fkey] += 1
        ctx = rec.get("context") or {}
        records[key] = (
            type_code, mask, primary_code,
            _date_to_ord(rec.get("first_seen")),
            _date_to_ord(rec.get("last_seen")),
            _FLAG_C2 if rec.get("c2_or_botnet") else 0,
            _pool_id(family_pool, family_ids, ctx.get("family")),
            _pool_id(campaign_pool, campaign_ids, ctx.get("campaign")),
            _pool_id(event_pool, event_ids, ctx.get("event_info")),
        )
        if type_code == _TYPE_CODE["cidr"]:
            net = parse_network(key)
            if net is not None:
                cidr_index.append((net, key))
    # Longest-prefix-first, so the first containment hit is the best.
    cidr_index.sort(key=lambda nk: (-nk[0].prefixlen, nk[1]))
    warning_lists = (data or {}).get("warning_lists") or {}
    return IocStore(
        path=path, mtime=mtime, version=(data or {}).get("version") or 1,
        fetched_at=(data or {}).get("fetched_at"),
        feeds=(data or {}).get("feeds") or {},
        warning_lists=warning_lists,
        suppressed_count=(data or {}).get("suppressed_count") or 0,
        size_bytes=(data or {}).get("size_bytes") or 0,
        records=records, cidr_index=cidr_index, feed_counts=feed_counts,
        family_pool=family_pool, campaign_pool=campaign_pool,
        event_pool=event_pool)


def _dict_from_store(store: IocStore) -> dict:
    """Compact store -> plain cache dict (the BUILDER the worker's
    nightly refresh mutates). Worker-only: the transient fat dict
    lives in the worker, never in the backend or scanner. The
    feeds / warning_lists metadata are deep-copied — the builder
    mutates them, and the live store must stay immutable."""
    indicators: dict = {}
    for key, rec in store.records.items():
        view = _RecordView(store, key, rec)
        indicators[key] = {
            "value": key, "type": view["type"],
            "feeds": view["feeds"],
            "first_seen": view["first_seen"] or "",
            "last_seen": view["last_seen"] or "",
            "context": view["context"],
            "c2_or_botnet": view["c2_or_botnet"],
        }
    return {"version": store.version, "fetched_at": store.fetched_at,
            "feeds": copy.deepcopy(store.feeds),
            "warning_lists": copy.deepcopy(store.warning_lists),
            "indicators": indicators,
            "suppressed_count": store.suppressed_count,
            "size_bytes": store.size_bytes}


def _coerce_store(cache) -> IocStore:
    """Accept an IocStore (pass-through) or a plain dict cache
    (compact on entry — tests and the builder path hand dicts in).
    None -> an empty store. Anything else is a caller bug."""
    if cache is None:
        return _empty_store()
    if isinstance(cache, IocStore):
        return cache
    if isinstance(cache, dict):
        return _compact_from_dict(cache)
    raise TypeError(f"expected IocStore or dict cache, got {type(cache)}")


def _empty_store() -> IocStore:
    return IocStore(warning_lists=_empty_cache()["warning_lists"])


def _deep_size(obj, _seen=None) -> int:
    """Recursive sys.getsizeof with a seen-set (shared pool strings
    count once) — the same method the 1.30.9 sizing used."""
    if _seen is None:
        _seen = set()
    oid = id(obj)
    if oid in _seen:
        return 0
    _seen.add(oid)
    size = sys.getsizeof(obj)
    if isinstance(obj, dict):
        for k, v in obj.items():
            size += _deep_size(k, _seen) + _deep_size(v, _seen)
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for item in obj:
            size += _deep_size(item, _seen)
    return size


def _records_size(records) -> int:
    """Structural size of the compact `records` dict — no traversal
    of the 130k entries' object graph (1.30.10 fix for the
    /process-metrics inflation: the old _deep_size walk built a
    ~1M-entry id-set on every call and pushed the backend's HWM up
    ~90 MiB per call).

    The compact store shape is fixed: `records` is a dict
    `str indicator value -> 9-tuple of small ints`. So the size is:
      * sys.getsizeof(records) — the dict object itself (its table).
      * each key string, counted once (keys are distinct objects).
      * each 9-tuple, counted once (distinct objects).
      * tuple elements (ints): CPython interns ints in [-5, 256] as
        singletons, so each DISTINCT value in that range is counted
        once; ints outside it (date ordinals ~739k) are fresh objects
        per occurrence, so they are counted per occurrence. This
        mirrors exactly what _deep_size's seen-set counted, without
        building the set.
    The only deliberate divergence from the old figure: key strings
    shared between `records` and `cidr_index` are counted twice
    (~53 KB on the live cache) — negligible, and the small-attribute
    walk in cache_stats() still uses _deep_size with its own shared
    seen set.

    Any shape other than a dict of tuples-of-ints falls back to
    _deep_size (defensive — _compact_from_dict always builds the
    compact shape, so this path should never fire in production)."""
    if not isinstance(records, dict):
        return _deep_size(records)
    total = sys.getsizeof(records)
    small_ints: set = set()
    for key, rec in records.items():
        total += sys.getsizeof(key)
        if not isinstance(rec, tuple):
            return _deep_size(records)
        total += sys.getsizeof(rec)
        for value in rec:
            if not isinstance(value, int):
                return _deep_size(records)
            if -5 <= value <= 256:
                small_ints.add(value)
            else:
                total += sys.getsizeof(value)
    for value in small_ints:
        total += sys.getsizeof(value)
    return total


def cache_stats(cache=None) -> dict:
    """Size / shape of the live compact store (for the superadmin
    diagnostics endpoint). 1.30.10: the estimate is structural —
    _records_size counts the 130k-record dict from its fixed shape
    (dict table + key strings + 9-tuples + ints, small ints once,
    date ordinals per occurrence) with no object-graph traversal
    and no id-set, so calling it is ~free. The 1.30.9 traversal
    built a ~1M-entry seen-set per call and pushed the backend's
    high-water mark up ~90 MiB per call — the old docstring's claim
    ("a diagnostic cost, never on a hot path") was wrong: the
    endpoint IS the diagnostic path, and every call inflated the
    process it measured. Only the small attributes (cidr_index,
    pools, feeds, warning_lists) still go through _deep_size, with
    one shared seen set; their combined size is tiny."""
    store = _coerce_store(load_cache() if cache is None else cache)
    seen: set = set()
    total = sys.getsizeof(store)
    total += _records_size(store.records)
    for attr in ("cidr_index", "feed_counts",
                 "family_pool", "campaign_pool", "event_pool",
                 "feeds", "warning_lists"):
        total += _deep_size(getattr(store, attr), seen)
    return {"indicators": len(store.records),
            "estimated_bytes": total, "form": "compact-tuple",
            "feed_counts": dict(store.feed_counts),
            "cache_age_seconds": cache_age_seconds(store)}


# ---------------------------------------------------------------------------
# Paths + settings helpers (local copies of the vuln_updates pattern —
# this module must not import vuln_updates, which imports this module)
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _reports_dir() -> str:
    from backend.app.config import get_settings
    return get_settings().REPORTS_DIR


def ioc_cache_path() -> str:
    override = os.environ.get("IOC_CACHE_PATH")
    if override:
        return override
    return os.path.join(_reports_dir(), IOC_CACHE_FILENAME)


def cve_watch_cache_path() -> str:
    override = os.environ.get("CVE_WATCH_CACHE_PATH")
    if override:
        return override
    return os.path.join(_reports_dir(), CVE_WATCH_CACHE_FILENAME)


def export_path(filename: str) -> str:
    override = os.environ.get("IOC_EXPORT_DIR")
    if override:
        return os.path.join(override, filename)
    return os.path.join(_reports_dir(), filename)


def _get_setting(db, key: str, default: str | None = None) -> str | None:
    try:
        from backend.app.models import Setting
        row = db.query(Setting).filter(Setting.key == key).first()
        return row.value if row is not None and row.value is not None else default
    except Exception:
        return default


def _set_setting(db, key: str, value: str) -> None:
    from backend.app.models import Setting
    row = db.query(Setting).filter(Setting.key == key).first()
    if row:
        row.value = value
    else:
        db.add(Setting(key=key, value=value))
    db.commit()


def _atomic_write_json(path: str, data: dict) -> int:
    """Write JSON by temp file + os.replace (the KEV pattern).
    Returns the byte size of the file written."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + f".tmp-{os.getpid()}"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)
    return os.path.getsize(path)


def _empty_cache() -> dict:
    return {
        "version": 1,
        "fetched_at": None,
        "feeds": {},
        "warning_lists": {"fetched_at": None, "ips": [], "cidrs": [],
                          "domains": [], "counts": {}, "errors": {},
                          "note": "Warning lists never fetched."},
        "indicators": {},
        "suppressed_count": 0,
        "size_bytes": 0,
    }


def load_cache() -> IocStore:
    """The IOC cache as a compact immutable store (mtime-keyed).
    A missing / unreadable file is an empty store, never an error.
    Reload sequence (1.30.9): the fat parsed dict is converted and
    released BEFORE the new store is installed, so the transient
    peak is old store + raw text + fat dict + new store (~250 MiB
    worst case), not old dict + new dict (~390 MiB). The lock guards
    the load/swap only — readers never take it, they hold the store
    reference they were given."""
    global _CACHE
    path = ioc_cache_path()
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return _empty_store()
    with _CACHE_LOCK:
        if _CACHE is not None and _CACHE.path == path \
                and _CACHE.mtime == mtime:
            return _CACHE
        try:
            with open(path) as f:
                data = json.load(f)
            if not isinstance(data, dict) or "indicators" not in data:
                raise ValueError("not an IOC cache")
        except Exception:
            return _empty_store()
        new_store = _compact_from_dict(data, path=path, mtime=mtime)
        del data  # release the fat dict BEFORE installing the store
        _CACHE = new_store
        return new_store


def save_cache(cache) -> int:
    """Atomic save + install of the compact store. ``cache`` is the
    BUILDER plain dict (the worker's refresh path); an IocStore is
    also accepted and converted back first. Returns byte size.
    Installing the compact form directly avoids a re-parse on the
    next read."""
    global _CACHE
    builder = _dict_from_store(cache) if isinstance(cache, IocStore) else cache
    size = _atomic_write_json(ioc_cache_path(), builder)
    builder["size_bytes"] = size
    # Second write to record the size itself would churn the file;
    # instead keep the in-memory copy accurate and let the next save
    # persist it. The size is reported in the step summary either way.
    try:
        mtime = os.path.getmtime(ioc_cache_path())
    except OSError:
        mtime = None
    with _CACHE_LOCK:
        _CACHE = _compact_from_dict(builder, path=ioc_cache_path(),
                                    mtime=mtime)
    return size


def cache_age_seconds(cache: "IocStore | dict | None" = None) -> int | None:
    """Seconds since the last successful feed fetch, or None when the
    feeds were never fetched."""
    cache = cache if cache is not None else load_cache()
    fetched_at = cache.get("fetched_at") if hasattr(cache, "get") else None
    if not fetched_at:
        return None
    try:
        when = datetime.fromisoformat(str(fetched_at))
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0, int((datetime.now(timezone.utc) - when).total_seconds()))


def cache_age_text(cache: "IocStore | dict | None" = None) -> str:
    age = cache_age_seconds(cache)
    if age is None:
        return "never fetched"
    if age < 60:
        return f"{age} seconds old"
    if age < 3600:
        return f"{age // 60} minutes old"
    if age < 86400:
        return f"{age // 3600} hours old"
    return f"{age // 86400} days old"


# ---------------------------------------------------------------------------
# IP / domain classification
# ---------------------------------------------------------------------------

def parse_ip(value) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(str(value).strip())
    except (ValueError, AttributeError):
        return None


def is_public_ip(value) -> bool:
    """True only for a globally routable address. RFC1918, loopback,
    link-local, multicast, reserved, documentation and unspecified
    ranges are all non-public — never matched, never exported."""
    ip = parse_ip(value)
    if ip is None:
        return False
    return bool(ip.is_global)


def parse_network(value) -> ipaddress._BaseNetwork | None:
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False)
    except (ValueError, AttributeError):
        return None


def normalise_domain(value) -> str | None:
    """Lower-cased dotted hostname, or None when it is not one."""
    if not value:
        return None
    dom = str(value).strip().rstrip(".").lower()
    if not dom or " " in dom or "_" in dom or "/" in dom:
        return None
    if not _DOMAIN_RE.fullmatch(dom):
        return None
    return dom


def parse_feeds_config(raw) -> dict:
    """The ``ioc.feeds`` JSON blob -> {key: {"enabled": bool,
    "key": str|None}}. Empty = all feeds enabled. Raises ValueError
    on malformed JSON or an unknown feed key."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return {k: {"enabled": True, "key": None}
                for k in FEED_ORDER}
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except (ValueError, TypeError) as e:
        raise ValueError(f"ioc.feeds is not valid JSON: {e}")
    if not isinstance(data, dict):
        raise ValueError("ioc.feeds must be a JSON object")
    out: dict = {}
    for key in FEED_ORDER:
        entry = data.get(key, {"enabled": True})
        if not isinstance(entry, dict):
            raise ValueError(f"ioc.feeds.{key} must be an object")
        enabled = entry.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError(f"ioc.feeds.{key}.enabled must be true/false")
        auth_key = entry.get("key") or entry.get("auth_key") or None
        if auth_key is not None and not isinstance(auth_key, str):
            raise ValueError(f"ioc.feeds.{key}.key must be a string")
        out[key] = {"enabled": enabled, "key": auth_key}
    unknown = sorted(set(data) - set(FEED_ORDER))
    if unknown:
        raise ValueError(f"ioc.feeds has unknown feed(s): {', '.join(unknown)}")
    return out


def parse_allowlist(raw) -> dict:
    """Comma-separated ``ioc_allowlist`` -> {"ips", "cidrs",
    "domains"}. Blank entries ignored; an entry that is neither a
    valid IP/CIDR nor a domain is skipped (never fatal)."""
    out: dict = {"ips": set(), "cidrs": [], "domains": set()}
    for part in str(raw or "").split(","):
        entry = part.strip()
        if not entry:
            continue
        ip = parse_ip(entry)
        if ip is not None:
            out["ips"].add(str(ip))
            continue
        net = parse_network(entry) if "/" in entry else None
        if net is not None:
            out["cidrs"].append(net)
            continue
        dom = normalise_domain(entry)
        if dom:
            out["domains"].add(dom)
    return out


def _allowlisted(value: str, ioc_type: str, allowlist: dict) -> bool:
    if ioc_type == "domain":
        dom = normalise_domain(value)
        if not dom:
            return False
        if dom in allowlist["domains"]:
            return True
        return any(dom == d or dom.endswith("." + d)
                   for d in allowlist["domains"])
    ip = parse_ip(value)
    if ip is not None:
        if str(ip) in allowlist["ips"]:
            return True
        return any(ip.version == net.version and ip in net
                   for net in allowlist["cidrs"])
    if ioc_type == "cidr":
        net = parse_network(value)
        if net is not None:
            return _cidr_covered(net, allowlist["cidrs"])
    return False


# ---------------------------------------------------------------------------
# HTTP fetching (urllib, injectable opener for tests)
# ---------------------------------------------------------------------------

def _http_get(url: str, timeout: int = FETCH_TIMEOUT_SECONDS,
              opener=None) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    if opener is not None:
        resp = opener(req, timeout)
    else:
        resp = urllib.request.urlopen(req, timeout=timeout)
    with resp as r:
        return r.read()


def _http_get_json(url: str, timeout: int = FETCH_TIMEOUT_SECONDS,
                   opener=None, max_bytes: int | None = None) -> dict:
    raw = _http_get(url, timeout=timeout, opener=opener)
    if max_bytes is not None and len(raw) > max_bytes:
        raise ValueError(f"response too large ({len(raw)} bytes, "
                         f"cap {max_bytes})")
    return json.loads(raw.decode("utf-8"))


# ---------------------------------------------------------------------------
# Warning lists (suppression only)
# ---------------------------------------------------------------------------

def _classify_warning_entry(entry: str, sets: dict) -> None:
    """Sort one warning-list entry into the suppression sets: an IP
    or CIDR goes to ips/cidrs, a dotted name to domains (a leading
    dot means "this domain and everything under it")."""
    text = str(entry or "").strip()
    if not text:
        return
    net = parse_network(text) if "/" in text else None
    if net is not None:
        sets["cidrs"].append(str(net))
        return
    ip = parse_ip(text)
    if ip is not None:
        sets["ips"].add(str(ip))
        return
    dom = normalise_domain(text.lstrip("."))
    if dom:
        sets["domains"].add(dom)


def refresh_warning_lists(opener=None) -> tuple[dict, dict]:
    """Fetch the pinned warning lists. Returns (sets, summary) where
    sets is {"ips": set, "cidrs": [str], "domains": set} and summary
    records per-list counts + errors. A list that fails is recorded,
    never fatal — the previous cache's sets are kept by the caller."""
    sets: dict = {"ips": set(KNOWN_PUBLIC_DNS_IPS), "cidrs": [],
                  "domains": set()}
    counts: dict = {}
    errors: dict = {}
    for name, _what in WARNING_LISTS:
        url = f"{WARNINGLIST_BASE}/{name}/list.json"
        try:
            payload = _http_get_json(url, opener=opener)
            entries = payload.get("list") or []
            before = (len(sets["ips"]), len(sets["cidrs"]),
                      len(sets["domains"]))
            for entry in entries:
                _classify_warning_entry(entry, sets)
            counts[name] = len(entries)
            logger.info("Warning list %s: %d entries", name, len(entries))
        except Exception as e:
            errors[name] = str(e)[:300]
            logger.warning("Warning list %s fetch failed: %s", name, e)
    summary = {"counts": counts, "errors": errors,
               "total_ips": len(sets["ips"]),
               "total_cidrs": len(sets["cidrs"]),
               "total_domains": len(sets["domains"])}
    return sets, summary


def _suppression_sets_from_cache(cache) -> dict:
    """The stored warning-list sets, as live objects (IP strings,
    ip_network objects, domain strings)."""
    store = _coerce_store(cache)
    stored = store.warning_lists or {}
    cidrs = []
    for text in stored.get("cidrs") or []:
        net = parse_network(text)
        if net is not None:
            cidrs.append(net)
    # The well-known public DNS resolver IPs suppress even when the
    # warning lists were never fetched (no "public-dns" list exists
    # in the repo — see the module docstring).
    return {"ips": set(stored.get("ips") or []) | set(KNOWN_PUBLIC_DNS_IPS),
            "cidrs": cidrs,
            "domains": set(stored.get("domains") or [])}


def _cidr_contains(cidrs, ip) -> bool:
    """True when ``ip`` is inside any of ``cidrs`` — entries may be
    ip_network objects or plain strings (the warning-list fetch
    returns strings; the stored cache returns parsed objects).
    A v4 address is never "inside" a v6 range (and vice versa)."""
    for entry in cidrs or []:
        net = entry if isinstance(entry, (ipaddress.IPv4Network,
                                          ipaddress.IPv6Network)) \
            else parse_network(entry)
        if net is not None and net.version == ip.version and ip in net:
            return True
    return False


def _cidr_covered(net, cidrs) -> bool:
    """True when ``net`` is inside (or equal to) any of ``cidrs`` —
    same-version only; mixing v4/v6 raises in ipaddress, so the
    version check comes first."""
    for entry in cidrs or []:
        other = entry if isinstance(
            entry, (ipaddress.IPv4Network, ipaddress.IPv6Network)) \
            else parse_network(entry)
        if other is not None and other.version == net.version \
                and (net.subnet_of(other) or net == other):
            return True
    return False


def is_suppressed(value: str, ioc_type: str, suppression: dict) -> bool:
    """True when a value is on a warning list (public DNS, RFC1918,
    Cloudflare ranges, Google domains, top sites)."""
    if ioc_type == "domain":
        dom = normalise_domain(value)
        if not dom:
            return False
        if dom in suppression["domains"]:
            return True
        return any(dom.endswith("." + d) for d in suppression["domains"])
    ip = parse_ip(value)
    if ip is not None:
        if str(ip) in suppression["ips"]:
            return True
        return _cidr_contains(suppression["cidrs"], ip)
    if ioc_type == "cidr":
        net = parse_network(value)
        if net is not None:
            return _cidr_covered(net, suppression["cidrs"])
    return False


# ---------------------------------------------------------------------------
# Feed parsing
# ---------------------------------------------------------------------------

def _context_from_tags(tags) -> dict:
    """Plain-words context from MISP tags — no MISP jargon survives:
    a threat-actor galaxy value becomes the campaign, a malware
    galaxy / malware-category value becomes the family, and any
    C2 / botnet marker sets c2_or_botnet. The raw tag strings are
    never stored."""
    family = None
    campaign = None
    c2_or_botnet = False
    for tag in tags or []:
        name = str((tag or {}).get("name") or "")
        if not name:
            continue
        lowered = name.lower()
        if "botnet" in lowered:
            c2_or_botnet = True
        m = re.match(r'misp-galaxy:threat-actor="([^"]+)"', name)
        if m:
            campaign = campaign or m.group(1)
            continue
        m = re.match(r'misp-galaxy:malware="([^"]+)"', name)
        if m:
            family = family or m.group(1)
            continue
        m = re.match(
            r'malware_classification:malware-category="([^"]+)"', name)
        if m:
            value = m.group(1)
            if value.upper() == "C2":
                c2_or_botnet = True
            elif family is None:
                family = value
            continue
        m = re.match(r'circl:incident-classification="([^"]+)"', name)
        if m and "botnet" in m.group(1).lower():
            c2_or_botnet = True
    return {"family": family, "campaign": campaign,
            "c2_or_botnet": c2_or_botnet}


def _merge_indicator(indicators: dict, value: str, ioc_type: str,
                     feed_key: str, first_seen: str, last_seen: str,
                     context: dict, event_info: str) -> None:
    """Merge one indicator into the cache dict (idempotent — a
    re-fetched event re-merges the same values)."""
    key = value if ioc_type != "domain" else value.lower()
    rec = indicators.get(key)
    ctx = {"family": context.get("family"),
           "campaign": context.get("campaign"),
           "event_info": event_info or None}
    if rec is None:
        indicators[key] = {
            "value": key, "type": ioc_type, "feeds": [feed_key],
            "first_seen": first_seen, "last_seen": last_seen,
            "context": ctx,
            "c2_or_botnet": bool(context.get("c2_or_botnet")),
        }
        return
    if feed_key not in rec["feeds"]:
        rec["feeds"].append(feed_key)
    if first_seen and (not rec.get("first_seen")
                       or first_seen < rec["first_seen"]):
        rec["first_seen"] = first_seen
    if last_seen and (not rec.get("last_seen")
                      or last_seen > rec["last_seen"]):
        rec["last_seen"] = last_seen
    old_ctx = rec.get("context") or {}
    for field in ("family", "campaign", "event_info"):
        if not old_ctx.get(field) and ctx.get(field):
            old_ctx[field] = ctx[field]
    rec["context"] = old_ctx
    if context.get("c2_or_botnet"):
        rec["c2_or_botnet"] = True


def parse_misp_event(payload: dict, feed_key: str) -> dict:
    """Extract indicators from one MISP event JSON (``{"Event": ...}``
    or a bare event dict). Returns {"indicators": [(value, type,
    first_seen, last_seen, context, event_info)], "hash_dropped":
    int, "skipped_other": int, "no_indicators": bool}. URLs are
    decomposed to hostnames; hashes are counted and dropped (D4);
    anything else is skipped and counted. No network access here —
    pure parsing, unit-tested against a canned real CIRCL event."""
    event = payload.get("Event") if isinstance(payload, dict) else None
    if not isinstance(event, dict):
        event = payload if isinstance(payload, dict) else {}
    date = str(event.get("date") or "")
    try:
        ts = int(event.get("timestamp") or 0)
    except (TypeError, ValueError):
        ts = 0
    if not date and ts:
        date = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")
    info = str(event.get("info") or "")
    context = _context_from_tags(event.get("Tag") or [])
    attributes: list = list(event.get("Attribute") or [])
    for obj in event.get("Object") or []:
        if isinstance(obj, dict):
            attributes.extend(obj.get("Attribute") or [])
    indicators: list = []
    hash_dropped = 0
    skipped_other = 0
    for attr in attributes:
        if not isinstance(attr, dict):
            continue
        raw_type = str(attr.get("type") or "").strip()
        raw_value = str(attr.get("value") or "").strip()
        if not raw_type or not raw_value:
            continue
        # Composite types ("domain|ip", "ip-dst|port"): split both.
        if "|" in raw_type:
            parts_t = raw_type.split("|")
            parts_v = raw_value.split("|")
            if len(parts_t) != len(parts_v):
                skipped_other += 1
                continue
            for sub_t, sub_v in zip(parts_t, parts_v):
                _add_misp_attribute(
                    indicators, sub_t.strip(), sub_v.strip(), feed_key,
                    date, context, info)
            continue
        added, kind = _add_misp_attribute(
            indicators, raw_type, raw_value, feed_key, date, context, info)
        if kind == "hash":
            hash_dropped += 1
        elif not added:
            skipped_other += 1
    return {"indicators": indicators, "hash_dropped": hash_dropped,
            "skipped_other": skipped_other,
            "no_indicators": not indicators}


def _add_misp_attribute(indicators: list, attr_type: str, value: str,
                        feed_key: str, date: str, context: dict,
                        info: str) -> tuple[bool, str]:
    """Append one parsed attribute to ``indicators``. Returns
    (added, kind) where kind is ip/domain/cidr/hash/other."""
    low = attr_type.lower()
    if low in _HASH_TYPES:
        return False, "hash"
    if low in _IP_TYPES:
        ip = parse_ip(value)
        if ip is None or not is_public_ip(value):
            return False, "other"
        indicators.append((str(ip), "ip", date, date, context, info))
        return True, "ip"
    if low in _DOMAIN_TYPES:
        dom = normalise_domain(value)
        if not dom:
            return False, "other"
        indicators.append((dom, "domain", date, date, context, info))
        return True, "domain"
    if low in _URL_TYPES:
        try:
            host = urllib.parse.urlparse(value).hostname
        except ValueError:
            host = None
        dom = normalise_domain(host) if host else None
        if not dom:
            return False, "other"
        indicators.append((dom, "domain", date, date, context, info))
        return True, "domain"
    if low in ("ip-src|port", "ip-dst|port"):
        return False, "other"
    return False, "other"


def parse_drop_text(text: str) -> dict:
    """Parse the Spamhaus DROP file: one CIDR + SBL reference per
    line, ``;`` comment lines. Returns {"cidrs": [str], "lines": int,
    "skipped": int}. Only public ranges are kept — a private range
    in the file would be a data error, never an export."""
    cidrs: list = []
    skipped = 0
    lines = 0
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        lines += 1
        first = line.split(";", 1)[0].strip().split()[0] if line.split(";", 1)[0].strip() else ""
        net = parse_network(first)
        if net is None:
            skipped += 1
            continue
        if not net.is_global:
            skipped += 1
            continue
        cidrs.append(str(net))
    return {"cidrs": cidrs, "lines": lines, "skipped": skipped}


# ---------------------------------------------------------------------------
# Feed refresh (one MISP feed / DROP / warning lists)
# ---------------------------------------------------------------------------

def _feed_count(cache, feed_key: str) -> int:
    if isinstance(cache, IocStore):
        return cache.count_feed(feed_key)
    return sum(1 for rec in ((cache or {}).get("indicators") or {}).values()
               if feed_key in (rec.get("feeds") or []))


def refresh_misp_feed(feed_key: str, cache: dict, max_age_days: int,
                      suppression: dict, opener=None,
                      now_ts: float | None = None) -> dict:
    """Fetch one MISP feed incrementally: manifest, then only event
    files newer than the stored watermark and within the recency
    window, newest-first, capped per run. A failed fetch never wipes
    the previous cache — the error is recorded and the old indicators
    stay. Returns a per-feed summary."""
    spec = FEEDS[feed_key]
    now_ts = now_ts if now_ts is not None else time.time()
    cutoff_ts = now_ts - max_age_days * 86400
    cutoff_date = datetime.fromtimestamp(cutoff_ts, timezone.utc).strftime("%Y-%m-%d")
    feed_state = cache.setdefault("feeds", {}).setdefault(feed_key, {})
    watermark = int(feed_state.get("last_event_timestamp") or 0)
    result: dict = {"key": feed_key, "label": spec["label"],
                    "status": "failed", "error": None, "count": 0,
                    "events_imported": 0, "events_skipped_old": 0,
                    "events_failed": 0, "events_capped": 0,
                    "indicators_added": 0, "hash_dropped": 0,
                    "suppressed": 0, "fetched_at": None}
    try:
        manifest = _http_get_json(spec["manifest"], opener=opener)
    except Exception as e:
        result["error"] = f"manifest fetch failed: {e}"[:500]
        feed_state["error"] = result["error"]
        logger.warning("IOC feed %s manifest failed: %s", feed_key, e)
        result["count"] = _feed_count(cache, feed_key)
        return result
    if not isinstance(manifest, dict):
        result["error"] = "manifest is not a JSON object"
        feed_state["error"] = result["error"]
        result["count"] = _feed_count(cache, feed_key)
        return result
    candidates = []
    for uuid, entry in manifest.items():
        if not isinstance(entry, dict):
            continue
        try:
            ts = int(entry.get("timestamp") or 0)
        except (TypeError, ValueError):
            continue
        if ts < cutoff_ts:
            result["events_skipped_old"] += 1
            continue
        if ts <= watermark:
            continue
        candidates.append((ts, str(uuid)))
    candidates.sort(reverse=True)
    if len(candidates) > MAX_EVENTS_PER_FEED_PER_RUN:
        result["events_capped"] = (len(candidates)
                                   - MAX_EVENTS_PER_FEED_PER_RUN)
        candidates = candidates[:MAX_EVENTS_PER_FEED_PER_RUN]
    indicators = cache.setdefault("indicators", {})
    before_total = len(indicators)
    processed_ts: list[int] = []
    for ts, uuid in candidates:
        url = spec["event_url"].format(uuid=uuid)
        try:
            payload = _http_get_json(url, opener=opener,
                                     max_bytes=MAX_EVENT_BYTES)
        except Exception as e:
            result["events_failed"] += 1
            logger.warning("IOC feed %s event %s failed: %s",
                           feed_key, uuid, e)
            continue
        try:
            parsed = parse_misp_event(payload, feed_key)
        except Exception as e:
            result["events_failed"] += 1
            logger.warning("IOC feed %s event %s parse failed: %s",
                           feed_key, uuid, e)
            continue
        result["events_imported"] += 1
        result["hash_dropped"] += parsed["hash_dropped"]
        processed_ts.append(ts)
        for value, ioc_type, first_seen, last_seen, ctx, info in parsed["indicators"]:
            if is_suppressed(value, ioc_type, suppression):
                result["suppressed"] += 1
                continue
            _merge_indicator(indicators, value, ioc_type, feed_key,
                             first_seen or "", last_seen or "", ctx, info)
    result["indicators_added"] = len(indicators) - before_total
    # Watermark: the oldest event actually processed this run, so
    # events between the watermark and the cap are retried next run
    # instead of being skipped forever. Failed events sit above the
    # watermark and are retried too.
    if processed_ts:
        feed_state["last_event_timestamp"] = min(processed_ts)
    fetched_at = _now_iso()
    feed_state["fetched_at"] = fetched_at
    feed_state["error"] = None
    feed_state["events_imported"] = result["events_imported"]
    feed_state["events_skipped_old"] = result["events_skipped_old"]
    result["fetched_at"] = fetched_at
    result["count"] = _feed_count(cache, feed_key)
    result["status"] = "ok"
    if result["events_failed"]:
        result["status"] = "partial"
        result["error"] = (f"{result['events_failed']} event file(s) "
                           "failed to fetch or parse; previous cache kept")
    return result


def refresh_drop_feed(cache: dict, suppression: dict, opener=None) -> dict:
    """Fetch the Spamhaus DROP file and replace the stored DROP CIDRs
    (only on success — a failed fetch keeps the previous ranges).
    Returns a per-feed summary."""
    spec = FEEDS["drop"]
    feed_state = cache.setdefault("feeds", {}).setdefault("drop", {})
    result: dict = {"key": "drop", "label": spec["label"],
                    "status": "failed", "error": None, "count": 0,
                    "lines": 0, "skipped": 0, "suppressed": 0,
                    "fetched_at": None}
    try:
        raw = _http_get(spec["url"], opener=opener)
        parsed = parse_drop_text(raw.decode("utf-8", errors="replace"))
    except Exception as e:
        result["error"] = f"DROP fetch failed: {e}"[:500]
        feed_state["error"] = result["error"]
        logger.warning("IOC DROP fetch failed: %s", e)
        result["count"] = _feed_count(cache, "drop")
        return result
    fetched_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    indicators = cache.setdefault("indicators", {})
    # Replace ONLY the DROP ranges (a range listed by two feeds keeps
    # its other feed tag — in practice DROP ranges are CIDRs and MISP
    # attributes are single IPs, so this is a clean swap).
    for key in [k for k, rec in indicators.items()
                if rec.get("type") == "cidr"
                and rec.get("feeds") == ["drop"]]:
        del indicators[key]
    for cidr in parsed["cidrs"]:
        if is_suppressed(cidr, "cidr", suppression):
            result["suppressed"] += 1
            continue
        _merge_indicator(indicators, cidr, "cidr", "drop",
                         fetched_date, fetched_date,
                         {"family": None, "campaign": None,
                          "c2_or_botnet": False},
                         "Spamhaus DROP — hijacked network ranges")
    result["lines"] = parsed["lines"]
    result["skipped"] = parsed["skipped"]
    fetched_at = _now_iso()
    feed_state["fetched_at"] = fetched_at
    feed_state["error"] = None
    result["fetched_at"] = fetched_at
    result["count"] = _feed_count(cache, "drop")
    result["status"] = "ok"
    return result


def _evict_old_indicators(cache: dict, max_age_days: int) -> int:
    """Drop MISP indicators whose newest listing predates the recency
    window (an IP listed years ago is almost certainly reassigned).
    DROP ranges are refreshed by their own fetch, not evicted here —
    their last_seen is the fetch date. Returns the evicted count."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=max_age_days)
              ).strftime("%Y-%m-%d")
    indicators = cache.get("indicators") or {}
    evicted = 0
    for key in list(indicators):
        rec = indicators[key]
        if "drop" in (rec.get("feeds") or []):
            continue
        if (rec.get("last_seen") or "") < cutoff:
            del indicators[key]
            evicted += 1
    return evicted


# ---------------------------------------------------------------------------
# Severity, lookup, exports
# ---------------------------------------------------------------------------

def severity_for(indicator: dict, match_kind: str) -> str:
    """MosNIC assigns the severity from the fact (brief §3.1). No
    Low / Info IOC findings exist — a match weaker than Medium is
    not a match."""
    feeds = indicator.get("feeds") or []
    if indicator.get("c2_or_botnet") or len(feeds) >= 2:
        return "critical"
    if match_kind == "cidr":
        return "high"
    if match_kind == "suffix":
        return "medium"
    return "high"


def find_indicator(cache, value: str, ioc_type: str,
                   cidr_index=None):
    """(indicator view, match_kind) for one IP or domain, or
    (None, None). IP: exact, then CIDR containment (longest prefix
    wins, from the store's prebuilt index — no per-call scan).
    Domain: exact, then parent-domain suffix by label walk (the
    longest listed parent wins). ``cidr_index`` is kept for
    call-site compatibility: a caller-supplied [(network, key |
    view | plain record)] list is used instead of the store index.
    The returned indicator is a lazy _RecordView — it reads like
    the old record dict (value / type / feeds / first_seen /
    last_seen / context / c2_or_botnet)."""
    store = _coerce_store(cache)
    if ioc_type == "ip":
        ip = parse_ip(value)
        if ip is None:
            return None, None
        rec = store.records.get(str(ip))
        if rec is not None and rec[0] == _TYPE_CODE["ip"]:
            return _RecordView(store, str(ip), rec), "exact"
        if cidr_index is not None:
            best = None
            best_len = -1
            for net, entry in cidr_index:
                if ip.version == net.version and ip in net \
                        and net.prefixlen > best_len:
                    best, best_len = entry, net.prefixlen
            if best is None:
                return None, None
            if isinstance(best, _RecordView):
                return best, "cidr"
            if isinstance(best, str):
                brec = store.records.get(best)
                if brec is None:
                    return None, None
                return _RecordView(store, best, brec), "cidr"
            if isinstance(best, dict):
                return _RecordView(None, best.get("value"), best), "cidr"
            return None, None
        for net, key in store.cidr_index:
            if ip.version == net.version and ip in net:
                return _RecordView(store, key, store.records[key]), "cidr"
        return None, None
    if ioc_type == "domain":
        dom = normalise_domain(value)
        if not dom:
            return None, None
        rec = store.records.get(dom)
        if rec is not None and rec[0] == _TYPE_CODE["domain"]:
            return _RecordView(store, dom, rec), "exact"
        labels = dom.split(".")
        for i in range(1, len(labels)):
            parent = ".".join(labels[i:])
            prec = store.records.get(parent)
            if prec is not None and prec[0] == _TYPE_CODE["domain"]:
                return _RecordView(store, parent, prec), "suffix"
        return None, None
    return None, None


def _match_dict(indicator: dict, match_kind: str) -> dict:
    ctx = indicator.get("context") or {}
    return {
        "value": indicator.get("value"),
        "type": indicator.get("type"),
        "feeds": list(indicator.get("feeds") or []),
        "first_seen": indicator.get("first_seen"),
        "last_seen": indicator.get("last_seen"),
        "context": {"family": ctx.get("family"),
                    "campaign": ctx.get("campaign"),
                    "event_info": ctx.get("event_info")},
        "severity": severity_for(indicator, match_kind),
        "match": match_kind,
    }


def lookup_ioc(cache, *, ip: str | None = None,
               domain: str | None = None,
               allowlist: dict | None = None) -> dict:
    """Answer one IP / domain against the LOCAL cache only — no
    per-lookup call to any provider. ``note`` is a top-level
    string (or null): private addresses, public DNS resolvers,
    warning-listed and allowlisted values are never matched and the
    note says why in plain words. Accepts a store or a plain dict
    cache (dicts are compacted once, on entry)."""
    store = _coerce_store(cache)
    age = cache_age_seconds(store)
    allowlist = allowlist or {"ips": set(), "cidrs": [], "domains": set()}
    suppression = _suppression_sets_from_cache(store)
    if ip is not None:
        if not is_public_ip(ip):
            return {"found": False, "matches": [],
                    "note": (f"{ip} is a private or special-use address — "
                             "private addresses are never matched"),
                    "cache_age_seconds": age}
        if str(parse_ip(ip)) in KNOWN_PUBLIC_DNS_IPS:
            return {"found": False, "matches": [],
                    "note": f"{ip} is a public DNS resolver",
                    "cache_age_seconds": age}
        if is_suppressed(ip, "ip", suppression):
            return {"found": False, "matches": [],
                    "note": (f"{ip} is on a known-good list and is never "
                             "matched"),
                    "cache_age_seconds": age}
        if _allowlisted(ip, "ip", allowlist):
            return {"found": False, "matches": [],
                    "note": (f"{ip} is on your allowlist and is never "
                             "matched"),
                    "cache_age_seconds": age}
        rec, kind = find_indicator(store, ip, "ip")
        if rec is None:
            return {"found": False, "matches": [], "note": None,
                    "cache_age_seconds": age}
        return {"found": True, "matches": [_match_dict(rec, kind)],
                "note": None, "cache_age_seconds": age}
    dom = normalise_domain(domain)
    if dom is None:
        return {"found": False, "matches": [],
                "note": "That is not a valid domain name",
                "cache_age_seconds": age}
    if is_suppressed(dom, "domain", suppression):
        return {"found": False, "matches": [],
                "note": (f"{dom} is on a known-good list and is never "
                         "matched"),
                "cache_age_seconds": age}
    if _allowlisted(dom, "domain", allowlist):
        return {"found": False, "matches": [],
                "note": (f"{dom} is on your allowlist and is never "
                         "matched"),
                "cache_age_seconds": age}
    rec, kind = find_indicator(store, dom, "domain")
    if rec is None:
        return {"found": False, "matches": [], "note": None,
                "cache_age_seconds": age}
    return {"found": True, "matches": [_match_dict(rec, kind)],
            "note": None, "cache_age_seconds": age}


def _merged_intervals(nets):
    """({version: [(lo, hi), ...] disjoint}, {version: [lo, ...]})
    for bisect containment checks. Boolean verdicts only need ANY
    containing net, so merging overlapping intervals is exact."""
    merged: dict = {}
    for net in nets or []:
        if net is None:
            continue
        merged.setdefault(net.version, []).append(
            (int(net.network_address), int(net.broadcast_address)))
    starts: dict = {}
    for version, ranges in merged.items():
        ranges.sort()
        disjoint = []
        for lo, hi in ranges:
            if disjoint and lo <= disjoint[-1][1] + 1:
                if hi > disjoint[-1][1]:
                    disjoint[-1] = (disjoint[-1][0], hi)
            else:
                disjoint.append((lo, hi))
        merged[version] = disjoint
        starts[version] = [lo for lo, _hi in disjoint]
    return merged, starts


def _in_intervals(merged, starts, parsed) -> bool:
    import bisect as _bisect
    ranges = merged.get(parsed.version) or []
    idx = _bisect.bisect_right(starts.get(parsed.version) or [],
                               int(parsed)) - 1
    return bool(idx >= 0 and int(parsed) <= ranges[idx][1])


def lookup_ips_bulk(cache, ips) -> dict:
    """{ip: True if IOC-listed} for many IPs at once (1.30.16).

    Same verdict semantics as lookup_ioc(ip=...) — private/DNS/
    suppressed addresses never match — but everything is built
    ONCE and CIDR containment is a bisect over merged intervals.
    The per-IP path scans ~1.8k IOC CIDRs plus the warning-list
    CIDRs for every address; over the topology map's ~4.5k
    endpoints that blocked the backend for seconds and tripped
    its health check (profiled live 2026-12-07)."""
    store = _coerce_store(cache)
    suppression = _suppression_sets_from_cache(store)
    supp_merged, supp_starts = _merged_intervals(suppression["cidrs"])
    ioc_merged, ioc_starts = _merged_intervals(
        [net for net, _key in store.cidr_index or []])
    out = {}
    for ip in ips:
        parsed = parse_ip(ip)
        if parsed is None or not parsed.is_global:
            out[ip] = False
            continue
        text = str(parsed)
        if text in KNOWN_PUBLIC_DNS_IPS or text in suppression["ips"]:
            out[ip] = False
            continue
        if _in_intervals(supp_merged, supp_starts, parsed):
            out[ip] = False
            continue
        rec = store.records.get(text)
        if rec is not None and rec[0] == _TYPE_CODE["ip"]:
            out[ip] = True
            continue
        out[ip] = _in_intervals(ioc_merged, ioc_starts, parsed)
    return out

def feed_statuses(cache, step: dict | None = None) -> list[dict]:
    """One status row per IOC feed for GET /ioc/status and the
    Updates table. Status vocabulary is the existing one (current /
    failed / never_run / partial) — a stale cache is "partial" with
    its age named in the note. Per-feed counts come from the
    store's precomputed feed_counts (no record scan)."""
    store = _coerce_store(cache)
    feeds = store.feeds or {}
    step_feeds = (step or {}).get("feeds") or {} if isinstance(step, dict) else {}
    rows: list[dict] = []
    for key in FEED_ORDER:
        spec = FEEDS[key]
        state = feeds.get(key) or {}
        step_state = step_feeds.get(key) or {}
        fetched_at = state.get("fetched_at")
        error = state.get("error") or step_state.get("error")
        count = state.get("count")
        if count is None:
            count = store.count_feed(key)
        if not step and not fetched_at:
            status, note = "never_run", (
                "No fetch has run yet — the first nightly run is at "
                "03:00, or press “Update now”.")
        elif error and not fetched_at:
            status, note = "failed", error
        elif error:
            status, note = "failed", error
        elif fetched_at:
            age = cache_age_seconds({"fetched_at": fetched_at})
            if age is not None and age > STALE_AFTER_SECONDS:
                status = "partial"
                note = (f"Cache is {cache_age_text({'fetched_at': fetched_at})} "
                        f"— last fetched {fetched_at}.")
            else:
                status = "current"
                note = (f"{count:,} indicator(s) from this feed."
                        if isinstance(count, int) else "")
        else:
            status, note = "never_run", "No fetch has run yet."
        if step_state.get("events_capped"):
            note += (f" First-run bootstrap: {step_state['events_capped']} "
                     "older event(s) still to import on later nights.")
        rows.append({"key": key, "label": spec["label"],
                     "fetched_at": fetched_at, "count": count,
                     "status": status, "note": note, "error": error})
    return rows


def _exportable_indicators(cache, enabled_feeds: set,
                           allowlist: dict, device_ips: set,
                           device_hostnames: set,
                           owned_domains: set) -> list:
    """Indicators that may go into the blocklist exports: from an
    enabled feed, passed warning-list suppression, not allowlisted,
    public, and never one of Mo's own devices / hostnames / owned
    domains. Returns lazy _RecordViews (one per passing record)."""
    store = _coerce_store(cache)
    suppression = _suppression_sets_from_cache(store)
    enabled_mask = 0
    for f in enabled_feeds or ():
        enabled_mask |= _FEED_BIT.get(f, 0)
    out: list = []
    for key, rec in store.records.items():
        if not (rec[1] & enabled_mask):
            continue
        view = _RecordView(store, key, rec)
        feeds = view["feeds"]
        value = key
        ioc_type = view["type"]
        if ioc_type not in ("ip", "domain", "cidr"):
            continue
        if is_suppressed(value, ioc_type, suppression):
            continue
        if _allowlisted(value, ioc_type, allowlist):
            continue
        if ioc_type in ("ip", "cidr"):
            if ioc_type == "ip":
                if not is_public_ip(value) or value in device_ips:
                    continue
            else:
                net = parse_network(value)
                if net is None or not net.is_global:
                    continue
        else:
            dom = normalise_domain(value)
            if not dom or dom in device_hostnames:
                continue
            if any(dom == d or dom.endswith("." + d)
                   for d in owned_domains):
                continue
        out.append(view)
    out.sort(key=lambda r: (r["type"], r["value"]))
    return out


def _export_header(cache, feed_rows: list[dict],
                   counts: dict) -> list[str]:
    age = cache_age_seconds(cache)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if age is None:
        age_text = "no data yet — feeds never fetched"
    elif age > STALE_AFTER_SECONDS:
        age_text = f"STALE — cache is {cache_age_text(cache)}"
    else:
        age_text = f"cache age: {cache_age_text(cache)}"
    lines = [
        "# MosNIC blocklist — known bad addresses from threat feeds",
        f"# Generated: {generated} ({age_text})",
    ]
    for row in feed_rows:
        lines.append(f"# {row['label']}: "
                     f"{row['count'] if isinstance(row.get('count'), int) else 0} "
                     f"indicator(s), status {row['status']}")
    lines.append("# Only addresses from enabled feeds that passed the "
                 "known-good checks. Never includes devices on your own "
                 "network.")
    if not counts.get("ip") and not counts.get("domain"):
        lines.append("# no data yet — feeds never fetched")
    return lines


def generate_exports(cache, *, enabled_feeds: set,
                     allowlist: dict, device_ips: set,
                     device_hostnames: set, owned_domains: set) -> dict:
    """Regenerate the three static export files next to the cache
    (never per-request). Returns {"files": {name: {"path", "lines"}},
    "counts": {...}}. On feed-fetch failure the previous cache is
    served (stale, labelled); the files are only ever empty when the
    feeds were never fetched."""
    store = _coerce_store(cache)
    feed_rows = feed_statuses(store)
    recs = _exportable_indicators(store, enabled_feeds, allowlist,
                                  device_ips, device_hostnames,
                                  owned_domains)
    ips = [r for r in recs if r["type"] in ("ip", "cidr")]
    domains = [r for r in recs if r["type"] == "domain"]
    counts = {"ip": len(ips), "domain": len(domains),
              "total": len(recs)}
    header = _export_header(store, feed_rows, counts)
    # blocklist.txt — one IP or CIDR per line.
    txt_lines = header + [r["value"] for r in ips]
    _write_text_atomic(export_path(BLOCKLIST_FILENAME),
                       "\n".join(txt_lines) + "\n")
    # blocklist-domains.txt — one domain per line.
    dom_lines = header + [r["value"] for r in domains]
    _write_text_atomic(export_path(BLOCKLIST_DOMAINS_FILENAME),
                       "\n".join(dom_lines) + "\n")
    # suricata.rules — one bidirectional drop rule per IP/CIDR and
    # one dns.query rule per domain, each naming its feed.
    sid = SURICATA_SID_BASE
    rule_lines = [
        "# MosNIC Suricata rules — known bad addresses from threat feeds",
        f"# Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')} "
        f"({cache_age_text(cache)})",
    ]
    for rec in ips:
        feeds = rec.get("feeds") or []
        label = FEEDS[feeds[0]]["label"] if feeds and feeds[0] in FEEDS \
            else "threat feed"
        page = FEEDS[feeds[0]]["page"] if feeds and feeds[0] in FEEDS \
            else ""
        rule_lines.append(
            f"drop ip {rec['value']} any <> any any "
            f"(msg:\"MosNIC IOC {rec['value']} from {label}\"; "
            f"reference:{page}; classtype:trojan-activity; "
            f"sid:{sid}; rev:1;)")
        sid += 1
    for rec in domains:
        feeds = rec.get("feeds") or []
        label = FEEDS[feeds[0]]["label"] if feeds and feeds[0] in FEEDS \
            else "threat feed"
        page = FEEDS[feeds[0]]["page"] if feeds and feeds[0] in FEEDS \
            else ""
        rule_lines.append(
            f"drop dns any any -> any 53 "
            f"(msg:\"MosNIC IOC domain {rec['value']} from {label}\"; "
            f"dns.query; content:\"{rec['value']}\"; nocase; "
            f"reference:{page}; sid:{sid}; rev:1;)")
        sid += 1
    _write_text_atomic(export_path(SURICATA_FILENAME),
                       "\n".join(rule_lines) + "\n")
    return {"files": {
                BLOCKLIST_FILENAME: {"path": export_path(BLOCKLIST_FILENAME),
                                     "lines": len(txt_lines)},
                BLOCKLIST_DOMAINS_FILENAME: {
                    "path": export_path(BLOCKLIST_DOMAINS_FILENAME),
                    "lines": len(dom_lines)},
                SURICATA_FILENAME: {"path": export_path(SURICATA_FILENAME),
                                    "lines": len(rule_lines)}},
            "counts": counts}


def _write_text_atomic(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + f".tmp-{os.getpid()}"
    with open(tmp, "w") as f:
        f.write(text)
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# Token (OPNsense / Suricata fetch auth)
# ---------------------------------------------------------------------------

def get_blocklist_token(db) -> str | None:
    token = _get_setting(db, "ioc_blocklist_token", "") or ""
    return token or None


def ensure_blocklist_token(db) -> str:
    """The per-install random token, generated lazily on first enable
    (never logged, never in a report). Returns the stored token."""
    token = get_blocklist_token(db)
    if token:
        return token
    token = secrets.token_urlsafe(32)
    _set_setting(db, "ioc_blocklist_token", token)
    return token


def rotate_blocklist_token(db) -> str:
    token = secrets.token_urlsafe(32)
    _set_setting(db, "ioc_blocklist_token", token)
    return token


def token_matches(db, candidate: str | None) -> bool:
    """Constant-time token comparison. A missing stored token never
    matches (the endpoints 401 until a token exists)."""
    stored = get_blocklist_token(db)
    if not stored or not candidate:
        return False
    return secrets.compare_digest(str(candidate), stored)


# ---------------------------------------------------------------------------
# Matcher — MosNIC's own data against the local cache
# ---------------------------------------------------------------------------

def extract_indicators_from_text(text: str) -> tuple[list[str], list[str]]:
    """(public IPs, domains) found in free text (finding reference /
    matched_at). Private addresses are dropped here — they are never
    matched, so there is no point carrying them."""
    text = text or ""
    ips: list[str] = []
    for raw in _IP_RE.findall(text):
        ip = parse_ip(raw)
        if ip is not None and is_public_ip(raw) and str(ip) not in ips:
            ips.append(str(ip))
    domains: list[str] = []
    for raw in _DOMAIN_RE.findall(text):
        dom = normalise_domain(raw)
        if dom and dom not in domains:
            domains.append(dom)
    for host in _URL_RE.findall(text):
        dom = normalise_domain(host)
        if dom and dom not in domains:
            domains.append(dom)
    return ips, domains


def _first_seen_display(first_seen) -> str:
    """An ISO date string OR a compact-store ordinal -> '14 August
    2026'. Unknown -> 'date unknown'."""
    if not first_seen:
        return "date unknown"
    if isinstance(first_seen, int):
        try:
            return date.fromordinal(first_seen).strftime("%-d %B %Y")
        except ValueError:
            return str(first_seen)
    try:
        return datetime.strptime(first_seen, "%Y-%m-%d").strftime("%-d %B %Y")
    except ValueError:
        return first_seen


def _feed_label(feed_key: str) -> str:
    return FEEDS.get(feed_key, {}).get("label", feed_key)


def _finding_texts(indicator: dict, match_kind: str, origin: str,
                   origin_detail: str | None = None,
                   seen_value: str | None = None) -> dict:
    """Plain-words name / summary / remediation for one match. No
    MISP jargon ("event", "attribute", "galaxy", "tag") appears in
    any of these; campaign / family are translated, and a CIDR
    match says honestly that the address is inside a listed range.
    ``seen_value`` is what MosNIC actually saw (the subdomain, or
    the IP inside a listed range); the indicator's own value is the
    listed parent / range."""
    value = indicator["value"]
    seen = seen_value or value
    ioc_type = indicator["type"]
    feeds = indicator.get("feeds") or []
    label = _feed_label(feeds[0]) if feeds else "threat feed"
    ctx = indicator.get("context") or {}
    first_seen = _first_seen_display(indicator.get("first_seen"))
    if ioc_type == "domain":
        name = f"Known malicious domain: {seen}"
    else:
        name = f"Known bad address: {seen}"
    if match_kind == "cidr":
        what = (f"This address is in a network range Spamhaus lists as "
                f"hijacked ({value}, first seen {first_seen}).")
    elif match_kind == "suffix":
        what = (f"This domain sits under {value}, which appears in the "
                f"{label} (first seen {first_seen}) — the exact host "
                f"was not listed, so this is weaker evidence.")
    else:
        campaign = ctx.get("campaign")
        family = ctx.get("family")
        if campaign:
            # "the Locky ransomware campaign" — the family names the
            # kind of campaign when it is a category word.
            kind = ""
            if family and family.lower() in (
                    "ransomware", "trojan", "worm", "spyware", "botnet",
                    "rootkit", "backdoor", "stealer", "loader", "rat"):
                kind = f" {family.lower()}"
            what = (f"This {'address' if ioc_type != 'domain' else 'domain'} "
                    f"appears in the {label} as part of the {campaign}"
                    f"{kind} campaign (first seen {first_seen}).")
        elif family:
            what = (f"This {'address' if ioc_type != 'domain' else 'domain'} "
                    f"appears in the {label} linked to {family} "
                    f"(first seen {first_seen}).")
        else:
            what = (f"This {'address' if ioc_type != 'domain' else 'domain'} "
                    f"appears in the {label} "
                    f"(first seen {first_seen}).")
    origin_text = {
        "finding": "It was seen in this device's scan results.",
        "hostname": "This device's own hostname is listed.",
        "engine": "It was seen in this device's discovery results.",
        "syslog": "It was seen in this device's firewall logs.",
        # 1.30.5 NetFlow: a flow match names the traffic evidence.
        "traffic": "It was seen in this device's traffic flows.",
    }.get(origin, "It was seen in this device's data.")
    summary = f"{what} {origin_text}"
    if origin_detail:
        summary += (f" This address also appears in the finding about "
                    f"{origin_detail} on this device — see it there.")
    summary += " Block it at the firewall and check what the device was doing."
    if ioc_type == "domain":
        remediation = ("Block this domain in DNS — the OPNsense domain "
                       "blocklist already includes it — then check the "
                       "device's recent traffic for connections to it.")
    else:
        remediation = ("Block this address at the firewall — the "
                       "OPNsense blocklist already includes it — then "
                       "check the device's recent traffic for "
                       "connections to it.")
    return {"name": name, "plain_summary": summary,
            "description": summary, "remediation": remediation}


def _flow_summary_text(info: dict) -> str:
    """One flow's evidence for a traffic-match finding's matched_at
    (brief §5.1): bytes + first/last seen, never a scan reference."""
    first = info.get("first_seen")
    last = info.get("last_seen")
    first_s = first.isoformat()[:16] if hasattr(first, "isoformat") else str(first or "?")
    last_s = last.isoformat()[:16] if hasattr(last, "isoformat") else str(last or "?")
    return (f"traffic flows: {int(info.get('bytes') or 0):,} bytes, "
            f"{first_s} to {last_s}")


def _collect_candidates(db, cache) -> tuple[list[dict], dict]:
    """All (IOC value, device) pairs worth checking, from MosNIC's
    own data. Returns (candidates, counts). A candidate's device is
    always a real inventory device — a match is raised against Mo's
    device (its LAN IP), never against the IOC's own address.
    The cache is coerced once to the compact store; CIDR matching
    uses the store's prebuilt index (no per-run rebuild)."""
    from backend.app.models import Device, SyslogMinuteRollup, VulnerabilityFinding
    cache = _coerce_store(cache)

    counts = {"finding_evidence": 0, "hostnames": 0, "engine": 0,
              "syslog": 0, "traffic": 0, "unattributed_skipped": 0}
    candidates: list[dict] = []
    devices = db.query(Device).all()
    by_ip = {d.ip: d for d in devices if d.ip}
    by_hostname = {(d.hostname or "").strip().lower(): d for d in devices
                   if d.hostname}

    def _add(value, ioc_type, device, origin, origin_detail=None):
        if device is None or not device.ip:
            counts["unattributed_skipped"] += 1
            return None
        cand = {"value": value, "type": ioc_type,
                "device": device, "origin": origin,
                "origin_detail": origin_detail}
        candidates.append(cand)
        return cand

    # (a) External indicators inside finding evidence. Our own
    # misp-ioc findings are excluded — re-matching them would loop.
    findings = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.archived == False,  # noqa: E712
        VulnerabilityFinding.source != "misp-ioc").all()
    for f in findings:
        device = by_ip.get(f.host)
        if device is None and f.device_id is not None:
            device = next((d for d in devices if d.id == f.device_id), None)
        if device is None:
            continue
        ips, domains = extract_indicators_from_text(
            (f.reference or "") + "\n" + (f.matched_at or ""))
        for ip in ips:
            counts["finding_evidence"] += 1
            _add(ip, "ip", device, "finding", origin_detail=f.name)
        for dom in domains:
            counts["finding_evidence"] += 1
            _add(dom, "domain", device, "finding", origin_detail=f.name)

    # (b) Device hostnames (+ subdomains MosNIC holds).
    for device in devices:
        host = (device.hostname or "").strip().lower()
        if "." not in host:
            continue
        rec, kind = find_indicator(cache, host, "domain")
        if rec is not None:
            counts["hostnames"] += 1
            _add(host, "domain", device, "hostname")

    # (a, cont.) Engine result rows (harvester / amass / subfinder /
    # massdns — the generic (run_id, kind, value, source, extra)
    # shape). A row only becomes a candidate when a device owns the
    # value (by IP or hostname); anything else is unattributed and
    # counted, never invented into a finding.
    try:
        from backend.app.models import engine_result_model
        for slug in ("harvester", "amass", "subfinder", "massdns"):
            model = engine_result_model(slug)
            rows = db.query(model.value, model.kind).filter(
                model.kind.in_(("host", "ip", "a", "aaaa"))).limit(
                ENGINE_MATCH_MAX_ROWS).all()
            for value, kind in rows:
                value = (value or "").strip()
                if not value:
                    continue
                if kind == "ip":
                    if not is_public_ip(value):
                        continue
                    device = by_ip.get(value)
                    counts["engine"] += 1
                    _add(value, "ip", device, "engine")
                else:
                    dom = normalise_domain(value)
                    if not dom:
                        continue
                    device = by_hostname.get(dom)
                    counts["engine"] += 1
                    _add(dom, "domain", device, "engine")
    except Exception as e:
        logger.warning("IOC engine-result matching skipped: %s", e)

    # (c) Syslog rollups (plug-in source — only when syslog ingest
    # has landed and the table has rows). The matched side is the
    # EXTERNAL IP; the finding goes against the device on the other
    # side of the flow, else the rollup's own device, else skipped.
    # Newest first, and each distinct external IP is checked once:
    # an unordered LIMIT over ~100k rows/day silently skipped most
    # of the day's flows (live verification, 2026-12-03).
    try:
        since = datetime.utcnow() - timedelta(hours=SYSLOG_MATCH_WINDOW_HOURS)
        rollups = db.query(
            SyslogMinuteRollup.src_ip, SyslogMinuteRollup.dst_ip,
            SyslogMinuteRollup.device_id).filter(
            SyslogMinuteRollup.minute >= since).order_by(
            SyslogMinuteRollup.minute.desc()).limit(
            SYSLOG_MATCH_MAX_ROWS).all()
        by_id = {d.id: d for d in devices}
        seen_external: dict = {}
        for src_ip, dst_ip, device_id in rollups:
            for external, other in ((src_ip, dst_ip), (dst_ip, src_ip)):
                if not external or external in seen_external:
                    continue
                seen_external[external] = (other, device_id)
        # CIDR containment uses the store's prebuilt index
        # (1.30.9 — no per-run rebuild over ~130k indicators).
        for external, (other, device_id) in seen_external.items():
            if not is_public_ip(external):
                continue
            rec, kind = find_indicator(cache, external, "ip")
            if rec is None:
                continue
            device = by_ip.get(other)
            if device is None and device_id is not None:
                device = by_id.get(device_id)
            counts["syslog"] += 1
            _add(external, "ip", device, "syslog")
    except Exception as e:
        logger.warning("IOC syslog matching skipped: %s", e)

    # (d) Traffic rollups (1.30.5, netflow-brief.md §5.1): the matched
    # side is the EXTERNAL IP or domain; the finding goes against
    # the device on the other side of the flow, else the rollup's
    # own device, else skipped. Newest first, and each distinct
    # external IP/domain is checked once — the 1.23.1 lesson applied
    # from day one (an unordered LIMIT over ~100k rows/day silently
    # skipped most of the day's flows). CIDR containment via the
    # same one-index approach. Gate: traffic_ioc_matching is
    # subordinate to the ioc_enabled gate in run_ioc_step — matching
    # off at the IOC level means no flow matching regardless of the
    # traffic toggle.
    try:
        from backend.app.models import TrafficRollup5m
        from backend.app.services import traffic as traffic_svc
        if traffic_svc.get_traffic_bool(db, "traffic_ioc_matching", True):
            since = datetime.utcnow() - timedelta(
                hours=TRAFFIC_MATCH_WINDOW_HOURS)
            rollups = db.query(
                TrafficRollup5m.src_ip, TrafficRollup5m.dst_ip,
                TrafficRollup5m.domain, TrafficRollup5m.src_device_id,
                TrafficRollup5m.dst_device_id, TrafficRollup5m.bytes,
                TrafficRollup5m.first_seen, TrafficRollup5m.last_seen).filter(
                TrafficRollup5m.bucket_5m >= since).order_by(
                TrafficRollup5m.bucket_5m.desc()).limit(
                TRAFFIC_MATCH_MAX_ROWS).all()
            by_id = {d.id: d for d in devices}
            seen_external: dict = {}
            seen_domains: dict = {}
            for (src_ip, dst_ip, domain, src_dev, dst_dev, nbytes,
                 first_seen, last_seen) in rollups:
                for external, other, other_dev in (
                        (src_ip, dst_ip, dst_dev),
                        (dst_ip, src_ip, src_dev)):
                    if not external or external in seen_external:
                        continue
                    seen_external[external] = {
                        "other": other, "device_id": other_dev,
                        "bytes": int(nbytes or 0),
                        "first_seen": first_seen, "last_seen": last_seen}
                if domain and domain not in seen_domains:
                    seen_domains[domain] = {
                        "other": src_ip, "device_id": src_dev,
                        "bytes": int(nbytes or 0),
                        "first_seen": first_seen, "last_seen": last_seen}
            for external, info in seen_external.items():
                if not is_public_ip(external):
                    continue
                rec, kind = find_indicator(cache, external, "ip")
                if rec is None:
                    continue
                device = by_ip.get(info["other"])
                if device is None and info["device_id"] is not None:
                    device = by_id.get(info["device_id"])
                counts["traffic"] += 1
                cand = _add(external, "ip", device, "traffic")
                if cand is not None:
                    cand["flow_summary"] = _flow_summary_text(info)
            for domain, info in seen_domains.items():
                rec, kind = find_indicator(cache, domain, "domain")
                if rec is None:
                    continue
                device = by_ip.get(info["other"])
                if device is None and info["device_id"] is not None:
                    device = by_id.get(info["device_id"])
                counts["traffic"] += 1
                cand = _add(domain, "domain", device, "traffic")
                if cand is not None:
                    cand["flow_summary"] = _flow_summary_text(info)
    except Exception as e:
        logger.warning("IOC traffic matching skipped: %s", e)

    return candidates, counts


def _existing_ioc_finding(db, host: str, template_id: str, value: str):
    """The non-archived misp-ioc finding for this device + template
    whose matched_at names this IOC value, or None (dedup §3.2)."""
    from backend.app.models import VulnerabilityFinding
    rows = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.source == "misp-ioc",
        VulnerabilityFinding.archived == False,  # noqa: E712
        VulnerabilityFinding.host == host,
        VulnerabilityFinding.template_id == template_id).all()
    for row in rows:
        matched = (row.matched_at or "").split(" · ")[0].strip()
        if matched == value:
            return row
    return None


def run_matcher(db, cache, *, allowlist: dict | None = None,
                alert: bool = True) -> dict:
    """Match the cache against MosNIC's own data and write findings.
    Returns counts (created / updated / skipped / alerts). Never
    raises for a delivery failure — alerts are best-effort. Accepts
    a store or a plain dict cache (compacted once, on entry)."""
    from backend.app.models import VulnerabilityFinding  # noqa: F401
    from scanner.engine_common import store_findings_for_engine

    cache = _coerce_store(cache)
    allowlist = allowlist or {"ips": set(), "cidrs": [], "domains": set()}
    suppression = _suppression_sets_from_cache(cache)
    candidates, counts = _collect_candidates(db, cache)
    # The same IOC on the same device from several sources is ONE
    # candidate — keep the richest origin (finding evidence first).
    # 1.30.5: remember separately which (device, type, value) keys
    # traffic saw, so a flow match still updates the note on an
    # existing finding even when a richer-origin candidate wins the
    # dedup below (brief §5.1: "also seen in traffic flows").
    traffic_keys = {(c["device"].ip, c["type"], c["value"])
                    for c in candidates if c["origin"] == "traffic"}
    origin_rank = {"finding": 0, "syslog": 1, "traffic": 2,
                   "hostname": 3, "engine": 4}
    deduped: dict = {}
    for cand in candidates:
        key = (cand["device"].ip, cand["type"], cand["value"])
        prev = deduped.get(key)
        if prev is None or origin_rank[cand["origin"]] < origin_rank[prev["origin"]]:
            deduped[key] = cand
    rows_to_store: list[dict] = []
    created: list[dict] = []
    updated = 0
    skipped_allowlisted = 0
    skipped_suppressed = 0
    for cand in deduped.values():
        value, ioc_type = cand["value"], cand["type"]
        device = cand["device"]
        if _allowlisted(value, ioc_type, allowlist):
            skipped_allowlisted += 1
            continue
        if is_suppressed(value, ioc_type, suppression):
            skipped_suppressed += 1
            continue
        rec, kind = find_indicator(cache, value, ioc_type)
        if rec is None:
            continue
        severity = severity_for(rec, kind)
        template_id = f"misp-ioc/{'cidr' if kind == 'cidr' else ioc_type}"
        existing = _existing_ioc_finding(db, device.ip, template_id, value)
        if existing is not None:
            # 1.30.5: a flow match to an IOC that already has a
            # finding for this device does not create a second
            # finding — it updates the note ("also seen in traffic
            # flows", brief §5.1).
            if (device.ip, ioc_type, value) in traffic_keys:
                note = " Also seen in traffic flows."
                if note.strip() not in (existing.description or ""):
                    existing.description = (existing.description or "") + note
                    updated += 1
            # Second feed agreeing: name it and raise to Critical —
            # never a second finding for the same device + IOC (§3.2).
            new_labels = [_feed_label(k) for k in (rec.get("feeds") or [])
                          if _feed_label(k) not in (existing.module or "")]
            if new_labels and severity == "critical":
                note = (f" Also listed by {', '.join(new_labels)}.")
                if note.strip() not in (existing.description or ""):
                    existing.description = (existing.description or "") + note
                if existing.severity != "critical":
                    existing.severity = "critical"
                labels = [p.strip() for p in (existing.module or "").split(",") if p.strip()]
                for label in new_labels:
                    if label not in labels:
                        labels.append(label)
                existing.module = ", ".join(labels)
                updated += 1
            continue
        texts = _finding_texts(rec, kind, cand["origin"],
                               cand.get("origin_detail"),
                               seen_value=value)
        feeds = rec.get("feeds") or []
        pages = [FEEDS[k]["page"] for k in feeds if k in FEEDS]
        matched_at = (f"{value} · first seen "
                      f"{_first_seen_display(rec.get('first_seen'))}")
        # 1.30.5: a traffic match carries the flow summary in
        # matched_at (bytes + first/last seen), not a scan
        # reference. The dedup check reads only the segment before
        # the first " · ", so this never breaks dedup.
        if cand["origin"] == "traffic" and cand.get("flow_summary"):
            matched_at += f" · {cand['flow_summary']}"
        row = {
            "template_id": template_id,
            "host": device.ip,
            "name": texts["name"],
            "severity": severity,
            "description": texts["description"],
            "matched_at": matched_at,
            "reference": ", ".join(pages) if pages else None,
            "remediation": texts["remediation"],
            "plain_summary": texts["plain_summary"],
            "module": ", ".join(_feed_label(k) for k in feeds),
        }
        rows_to_store.append(row)
        created.append(row)
    if rows_to_store:
        store_findings_for_engine(db, rows_to_store, source="misp-ioc")
    # Alerts (§4.4): critical/high only, through the existing
    # vulnerability_found channel; a big night is capped, not spammed.
    alerts_sent = 0
    alerts_capped = False
    if alert and created:
        from backend.app.services.notifications import deliver_event_notifications
        to_alert = [r for r in created if r["severity"] in ("critical", "high")]
        if len(to_alert) > MAX_ALERTS_PER_RUN:
            alerts_capped = True
            to_alert = to_alert[:MAX_ALERTS_PER_RUN]
        for row in to_alert:
            try:
                res = deliver_event_notifications(db, "vulnerability_found", {
                    "name": row["name"], "severity": row["severity"],
                    "host": row["host"], "template_id": row["template_id"],
                    "reference": row.get("reference") or "",
                    "description": row.get("plain_summary") or "",
                    "port": None, "scan_id": None})
                alerts_sent += int((res or {}).get("delivered", 0))
            except Exception as e:
                logger.warning("IOC finding alert failed: %s", e)
    if updated:
        try:
            db.commit()
        except Exception as e:
            logger.warning("IOC finding update commit failed: %s", e)
            db.rollback()
    return {"findings_created": len(created),
            "findings_updated": updated,
            "alerts_sent": alerts_sent,
            "alerts_capped": alerts_capped,
            "skipped_allowlisted": skipped_allowlisted,
            "skipped_suppressed": skipped_suppressed,
            "candidates": len(deduped),
            "candidate_sources": counts}


def archive_allowlisted_findings(db, allowlist: dict) -> dict:
    """Archive (never delete) non-archived misp-ioc findings whose
    IOC is now on the allowlist — one audit row per finding."""
    from backend.app.models import VulnerabilityFinding
    from backend.app.services.audit import write_audit
    if not allowlist["ips"] and not allowlist["cidrs"] \
            and not allowlist["domains"]:
        return {"archived": 0}
    rows = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.source == "misp-ioc",
        VulnerabilityFinding.archived == False).all()  # noqa: E712
    archived = 0
    for row in rows:
        value = (row.matched_at or "").split(" · ")[0].strip()
        if not value:
            continue
        ioc_type = "domain" if row.template_id == "misp-ioc/domain" else "ip"
        if _allowlisted(value, ioc_type, allowlist):
            row.archived = True
            row.archived_at = datetime.utcnow()
            archived += 1
            try:
                write_audit(db, action="ioc_finding_archived",
                            component="ioc",
                            description=(f"Archived misp-ioc finding "
                                         f"{row.id} ({value} on {row.host}) "
                                         "— IOC added to the allowlist"),
                            username="system")
            except Exception as e:
                logger.warning("IOC archive audit failed: %s", e)
    if archived:
        db.commit()
    return {"archived": archived}


# ---------------------------------------------------------------------------
# Updater steps (e) — IOC feeds, and the merged CVE watch (D11)
# ---------------------------------------------------------------------------

def _inventory_sets(db) -> tuple[set, set, set]:
    """(device IPs, device hostnames, owned domains) — what the
    exports must never contain (§5.4). Owned domains are device
    hostnames plus the target domains of subfinder / Amass runs."""
    from backend.app.models import Device
    device_ips = set()
    device_hostnames = set()
    for d in db.query(Device).all():
        if d.ip:
            device_ips.add(str(d.ip))
        if d.hostname:
            dom = normalise_domain(d.hostname)
            if dom:
                device_hostnames.add(dom)
    owned = set(device_hostnames)
    try:
        from backend.app.models import engine_run_model
        for slug in ("subfinder", "amass"):
            model = engine_run_model(slug)
            for (target,) in db.query(model.target).all():
                for part in str(target or "").replace(",", " ").split():
                    dom = normalise_domain(part)
                    if dom:
                        owned.add(dom)
    except Exception as e:
        logger.warning("IOC owned-domain collection skipped: %s", e)
    return device_ips, device_hostnames, owned


def run_ioc_step(db, *, opener=None) -> dict:
    """Updater step (e): refresh the feeds, regenerate the exports,
    archive newly-allowlisted findings, match, alert. A failed feed
    never wipes the previous cache; a failed step still returns a
    summary (never raises). Disabled = a no-op "ok" row so the
    overall run status is not dragged to partial by a feature that
    is simply off."""
    from backend.app.services.audit import write_audit
    enabled = str(_get_setting(db, "ioc_enabled", "false") or "false").lower() == "true"
    if not enabled:
        return {"status": "ok", "enabled": False,
                "note": "IOC feeds disabled — step is a no-op "
                        "(enable them in Settings).",
                "feeds": {}, "findings_created": 0, "findings_updated": 0,
                "alerts_sent": 0, "indicators_total": 0,
                "cache_size_bytes": 0}
    try:
        ensure_blocklist_token(db)
    except Exception as e:
        logger.warning("IOC blocklist token generation failed: %s", e)
    try:
        feeds_cfg = parse_feeds_config(_get_setting(db, "ioc.feeds", ""))
    except ValueError as e:
        return {"status": "failed", "enabled": True,
                "error": str(e)[:500], "feeds": {}}
    try:
        max_age_days = int(_get_setting(db, "ioc_event_max_age_days", "730") or 730)
    except ValueError:
        max_age_days = 730
    max_age_days = max(1, min(3650, max_age_days))
    allowlist = parse_allowlist(_get_setting(db, "ioc_allowlist", ""))
    # 1.30.9: the refresh path mutates a plain-dict BUILDER rebuilt
    # from the compact store (transient ~150 MiB in the WORKER's
    # nightly step only — never in the backend). The builder is
    # saved by save_cache, which installs the compact store; the
    # exports + matcher below then read that installed store.
    builder = _dict_from_store(load_cache())
    # Warning lists first — suppression applies BEFORE matching.
    wl_sets, wl_summary = refresh_warning_lists(opener=opener)
    if not wl_summary["errors"]:
        builder["warning_lists"] = {
            "fetched_at": _now_iso(),
            "ips": sorted(wl_sets["ips"]),
            "cidrs": sorted(wl_sets["cidrs"]),
            "domains": sorted(wl_sets["domains"]),
            "counts": wl_summary["counts"], "errors": {},
            "note": ("Warning lists refreshed from MISP "
                     f"misp-warninglists {WARNINGLIST_TAG}.")}
    else:
        stored = builder.get("warning_lists") or {}
        stored["errors"] = wl_summary["errors"]
        stored["note"] = ("Some warning lists failed to refresh — "
                          "previous suppression sets kept.")
        builder["warning_lists"] = stored
    results: dict = {}
    for key in FEED_ORDER:
        if not feeds_cfg[key]["enabled"]:
            results[key] = {"key": key, "label": FEEDS[key]["label"],
                            "status": "skipped", "enabled": False,
                            "count": _feed_count(builder, key),
                            "note": "Feed disabled in Settings."}
            continue
        if FEEDS[key]["kind"] == "misp":
            results[key] = refresh_misp_feed(
                key, builder, max_age_days, wl_sets, opener=opener)
        else:
            results[key] = refresh_drop_feed(builder, wl_sets, opener=opener)
    suppressed_total = sum(int((r or {}).get("suppressed") or 0)
                           for r in results.values())
    builder["suppressed_count"] = int(builder.get("suppressed_count") or 0) + suppressed_total
    evicted = _evict_old_indicators(builder, max_age_days)
    any_ok = any((r or {}).get("status") in ("ok", "partial")
                 for r in results.values())
    if any_ok:
        builder["fetched_at"] = _now_iso()
    indicators_total = len(builder.get("indicators") or {})
    try:
        size = save_cache(builder)
    except Exception as e:
        logger.warning("IOC cache save failed: %s", e)
        size = int(builder.get("size_bytes") or 0)
    cache = load_cache()
    # Exports regenerate from the cache (never per-request), even on
    # a failed fetch — a stale blocklist beats an empty one (§5.5).
    device_ips, device_hostnames, owned_domains = _inventory_sets(db)
    enabled_keys = {k for k in FEED_ORDER if feeds_cfg[k]["enabled"]}
    try:
        exports = generate_exports(cache, enabled_feeds=enabled_keys,
                                   allowlist=allowlist,
                                   device_ips=device_ips,
                                   device_hostnames=device_hostnames,
                                   owned_domains=owned_domains)
    except Exception as e:
        logger.warning("IOC export generation failed: %s", e)
        exports = {"counts": {"ip": 0, "domain": 0, "total": 0}, "files": {}}
    archived = archive_allowlisted_findings(db, allowlist)
    matcher = run_matcher(db, cache, allowlist=allowlist)
    statuses = [(r or {}).get("status") for r in results.values()]
    if all(s in ("ok", "skipped") for s in statuses):
        status = "ok"
    elif any(s in ("ok", "partial") for s in statuses):
        status = "partial"
    else:
        status = "failed"
    summary = {"status": status, "enabled": True,
               "feeds": results, "warning_lists": wl_summary,
               "indicators_total": indicators_total,
               "evicted_old": evicted,
               "suppressed_this_run": suppressed_total,
               "cache_size_bytes": size,
               "cache_age": cache_age_text(cache),
               "exports": exports.get("counts"),
               "archived_allowlisted": archived.get("archived", 0),
               **{k: matcher[k] for k in (
                   "findings_created", "findings_updated", "alerts_sent",
                   "alerts_capped", "skipped_allowlisted",
                   "skipped_suppressed", "candidates",
                   "candidate_sources")}}
    try:
        write_audit(db, action="ioc_feeds_updated", component="vuln_updates",
                    description=(f"IOC feed refresh ({status}): "
                                 f"{indicators_total:,} indicators, "
                                 f"{matcher['findings_created']} new finding(s), "
                                 f"{matcher['alerts_sent']} alert(s)"),
                    username="system",
                    severity="info" if status in ("ok", "partial") else "error")
    except Exception as e:
        logger.warning("IOC step audit failed: %s", e)
    return summary


# --- CVE watch (D11 merge: watch list + nightly NVD step + alerts;
# the M variant — version-matching against inventory — is OUT) -------

def _nvd_api_key(db) -> str | None:
    stored = _get_setting(db, "nvd_api_key", "") or ""
    return stored or os.environ.get("NVD_API_KEY") or None


def _fetch_nvd_search(term: str, pub_start: datetime, pub_end: datetime,
                      api_key: str | None, opener=None) -> dict:
    """One NVD cves/2.0 keyword search for CVEs published in the
    window. Raises _NvdRateLimited on HTTP 429/403 (a limit is not
    "no CVE"), anything else on other failures."""
    params = {
        "keywordSearch": term,
        "pubStartDate": pub_start.isoformat(timespec="milliseconds"),
        "pubEndDate": pub_end.isoformat(timespec="milliseconds"),
        "resultsPerPage": "50",
        "startIndex": "0",
    }
    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?"
           + urllib.parse.urlencode(params))
    headers = {"User-Agent": "MosNIC/1.0 (vuln-data-updater)"}
    if api_key:
        headers["apiKey"] = api_key
    req = urllib.request.Request(url, headers=headers)
    try:
        if opener is not None:
            resp = opener(req, FETCH_TIMEOUT_SECONDS)
        else:
            resp = urllib.request.urlopen(req, timeout=FETCH_TIMEOUT_SECONDS)
        with resp as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            raise _NvdRateLimited(f"NVD rate-limited (HTTP {e.code})")
        raise


class _NvdRateLimited(Exception):
    pass


# CVE watch severity vocabulary (1.30.13). ``unknown`` is the feed's
# honest label for a CVE with no CVSS band; it is deliberately NOT a
# valid floor value — the floor itself is one of the five bands,
# defaulting to ``none`` (alert on everything, as before).
CVE_WATCH_SEVERITIES = ("unknown", "none", "low", "medium", "high",
                        "critical")
CVE_WATCH_MIN_SEVERITIES = ("none", "low", "medium", "high", "critical")
_CVE_WATCH_SEVERITY_RANK = {"unknown": -1, "none": 0, "low": 1,
                            "medium": 2, "high": 3, "critical": 4}


def normalise_cve_watch_severity(raw) -> str:
    """A stored CVSS band as one of CVE_WATCH_SEVERITIES; anything
    missing or unrecognised is ``unknown``, never guessed."""
    value = str(raw or "").strip().lower()
    return value if value in CVE_WATCH_SEVERITIES else "unknown"


def normalise_cve_watch_min_severity(raw) -> str:
    """The ``cve_watch_min_severity`` floor; an absent/invalid stored
    value falls back to ``none`` (the pre-1.30.13 behaviour)."""
    value = str(raw or "").strip().lower()
    return value if value in CVE_WATCH_MIN_SEVERITIES else "none"


def cve_watch_severity_meets_floor(severity, min_severity) -> bool:
    """True when a CVE may alert under the floor. A ``none`` floor
    alerts on everything including ``unknown``; any higher floor
    holds back below-floor bands and ``unknown`` alike."""
    floor = normalise_cve_watch_min_severity(min_severity)
    if floor == "none":
        return True
    rank = _CVE_WATCH_SEVERITY_RANK[normalise_cve_watch_severity(severity)]
    return rank >= _CVE_WATCH_SEVERITY_RANK[floor]


def parse_cve_watch_timestamp(raw) -> datetime | None:
    """An ISO-8601 timestamp as an aware UTC datetime, or None.
    Naive values are read as UTC (the cache writer always stamps
    UTC); a trailing ``Z`` is accepted."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _load_cve_watch_cache_with_availability() -> tuple[dict, bool]:
    """(cache, available). ``available`` is False when the file is
    missing, unreadable, corrupt, or not the expected shape — the
    feed endpoint reports that honestly instead of erroring. A
    valid-but-empty cache is available."""
    path = cve_watch_cache_path()
    try:
        with open(path) as f:
            data = json.load(f)
        if isinstance(data, dict) and isinstance(data.get("seen"), dict):
            return data, True
    except Exception:
        pass
    return {"seen": {}, "updated_at": None}, False


def _load_cve_watch_cache() -> dict:
    return _load_cve_watch_cache_with_availability()[0]


def cve_watch_feed_items(cache: dict, last_read_at=None) -> list[dict]:
    """Every cache entry as a feed item, newest first by first_seen
    (ties: newest published, then highest score, then CVE id).
    Malformed entries are skipped, never fatal. ``unread`` is
    first_seen after the user's last-read time; with no last-read
    time everything is unread."""
    last_read = parse_cve_watch_timestamp(last_read_at)
    seen = cache.get("seen") if isinstance(cache, dict) else None
    if not isinstance(seen, dict):
        return []
    items = []
    for cve_id, entry in seen.items():
        if not isinstance(entry, dict):
            continue
        cve = str(cve_id or "").strip()
        if not cve:
            continue
        raw_terms = entry.get("terms")
        if isinstance(raw_terms, str):
            raw_terms = [raw_terms]
        terms = ([t.strip() for t in raw_terms
                  if isinstance(t, str) and t.strip()]
                 if isinstance(raw_terms, list) else [])
        score = entry.get("score")
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            score = None
        first_seen = entry.get("first_seen")
        first_seen = first_seen if isinstance(first_seen, str) \
            and first_seen.strip() else None
        published = entry.get("published")
        published = published if isinstance(published, str) \
            and published.strip() else None
        summary = entry.get("summary")
        first_dt = parse_cve_watch_timestamp(first_seen)
        unread = (True if last_read is None
                  else first_dt is not None and first_dt > last_read)
        items.append({
            "cve": cve,
            "severity": normalise_cve_watch_severity(entry.get("severity")),
            "score": score,
            "terms": terms,
            "published": published,
            "first_seen": first_seen,
            "summary": summary if isinstance(summary, str) else "",
            "cpes": [str(c) for c in entry.get("cpes", [])
                     if isinstance(c, str)] if isinstance(entry.get("cpes"), list) else [],
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve}",
            "unread": unread,
            "_first_dt": first_dt,
            "_published_dt": parse_cve_watch_timestamp(published),
        })
    earliest = datetime.min.replace(tzinfo=timezone.utc)
    # Stable sorts, least significant key first, so the CVE-id
    # tie-break stays ascending while the rest descend.
    items.sort(key=lambda i: i["cve"])
    items.sort(key=lambda i: i["score"] if i["score"] is not None
               else float("-inf"), reverse=True)
    items.sort(key=lambda i: i["_published_dt"] or earliest, reverse=True)
    items.sort(key=lambda i: i["_first_dt"] or earliest, reverse=True)
    for item in items:
        del item["_first_dt"], item["_published_dt"]
    return items


def _save_cve_watch_cache(data: dict) -> None:
    """Prune before save (CVE-watch brief §2.7, executed in 1.30.9):
    drop ``seen`` entries older than 90 days (by first_seen, falling
    back to published) and cap at 1,000 entries, newest kept.
    Pruning only ever removes feed history, never alert state — a
    pruned CVE that re-matches NVD alerts once as new, which is
    correct for a 90-day-old CVE."""
    seen = data.get("seen") or {}
    if isinstance(seen, dict) and seen:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
        for cve_id in [k for k, v in seen.items()
                       if isinstance(v, dict)
                       and (v.get("first_seen") or v.get("published") or "") < cutoff]:
            del seen[cve_id]
        if len(seen) > 1000:
            newest = sorted(seen.items(),
                            key=lambda kv: (kv[1] or {}).get("first_seen") or "",
                            reverse=True)[:1000]
            data["seen"] = dict(newest)
    data["updated_at"] = _now_iso()
    _atomic_write_json(cve_watch_cache_path(), data)


# CVE vendor/technology catalogue (1.35.4). Each entry has one NVD
# search term plus aliases/CPE fragments used for local matching.
# ``search`` is deliberately specific enough for NVD keyword search;
# aliases are matched on word boundaries in summaries/CPE strings.
_CVE_CATALOGUE_RAW = [
    # id, label, category, search, aliases, cpe fragments
    ("cisco", "Cisco", "Network & security", "Cisco", ["cisco"], ["cisco:"]),
    ("juniper", "Juniper Networks", "Network & security", "Juniper", ["juniper", "junos"], ["juniper:"]),
    ("arista", "Arista", "Network & security", "Arista", ["arista", "eos"], ["arista:"]),
    ("fortinet", "Fortinet / FortiGate", "Network & security", "Fortinet", ["fortinet", "fortigate", "fortios"], ["fortinet:"]),
    ("palo-alto", "Palo Alto Networks", "Network & security", "Palo Alto Networks", ["palo alto", "pan-os", "globalprotect"], ["paloaltonetworks:"]),
    ("check-point", "Check Point", "Network & security", "Check Point", ["check point", "checkpoint"], ["checkpoint:"]),
    ("sophos", "Sophos", "Network & security", "Sophos", ["sophos"], ["sophos:"]),
    ("sonicwall", "SonicWall", "Network & security", "SonicWall", ["sonicwall", "sonicos"], ["sonicwall:"]),
    ("watchguard", "WatchGuard", "Network & security", "WatchGuard", ["watchguard", "fireware"], ["watchguard:"]),
    ("ubiquiti", "Ubiquiti / UniFi", "Network & security", "Ubiquiti", ["ubiquiti", "unifi"], ["ubiquiti:"]),
    ("mikrotik", "MikroTik / RouterOS", "Network & security", "MikroTik", ["mikrotik", "routeros"], ["mikrotik:"]),
    ("netgear", "NETGEAR", "Network & security", "NETGEAR", ["netgear"], ["netgear:"]),
    ("tp-link", "TP-Link", "Network & security", "TP-Link", ["tp-link", "tplink"], ["tp-link:"]),
    ("draytek", "DrayTek", "Network & security", "DrayTek", ["draytek", "vigor"], ["draytek:"]),
    ("opnsense", "OPNsense", "Network & security", "OPNsense", ["opnsense"], ["opnsense:"]),
    ("pfsense", "pfSense", "Network & security", "pfSense", ["pfsense"], ["netgate:pfsense"]),
    ("f5", "F5 / BIG-IP", "Network & security", "F5 BIG-IP", ["f5", "big-ip", "bigip"], ["f5:"]),
    ("ivanti", "Ivanti", "Network & security", "Ivanti", ["ivanti", "pulse secure"], ["ivanti:"]),
    ("citrix-netscaler", "Citrix NetScaler", "Network & security", "Citrix NetScaler", ["netscaler", "citrix adc"], ["citrix:netscaler", "citrix:application_delivery_controller"]),
    ("microsoft-windows", "Microsoft Windows", "Operating systems & platforms", "Microsoft Windows", ["microsoft windows", "windows"], ["microsoft:windows"]),
    ("linux", "Linux kernel", "Operating systems & platforms", "Linux kernel", ["linux kernel"], ["linux:linux_kernel"]),
    ("ubuntu", "Ubuntu", "Operating systems & platforms", "Ubuntu", ["ubuntu"], ["canonical:ubuntu"]),
    ("debian", "Debian", "Operating systems & platforms", "Debian", ["debian"], ["debian:debian_linux"]),
    ("red-hat", "Red Hat Enterprise Linux", "Operating systems & platforms", "Red Hat Enterprise Linux", ["red hat enterprise linux", "rhel"], ["redhat:enterprise_linux"]),
    ("vmware", "VMware / ESXi / vCenter", "Operating systems & platforms", "VMware", ["vmware", "esxi", "vcenter"], ["vmware:"]),
    ("citrix", "Citrix", "Operating systems & platforms", "Citrix", ["citrix"], ["citrix:"]),
    ("apple", "Apple macOS / iOS", "Operating systems & platforms", "Apple", ["apple", "macos", "ios", "iphone", "ipad"], ["apple:"]),
    ("android", "Android", "Operating systems & platforms", "Android", ["android"], ["google:android"]),
    ("microsoft-exchange", "Microsoft Exchange", "Applications & infrastructure", "Microsoft Exchange", ["microsoft exchange", "exchange server"], ["microsoft:exchange_server"]),
    ("microsoft-sharepoint", "Microsoft SharePoint", "Applications & infrastructure", "Microsoft SharePoint", ["sharepoint"], ["microsoft:sharepoint"]),
    ("microsoft-sql-server", "Microsoft SQL Server", "Applications & infrastructure", "Microsoft SQL Server", ["sql server"], ["microsoft:sql_server"]),
    ("apache", "Apache HTTP Server", "Applications & infrastructure", "Apache HTTP Server", ["apache http server", "apache httpd"], ["apache:http_server"]),
    ("nginx", "NGINX", "Applications & infrastructure", "nginx", ["nginx"], ["nginx:nginx", "f5:nginx"]),
    ("openssl", "OpenSSL", "Applications & infrastructure", "OpenSSL", ["openssl"], ["openssl:openssl"]),
    ("php", "PHP", "Applications & infrastructure", "PHP", ["php"], ["php:php"]),
    ("wordpress", "WordPress", "Applications & infrastructure", "WordPress", ["wordpress"], ["wordpress:wordpress"]),
    ("postgresql", "PostgreSQL", "Applications & infrastructure", "PostgreSQL", ["postgresql", "postgres"], ["postgresql:postgresql"]),
    ("mysql", "MySQL / MariaDB", "Applications & infrastructure", "MySQL", ["mysql", "mariadb"], ["oracle:mysql", "mariadb:"]),
    ("docker", "Docker", "Applications & infrastructure", "Docker", ["docker"], ["docker:"]),
    ("kubernetes", "Kubernetes", "Applications & infrastructure", "Kubernetes", ["kubernetes"], ["kubernetes:kubernetes"]),
    ("gitlab", "GitLab", "Applications & infrastructure", "GitLab", ["gitlab"], ["gitlab:gitlab"]),
    ("jenkins", "Jenkins", "Applications & infrastructure", "Jenkins", ["jenkins"], ["jenkins:jenkins"]),
    ("atlassian", "Atlassian / Confluence / Jira", "Applications & infrastructure", "Atlassian", ["atlassian", "confluence", "jira"], ["atlassian:"]),
    ("veeam", "Veeam", "Applications & infrastructure", "Veeam", ["veeam"], ["veeam:"]),
    ("zabbix", "Zabbix", "Applications & infrastructure", "Zabbix", ["zabbix"], ["zabbix:zabbix"]),
    ("synology", "Synology", "Applications & infrastructure", "Synology", ["synology", "diskstation"], ["synology:"]),
    ("qnap", "QNAP", "Applications & infrastructure", "QNAP", ["qnap"], ["qnap:"]),
    ("home-assistant", "Home Assistant", "Applications & infrastructure", "Home Assistant", ["home assistant"], ["home-assistant:home_assistant"]),
]
CVE_WATCH_CATALOGUE = tuple(
    {"id": i, "label": label, "category": cat, "search": search,
     "aliases": tuple(aliases), "cpe": tuple(cpe)}
    for i, label, cat, search, aliases, cpe in _CVE_CATALOGUE_RAW)
CVE_WATCH_CATALOGUE_BY_ID = {e["id"]: e for e in CVE_WATCH_CATALOGUE}
CVE_WATCH_SELECTION_MAX = 40
CVE_WATCH_CUSTOM_MAX = 20


def parse_cve_watch_selection(raw) -> dict:
    """Per-user selection; unconfigured preserves legacy behaviour."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return {"configured": False, "catalogue": [], "custom": []}
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except (ValueError, TypeError) as e:
        raise ValueError(f"cve_watch_selection is not valid JSON: {e}")
    if not isinstance(data, dict):
        raise ValueError("cve_watch_selection must be an object")
    catalogue = data.get("catalogue", [])
    custom = data.get("custom", [])
    if not isinstance(catalogue, list) or not isinstance(custom, list):
        raise ValueError("cve_watch_selection catalogue/custom must be lists")
    ids = []
    for item in catalogue:
        if not isinstance(item, str) or item not in CVE_WATCH_CATALOGUE_BY_ID:
            raise ValueError(f"Unknown CVE catalogue selection: {item!r}")
        if item not in ids:
            ids.append(item)
    terms = []
    for item in custom:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("Custom CVE terms must be non-empty strings")
        term = item.strip()
        if len(term) > 80:
            raise ValueError("Custom CVE terms are at most 80 characters")
        if term.lower() not in {t.lower() for t in terms}:
            terms.append(term)
    if len(ids) > CVE_WATCH_SELECTION_MAX:
        raise ValueError(f"Select at most {CVE_WATCH_SELECTION_MAX} vendors/technologies")
    if len(terms) > CVE_WATCH_CUSTOM_MAX:
        raise ValueError(f"Add at most {CVE_WATCH_CUSTOM_MAX} custom CVE terms")
    return {"configured": bool(data.get("configured", True)),
            "catalogue": ids, "custom": terms}


def cve_watch_selection_terms(selection: dict) -> list[str]:
    terms = [CVE_WATCH_CATALOGUE_BY_ID[i]["search"]
             for i in selection.get("catalogue", [])
             if i in CVE_WATCH_CATALOGUE_BY_ID]
    terms.extend(selection.get("custom", []))
    return terms


def _cve_alias_matches(alias: str, text: str) -> bool:
    # Word-boundary-ish match that also handles hyphens/slashes in
    # product names and avoids e.g. "ios" inside another word.
    pattern = r"(?<![a-z0-9])" + re.escape(alias.lower()) + r"(?![a-z0-9])"
    return re.search(pattern, text.lower()) is not None


def cve_watch_item_matches_selection(item: dict, selection: dict) -> bool:
    if not selection.get("configured"):
        return True
    terms = [str(t).lower() for t in item.get("terms", [])]
    summary = str(item.get("summary") or "")
    cpes = [str(c).lower() for c in item.get("cpes", [])]
    for cid in selection.get("catalogue", []):
        entry = CVE_WATCH_CATALOGUE_BY_ID.get(cid)
        if not entry:
            continue
        if entry["search"].lower() in terms or entry["label"].lower() in terms:
            return True
        if any(_cve_alias_matches(a, summary) for a in entry["aliases"]):
            return True
        if any(fragment in cpe for fragment in entry["cpe"] for cpe in cpes):
            return True
    for custom in selection.get("custom", []):
        if custom.lower() in terms or _cve_alias_matches(custom, summary):
            return True
        if any(custom.lower().replace(" ", "_") in cpe for cpe in cpes):
            return True
    return False


def _cve_cpes(cve: dict) -> list[str]:
    out = []
    for config in cve.get("configurations") or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                criteria = match.get("criteria")
                if isinstance(criteria, str) and criteria:
                    out.append(criteria.lower())
    return sorted(set(out))[:50]


def _cve_payload_matches_term(term: str, summary: str, cpes: list[str]) -> bool:
    """Verify an NVD keyword hit locally. Catalogue terms use their
    aliases/CPE fragments; custom/global terms use boundary matching.
    If NVD supplied no summary/CPE evidence, keep the hit rather than
    silently dropping a potentially real CVE."""
    if not summary and not cpes:
        return True
    entry = next((e for e in CVE_WATCH_CATALOGUE
                  if e["search"].lower() == term.lower()), None)
    if entry:
        return (any(_cve_alias_matches(a, summary) for a in entry["aliases"])
                or any(f in c for f in entry["cpe"] for c in cpes))
    return (_cve_alias_matches(term, summary)
            or term.lower().replace(" ", "_") in " ".join(cpes))



# CVE watch advanced filters (1.35.6). Personal view filters only:
# they compose with the per-user vendor selection, never affect the
# global alert list/severity floor, and never change nightly
# collection. The cache carries no KEV/exploit-available field, so
# no such filter is offered (never fabricated).
CVE_WATCH_DATE_PRESETS = ("all", "today", "24h", "7d", "30d", "90d", "custom")
CVE_WATCH_SORTS = ("newest", "oldest", "severity", "cvss")
CVE_WATCH_READ_STATES = ("all", "unread", "read")


def default_cve_watch_filters() -> dict:
    return {"q": "", "exclude": "", "term": "", "severities": [],
            "cvss_min": None, "cvss_max": None, "date_preset": "all",
            "published_from": None, "published_to": None,
            "read": "all", "sort": "newest"}


def _cve_filter_text(raw, name, limit=200):
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError(f"{name} must be text")
    value = raw.strip()
    if len(value) > limit:
        raise ValueError(f"{name} is at most {limit} characters")
    return value


def _cve_filter_score(raw, name):
    if raw is None or raw == "":
        return None
    if isinstance(raw, bool):
        raise ValueError(f"{name} must be a number between 0 and 10")
    try:
        value = float(raw)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a number between 0 and 10")
    if not (0 <= value <= 10):
        raise ValueError(f"{name} must be between 0 and 10")
    return value


def _cve_filter_bound(raw, name, tz_offset_minutes):
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None
    if not isinstance(raw, str):
        raise ValueError(f"{name} must be an ISO date/time")
    text = raw.strip()
    parsed = parse_cve_watch_timestamp(text)
    if parsed is None:
        raise ValueError(f"{name} must be a valid date/time")
    # A naive bound is read in the caller's timezone when they gave
    # an offset (the page sends local times), else as UTC.
    probe = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        naive = datetime.fromisoformat(probe).tzinfo is None
    except ValueError:
        naive = False
    if naive and tz_offset_minutes:
        parsed = parsed - timedelta(minutes=tz_offset_minutes)
    return parsed.isoformat()


def parse_cve_watch_filters(raw, tz_offset_minutes=0) -> dict:
    """Validate/normalise a filter set (query params or the saved
    per-user default JSON). Raises ValueError with a clear message.
    ``tz_offset_minutes`` is minutes east of UTC for the caller, used
    for the 'today' preset and naive custom bounds."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return default_cve_watch_filters()
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except (ValueError, TypeError) as e:
        raise ValueError(f"cve_watch filter defaults are not valid JSON: {e}")
    if not isinstance(data, dict):
        raise ValueError("CVE watch filters must be an object")
    if isinstance(tz_offset_minutes, bool) or not isinstance(
            tz_offset_minutes, int) or not (-720 <= tz_offset_minutes <= 840):
        raise ValueError("tz_offset_minutes must be between -720 and 840")
    out = default_cve_watch_filters()
    out["q"] = _cve_filter_text(data.get("q"), "q")
    out["exclude"] = _cve_filter_text(data.get("exclude"), "exclude")
    out["term"] = _cve_filter_text(data.get("term"), "term", limit=120)
    severities = data.get("severities") or []
    if isinstance(severities, str):
        severities = [s for s in severities.split(",") if s.strip()]
    legacy = data.get("severity")
    if isinstance(legacy, str) and legacy.strip():
        severities = list(severities) + [legacy]
    if not isinstance(severities, list):
        raise ValueError("severities must be a list")
    cleaned = []
    for sev in severities:
        value = str(sev or "").strip().lower()
        if value not in CVE_WATCH_SEVERITIES:
            raise ValueError("severity must be one of: "
                             + ", ".join(CVE_WATCH_SEVERITIES))
        if value not in cleaned:
            cleaned.append(value)
    out["severities"] = cleaned
    out["cvss_min"] = _cve_filter_score(data.get("cvss_min"), "cvss_min")
    out["cvss_max"] = _cve_filter_score(data.get("cvss_max"), "cvss_max")
    if out["cvss_min"] is not None and out["cvss_max"] is not None \
            and out["cvss_min"] > out["cvss_max"]:
        raise ValueError("cvss_min must not be greater than cvss_max")
    preset = str(data.get("date_preset") or "all").strip().lower()
    if preset not in CVE_WATCH_DATE_PRESETS:
        raise ValueError("date_preset must be one of: "
                         + ", ".join(CVE_WATCH_DATE_PRESETS))
    out["date_preset"] = preset
    out["published_from"] = _cve_filter_bound(
        data.get("published_from"), "published_from", tz_offset_minutes)
    out["published_to"] = _cve_filter_bound(
        data.get("published_to"), "published_to", tz_offset_minutes)
    if preset != "custom" and (out["published_from"] or out["published_to"]):
        raise ValueError(
            "published_from/published_to need date_preset=custom")
    if preset == "custom" and not (out["published_from"]
                                    or out["published_to"]):
        raise ValueError(
            "Custom date range needs a from and/or to date/time")
    if out["published_from"] and out["published_to"] and \
            parse_cve_watch_timestamp(out["published_from"]) > \
            parse_cve_watch_timestamp(out["published_to"]):
        raise ValueError("published_from must not be after published_to")
    read = str(data.get("read") or "all").strip().lower()
    if read not in CVE_WATCH_READ_STATES:
        raise ValueError("read must be one of: "
                         + ", ".join(CVE_WATCH_READ_STATES))
    out["read"] = read
    sort = str(data.get("sort") or "newest").strip().lower()
    if sort not in CVE_WATCH_SORTS:
        raise ValueError("sort must be one of: "
                         + ", ".join(CVE_WATCH_SORTS))
    out["sort"] = sort
    for name in ("q", "exclude"):
        phrases = [p.strip() for p in out[name].split(",") if p.strip()]
        if len(phrases) > 10:
            raise ValueError(f"{name} allows at most 10 comma-separated terms")
    return out


def cve_watch_filters_active(filters: dict) -> bool:
    base = default_cve_watch_filters()
    return any(filters.get(k) != base[k] for k in base if k != "sort")


def _cve_keyword_phrases(text: str) -> tuple[list[str], list[str]]:
    include, exclude = [], []
    for phrase in (text or "").split(","):
        phrase = phrase.strip().lower()
        if not phrase:
            continue
        if phrase.startswith("-") and len(phrase) > 1:
            exclude.append(phrase[1:].strip())
        else:
            include.append(phrase)
    return include, exclude


def apply_cve_watch_filters(items: list[dict], filters: dict,
                            tz_offset_minutes=0, now=None) -> list[dict]:
    """Filter + sort feed items. Date presets/custom range apply to
    the NVD *published* time; entries with no published time are
    excluded while a date filter is active. 'today' is the caller's
    local calendar day. Keyword phrases (comma-separated, all must
    match; '-phrase' or the exclude field excludes) search CVE id,
    summary, matched terms and CPEs."""
    now = now or datetime.now(timezone.utc)
    preset = filters.get("date_preset", "all")
    start = end = None
    if preset == "today":
        local = now + timedelta(minutes=tz_offset_minutes)
        start = (local.replace(hour=0, minute=0, second=0, microsecond=0)
                 - timedelta(minutes=tz_offset_minutes))
        end = start + timedelta(days=1)
    elif preset in ("24h", "7d", "30d", "90d"):
        delta = {"24h": timedelta(hours=24), "7d": timedelta(days=7),
                 "30d": timedelta(days=30), "90d": timedelta(days=90)}[preset]
        start = now - delta
    elif preset == "custom":
        start = parse_cve_watch_timestamp(filters.get("published_from"))
        end = parse_cve_watch_timestamp(filters.get("published_to"))
    include, excluded = _cve_keyword_phrases(filters.get("q", ""))
    _, extra_excluded = _cve_keyword_phrases(filters.get("exclude", ""))
    # The exclude field excludes every phrase in it, '-' or not.
    excluded += [p.strip().lower().lstrip("-").strip()
                 for p in (filters.get("exclude") or "").split(",")
                 if p.strip()]
    excluded = [p for p in dict.fromkeys(excluded + extra_excluded) if p]
    term = (filters.get("term") or "").strip().lower()
    severities = set(filters.get("severities") or [])
    out = []
    for item in items:
        if term and not any(t.lower() == term for t in item["terms"]):
            continue
        if severities and item["severity"] not in severities:
            continue
        score = item.get("score")
        if filters.get("cvss_min") is not None and \
                (score is None or score < filters["cvss_min"]):
            continue
        if filters.get("cvss_max") is not None and \
                (score is None or score > filters["cvss_max"]):
            continue
        if filters.get("read") == "unread" and not item["unread"]:
            continue
        if filters.get("read") == "read" and item["unread"]:
            continue
        if preset != "all":
            published = parse_cve_watch_timestamp(item.get("published"))
            if published is None:
                continue
            if start is not None and published < start:
                continue
            if end is not None:
                # 'today' end is exclusive (next local midnight);
                # a custom 'to' is inclusive.
                if preset == "today" and published >= end:
                    continue
                if preset == "custom" and published > end:
                    continue
        if include or excluded:
            haystack = " ".join(
                [item["cve"], item.get("summary") or "",
                 item.get("severity") or ""]
                + list(item.get("terms") or [])
                + list(item.get("cpes") or [])).lower()
            if any(p not in haystack for p in include):
                continue
            if any(p in haystack for p in excluded):
                continue
        out.append(item)
    earliest = datetime.min.replace(tzinfo=timezone.utc)

    def published_dt(i):
        return (parse_cve_watch_timestamp(i.get("published"))
                or parse_cve_watch_timestamp(i.get("first_seen"))
                or earliest)

    sort = filters.get("sort", "newest")
    if sort == "legacy":
        # Internal only: no explicit sort requested, keep the feed's
        # legacy newest-first_seen order exactly as before 1.35.6.
        return out
    out.sort(key=lambda i: i["cve"])
    if sort == "oldest":
        out.sort(key=published_dt)
    elif sort == "severity":
        out.sort(key=lambda i: i["score"] if i["score"] is not None
                 else float("-inf"), reverse=True)
        out.sort(key=lambda i: _CVE_WATCH_SEVERITY_RANK.get(
            i["severity"], -1), reverse=True)
    elif sort == "cvss":
        out.sort(key=published_dt, reverse=True)
        out.sort(key=lambda i: i["score"] if i["score"] is not None
                 else float("-inf"), reverse=True)
    else:  # newest, by published (fallback first_seen)
        out.sort(key=published_dt, reverse=True)
    return out


def parse_cve_watch_list(raw) -> list[str]:
    """The ``cve_watch_list`` JSON list of vendor/product strings.
    Empty = nothing watched. Raises ValueError on malformed input."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return []
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except (ValueError, TypeError) as e:
        raise ValueError(f"cve_watch_list is not valid JSON: {e}")
    if not isinstance(data, list):
        raise ValueError("cve_watch_list must be a JSON list")
    terms = []
    for item in data:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("cve_watch_list entries must be non-empty strings")
        terms.append(item.strip())
    return terms


def run_cve_watch_step(db, *, opener=None, fetcher=None) -> dict:
    """CVE watch: for each watched vendor/product term, ask NVD for
    CVEs published in the last 24 h; alert once per NEW CVE through
    the existing notification channel (event "cve_watch" — the
    Notifications page offers it once the frontend list gains the
    entry; the backend accepts the event today). Dedup is a seen-set
    in cve_watch_cache.json. Rate-limit-aware: unauthenticated NVD
    is 5 req/30 s, so terms are spaced 6 s apart (1 s with a key);
    on 429/403 the run stops without caching the failure.

    1.30.13: ``cve_watch_min_severity`` floors ALERTS only — a
    below-floor (or unknown-severity, when the floor is above
    ``none``) CVE is still recorded in the cache and shown in the
    feed, just never alerted; the seen-set means it is never
    retro-alerted if the floor is later lowered."""
    min_severity = normalise_cve_watch_min_severity(
        _get_setting(db, "cve_watch_min_severity", "none"))
    try:
        global_terms = parse_cve_watch_list(
            _get_setting(db, "cve_watch_list", ""))
    except ValueError as e:
        return {"status": "failed", "error": str(e)[:500], "terms": {},
                "min_severity": min_severity, "alerts_below_floor": 0}
    # Per-user catalogue/custom selections are collected for those
    # users' feeds; alerts remain governed by the global list only.
    selection_terms: list[str] = []
    try:
        from backend.app.models import UserSetting
        for row in db.query(UserSetting).filter(
                UserSetting.key == "cve_watch_selection").all():
            try:
                sel = parse_cve_watch_selection(row.value)
            except ValueError:
                continue
            if sel["configured"]:
                selection_terms.extend(cve_watch_selection_terms(sel))
    except Exception:
        selection_terms = []
    terms = []
    for term in [*global_terms, *selection_terms]:
        if term.lower() not in {t.lower() for t in terms}:
            terms.append(term)
    if not terms:
        return {"status": "ok", "enabled": True, "terms": {},
                "new_cves": 0, "alerts_sent": 0,
                "min_severity": min_severity, "alerts_below_floor": 0,
                "note": "No vendors/products watched — add terms in Settings."}
    from backend.app.services import cvss as _cvss
    from backend.app.services.notifications import deliver_event_notifications
    api_key = _nvd_api_key(db)
    spacing = 1.0 if api_key else 6.0
    now = datetime.now(timezone.utc)
    pub_start = now - timedelta(hours=24)
    seen_cache = _load_cve_watch_cache()
    # NB: never `seen_cache.get("seen") or {}` — an empty stored
    # dict is falsy, and the replacement would swallow every new
    # CVE instead of persisting it (found by the dedup test).
    seen = seen_cache.get("seen")
    if not isinstance(seen, dict):
        seen = {}
        seen_cache["seen"] = seen
    per_term: dict = {}
    new_cves: list[dict] = []
    rate_limited = False
    errors: dict = {}
    for term in terms[:60]:
        entry: dict = {"checked": True, "matched": 0, "new": 0,
                       "error": None}
        try:
            if fetcher is not None:
                payload = fetcher(term, pub_start, now, api_key)
            else:
                payload = _fetch_nvd_search(term, pub_start, now, api_key,
                                            opener=opener)
            vulns = payload.get("vulnerabilities") or []
            for vuln in vulns:
                cve = (vuln.get("cve") or {})
                cve_id = str(cve.get("id") or "").upper()
                if not cve_id:
                    continue
                descriptions = cve.get("descriptions") or []
                summary_text = next(
                    (d.get("value") for d in descriptions
                     if d.get("lang") == "en"), "")
                cpes = _cve_cpes(cve)
                if not _cve_payload_matches_term(term, summary_text or "", cpes):
                    continue
                entry["matched"] += 1
                if cve_id in seen:
                    existing = seen[cve_id]
                    if isinstance(existing, dict):
                        old_terms = existing.get("terms") or []
                        if term.lower() not in {str(t).lower() for t in old_terms}:
                            existing["terms"] = [*old_terms, term]
                        existing["cpes"] = sorted(set(
                            [*(existing.get("cpes") or []), *cpes]))[:50]
                    continue
                score, band = _cvss._score_from_nvd(
                    {"vulnerabilities": [vuln]})
                seen[cve_id] = {"first_seen": _now_iso(), "terms": [term],
                                "published": cve.get("published"),
                                "summary": (summary_text or "")[:500],
                                "cpes": cpes,
                                "score": score, "severity": band}
                new_cves.append({"cve": cve_id, "term": term,
                                 "published": cve.get("published"),
                                 "summary": (summary_text or "")[:500],
                                 "score": score, "severity": band,
                                 "alert": term.lower() in {
                                     t.lower() for t in global_terms}})
                entry["new"] += 1
        except _NvdRateLimited as e:
            rate_limited = True
            entry["error"] = str(e)[:300]
            errors[term] = str(e)[:300]
            per_term[term] = entry
            break
        except Exception as e:
            entry["error"] = str(e)[:300]
            errors[term] = str(e)[:300]
        per_term[term] = entry
        time.sleep(spacing)
    try:
        _save_cve_watch_cache(seen_cache)
    except Exception as e:
        logger.warning("CVE watch cache save failed: %s", e)
    alerts_sent = 0
    alerts_capped = False
    # The floor filters before the cap, so below-floor CVEs never
    # consume one of the run's alert slots.
    to_alert = [item for item in new_cves
                if item.get("alert", True)
                and cve_watch_severity_meets_floor(item.get("severity"),
                                                  min_severity)]
    alerts_below_floor = len(new_cves) - len(to_alert)
    if to_alert:
        if len(to_alert) > MAX_ALERTS_PER_RUN:
            alerts_capped = True
            to_alert = to_alert[:MAX_ALERTS_PER_RUN]
        for item in to_alert:
            try:
                res = deliver_event_notifications(db, "cve_watch", {
                    "cve": item["cve"], "term": item["term"],
                    "summary": item["summary"],
                    "severity": item.get("severity") or "unknown",
                    "score": item.get("score"),
                    "published": item.get("published"),
                    "nvd_url": (f"https://nvd.nist.gov/vuln/detail/"
                                f"{item['cve']}")})
                alerts_sent += int((res or {}).get("delivered", 0))
            except Exception as e:
                logger.warning("CVE watch alert failed: %s", e)
    status = "ok"
    if rate_limited:
        status = "partial"
    elif errors:
        status = "partial" if per_term and any(
            not v.get("error") for v in per_term.values()) else "failed"
    return {"status": status, "enabled": True, "terms": per_term,
            "new_cves": len(new_cves), "alerts_sent": alerts_sent,
            "alerts_capped": alerts_capped,
            "min_severity": min_severity,
            "alerts_below_floor": alerts_below_floor,
            "rate_limited": rate_limited, "errors": errors,
            "terms_watched": len(terms),
            "terms_skipped": max(0, len(terms) - 60)}
