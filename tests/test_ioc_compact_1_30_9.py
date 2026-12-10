"""IOC compact store (1.30.9 — backend memory fix).

The on-disk JSON stays a dict-of-dicts; only the in-memory form
changes (one 9-tuple per record instead of a dict + duplicated
value + feeds list + date strings + context dict). These tests
prove the compact form is small, behaviour-identical, and safely
swappable — and never assert RSS (flaky by design; the structural
deep-size bound is the contract).
"""
import gc
import json
import random
import weakref
from datetime import datetime, timezone

import pytest

from backend.app.services import ioc


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("IOC_CACHE_PATH", str(tmp_path / "ioc_cache.json"))
    monkeypatch.setenv("IOC_EXPORT_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("CVE_WATCH_CACHE_PATH",
                       str(tmp_path / "cve_watch_cache.json"))
    ioc._CACHE = None
    yield
    ioc._CACHE = None


def _gen_cache_dict(n=2000, seed=7):
    """Deterministic cache dict in the live shape: 60% ip / 30%
    domain / 10% cidr, 1-2 feeds, family/campaign usually None,
    event_info drawn from a pool of ~200 event strings (the live
    file, 2026-12-06: 154 distinct event strings across 130,881
    records)."""
    rng = random.Random(seed)
    events = [f"Maltrail IOC for 2026-{m:02d}-{d:02d}"
              for m in range(1, 13) for d in range(1, 29, 2)][:200]
    campaigns = [None, None, None, None, "Locky", "Emotet", "Qakbot",
                 "Cobalt Strike", "Mirai"]
    indicators = {}
    for i in range(n):
        r = rng.random()
        if r < 0.60:
            key = f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            ioc_type = "ip"
        elif r < 0.90:
            key = f"host{i}.example-{i % 500}.com"
            ioc_type = "domain"
        else:
            key = f"{rng.randint(1, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 250)}.0/24"
            ioc_type = "cidr"
        feeds = ["circl"] if rng.random() < 0.9 else ["circl", "botvrij"]
        if ioc_type == "cidr":
            feeds = ["drop"]
        indicators[key] = {
            "value": key, "type": ioc_type, "feeds": feeds,
            "first_seen": "2026-08-14", "last_seen": "2026-08-14",
            "context": {"family": rng.choice([None, None, "Ransomware"]),
                        "campaign": rng.choice(campaigns),
                        "event_info": rng.choice(events)},
            "c2_or_botnet": rng.random() < 0.01}
    return {
        "version": 1,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "feeds": {"circl": {"fetched_at": "2026-12-06T03:19:23+00:00",
                            "error": None}},
        "warning_lists": {"fetched_at": None, "ips": [], "cidrs": [],
                          "domains": [], "counts": {}, "errors": {},
                          "note": ""},
        "indicators": indicators,
        "suppressed_count": 0, "size_bytes": 0}


def _curated_cache():
    """Small hand-built cache with one of everything the lookup
    paths must get right."""
    def rec(value, ioc_type, feeds=("circl",), first="2026-08-14",
            campaign=None, family=None, c2=False, event="Maltrail IOC"):
        return {"value": value, "type": ioc_type, "feeds": list(feeds),
                "first_seen": first, "last_seen": first,
                "context": {"family": family, "campaign": campaign,
                            "event_info": event},
                "c2_or_botnet": c2}
    return {
        "version": 1,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "feeds": {"circl": {"fetched_at": "2026-12-06T03:19:23+00:00",
                            "error": None}},
        "warning_lists": {"fetched_at": None, "ips": [], "cidrs": [],
                          "domains": [], "counts": {}, "errors": {},
                          "note": ""},
        "indicators": {
            "176.120.22.24": rec("176.120.22.24", "ip"),
            "45.33.32.0/24": rec("45.33.32.0/24", "cidr", feeds=("drop",),
                                 first="2026-12-02"),
            "shinyhunters.group": rec("shinyhunters.group", "domain",
                                      feeds=("circl", "botvrij"),
                                      campaign="Locky", family="Ransomware",
                                      c2=True),
            "plain.example.org": rec("plain.example.org", "domain"),
        },
        "suppressed_count": 0, "size_bytes": 0}


def test_compact_store_size(tmp_path):
    """130,927 records compact to < 60 MiB (measured ~33 MiB) —
    the retained-cache bound is the contract, not the exact
    figure. The event_info pool must collapse (200 distinct
    strings for 130k records)."""
    data = _gen_cache_dict(130927)
    path = tmp_path / "ioc_cache.json"
    path.write_text(json.dumps(data))
    store = ioc.load_cache()
    # Random keys collide occasionally, so the count is the
    # deduplicated size (still > 130k), not exactly 130,927.
    assert len(data["indicators"]) > 130000
    assert len(store.records) == len(data["indicators"])
    stats = ioc.cache_stats(store)
    assert stats["form"] == "compact-tuple"
    assert stats["indicators"] == len(data["indicators"])
    assert stats["estimated_bytes"] < 60 * 1024 * 1024, stats
    assert len(store.event_pool) <= 201  # 200 events + None
    assert store.feed_counts["circl"] > 100000
    assert store.feed_counts["drop"] > 0


def test_compact_store_matches_dict_form():
    """Same lookups, same payloads, compact vs plain dict — for
    exact IP, CIDR-contained IP, exact domain, suffix domain,
    clean IP and clean domain (cache_age_seconds aside: it is
    wall-clock, so it is compared separately, not for equality)."""
    cache = _curated_cache()
    store = ioc._compact_from_dict(cache)
    probes = [{"ip": "176.120.22.24"}, {"ip": "45.33.32.156"},
              {"ip": "45.33.32.200"}, {"domain": "shinyhunters.group"},
              {"domain": "mail.shinyhunters.group"},
              {"domain": "not-listed.example.com"},
              {"ip": "93.184.216.34"}]
    for probe in probes:
        a = ioc.lookup_ioc(cache, **probe)
        b = ioc.lookup_ioc(store, **probe)
        assert a.pop("cache_age_seconds") is not None
        assert b.pop("cache_age_seconds") is not None
        assert a == b, probe
    # Feeds list order is FEED_ORDER order with the first-merged
    # feed first — the two-feed record keeps circl first.
    assert ioc.lookup_ioc(store, domain="shinyhunters.group")[
        "matches"][0]["feeds"] == ["circl", "botvrij"]


def test_cidr_index_is_prebuilt_and_suffix_walks_labels(monkeypatch):
    cache = _curated_cache()
    store = ioc._compact_from_dict(cache)
    assert store.cidr_index, "CIDR index must be built at load"
    prefixlens = [net.prefixlen for net, _ in store.cidr_index]
    assert prefixlens == sorted(prefixlens, reverse=True)
    # A per-flow-style lookup must not rescan records: parse_network
    # is called only during compaction, never during lookup.
    calls = {"n": 0}
    orig = ioc.parse_network

    def _counting(value):
        calls["n"] += 1
        return orig(value)

    monkeypatch.setattr(ioc, "parse_network", _counting)
    assert ioc.lookup_ioc(store, ip="45.33.32.156")["found"] is True
    assert ioc.lookup_ioc(store, domain="mail.shinyhunters.group")["found"] is True
    assert calls["n"] == 0
    # Suffix: longest listed parent wins, exact beats suffix, an
    # unlisted parent is no match. (The shinyhunters record is
    # critical on any match kind — c2 + two feeds — so the medium
    # suffix check uses the plain single-feed record.)
    assert ioc.lookup_ioc(store, domain="shinyhunters.group")[
        "matches"][0]["match"] == "exact"
    assert ioc.lookup_ioc(store, domain="deep.mail.shinyhunters.group")[
        "matches"][0]["match"] == "suffix"
    assert ioc.lookup_ioc(store, domain="deep.mail.plain.example.org")[
        "matches"][0]["match"] == "suffix"
    assert ioc.lookup_ioc(store, domain="deep.mail.plain.example.org")[
        "matches"][0]["severity"] == "medium"
    assert ioc.lookup_ioc(store, domain="mail.other-group.example")[
        "found"] is False


def test_reload_releases_old_store(tmp_path):
    """Load v1, keep a weakref; rewrite the file (new mtime);
    load again — the old store must be collectable (the structural
    proof of the atomic swap: no reader can pin the old dict)."""
    path = tmp_path / "ioc_cache.json"
    path.write_text(json.dumps(_gen_cache_dict(100)))
    old = ioc.load_cache()
    ref = weakref.ref(old)
    data = _gen_cache_dict(100, seed=8)
    data["indicators"]["9.9.9.9"] = {
        "value": "9.9.9.9", "type": "ip", "feeds": ["circl"],
        "first_seen": "2026-12-01", "last_seen": "2026-12-01",
        "context": {"family": None, "campaign": None, "event_info": None},
        "c2_or_botnet": False}
    path.write_text(json.dumps(data))
    import os
    os.utime(path, (1700000000, 1700000000))
    new = ioc.load_cache()
    assert "9.9.9.9" in new.records
    del old
    gc.collect()
    assert ref() is None


def test_save_cache_installs_compact_store(tmp_path):
    """Builder dict -> save_cache -> load_cache returns a store
    with the new records; the file on disk is still the plain JSON
    dict-of-dicts (no format migration)."""
    builder = ioc._empty_cache()
    builder["indicators"]["176.120.22.24"] = {
        "value": "176.120.22.24", "type": "ip", "feeds": ["circl"],
        "first_seen": "2026-08-14", "last_seen": "2026-08-14",
        "context": {"family": None, "campaign": None,
                    "event_info": "Maltrail IOC"},
        "c2_or_botnet": False}
    builder["fetched_at"] = datetime.now(timezone.utc).isoformat()
    size = ioc.save_cache(builder)
    assert size > 0
    store = ioc.load_cache()
    assert isinstance(store, ioc.IocStore)
    assert "176.120.22.24" in store.records
    assert ioc.lookup_ioc(store, ip="176.120.22.24")["found"] is True
    on_disk = json.loads((tmp_path / "ioc_cache.json").read_text())
    assert isinstance(on_disk["indicators"]["176.120.22.24"], dict)
    assert on_disk["indicators"]["176.120.22.24"]["type"] == "ip"


def test_empty_and_malformed_file(tmp_path, monkeypatch):
    """Missing file and malformed JSON both return an empty store,
    never raise (today's load_cache contract)."""
    ioc._CACHE = None
    store = ioc.load_cache()
    assert isinstance(store, ioc.IocStore)
    assert len(store.records) == 0
    assert ioc.feed_statuses(store)[0]["status"] == "never_run"
    (tmp_path / "ioc_cache.json").write_text("{not json")
    ioc._CACHE = None
    store = ioc.load_cache()
    assert isinstance(store, ioc.IocStore)
    assert len(store.records) == 0


def test_dict_from_store_round_trips():
    """Compact -> builder -> compact is lossless for every field
    the readers use (the worker's nightly path depends on it)."""
    cache = _curated_cache()
    store = ioc._compact_from_dict(cache)
    rebuilt = ioc._dict_from_store(store)
    assert rebuilt["indicators"] == cache["indicators"]
    assert rebuilt["fetched_at"] == cache["fetched_at"]
    # Mutating the builder must not touch the live store.
    rebuilt["indicators"]["176.120.22.24"]["feeds"].append("botvrij")
    assert ioc.lookup_ioc(store, ip="176.120.22.24")[
        "matches"][0]["feeds"] == ["circl"]


def test_lookup_ips_bulk_matches_lookup_ioc():
    """1.30.16: bulk verdicts (topology map) must agree with the
    single-IP lookup for exact, CIDR-contained, clean, private and
    DNS-resolver addresses."""
    cache = _gen_cache_dict(400)
    cache["indicators"]["45.33.32.9"] = {
        "value": "45.33.32.9", "type": "ip", "feeds": ["circl"],
        "first_seen": "2026-08-14", "last_seen": "2026-08-14",
        "c2_or_botnet": False, "context": {}}
    cache["indicators"]["45.33.33.0/24"] = {
        "value": "45.33.33.0/24", "type": "cidr", "feeds": ["drop"],
        "first_seen": "2026-08-14", "last_seen": "2026-08-14",
        "c2_or_botnet": False, "context": {}}
    cache["fetched_at"] = "2026-12-07T00:00:00Z"
    store = ioc._compact_from_dict(cache)
    ips = ["45.33.32.9", "45.33.33.77", "45.33.34.77",
           "192.168.1.10", "8.8.8.8", "45.33.32.156"]
    bulk = ioc.lookup_ips_bulk(store, ips)
    for ip in ips:
        single = bool(ioc.lookup_ioc(store, ip=ip).get("found"))
        assert bulk[ip] == single, ip
    assert bulk["45.33.32.9"] is True
    assert bulk["45.33.33.77"] is True
    assert bulk["45.33.34.77"] is False
