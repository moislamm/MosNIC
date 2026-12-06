"""Cheap /process-metrics (1.30.10 — diagnostics fix).

1.30.9's cache_stats() ran a full _deep_size traversal of the
130k-record IOC store on EVERY /process-metrics call: a ~1M-entry
id-set per call, pushing the live backend's HWM up ~90 MiB per
call (355,944 -> 360,204 -> 426,084 kB across 3 calls). 1.30.10
replaces the records traversal with a structural estimate
(_records_size): dict table + key strings + 9-tuples + ints, small
ints counted once, date ordinals per occurrence — the same figure
the traversal produced, without building the set.

These tests prove the new figure agrees with the old traversal,
the call allocates ~nothing, and the endpoint returns a stable
figure across repeated calls.
"""
import json
import sys
import tracemalloc

import pytest

from backend.app.services import ioc
from tests.test_ioc_compact_1_30_9 import _gen_cache_dict


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("IOC_CACHE_PATH", str(tmp_path / "ioc_cache.json"))
    monkeypatch.setenv("IOC_EXPORT_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("CVE_WATCH_CACHE_PATH",
                       str(tmp_path / "cve_watch_cache.json"))
    ioc._CACHE = None
    yield
    ioc._CACHE = None


@pytest.fixture(autouse=True)
def _restore_tracemalloc():
    """Same rule as test_diagnostics_1_30_9: tracing left on makes
    the bulk upserts in the traffic/syslog suites crawl. Restore
    the pre-test state even if a test fails."""
    was_tracing = tracemalloc.is_tracing()
    yield
    if tracemalloc.is_tracing() and not was_tracing:
        tracemalloc.stop()
    elif was_tracing and not tracemalloc.is_tracing():
        tracemalloc.start(25)


def _old_deep_size_bytes(store) -> int:
    """The 1.30.9 reference: full _deep_size traversal with ONE
    shared seen-set across every attribute — copied verbatim from
    the old cache_stats(), kept here only as the accuracy oracle."""
    seen: set = set()
    total = sys.getsizeof(store)
    for attr in ("records", "cidr_index", "feed_counts",
                 "family_pool", "campaign_pool", "event_pool",
                 "feeds", "warning_lists"):
        total += ioc._deep_size(getattr(store, attr), seen)
    return total


def _seed_130k_store(tmp_path):
    """~130k generated fixture store (same generator as the 1.30.9
    compact-store test); returns (store, record count)."""
    data = _gen_cache_dict(130927)
    path = tmp_path / "ioc_cache.json"
    path.write_text(json.dumps(data))
    store = ioc.load_cache()
    assert len(store.records) == len(data["indicators"])
    return store, len(data["indicators"])


def test_structural_estimate_matches_old_traversal(tmp_path):
    """~130k fixture: new cache_stats() agrees with the old
    full-traversal figure within 3%, stays under the 1.30.9
    < 60 MiB contract bound, and keeps the exact return shape.
    The new figure is >= the old one: the only divergence is
    key strings shared between records and cidr_index being
    counted twice (the documented 1.30.10 double-count — measured
    736,141 B here, exactly sum(getsizeof(k)) over the fixture's
    13,224 cidr_index keys). It scales with the CIDR share: the
    fixture is 10% CIDR, live is 1.3% (1,758 of 130,881), so the
    live double-count is ~53 KB (~0.15%) — the 3% bound is the
    fixture's headroom for that one known, one-directional term,
    not slack in the estimate itself."""
    store, n = _seed_130k_store(tmp_path)
    stats = ioc.cache_stats(store)
    old_bytes = _old_deep_size_bytes(store)
    assert set(stats) == {"indicators", "estimated_bytes", "form",
                          "feed_counts", "cache_age_seconds"}
    assert stats["form"] == "compact-tuple"
    assert stats["indicators"] == n
    assert stats["estimated_bytes"] < 60 * 1024 * 1024, stats
    assert stats["estimated_bytes"] >= old_bytes, (
        stats["estimated_bytes"], old_bytes)
    rel = (stats["estimated_bytes"] - old_bytes) / old_bytes
    assert rel < 0.03, (stats["estimated_bytes"], old_bytes, rel)


def test_cache_stats_allocates_almost_nothing(tmp_path):
    """20 calls under tracemalloc (first call included — the
    structural estimate must be cheap on ANY call, not just
    warmed ones): traced current-memory delta < 2 MiB. The old
    code allocated tens of MB per call (the ~1M-entry id-set).
    No peak assertion: the small-attribute _deep_size walk still
    builds a transient seen-set over cidr_index (~40k ids at the
    fixture's 13k CIDRs, ~3.4 MB peak) — freed after every call,
    which is exactly what the ~0 current delta proves."""
    store, _n = _seed_130k_store(tmp_path)
    tracemalloc.start()
    try:
        current_before, _peak_before = tracemalloc.get_traced_memory()
        for _ in range(20):
            ioc.cache_stats(store)
        current_after, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert current_after - current_before < 2 * 1024 * 1024, (
        current_before, current_after)
    assert peak > 0  # tracing was actually on for the 20 calls


def test_process_metrics_ioc_estimate_stable(client, auth_headers,
                                             tmp_path):
    """5 endpoint calls (superadmin): caches.ioc.estimated_bytes
    identical each time and the response shape unchanged. The
    1.30.9 defect was a per-call HWM climb; the figure itself
    must now be deterministic."""
    _store, _n = _seed_130k_store(tmp_path)
    figures = []
    for _ in range(5):
        r = client.get("/api/v1/system/process-metrics",
                       headers=auth_headers)
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["version"] == "1.30.10"
        ioc_ = body["caches"]["ioc"]
        assert ioc_["form"] == "compact-tuple"
        assert ioc_["indicators"] > 130000
        figures.append(ioc_["estimated_bytes"])
    assert len(set(figures)) == 1, figures


def test_records_size_falls_back_on_odd_shapes():
    """Defensive path: anything that is not a dict of
    tuples-of-ints falls back to the old _deep_size figure
    exactly (the compact shape never triggers this — it is for
    odd inputs only)."""
    assert ioc._records_size({"a": [1, 2, 3]}) == ioc._deep_size(
        {"a": [1, 2, 3]})
    assert ioc._records_size({"a": (1, "not-an-int")}) == \
        ioc._deep_size({"a": (1, "not-an-int")})
    assert ioc._records_size("not a dict") == ioc._deep_size(
        "not a dict")
    assert ioc._records_size({}) == ioc._deep_size({})


def test_cache_stats_empty_store(tmp_path):
    """Empty store: same shape, tiny estimate, no crash."""
    store = ioc.load_cache()
    assert len(store.records) == 0
    stats = ioc.cache_stats(store)
    assert stats["form"] == "compact-tuple"
    assert stats["indicators"] == 0
    assert stats["estimated_bytes"] < 64 * 1024, stats
    assert stats["estimated_bytes"] == _old_deep_size_bytes(store)
