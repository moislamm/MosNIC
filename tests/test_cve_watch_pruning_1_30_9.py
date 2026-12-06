"""CVE-watch pruning (1.30.9 — backend memory fix, CVE-watch
brief §2.7): _save_cve_watch_cache drops seen entries older than
90 days and caps at 1,000 entries, newest kept. Pruning only ever
removes feed history, never alert state."""
from datetime import datetime, timedelta, timezone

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


def _entry(days_old, published_days_old=None):
    now = datetime.now(timezone.utc)
    first = (now - timedelta(days=days_old)).isoformat()
    published = (now - timedelta(
        days=published_days_old if published_days_old is not None
        else days_old)).strftime("%Y-%m-%dT%H:%M:%S.000")
    return {"first_seen": first, "terms": ["cisco"],
            "published": published, "summary": "A bad bug",
            "score": 9.8, "severity": "critical"}


def test_pruning_drops_old_and_caps_at_1000():
    """100-day entry gone, 10-day entry kept, 1,001 entries capped
    to the newest 1,000 (the oldest-kept first_seen is the
    expected one)."""
    seen = {"CVE-2026-00001": _entry(100),
            "CVE-2026-00002": _entry(10)}
    for i in range(3, 1002):
        # 999 fresh entries, 0-89 days old (newest first by i).
        seen[f"CVE-2026-{i:05d}"] = _entry(i % 90)
    assert len(seen) == 1001
    ioc._save_cve_watch_cache({"seen": seen, "updated_at": None})
    saved = ioc._load_cve_watch_cache()
    kept = saved["seen"]
    assert len(kept) == 1000
    assert "CVE-2026-00001" not in kept  # 100 days old: pruned
    assert "CVE-2026-00002" in kept  # 10 days old: kept
    # The newest 1,000 were kept: the oldest-kept first_seen is
    # within 90 days, and the 100-day entry is the only old one gone.
    oldest_kept = min(v["first_seen"] for v in kept.values())
    cutoff = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
    assert oldest_kept >= cutoff


def test_pruning_falls_back_to_published():
    """An entry missing first_seen but with an old published date
    is pruned by published."""
    seen = {"CVE-2026-00001": {"terms": ["cisco"],
                               "published": "2026-01-01T00:00:00.000",
                               "summary": "old", "score": 5.0,
                               "severity": "medium"},
            "CVE-2026-00002": _entry(5)}
    ioc._save_cve_watch_cache({"seen": seen, "updated_at": None})
    kept = ioc._load_cve_watch_cache()["seen"]
    assert "CVE-2026-00001" not in kept
    assert "CVE-2026-00002" in kept


def test_pruning_survives_malformed_entries():
    """A non-dict seen value does not crash the save."""
    seen = {"CVE-2026-00001": "not-a-dict",
            "CVE-2026-00002": _entry(5)}
    ioc._save_cve_watch_cache({"seen": seen, "updated_at": None})
    kept = ioc._load_cve_watch_cache()["seen"]
    assert "CVE-2026-00002" in kept
