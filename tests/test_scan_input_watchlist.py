"""Scan-list upload + external watchlist (SCAN-INPUT workstream,
2026-11-28, local only).

Covers services/watchlist.py (line parsing, shared validation via
scope.validate_preview, URL/file fetch guards, settings cache) and
the three endpoints (POST /scans/targets/upload, GET /watchlist,
POST /watchlist/refresh), the watchlist_* settings keys (validation
+ superadmin-only change for the URL / file path), and the
scan_created_watchlist / schedule_created_watchlist audit rows.

Uses the shared fixtures (fresh SQLite schema per test). Network
fetches are stubbed by monkeypatching watchlist._http_get — no real
HTTP leaves the test process.
"""
import json

import pytest

from backend.app.services.watchlist import (
    WatchlistError, parse_target_lines, validate_target_text,
)


def _set(db, **rows):
    from backend.app.models import Setting
    for k, v in rows.items():
        row = db.query(Setting).filter(Setting.key == k).first()
        if row:
            row.value = v
        else:
            db.add(Setting(key=k, value=v))
    db.commit()


def _db_session():
    from backend.app.database import SessionLocal
    return SessionLocal()


def _make_user(client, auth_headers, username, role):
    r = client.post("/api/v1/users",
                    json={"username": username, "email": f"{username}@example.com",
                          "password": "Str0ngPass!", "role": role},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _audit_actions(client, auth_headers, action):
    r = client.get("/api/v1/logs?limit=100", headers=auth_headers)
    assert r.status_code == 200, r.text
    return [row for row in r.json() if row.get("action") == action]


# --- line parsing ------------------------------------------------------

def test_parse_target_lines_comments_blanks_commas():
    text = (
        "# a comment\n"
        "\n"
        "192.168.1.0/24\n"
        "10.0.0.5, 10.0.0.6  # trailing comment\n"
        "   \n"
        "192.168.2.1-192.168.2.10\n"
    )
    got = parse_target_lines(text)
    assert got == [(3, "192.168.1.0/24"), (4, "10.0.0.5"), (4, "10.0.0.6"),
                   (6, "192.168.2.1-192.168.2.10")]
    assert parse_target_lines("") == []
    assert parse_target_lines("# only comments\n\n") == []


# --- shared validation -------------------------------------------------

def test_validate_text_private_ok_blocked_rejected_with_line(db):
    # Public targets are accepted now (2026-11-29); only the blocked
    # loopback is rejected.
    s = _db_session()
    try:
        out = validate_target_text(
            "192.168.1.0/24\n127.0.0.1\n8.8.8.8\n", db=s)
        assert out["accepted"] == ["192.168.1.0/24", "8.8.8.8"]
        assert [r["input"] for r in out["rejected"]] == ["127.0.0.1"]
        assert [r["line"] for r in out["rejected"]] == [2]
        assert "blocked" in out["rejected"][0]["reason"].lower()
        assert out["total_hosts"] == 257  # accepted only
        assert out["allowed"] is False
        assert out["over_limit"] is False
    finally:
        s.close()


def test_validate_text_empty_and_host_cap(db):
    s = _db_session()
    try:
        out = validate_target_text("# nothing here\n\n", db=s)
        assert out["accepted"] == [] and out["allowed"] is False
        _set(s, max_scan_hosts="10")
        out = validate_target_text("192.168.1.0/24\n", db=s)
        assert out["accepted"] == ["192.168.1.0/24"]
        assert out["total_hosts"] == 256 and out["over_limit"] is True
        assert out["allowed"] is False
        assert any("over the limit" in e for e in out["errors"])
    finally:
        s.close()


def test_validate_text_public_accepted_no_confirmation(db):
    # Public targets are accepted with no toggle and no confirmation
    # (2026-11-29) — the flag is always False now.
    s = _db_session()
    try:
        out = validate_target_text("8.8.8.8\n", db=s)
        assert out["accepted"] == ["8.8.8.8"] and out["rejected"] == []
        assert out["requires_public_confirmation"] is False
        assert out["allowed"] is True
        out = validate_target_text("8.8.8.8\n", public_confirmed=True,
                                   role="superadmin", db=s)
        assert out["allowed"] is True
    finally:
        s.close()


# --- upload endpoint ---------------------------------------------------

def test_upload_valid_file(client, auth_headers):
    r = client.post("/api/v1/scans/targets/upload",
                    files={"file": ("targets.txt",
                                    b"# office\n192.168.1.0/24\n10.0.0.5\n",
                                    "text/plain")},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["filename"] == "targets.txt"
    assert body["accepted"] == ["192.168.1.0/24", "10.0.0.5"]
    assert body["rejected"] == [] and body["total_hosts"] == 257
    assert body["lines_read"] == 3 and body["allowed"] is True


def test_upload_mixed_file_csv_and_rejects(client, auth_headers):
    r = client.post("/api/v1/scans/targets/upload",
                    files={"file": ("list.csv",
                                    b"192.168.1.1,127.0.0.1\nnot a host!!\n",
                                    "text/csv")},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["accepted"] == ["192.168.1.1"]
    assert [x["input"] for x in body["rejected"]] == ["127.0.0.1", "not a host!!"]
    assert [x["line"] for x in body["rejected"]] == [1, 2]
    assert all(x["reason"] for x in body["rejected"])
    assert body["allowed"] is False


def test_upload_rejects_bad_extension_empty_and_oversize(client, auth_headers):
    r = client.post("/api/v1/scans/targets/upload",
                    files={"file": ("targets.pdf", b"192.168.1.1\n",
                                    "application/pdf")},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.post("/api/v1/scans/targets/upload",
                    files={"file": ("empty.txt", b"# nothing\n\n",
                                    "text/plain")},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    big = b"192.168.1.1\n" * 100_000  # > 1 MB
    assert len(big) > 1_048_576
    r = client.post("/api/v1/scans/targets/upload",
                    files={"file": ("big.txt", big, "text/plain")},
                    headers=auth_headers)
    assert r.status_code == 413, r.text
    # Unauthenticated -> 401.
    assert client.post("/api/v1/scans/targets/upload",
                       files={"file": ("t.txt", b"192.168.1.1\n",
                                       "text/plain")}).status_code == 401


def test_upload_public_target_accepted(client, auth_headers):
    # A public IP in an uploaded list is accepted with no toggle and
    # no confirmation (2026-11-29); the flag is always False now.
    r = client.post("/api/v1/scans/targets/upload",
                    files={"file": ("t.txt", b"8.8.8.8\n", "text/plain")},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["requires_public_confirmation"] is False
    assert r.json()["allowed"] is True
    r = client.post("/api/v1/scans/targets/upload",
                    data={"public_confirmed": "true"},
                    files={"file": ("t.txt", b"8.8.8.8\n", "text/plain")},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["allowed"] is True


# --- settings keys -----------------------------------------------------

def test_settings_watchlist_keys(client, auth_headers):
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["watchlist_url"] == ""
    assert body["watchlist_file_path"] == ""
    assert body["watchlist_last_accepted"] == "0"
    assert body["watchlist_last_targets"] == "[]"
    r = client.put("/api/v1/settings",
                   json={"watchlist_url": "https://example.com/list.txt"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["watchlist_url"] == "https://example.com/list.txt"
    for bad in ({"watchlist_url": "ftp://example.com/list.txt"},
                {"watchlist_url": "example.com/list.txt"},
                {"watchlist_url": "https://"},
                {"watchlist_file_path": "relative/list.txt"}):
        r = client.put("/api/v1/settings", json=bad, headers=auth_headers)
        assert r.status_code == 400, (bad, r.text)
    r = client.put("/api/v1/settings",
                   json={"watchlist_file_path": "/tmp/watchlist.txt"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text


def test_settings_watchlist_keys_superadmin_only(client, auth_headers):
    junior = _make_user(client, auth_headers, "junior-wl", "junior")
    for payload in ({"watchlist_url": "https://example.com/list.txt"},
                    {"watchlist_file_path": "/tmp/watchlist.txt"}):
        r = client.put("/api/v1/settings", json=payload, headers=junior)
        assert r.status_code == 403, (payload, r.text)


# --- watchlist: file source --------------------------------------------

def test_watchlist_refresh_from_file(client, auth_headers, tmp_path):
    path = tmp_path / "watchlist.txt"
    path.write_text("192.168.5.0/24\n127.0.0.1\n# comment\n10.0.0.9\n")
    client.put("/api/v1/settings",
               json={"watchlist_file_path": str(path)}, headers=auth_headers)
    r = client.post("/api/v1/watchlist/refresh", json={"source": "file"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["source"] == "file" and body["success"] is True
    assert body["accepted"] == ["192.168.5.0/24", "10.0.0.9"]
    assert [x["input"] for x in body["rejected"]] == ["127.0.0.1"]
    assert body["total_hosts"] == 257
    assert body["fetched_at"]
    # GET returns the cached targets + metadata, no re-fetch.
    r = client.get("/api/v1/watchlist", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["targets"] == ["192.168.5.0/24", "10.0.0.9"]
    assert r.json()["last_accepted"] == 2
    assert r.json()["last_rejected"] == 1
    assert r.json()["last_source"] == "file"
    assert r.json()["last_error"] == ""
    # Audit: fetch logged with counts, never contents.
    rows = _audit_actions(client, auth_headers, "watchlist_fetched")
    assert len(rows) == 1
    assert "192.168.5.0/24" not in rows[0]["description"]
    assert "2 accepted" in rows[0]["description"]


def test_watchlist_refresh_no_source_configured(client, auth_headers):
    r = client.post("/api/v1/watchlist/refresh", json={},
                    headers=auth_headers)
    assert r.status_code == 502, r.text
    assert "No watchlist is configured" in r.text
    rows = _audit_actions(client, auth_headers, "watchlist_fetch_failed")
    assert len(rows) == 1
    r = client.get("/api/v1/watchlist", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert "No watchlist is configured" in r.json()["last_error"]


# --- watchlist: URL source (stubbed network) ---------------------------

def test_watchlist_refresh_from_url(client, auth_headers, monkeypatch):
    import backend.app.services.watchlist as wl
    monkeypatch.setattr(
        wl, "_http_get",
        lambda url: "192.168.9.1\n8.8.8.8\n" if "example.com" in url
        else (_ for _ in ()).throw(AssertionError("wrong url")))
    client.put("/api/v1/settings",
               json={"watchlist_url": "https://example.com/list.txt"},
               headers=auth_headers)
    r = client.post("/api/v1/watchlist/refresh", json={"source": "url"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["source"] == "url"
    # Public targets from the watchlist are accepted now (2026-11-29).
    assert body["accepted"] == ["192.168.9.1", "8.8.8.8"]
    assert body["rejected"] == []
    rows = _audit_actions(client, auth_headers, "watchlist_fetched")
    assert len(rows) == 1


def test_watchlist_refresh_url_failure_is_loud(client, auth_headers,
                                               monkeypatch):
    import backend.app.services.watchlist as wl

    def _boom(url):
        raise WatchlistError("Could not fetch watchlist URL: boom")
    monkeypatch.setattr(wl, "_http_get", _boom)
    client.put("/api/v1/settings",
               json={"watchlist_url": "https://example.com/list.txt"},
               headers=auth_headers)
    r = client.post("/api/v1/watchlist/refresh", json={"source": "url"},
                    headers=auth_headers)
    assert r.status_code == 502, r.text
    assert "boom" in r.text
    # No targets offered from a failed fetch; error stored for the UI.
    r = client.get("/api/v1/watchlist", headers=auth_headers)
    assert r.json()["targets"] == [] and "boom" in r.json()["last_error"]
    rows = _audit_actions(client, auth_headers, "watchlist_fetch_failed")
    assert len(rows) == 1


def test_watchlist_url_scheme_rejected_before_fetch(client, auth_headers,
                                                    monkeypatch):
    # A non-http(s) URL stored directly in the DB (bypassing PUT
    # validation) must still be refused by the fetch path.
    s = _db_session()
    try:
        _set(s, watchlist_url="ftp://example.com/list.txt")
    finally:
        s.close()
    r = client.post("/api/v1/watchlist/refresh", json={"source": "url"},
                    headers=auth_headers)
    assert r.status_code == 502, r.text
    assert "http://" in r.text


def test_http_get_guards_redirects_and_size(monkeypatch):
    """_http_get itself: >3 redirects and >1 MB bodies are refused."""
    import urllib.request

    import backend.app.services.watchlist as wl

    class _Resp:
        def __init__(self, url, body):
            self._url, self._body = url, body

        def geturl(self):
            return self._url

        def read(self, n=-1):
            return self._body[:n] if n >= 0 else self._body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    # Redirect limiter: 4 chained redirects raise.
    handler = wl._RedirectLimiter()
    req = urllib.request.Request("https://example.com/a")
    with pytest.raises(WatchlistError, match="more than 3 times"):
        for i in range(4):
            handler.redirect_request(req, None, 302, "Found", {},
                                     f"https://example.com/{i}")
    # Oversize body: read() returns MAX+1 bytes -> refused.
    big_opener = type("O", (), {"open": staticmethod(
        lambda req, timeout=None: _Resp("https://example.com/l",
                                        b"x" * (wl.MAX_WATCHLIST_BYTES + 1)))})()
    monkeypatch.setattr(urllib.request, "build_opener", lambda *a: big_opener)
    with pytest.raises(WatchlistError, match="1 MB"):
        wl._http_get("https://example.com/l")


# --- watchlist targets used in a scan / schedule -----------------------

def test_scan_using_watchlist_target_is_audited(client, auth_headers,
                                                tmp_path):
    path = tmp_path / "watchlist.txt"
    path.write_text("192.168.7.0/24\n")
    client.put("/api/v1/settings",
               json={"watchlist_file_path": str(path)}, headers=auth_headers)
    r = client.post("/api/v1/watchlist/refresh", json={"source": "file"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/scans", json={"targets": ["192.168.7.0/24"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    rows = _audit_actions(client, auth_headers, "scan_created_watchlist")
    assert len(rows) == 1 and "1 target(s)" in rows[0]["description"]
    # A scan with no watchlist target writes no such row.
    r = client.post("/api/v1/scans", json={"targets": ["192.168.1.1"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert len(_audit_actions(client, auth_headers,
                              "scan_created_watchlist")) == 1


def test_schedule_using_watchlist_target_is_audited(client, auth_headers,
                                                    tmp_path):
    path = tmp_path / "watchlist.txt"
    path.write_text("192.168.8.0/24\n")
    client.put("/api/v1/settings",
               json={"watchlist_file_path": str(path)}, headers=auth_headers)
    assert client.post("/api/v1/watchlist/refresh", json={"source": "file"},
                       headers=auth_headers).status_code == 200
    r = client.post("/api/v1/schedules",
                    json={"name": "wl", "targets": ["192.168.8.0/24"],
                          "schedule_type": "daily"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    rows = _audit_actions(client, auth_headers, "schedule_created_watchlist")
    assert len(rows) == 1 and "1 target(s)" in rows[0]["description"]
