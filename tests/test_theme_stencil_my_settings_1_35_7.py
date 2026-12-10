"""Theme/stencil per-user settings (1.35.7 regression).

The Appearance picker and header toggle have PUT `theme` /
`topology_icon_set` to /my-settings since 1.27.0, but neither key was
in USER_SETTING_KEYS, so every save 400'd with "Unknown per-user
setting key(s): theme, topology_icon_set" (Mo's screenshot,
2026-12-09). `cve_watch_filter_defaults` (1.35.6) had the same gap.

These tests prove: both appearance keys save/read back, unset
serialises as "" (so the frontend keeps the local appearance),
invalid values are 400 and store nothing, and every key the
frontend PUTs to /my-settings is in the backend allowlist.
"""
from __future__ import annotations

import re
from pathlib import Path

from backend.app.services.user_settings import (
    THEME_IDS, TOPOLOGY_ICON_SETS, USER_SETTING_KEYS,
    validate_user_setting,
)

ROOT = Path(__file__).resolve().parents[1]


def test_theme_and_stencil_save_and_read_back(client, auth_headers):
    r = client.get("/api/v1/my-settings", headers=auth_headers)
    assert r.status_code == 200, r.text
    # Unset = "" so the frontend does not override local appearance.
    assert r.json()["theme"] == ""
    assert r.json()["topology_icon_set"] == ""

    r = client.put("/api/v1/my-settings",
                   json={"theme": "daylight",
                         "topology_icon_set": "cisco"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["theme"] == "daylight"
    assert r.json()["topology_icon_set"] == "cisco"

    r = client.get("/api/v1/my-settings", headers=auth_headers)
    assert r.json()["theme"] == "daylight"
    assert r.json()["topology_icon_set"] == "cisco"


def test_every_theme_and_icon_set_value_accepted(client, auth_headers):
    for theme in THEME_IDS:
        r = client.put("/api/v1/my-settings", json={"theme": theme},
                       headers=auth_headers)
        assert r.status_code == 200, (theme, r.text)
        assert r.json()["theme"] == theme
    for icon_set in TOPOLOGY_ICON_SETS:
        r = client.put("/api/v1/my-settings",
                       json={"topology_icon_set": icon_set},
                       headers=auth_headers)
        assert r.status_code == 200, (icon_set, r.text)
        assert r.json()["topology_icon_set"] == icon_set


def test_invalid_theme_or_stencil_rejected_and_not_stored(
        client, auth_headers):
    client.put("/api/v1/my-settings",
               json={"theme": "midnight-teal",
                     "topology_icon_set": "graphic"},
               headers=auth_headers)
    for bad in ({"theme": "solarized"}, {"theme": ""},
                {"theme": 42}, {"topology_icon_set": "juniper"},
                {"topology_icon_set": ""},
                {"theme": "daylight", "topology_icon_set": "nope"}):
        r = client.put("/api/v1/my-settings", json=bad,
                       headers=auth_headers)
        assert r.status_code == 400, (bad, r.text)
    r = client.get("/api/v1/my-settings", headers=auth_headers)
    assert r.json()["theme"] == "midnight-teal"
    assert r.json()["topology_icon_set"] == "graphic"


def test_cve_watch_filter_defaults_round_trip(client, auth_headers):
    r = client.get("/api/v1/my-settings", headers=auth_headers)
    assert r.json()["cve_watch_filter_defaults"] == ""
    r = client.put("/api/v1/my-settings",
                   json={"cve_watch_filter_defaults": ""},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.put(
        "/api/v1/my-settings",
        json={"cve_watch_filter_defaults": {"severities": ["critical"]}},
        headers=auth_headers)
    assert r.status_code == 200, r.text
    assert "critical" in r.json()["cve_watch_filter_defaults"]


def test_validate_user_setting_appearance_units():
    assert validate_user_setting("theme", " Daylight ") == "daylight"
    assert validate_user_setting("topology_icon_set", "CISCO") == "cisco"
    for key, value in (("theme", "dark"), ("topology_icon_set", "photo")):
        try:
            validate_user_setting(key, value)
        except ValueError:
            pass
        else:
            raise AssertionError(f"{key}={value!r} should not validate")


def test_frontend_my_settings_keys_all_allowlisted():
    """Every literal key the frontend PUTs to /my-settings must be in
    USER_SETTING_KEYS — the audit that would have caught this bug."""
    put_re = re.compile(
        r"api\.put(?:<[^>]*>)?\(\s*'/my-settings'\s*,\s*\{([^}]*)\}")
    key_re = re.compile(r"(?:^|,)\s*([a-z][a-z0-9_]*)\s*:")
    found = set()
    for path in (ROOT / "frontend" / "src").rglob("*.tsx"):
        if ".test." in path.name:
            continue
        for body in put_re.findall(path.read_text(encoding="utf-8")):
            found.update(key_re.findall(body))
    # MySettings.tsx builds some bodies dynamically; its literal keys:
    found.update({"notifications_enabled", "telegram_enabled",
                  "telegram_chat_id", "report_email",
                  "report_default_tier", "report_default_sections",
                  "netbox_url", "netbox_token"})
    assert {"theme", "topology_icon_set"} <= found
    missing = sorted(found - set(USER_SETTING_KEYS))
    assert not missing, f"frontend keys missing from allowlist: {missing}"
