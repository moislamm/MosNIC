"""Patch settings keys (1.28.1, Bug 2).

`patch_tracking_enabled` / `patch_score_enabled` existed only as
reader constants in backend/app/services/patch.py (defaulting to
"true" when no row exists) and were never registered in
backend/app/api/v1/settings.py DEFAULT_SETTINGS / `_validate`, so
PUT /settings with either key 400'd "Unknown setting key(s)" — and
the Settings page sends both keys in every top-level save and every
Updates-section save, so EVERY Settings save 400'd live.

These tests PUT the exact payloads the Settings page sends and
assert 200 + persistence, that the defaults are "true" on a fresh
DB, that toggling the kill-switch off via PUT gates the patch
endpoints (403) and back on restores them, and that a bad value
still 400s. No migration is involved (settings are key/value rows).
"""
from backend.app.api.v1.settings import DEFAULT_SETTINGS


def test_defaults_are_true_on_fresh_db(client, auth_headers):
    # No Setting rows seeded: GET merges DEFAULT_SETTINGS, so both
    # keys read back "true" — the same default the patch.py readers
    # use when no row exists.
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["patch_tracking_enabled"] == "true"
    assert r.json()["patch_score_enabled"] == "true"
    assert DEFAULT_SETTINGS["patch_tracking_enabled"] == "true"
    assert DEFAULT_SETTINGS["patch_score_enabled"] == "true"


def test_put_patch_tracking_enabled(client, auth_headers):
    # The exact shape Settings.tsx sends (strings).
    r = client.put("/api/v1/settings",
                   json={"patch_tracking_enabled": "false"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["patch_tracking_enabled"] == "false"
    # Read-back: the value really persisted.
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["patch_tracking_enabled"] == "false"
    # And back on again.
    r = client.put("/api/v1/settings",
                   json={"patch_tracking_enabled": "true"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["patch_tracking_enabled"] == "true"


def test_put_patch_score_enabled(client, auth_headers):
    r = client.put("/api/v1/settings",
                   json={"patch_score_enabled": "false"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["patch_score_enabled"] == "false"
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["patch_score_enabled"] == "false"


def test_put_both_keys_in_one_payload(client, auth_headers):
    # The Updates-section save sends both keys together.
    r = client.put("/api/v1/settings",
                   json={"patch_tracking_enabled": "false",
                         "patch_score_enabled": "false"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["patch_tracking_enabled"] == "false"
    assert r.json()["patch_score_enabled"] == "false"
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.json()["patch_tracking_enabled"] == "false"
    assert r.json()["patch_score_enabled"] == "false"


def test_toggle_off_via_put_gates_patch_endpoints(client, auth_headers):
    # Kill-switch behaviour, driven through the API rather than a
    # direct DB row: off → 403 on the patch endpoints, on → 200.
    r = client.get("/api/v1/patch/summary", headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.put("/api/v1/settings",
                   json={"patch_tracking_enabled": "false"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/patch/summary", headers=auth_headers)
    assert r.status_code == 403, r.text
    assert "Patch tracking is off" in r.json().get("detail", "")
    r = client.post("/api/v1/patch/refresh", json={"products": ["openssh"]},
                    headers=auth_headers)
    assert r.status_code == 403, r.text
    # Back on: the page works again.
    r = client.put("/api/v1/settings",
                   json={"patch_tracking_enabled": "true"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/patch/summary", headers=auth_headers)
    assert r.status_code == 200, r.text


def test_json_booleans_accepted_and_bad_value_is_400(client, auth_headers):
    # _validate accepts real JSON booleans as well as "true"/"false"
    # strings (same shape as netbox_lookup_enabled).
    r = client.put("/api/v1/settings",
                   json={"patch_tracking_enabled": False},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["patch_tracking_enabled"] == "false"
    r = client.put("/api/v1/settings",
                   json={"patch_score_enabled": True},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["patch_score_enabled"] == "true"
    for key in ("patch_tracking_enabled", "patch_score_enabled"):
        r = client.put("/api/v1/settings", json={key: "banana"},
                       headers=auth_headers)
        assert r.status_code == 400, r.text
        assert "must be true or false" in r.json().get("detail", "")
