"""Regression test for the 1.10.1 Settings-save 500 (Bug 1).

Root cause: backend/app/api/v1/settings.py `_validate` had a local
`import re` inside the `smtp_from` fallback branch (line 509). Any
import/assignment inside a function makes the name a LOCAL of the
whole function, so the other `re.fullmatch` uses in `_validate` —
dns_search_domain (line ~377), harvester_default_sources (line ~702,
inside a genexpr) and nikto_tuning (line ~761) — read the unbound
local and raised NameError/UnboundLocalError. The global Settings
save sends every engine key including harvester_default_sources, so
every global save 500'd with "internal server error".

The fix removes the local import (the module imports `re` at line
150). These tests PUT the exact payloads that 500'd before the fix
and assert 200 + persisted values, and that bad values still 400.
"""
from backend.app.engines import ENGINE_SETTINGS, engine_enabled_key

# The exact payload the Settings page global Save sends for the
# engine keys (Settings.tsx settingsPayload: every ENGINE_SETTING_KEYS
# entry, falling back to the defaults).
GLOBAL_ENGINE_PAYLOAD = {
    k: v for spec in ENGINE_SETTINGS.values() for k, v in spec.items()
}


def test_global_save_with_all_engine_keys_succeeds(client, auth_headers):
    r = client.put("/api/v1/settings", json=GLOBAL_ENGINE_PAYLOAD,
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    saved = r.json()
    assert saved["harvester_enabled"] == "false"
    assert saved["harvester_default_sources"] == (
        "certspotter,crt-name,shodanct,thc,hackertarget,rapiddns,robtex,"
        "urlscan,haveibeenpwned,hudsonrock")
    assert saved["masscan_default_rate"] == "100"
    assert saved["zmap_default_rate"] == "10000"
    assert saved["nikto_tuning"] == ""
    # Read-back: values really persisted.
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["harvester_default_sources"] == (
        "certspotter,crt-name,shodanct,thc,hackertarget,rapiddns,robtex,"
        "urlscan,haveibeenpwned,hudsonrock")


def test_engine_toggle_sections_save_individually(client, auth_headers):
    # What each per-engine Save button sends: only that engine's keys.
    for slug, spec in ENGINE_SETTINGS.items():
        payload = dict(spec)
        # Flip the toggle on so the save proves a changed value persists.
        # 1.30.5: the flow engine's toggle key is traffic_enabled, not
        # the dormant flow_enabled row (one-toggle reconciliation).
        key = engine_enabled_key(slug)
        payload[key] = "true"
        r = client.put("/api/v1/settings", json=payload,
                       headers=auth_headers)
        assert r.status_code == 200, f"{slug}: {r.text}"
        assert r.json()[key] == "true"
        # And back off again.
        r = client.put("/api/v1/settings",
                       json={key: "false"},
                       headers=auth_headers)
        assert r.status_code == 200, f"{slug}: {r.text}"
        assert r.json()[key] == "false"


def test_re_validate_uses_after_local_import_removed(client, auth_headers):
    # Each of the three `re.fullmatch` uses that the shadowing broke.
    r = client.put("/api/v1/settings",
                   json={"dns_search_domain": "corp.example"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["dns_search_domain"] == "corp.example"
    r = client.put("/api/v1/settings",
                   json={"harvester_default_sources": "certspotter,crt-name"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["harvester_default_sources"] == "certspotter,crt-name"
    r = client.put("/api/v1/settings", json={"nikto_tuning": "123"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["nikto_tuning"] == "123"


def test_bad_engine_values_still_rejected(client, auth_headers):
    r = client.put("/api/v1/settings",
                   json={"harvester_default_sources": "bad source!"},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings",
                   json={"harvester_default_sources": ""},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings",
                   json={"masscan_default_rate": "0"},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings", json={"nikto_tuning": "zzz"},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings",
                   json={"whatweb_aggression": "5"},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
