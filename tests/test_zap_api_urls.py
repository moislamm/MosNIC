"""Regression test: ZAP JSON API URL forms (scanner/zap_runner.py).

ZAP 2.17 retired the old ``*Api`` component names. Verified live
2026-11-28 against the real ZAP 2.17.0 daemon (zaproxy/zap-bare):
``/JSON/coreApi/version/`` AND ``/JSON/coreApi/view/version/`` both
return HTTP 400 ``{"code":"no_implementor"}``, while
``/JSON/core/view/version/`` returns 200 ``{"version":"2.17.0"}``.
Every endpoint the runner uses must therefore use the
``/JSON/<component>/<view|action>/<action>/`` form with NO ``Api``
suffix. This test pins the exact paths by capturing the URL
``_zap_get`` requests (urlopen is stubbed — no daemon needed).
"""
from __future__ import annotations

import json

import scanner.zap_runner as zap


class _FakeResponse:
    def __init__(self, payload: dict):
        self._body = json.dumps(payload).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _capture(monkeypatch):
    seen: list[str] = []

    def fake_urlopen(req, timeout=None):
        seen.append(req.full_url)
        return _FakeResponse({"version": "2.17.0", "status": "100",
                              "recordsToScan": "0", "scan": "0",
                              "alerts": []})

    monkeypatch.setattr(zap.urllib.request, "urlopen", fake_urlopen)
    return seen


def test_zap_get_uses_view_action_paths_not_retired_api_names(monkeypatch):
    seen = _capture(monkeypatch)
    for component, action in [
        ("core/view", "version"),
        ("spider/action", "scan"),
        ("spider/view", "status"),
        ("pscan/view", "recordsToScan"),
        ("ascan/action", "updateScanPolicy"),
        ("ascan/action", "scan"),
        ("ascan/view", "status"),
        ("core/view", "alerts"),
    ]:
        zap._zap_get("http://zap:8090", "KEY", component, action)
    assert len(seen) == 8
    for url in seen:
        assert "/JSON/coreApi/" not in url
        assert "/JSON/spiderApi/" not in url
        assert "/JSON/pscanApi/" not in url
        assert "/JSON/ascanApi/" not in url
        assert "Api/view/" not in url  # the wrong "fix" — also no_implementor
        assert "/JSON/" in url and url.startswith("http://zap:8090/JSON/")
    assert seen[0].startswith("http://zap:8090/JSON/core/view/version/")
    assert seen[1].startswith("http://zap:8090/JSON/spider/action/scan/")
    assert seen[3].startswith("http://zap:8090/JSON/pscan/view/recordsToScan/")
    assert seen[7].startswith("http://zap:8090/JSON/core/view/alerts/")


def test_zap_get_passes_apikey_as_query_param(monkeypatch):
    seen = _capture(monkeypatch)
    zap._zap_get("http://zap:8090", "SECRETKEY", "core/view", "version")
    assert "apikey=SECRETKEY" in seen[0]
    assert "SECRETKEY" not in seen[0].split("?")[0]


def test_build_zap_targets_only_web_ports():
    hosts = [{"ip": "192.168.1.17", "ports": [
        {"port": 8080, "state": "open", "service": "http"},
        {"port": 22, "state": "open", "service": "ssh"},
        {"port": 5432, "state": "open", "service": "postgresql"},
        {"port": 443, "state": "closed", "service": "https"},
    ]}]
    targets = zap.build_zap_targets(hosts)
    assert [t["port"] for t in targets] == [8080]
    assert targets[0]["url"] == "http://192.168.1.17:8080"
