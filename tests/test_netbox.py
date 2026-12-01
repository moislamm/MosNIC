"""NetBox integration tests — mocked NetBox API (httpx.Client faked).

Covers: not-configured state, token masking on GET /settings, test
connection (200 / 401 / unreachable), device list + filters +
pagination, scan-target resolution through the real scope validator
(private accepted, loopback rejected, no-primary-IP rejected, public
needs the toggle + confirmation), and that the token never appears in
any response.
"""
import httpx
import pytest

from backend.app.services import netbox as netbox_svc

TOKEN = "nb-test-token-abcdef123456"
BASE_URL = "http://192.168.1.17:8000"

DEVICES_PAGE = {
    "count": 2,
    "next": None,
    "previous": None,
    "results": [
        {"id": 1, "name": "core-switch",
         "primary_ip4": {"address": "192.168.1.10/24"},
         "site": {"name": "Home", "slug": "home"},
         "device_role": {"name": "Switch", "slug": "switch"},
         "status": {"value": "active", "label": "Active"},
         "tags": [{"name": "core", "slug": "core"}]},
        {"id": 2, "name": "edge-router",
         "primary_ip4": {"address": "192.168.1.1/24"},
         "site": {"name": "Home", "slug": "home"},
         "device_role": {"name": "Router", "slug": "router"},
         "status": {"value": "active", "label": "Active"},
         "tags": []},
    ],
}


class FakeResponse:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


class FakeClient:
    """Stand-in for httpx.Client; routes by path, records calls."""

    def __init__(self, routes, **kwargs):
        self.routes = routes  # path -> FakeResponse | Exception
        self.calls = []
        self.kwargs = kwargs

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, path, params=None):
        self.calls.append((path, params or {}))
        route = self.routes.get(path)
        if isinstance(route, Exception):
            raise route
        if route is None:
            return FakeResponse(404, {"detail": "not found"})
        return route


def fake_client_factory(routes, calls_sink=None):
    def _factory(*args, **kwargs):
        client = FakeClient(routes, **kwargs)
        if calls_sink is not None:
            calls_sink.append(client)
        return client
    return _factory


@pytest.fixture()
def configure_netbox(client, auth_headers):
    r = client.put("/api/v1/settings",
                   json={"netbox_url": BASE_URL, "netbox_token": TOKEN},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    return r


def test_status_not_configured(client, auth_headers):
    r = client.get("/api/v1/netbox/status", headers=auth_headers)
    assert r.status_code == 200
    # "source" is new with per-user NetBox (0025): nothing configured
    # anywhere for this caller. "lookup_enabled" is the IPAM lookup
    # kill-switch (1.11.0): default on.
    assert r.json() == {"configured": False, "url": None, "has_token": False,
                        "source": "none", "lookup_enabled": True}


def test_settings_masks_token(client, auth_headers, configure_netbox):
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["netbox_url"] == BASE_URL
    assert body["netbox_token"] == netbox_svc.MASKED_SECRET
    assert TOKEN not in r.text


def test_status_configured_hides_token(client, auth_headers, configure_netbox):
    r = client.get("/api/v1/netbox/status", headers=auth_headers)
    assert r.status_code == 200
    body = r.json()
    # The admin configured NetBox globally, not per-user, so the
    # status reports the system default as its source (0025).
    assert body == {"configured": True, "url": BASE_URL, "has_token": True,
                    "source": "system_default", "lookup_enabled": True}
    assert TOKEN not in r.text


def test_test_connection_ok(client, auth_headers, configure_netbox, monkeypatch):
    monkeypatch.setattr(
        httpx, "Client",
        fake_client_factory({"/api/": FakeResponse(200, {"dcim": "/api/dcim/", "users": "/api/users/"})}))
    r = client.post("/api/v1/netbox/test", json={}, headers=auth_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert "dcim" in body["sections"]
    assert TOKEN not in r.text


def test_test_connection_bad_token(client, auth_headers, configure_netbox, monkeypatch):
    monkeypatch.setattr(httpx, "Client",
                        fake_client_factory({"/api/": FakeResponse(401, {})}))
    r = client.post("/api/v1/netbox/test", json={}, headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["ok"] is False
    assert "token" in r.json()["detail"].lower()


def test_test_connection_unreachable(client, auth_headers, configure_netbox, monkeypatch):
    err = httpx.ConnectError("boom", request=httpx.Request("GET", BASE_URL + "/api/"))
    monkeypatch.setattr(httpx, "Client", fake_client_factory({"/api/": err}))
    r = client.post("/api/v1/netbox/test", json={}, headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["ok"] is False


def test_test_connection_not_configured(client, auth_headers):
    r = client.post("/api/v1/netbox/test", json={}, headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["ok"] is False


def test_devices_list_and_filters(client, auth_headers, configure_netbox, monkeypatch):
    seen = []
    monkeypatch.setattr(
        httpx, "Client",
        fake_client_factory({"/api/dcim/devices/": FakeResponse(200, DEVICES_PAGE)}, seen))
    r = client.get("/api/v1/netbox/devices?site=home&role=switch&status=active&tag=core&q=core",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["count"] == 2
    assert body["next_offset"] is None
    devs = body["devices"]
    assert devs[0]["name"] == "core-switch"
    assert devs[0]["primary_ip"] == "192.168.1.10"  # /24 stripped
    assert devs[0]["site"] == "Home"
    assert devs[0]["role"] == "Switch"
    assert devs[0]["status"] == "Active"
    assert devs[0]["tags"] == ["core"]
    assert devs[1]["primary_ip"] == "192.168.1.1"
    # Filters were forwarded to NetBox.
    path, params = seen[0].calls[0]
    assert path == "/api/dcim/devices/"
    assert params["site"] == "home"
    assert params["role"] == "switch"
    assert params["status"] == "active"
    assert params["tag"] == "core"
    assert params["q"] == "core"
    assert TOKEN not in r.text


def test_devices_pagination_next_offset(client, auth_headers, configure_netbox, monkeypatch):
    page = dict(DEVICES_PAGE, next=BASE_URL + "/api/dcim/devices/?limit=1&offset=1")
    monkeypatch.setattr(
        httpx, "Client",
        fake_client_factory({"/api/dcim/devices/": FakeResponse(200, page)}))
    r = client.get("/api/v1/netbox/devices?limit=1&offset=0", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["next_offset"] == 2  # offset + len(results)


def test_devices_not_configured(client, auth_headers):
    r = client.get("/api/v1/netbox/devices", headers=auth_headers)
    assert r.status_code == 400


def test_devices_unreachable_is_502(client, auth_headers, configure_netbox, monkeypatch):
    err = httpx.ConnectError("boom", request=httpx.Request("GET", BASE_URL + "/api/dcim/devices/"))
    monkeypatch.setattr(httpx, "Client",
                        fake_client_factory({"/api/dcim/devices/": err}))
    r = client.get("/api/v1/netbox/devices", headers=auth_headers)
    assert r.status_code == 502


def _device_route(device_id, name, ip):
    payload = {"id": device_id, "name": name,
               "primary_ip4": {"address": ip} if ip else None,
               "site": {"name": "Home", "slug": "home"},
               "device_role": {"name": "Switch", "slug": "switch"},
               "status": {"value": "active", "label": "Active"},
               "tags": []}
    return FakeResponse(200, payload)


def test_scan_targets_private_accepted_loopback_and_no_ip_rejected(
        client, auth_headers, configure_netbox, monkeypatch):
    routes = {
        "/api/dcim/devices/1/": _device_route(1, "core-switch", "192.168.1.10/24"),
        "/api/dcim/devices/2/": _device_route(2, "lo-device", "127.0.0.1/8"),
        "/api/dcim/devices/3/": _device_route(3, "no-ip-device", None),
    }
    monkeypatch.setattr(httpx, "Client", fake_client_factory(routes))
    r = client.post("/api/v1/netbox/scan-targets",
                    json={"device_ids": [1, 2, 3]}, headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["targets"] == ["192.168.1.10"]
    assert body["allowed"] is True
    assert body["total_hosts"] == 1
    rejected_inputs = {x["input"] for x in body["rejected"]}
    assert "127.0.0.1" in rejected_inputs
    assert "no-ip-device" in rejected_inputs


def test_scan_targets_public_accepted_no_confirmation(
        client, auth_headers, configure_netbox, monkeypatch):
    # A NetBox device with a public primary IP is accepted with no
    # toggle and no confirmation (2026-11-29).
    routes = {"/api/dcim/devices/9/": _device_route(9, "wan-router", "8.8.8.8/32")}
    monkeypatch.setattr(httpx, "Client", fake_client_factory(routes))
    r = client.post("/api/v1/netbox/scan-targets",
                    json={"device_ids": [9]}, headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["targets"] == ["8.8.8.8"]
    assert body["requires_public_confirmation"] is False
    assert body["allowed"] is True
    r = client.post("/api/v1/netbox/scan-targets",
                    json={"device_ids": [9], "public_confirmed": True},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["allowed"] is True


def test_scan_targets_host_cap_blocks(client, auth_headers, configure_netbox, monkeypatch):
    routes = {
        "/api/dcim/devices/1/": _device_route(1, "a", "192.168.1.10/24"),
        "/api/dcim/devices/2/": _device_route(2, "b", "192.168.1.11/24"),
    }
    monkeypatch.setattr(httpx, "Client", fake_client_factory(routes))
    r = client.put("/api/v1/settings", json={"max_scan_hosts": "1"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/netbox/scan-targets",
                    json={"device_ids": [1, 2]}, headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["targets"] == ["192.168.1.10", "192.168.1.11"]
    assert body["total_hosts"] == 2
    assert body["allowed"] is False  # 2 hosts over the cap of 1
    assert any("over the limit" in e for e in body["errors"])


def test_scan_targets_needs_selection(client, auth_headers, configure_netbox):
    r = client.post("/api/v1/netbox/scan-targets", json={}, headers=auth_headers)
    assert r.status_code == 400


def test_scan_targets_not_configured(client, auth_headers):
    r = client.post("/api/v1/netbox/scan-targets",
                    json={"device_ids": [1]}, headers=auth_headers)
    assert r.status_code == 400


def test_parse_device_strips_prefix_and_handles_missing_fields():
    dev = netbox_svc._parse_device({"id": 7, "name": "x"})
    assert dev.primary_ip is None
    assert dev.site is None and dev.role is None and dev.status is None
    assert dev.tags == []
    dev = netbox_svc._parse_device(
        {"id": 8, "name": "y", "primary_ip4": {"address": "10.0.0.5/24"},
         "status": {"value": "offline", "label": "Offline"}})
    assert dev.primary_ip == "10.0.0.5"
    assert dev.status == "Offline"
