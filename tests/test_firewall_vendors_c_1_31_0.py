"""1.31.0 firewall vendors group C: sonicwall/watchguard/meraki/pfsense.

Harness only — httpx.MockTransport fixtures, no live calls.
"""
import base64
import json
import sys
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scanner.firewall_vendors import meraki, pfsense, sonicwall, watchguard  # noqa: E402

MODULES = (sonicwall, watchguard, meraki, pfsense)
RESULT_KEYS = {"rules", "nats", "objects", "vpns", "zones", "interfaces",
               "ha", "notes", "evidence", "authenticated"}


def _basic(user, secret):
    return "Basic " + base64.b64encode(f"{user}:{secret}".encode()).decode()


# ---------------------------------------------------------------- SonicWall
def _sonicwall_handler(token="sw-token-xyz"):
    seen = []

    def handler(request):
        seen.append(request)
        path = request.url.path
        if path == "/api/sonicos/auth":
            assert request.method == "POST"
            assert request.headers["Authorization"] == _basic("admin", "sw-secret")
            assert json.loads(request.content) == {"override": True}
            return httpx.Response(200, json={"token": token} if token else {})
        assert request.method == "GET"
        if token:
            assert request.headers["Authorization"] == f"Bearer {token}"
        else:
            assert request.headers["Authorization"] == _basic("admin", "sw-secret")
        payloads = {
            "/api/sonicos/access-rules/ipv4": {"access_rules": [{"ipv4": {
                "uuid": "r1", "from": "LAN", "to": "WAN",
                "source": {"address": {"group": "LAN Subnets"}},
                "destination": {"address": {"any": True}},
                "service": {"name": "HTTPS"}, "action": "allow",
                "enable": True, "logging": True, "comment": "web out"}}]},
            "/api/sonicos/nat-policies/ipv4": {"nat_policies": [{"ipv4": {
                "name": "inbound web", "inbound": "X1", "outbound": "X0",
                "source": {"original": {"any": True},
                           "translated": {"name": "Original"}},
                "destination": {"original": {"name": "WAN IP"},
                                "translated": {"name": "Web Server"}},
                "service": {"original": {"name": "HTTPS"}},
                "enable": True}}]},
            "/api/sonicos/address-objects/ipv4": {"address_objects": [{"ipv4": {
                "name": "Web Server", "zone": "DMZ",
                "host": {"ip": "10.0.0.10"}}}]},
            "/api/sonicos/address-groups/ipv4": {"address_groups": [{"ipv4": {
                "name": "LAN Subnets",
                "address_object": {"ipv4": [{"name": "LAN Net"}]}}}]},
            "/api/sonicos/service-objects": {"service_objects": [
                {"name": "HTTPS", "protocol": "tcp",
                 "port": {"begin": 443, "end": 443}}]},
            "/api/sonicos/zones": {"zones": [
                {"name": "LAN", "security_type": "trusted"},
                {"name": "WAN", "security_type": "untrusted"}]},
            "/api/sonicos/reporting/status/system": {
                "model": "NSa 2700", "firmware_version": "7.0.1"},
        }
        return httpx.Response(200, json=payloads[path])

    return handler, seen


def test_sonicwall_collect_and_parse():
    handler, _ = _sonicwall_handler()
    cred = {"username": "admin", "secret": "sw-secret",
            "base_url": "https://fw.example", "identifiers": {}}
    out = sonicwall.collect(cred, "fw.example",
                            transport=httpx.MockTransport(handler))
    assert set(out) == RESULT_KEYS
    assert out["authenticated"] is True
    assert "NSa 2700" in out["evidence"]
    rule = out["rules"][0]
    assert (rule["source"], rule["destination"], rule["service"]) == \
        ("LAN Subnets", "any", "HTTPS")
    assert (rule["zone_from"], rule["zone_to"], rule["log"]) == \
        ("LAN", "WAN", True)
    assert out["nats"][0]["kind"] == "dnat"
    assert out["nats"][0]["translated"] == "Web Server"
    names = {o["name"] for o in out["objects"]}
    assert {"Web Server", "LAN Subnets", "HTTPS"} <= names
    assert [z["name"] for z in out["zones"]] == ["LAN", "WAN"]
    assert "sw-secret" not in repr(out)
    assert "sw-token-xyz" not in repr(out)


def test_sonicwall_basic_fallback_when_no_token():
    handler, _ = _sonicwall_handler(token="")
    cred = {"username": "admin", "secret": "sw-secret",
            "base_url": "https://fw.example", "identifiers": {}}
    out = sonicwall.collect(cred, "fw.example",
                            transport=httpx.MockTransport(handler))
    assert out["authenticated"] is True and len(out["rules"]) == 1


def test_sonicwall_auth_failure_is_plain_note():
    transport = httpx.MockTransport(
        lambda req: httpx.Response(401, json={"error": "no"}))
    cred = {"username": "admin", "secret": "sw-secret",
            "base_url": "https://fw.example", "identifiers": {}}
    out = sonicwall.collect(cred, "fw.example", transport=transport)
    assert out["authenticated"] is False and out["rules"] == []
    assert any("auth failed" in n for n in out["notes"])
    assert "sw-secret" not in repr(out)


# --------------------------------------------------------------- WatchGuard
def test_watchguard_collect_and_parse():
    def handler(request):
        path = request.url.path
        if path == "/oauth/token":
            assert request.method == "POST"
            assert request.headers["Authorization"] == \
                _basic("access-id-1", "wg-password")
            assert b"grant_type=client_credentials" in request.content
            return httpx.Response(200, json={"access_token": "wg-token-xyz"})
        assert request.method == "GET"
        assert request.headers["Authorization"] == "Bearer wg-token-xyz"
        assert request.headers["WatchGuard-API-Key"] == "wg-api-key-id"
        if path.endswith("/devices"):
            return httpx.Response(200, json={"devices": [
                {"name": "hq-firebox", "model": "Firebox M390",
                 "serialNumber": "SN-SHOULD-NOT-APPEAR"}]})
        if path.endswith("/firewall/policies"):
            return httpx.Response(200, json={"policies": [{
                "name": "Outbound HTTPS", "action": "allow", "enabled": True,
                "from": {"aliases": ["Any-Trusted"]},
                "to": {"aliases": ["Any-External"]},
                "services": ["HTTPS"], "logging": True}]})
        if path.endswith("/bovpn/ipsec/tunnels"):
            return httpx.Response(200, json={"tunnels": [{
                "name": "branch", "remoteGateway": "203.0.113.9",
                "status": "up", "preSharedKey": "wg-psk-value"}]})
        raise AssertionError(path)

    cred = {"username": "access-id-1", "secret": "wg-password",
            "base_url": "https://api.usa.cloud.watchguard.com",
            "identifiers": {"account_id": "ACC-1",
                            "api_key": "wg-api-key-id"}}
    out = watchguard.collect(cred, "", transport=httpx.MockTransport(handler))
    assert set(out) == RESULT_KEYS
    assert out["authenticated"] is True
    assert "Firebox M390" in out["evidence"]
    assert out["rules"][0]["source"] == "Any-Trusted"
    assert out["vpns"][0]["peer"] == "203.0.113.9"
    assert out["vpns"][0]["psk_set"] is True
    for leaked in ("wg-password", "wg-token-xyz", "wg-psk-value",
                   "SN-SHOULD-NOT-APPEAR"):
        assert leaked not in repr(out)


def test_watchguard_no_cloud_details_honest_note():
    def handler(request):  # must never be called
        raise AssertionError("no HTTP without cloud details")

    out = watchguard.collect(
        {"username": "a", "secret": "s", "identifiers": {}}, "192.0.2.1",
        transport=httpx.MockTransport(handler))
    assert out["authenticated"] is False and out["rules"] == []
    assert any("not collected — WatchGuard Cloud API details needed; "
               "locally-managed Firebox has no Management API" in n
               for n in out["notes"])


def test_watchguard_auth_failure():
    transport = httpx.MockTransport(lambda req: httpx.Response(401))
    cred = {"username": "access-id-1", "secret": "wg-password",
            "base_url": "https://api.usa.cloud.watchguard.com",
            "identifiers": {"account_id": "ACC-1", "api_key": "k"}}
    out = watchguard.collect(cred, "", transport=transport)
    assert out["authenticated"] is False
    assert any("auth failed" in n for n in out["notes"])
    assert "wg-password" not in repr(out)


# ------------------------------------------------------------------- Meraki
def _meraki_handler(request):
    assert request.method == "GET"
    assert request.headers["X-Cisco-Meraki-API-Key"] == "meraki-key-xyz"
    path = request.url.path
    if path == "/api/v1/organizations/ORG1/networks":
        return httpx.Response(200, json=[
            {"id": "N_1", "productTypes": ["appliance"]},
            {"id": "N_2", "productTypes": ["wireless"]}])
    payloads = {
        "/api/v1/networks/N_1/appliance/firewall/l3FirewallRules": {"rules": [{
            "comment": "allow web", "policy": "allow", "protocol": "tcp",
            "srcPort": "Any", "srcCidr": "10.0.0.0/24", "destPort": "443",
            "destCidr": "Any", "syslogEnabled": True}]},
        "/api/v1/networks/N_1/appliance/firewall/l7FirewallRules": {"rules": [{
            "policy": "deny", "type": "application",
            "value": {"id": "meraki:layer7/application/1", "name": "BitTorrent"}}]},
        "/api/v1/networks/N_1/appliance/firewall/oneToManyNatRules": {"rules": [{
            "publicIp": "203.0.113.5", "uplink": "internet1",
            "portRules": [{"lanIp": "10.0.0.10", "localPort": "443",
                           "publicPort": "8443", "allowedIps": ["Any"]}]}]},
        "/api/v1/networks/N_1/appliance/firewall/oneToOneNatRules": {"rules": [{
            "name": "mail", "lanIp": "10.0.0.11", "publicIp": "203.0.113.6",
            "allowedIps": ["Any"]}]},
        "/api/v1/networks/N_1/appliance/firewall/portForwardingRules": {"rules": [{
            "name": "ssh", "lanIp": "10.0.0.12", "localPort": "22",
            "publicPort": "2222", "protocol": "tcp", "allowedIps": ["Any"]}]},
        "/api/v1/networks/N_1/appliance/vpn/siteToSiteVpn": {
            "mode": "spoke", "hubs": [{"hubId": "N_HUB"}]},
        "/api/v1/networks/N_1/appliance/vlans": [
            {"id": 10, "name": "LAN", "applianceIp": "10.0.0.1",
             "subnet": "10.0.0.0/24"}],
        "/api/v1/networks/N_1/devices": [
            {"name": "mx-hq", "model": "MX85", "lanIp": "10.0.0.1",
             "serial": "SN-SHOULD-NOT-APPEAR"},
            {"name": "ap", "model": "MR46"}],
    }
    if path in payloads:
        return httpx.Response(200, json=payloads[path])
    raise AssertionError(path)


def test_meraki_collect_via_org():
    cred = {"secret": "meraki-key-xyz",
            "identifiers": {"organization_id": "ORG1"}}
    out = meraki.collect(cred, "", transport=httpx.MockTransport(_meraki_handler))
    assert set(out) == RESULT_KEYS
    assert out["authenticated"] is True
    assert out["rules"][0]["source"] == "10.0.0.0/24"
    assert out["rules"][0]["port"] == "443"
    assert any(r["service"] == "application" for r in out["rules"])
    assert {n["kind"] for n in out["nats"]} == {"dnat", "1to1"}
    assert out["vpns"][0]["peer"] == "N_HUB"
    assert any(i.get("vlan_id") == 10 for i in out["interfaces"])
    assert any(i.get("model") == "MX85" for i in out["interfaces"])
    assert "meraki-key-xyz" not in repr(out)
    assert "SN-SHOULD-NOT-APPEAR" not in repr(out)


def test_meraki_no_key_or_network_honest_note():
    out = meraki.collect({"secret": "", "identifiers": {}}, "")
    assert out["authenticated"] is False and out["rules"] == []
    assert any("not collected" in n for n in out["notes"])
    out = meraki.collect({"secret": "k", "identifiers": {}}, "")
    assert any("not collected" in n for n in out["notes"])


def test_meraki_auth_failure():
    transport = httpx.MockTransport(lambda req: httpx.Response(401))
    cred = {"secret": "meraki-key-xyz",
            "identifiers": {"network_id": "N_1"}}
    out = meraki.collect(cred, "", transport=transport)
    assert out["authenticated"] is False
    assert any("auth failed" in n for n in out["notes"])
    assert "meraki-key-xyz" not in repr(out)


# ------------------------------------------------------------------ pfSense
PFSENSE_XML = """<?xml version="1.0"?>
<pfsense>
  <version>23.1</version>
  <system><hostname>fw</hostname>
    <user><name>admin</name><password>$2y$hash-should-not-appear</password></user>
  </system>
  <interfaces>
    <wan><if>em0</if><descr>WAN</descr><enable/><ipaddr>dhcp</ipaddr></wan>
    <lan><if>em1</if><descr>LAN</descr><enable/>
      <ipaddr>192.168.1.1</ipaddr><subnet>24</subnet></lan>
  </interfaces>
  <filter>
    <rule><type>pass</type><interface>lan</interface><protocol>tcp</protocol>
      <source><network>lan</network></source>
      <destination><any/><port>443</port></destination>
      <descr>lan web</descr><log/><tracker>1700000001</tracker></rule>
    <rule><type>block</type><interface>wan</interface>
      <source><any/></source><destination><any/></destination>
      <descr>block all</descr><disabled/></rule>
  </filter>
  <nat>
    <rule><interface>wan</interface><protocol>tcp</protocol>
      <source><any/></source>
      <destination><address>203.0.113.5</address><port>8443</port></destination>
      <target>192.168.1.10</target><local-port>443</local-port>
      <descr>web forward</descr></rule>
    <outbound><mode>hybrid</mode>
      <rule><interface>wan</interface>
        <source><network>192.168.1.0/24</network></source>
        <destination><any/></destination><target>wanip</target>
        <descr>lan snat</descr></rule>
    </outbound>
  </nat>
  <aliases><alias><name>AdminHosts</name><type>host</type>
    <address>192.168.1.50 192.168.1.51</address></alias></aliases>
  <ipsec><phase1><ikeid>1</ikeid><descr>branch</descr>
    <remote-gateway>203.0.113.9</remote-gateway>
    <pre-shared-key>pf-psk-value</pre-shared-key></phase1></ipsec>
  <openvpn><openvpn-server><vpnid>1</vpnid>
    <description>road warriors</description></openvpn-server></openvpn>
</pfsense>
"""


def test_pfsense_config_xml_parser_and_redaction():
    parsed, evidence = pfsense.parse_config_xml(PFSENSE_XML)
    assert "pfSense config.xml" in evidence
    assert parsed["rules"][0]["source"] == "lan"
    assert parsed["rules"][0]["port"] == "443"
    assert parsed["rules"][0]["log"] is True
    assert parsed["rules"][1]["action"] == "deny"
    assert parsed["rules"][1]["enabled"] is False
    assert {n["kind"] for n in parsed["nats"]} == {"dnat", "snat"}
    assert parsed["objects"][0]["members"] == ["192.168.1.50", "192.168.1.51"]
    assert parsed["vpns"][0]["psk_set"] is True
    assert "pf-psk-value" not in repr(parsed)
    assert "hash-should-not-appear" not in repr(parsed)


def test_pfsense_collect_via_ssh_runner_seam():
    calls = []

    def runner(host, username, password, commands):
        calls.append((host, username, commands))
        assert commands == list(pfsense.SSH_ALLOW_LIST)
        return {"cat /cf/conf/config.xml": PFSENSE_XML,
                "pfctl -sr": "", "pfctl -sn": "", "pfctl -vvsr": ""}

    cred = {"username": "admin", "secret": "pf-password", "identifiers": {}}
    out = pfsense.collect(cred, "192.0.2.1", ssh_runner=runner)
    assert set(out) == RESULT_KEYS
    assert out["authenticated"] is True and "pfSense" in out["evidence"]
    assert len(out["rules"]) == 2
    assert calls and calls[0][1] == "admin"
    assert "pf-password" not in repr(out)
    assert "pf-psk-value" not in repr(out)


def test_pfsense_no_runner_honest_note():
    out = pfsense.collect({"username": "admin", "secret": "x",
                           "identifiers": {}}, "192.0.2.1")
    assert out["authenticated"] is False and out["evidence"] == ""
    assert any("not collected" in n and "SSH" in n for n in out["notes"])


def test_pfsense_pfctl_only_evidence():
    def runner(host, username, password, commands):
        return {"cat /cf/conf/config.xml": "<html>not pfsense</html>",
                "pfctl -sr": "pass in quick on em1 inet proto tcp "
                             "from 192.168.1.0/24 to any port = 443\n",
                "pfctl -sn": "nat on em0 inet from 192.168.1.0/24 "
                             "to any -> 203.0.113.5\n",
                "pfctl -vvsr": ""}

    out = pfsense.collect({"username": "admin", "secret": "x",
                           "identifiers": {}}, "192.0.2.1", ssh_runner=runner)
    assert "pfctl" in out["evidence"]
    assert out["rules"][0]["destination"] == "any"
    assert out["nats"][0]["kind"] == "snat"


def test_pfsense_runner_failure_never_raises():
    def runner(*args):
        raise OSError("connection refused")

    out = pfsense.collect({"username": "admin", "secret": "x",
                           "identifiers": {}}, "192.0.2.1", ssh_runner=runner)
    assert out["authenticated"] is False
    assert any("SSH collection failed" in n for n in out["notes"])


# ------------------------------------------------------------------ contract
@pytest.mark.parametrize("module", MODULES)
def test_module_contract(module):
    assert module.VENDOR
    assert module.FORBIDDEN_API_COMMANDS
    assert isinstance(module.SSH_ALLOW_LIST, tuple)


def test_no_write_verbs_in_sources():
    base = ROOT / "scanner" / "firewall_vendors"
    for name in ("sonicwall", "watchguard", "meraki", "pfsense"):
        source = (base / f"{name}.py").read_text()
        for verb in (".put(", ".patch(", ".delete("):
            assert verb not in source, f"{name} uses {verb}"
    # Only auth POSTs exist, and only where the vendor requires them.
    assert (base / "sonicwall.py").read_text().count(".post(") == 1
    assert (base / "watchguard.py").read_text().count(".post(") == 1
    assert (base / "meraki.py").read_text().count(".post(") == 0
    assert (base / "pfsense.py").read_text().count(".post(") == 0
