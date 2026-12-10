"""Multi-vendor firewall collectors A (1.31.0): Palo Alto, FortiOS,
ASA, FTD. Harness proof only -- httpx.MockTransport, no live network.

Per vendor: fingerprint/auth success + rules in the shared shape,
auth failure as a plain note with the secret nowhere in the result,
redaction (PSK/token values never surface), forbidden-write grep
over the module source, and SSH parser fixtures.
"""
import re
from pathlib import Path

import httpx
import pytest

from scanner.firewall_vendors import asa, fortios, ftd, paloalto

MODULES = [paloalto, fortios, asa, ftd]
RESULT_KEYS = {"rules", "nats", "objects", "vpns", "zones",
               "interfaces", "ha", "notes", "evidence", "authenticated"}


def _cred(secret, username="admin"):
    return {"username": username, "secret": secret,
            "identifiers": {"username": username},
            "base_url": "https://fw.example.test"}


def _assert_shape(result):
    assert set(result) == RESULT_KEYS
    for rule in result["rules"]:
        for key in ("rule_uuid", "vendor_ref", "order_index", "name",
                    "source", "destination", "service", "port",
                    "protocol", "action", "enabled", "log", "hit_count",
                    "vendor"):
            assert key in rule, key
        assert rule["action"] in ("allow", "deny")


# --------------------------------------------------------------- Palo Alto

PAN_SECRET = "pan-api-key-secret-xyz"
PAN_INFO = """<response status="success"><result><system>
<hostname>pa-fw</hostname><model>PA-220</model>
<sw-version>11.1.0</sw-version><serial>0123</serial>
</system></result></response>"""
PAN_SECURITY = """<response status="success"><result><rules>
<entry name="allow-web"><from><member>trust</member></from>
<to><member>untrust</member></to>
<source><member>10.0.0.0/24</member></source>
<destination><member>any</member></destination>
<service><member>service-https</member></service>
<action>allow</action><disabled>no</disabled>
<log-end>yes</log-end><log-setting>default</log-setting></entry>
<entry name="block-all"><from><member>any</member></from>
<to><member>any</member></to><source><member>any</member></source>
<destination><member>any</member></destination>
<service><member>any</member></service>
<action>deny</action><disabled>yes</disabled></entry>
</rules></result></response>"""
PAN_NAT = """<response status="success"><result><rules>
<entry name="snat-out"><from><member>trust</member></from>
<to><member>untrust</member></to>
<source><member>10.0.0.0/24</member></source>
<destination><member>any</member></destination>
<source-translation><dynamic-ip-and-port><interface-address>
<interface>ethernet1/1</interface></interface-address>
</dynamic-ip-and-port></source-translation></entry>
<entry name="dnat-web"><from><member>untrust</member></from>
<to><member>trust</member></to>
<source><member>any</member></source>
<destination><member>203.0.113.5</member></destination>
<destination-translation>
<translated-address>10.0.0.5</translated-address>
<translated-port>443</translated-port>
</destination-translation></entry>
</rules></result></response>"""
PAN_ADDRESS = """<response status="success"><result><address>
<entry name="lan-net"><ip-netmask>10.0.0.0/24</ip-netmask></entry>
<entry name="web-host"><ip-netmask>10.0.0.5/32</ip-netmask></entry>
</address></result></response>"""
PAN_ADDR_GROUP = """<response status="success"><result><address-group>
<entry name="lan-group"><static><member>lan-net</member>
<member>web-host</member></static></entry>
</address-group></result></response>"""
PAN_SERVICE = """<response status="success"><result><service>
<entry name="service-https"><protocol><tcp><port>443</port></tcp>
</protocol></entry></service></result></response>"""
PAN_SERVICE_GROUP = """<response status="success"><result><service-group>
<entry name="web-services"><members><member>service-https</member>
</members></entry></service-group></result></response>"""
PAN_ZONE = """<response status="success"><result><zone>
<entry name="trust"><network><layer3><member>ethernet1/2</member>
</layer3></network></entry>
<entry name="untrust"><network><layer3><member>ethernet1/1</member>
</layer3></network></entry></zone></result></response>"""
PAN_IPSEC = """<response status="success"><result><ipsec-sa>
<entry name="branch-tunnel"><gateway>198.51.100.1</gateway>
<state>active</state></entry></ipsec-sa></result></response>"""


def _pan_handler(seen):
    def handler(request):
        seen.append(request)
        assert request.method == "GET"
        assert PAN_SECRET not in str(request.url)
        params = request.url.params
        if params.get("type") == "op":
            cmd = params.get("cmd") or ""
            if "ipsec-sa" in cmd:
                return httpx.Response(200, text=PAN_IPSEC)
            return httpx.Response(200, text=PAN_INFO)
        xpath = params.get("xpath") or ""
        for suffix, body in (
                ("/rulebase/security/rules", PAN_SECURITY),
                ("/rulebase/nat/rules", PAN_NAT),
                ("/address-group", PAN_ADDR_GROUP),
                ("/address", PAN_ADDRESS),
                ("/service-group", PAN_SERVICE_GROUP),
                ("/service", PAN_SERVICE),
                ("/zone", PAN_ZONE)):
            if xpath.endswith(suffix):
                return httpx.Response(200, text=body)
        return httpx.Response(404, text="<response status='error'/>")
    return handler


def test_paloalto_collect_shared_shape():
    seen = []
    result = paloalto.collect(
        _cred(PAN_SECRET), "fw.example.test",
        transport=httpx.MockTransport(_pan_handler(seen)))
    _assert_shape(result)
    assert result["authenticated"] is True
    assert "PA-220" in result["evidence"]
    assert seen and all(
        r.headers.get("x-pan-key") == PAN_SECRET for r in seen)
    assert len(result["rules"]) == 2
    first = result["rules"][0]
    assert (first["name"], first["action"], first["enabled"]) == \
        ("allow-web", "allow", True)
    assert first["source"] == "10.0.0.0/24"
    assert first["zone_from"] == "trust" and first["zone_to"] == "untrust"
    assert first["log"] is True
    assert result["rules"][1]["enabled"] is False
    assert [n["kind"] for n in result["nats"]] == ["snat", "dnat"]
    assert result["nats"][1]["translated"] == "10.0.0.5"
    assert result["nats"][1]["port"] == "443"
    names = {o["name"] for o in result["objects"]}
    assert {"lan-net", "lan-group", "service-https",
            "web-services"} <= names
    assert {z["name"] for z in result["zones"]} == {"trust", "untrust"}
    assert {i["name"] for i in result["interfaces"]} == \
        {"ethernet1/1", "ethernet1/2"}
    assert result["vpns"][0]["status"] == "up"
    assert PAN_SECRET not in repr(result)


PAN_SSH_SECURITY = '''
"allow-web" {
        from trust;
        source 10.0.0.0/24;
        to untrust;
        destination any;
        application/service any/any/any/tcp/any/443;
        action allow;
        terminal yes;
}
"block-all" {
        from any;
        source any;
        to any;
        destination any;
        action deny;
        terminal yes;
}
'''
PAN_SSH_NAT = '''
"snat-out" {
        from trust;
        source 10.0.0.0/24;
        to untrust;
        destination any;
        translate-to ethernet1/1;
}
'''


def test_paloalto_ssh_parser_and_fallback():
    rules = paloalto.parse_ssh_security_policy(PAN_SSH_SECURITY)
    assert [r["name"] for r in rules] == ["allow-web", "block-all"]
    assert rules[0]["port"] == "443" and rules[0]["zone_from"] == "trust"
    assert rules[1]["action"] == "deny"
    nats = paloalto.parse_ssh_nat_policy(PAN_SSH_NAT)
    assert nats[0]["kind"] == "snat"
    assert nats[0]["translated"] == "ethernet1/1"

    def runner(host, username, password, commands):
        assert all(c in paloalto.SSH_ALLOW_LIST for c in commands)
        return {"show running security-policy": PAN_SSH_SECURITY,
                "show running nat-policy": PAN_SSH_NAT}

    def deny(request):
        return httpx.Response(403, text="<response status='error' "
                                        "code='403'/>")

    result = paloalto.collect(
        _cred(PAN_SECRET), "fw.example.test",
        transport=httpx.MockTransport(deny), ssh_runner=runner)
    assert result["authenticated"] is True
    assert len(result["rules"]) == 2
    assert "SSH" in result["evidence"]


# ----------------------------------------------------------------- FortiOS

FORTI_SECRET = "forti-api-token-secret-xyz"
FORTI_PSK = "forti-psk-secret-value"
FORTI_ROUTES = {
    "/api/v2/monitor/system/status": {
        "results": {"model_name": "FortiGate-60F", "version": "v7.4.1",
                    "hostname": "fgt", "serial": "FGT60F"}},
    "/api/v2/cmdb/firewall/policy": {"results": [
        {"policyid": 1, "name": "lan-to-wan",
         "srcintf": [{"name": "port2"}], "dstintf": [{"name": "port1"}],
         "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}],
         "service": [{"name": "HTTPS"}], "action": "accept",
         "status": "enable", "logtraffic": "all", "hit-count": 42},
        {"policyid": 2, "name": "deny-rest",
         "srcintf": [{"name": "port2"}], "dstintf": [{"name": "port1"}],
         "srcaddr": [{"name": "all"}], "dstaddr": [{"name": "all"}],
         "service": [{"name": "ALL"}], "action": "deny",
         "status": "disable", "logtraffic": "disable"}]},
    "/api/v2/cmdb/firewall/address": {"results": [
        {"name": "lan-net", "subnet": "10.0.0.0 255.255.255.0"}]},
    "/api/v2/cmdb/firewall/addrgrp": {"results": [
        {"name": "lan-group", "member": [{"name": "lan-net"}]}]},
    "/api/v2/cmdb/firewall/vip": {"results": [
        {"name": "web-vip", "extip": "203.0.113.5",
         "mappedip": [{"range": "10.0.0.5"}], "extport": "443",
         "mappedport": "443", "extintf": "port1", "status": "enable"}]},
    "/api/v2/monitor/vpn/ipsec": {"results": [
        {"name": "branch", "rgwy": "198.51.100.1",
         "psksecret": FORTI_PSK,
         "proxyid": [{"status": "up"}]}]},
    "/api/v2/cmdb/system/interface": {"results": [
        {"name": "port1", "ip": "203.0.113.2 255.255.255.0",
         "status": "up", "type": "physical"}]},
    "/api/v2/cmdb/system/zone": {"results": [
        {"name": "lan-zone",
         "interface": [{"interface-name": "port2"}]}]},
}


def test_fortios_collect_shared_shape_and_redaction():
    seen = []

    def handler(request):
        seen.append(request)
        assert request.method == "GET"
        payload = FORTI_ROUTES.get(request.url.path)
        if payload is None:  # central-snat-map absent on this box
            return httpx.Response(404, json={})
        return httpx.Response(200, json=payload)

    result = fortios.collect(
        _cred(FORTI_SECRET), "fw.example.test",
        transport=httpx.MockTransport(handler))
    _assert_shape(result)
    assert result["authenticated"] is True
    assert "FortiGate-60F" in result["evidence"]
    assert all(r.headers.get("authorization") ==
               f"Bearer {FORTI_SECRET}" for r in seen)
    assert len(result["rules"]) == 2
    assert result["rules"][0]["hit_count"] == 42
    assert result["rules"][0]["log"] is True
    assert result["rules"][1]["hit_count"] is None
    assert result["rules"][1]["enabled"] is False
    assert result["nats"][0]["kind"] == "dnat"
    assert result["nats"][0]["translated"] == "10.0.0.5"
    assert {o["name"] for o in result["objects"]} == \
        {"lan-net", "lan-group"}
    assert result["vpns"][0]["status"] == "up"
    assert result["vpns"][0]["psk_set"] is True
    assert result["zones"][0]["interfaces"] == ["port2"]
    assert FORTI_SECRET not in repr(result)
    assert FORTI_PSK not in repr(result)


def test_fortios_ssh_policy_parser():
    text = """
config firewall policy
    edit 1
        set name "lan-to-wan"
        set srcintf "port2"
        set dstintf "port1"
        set srcaddr "all"
        set dstaddr "all"
        set service "HTTPS"
        set action accept
        set logtraffic all
    next
end
"""
    rules = fortios.parse_ssh_policy(text)
    assert len(rules) == 1
    assert rules[0]["name"] == "lan-to-wan"
    assert rules[0]["action"] == "allow" and rules[0]["log"] is True


# --------------------------------------------------------------------- ASA

ASA_SECRET = "asa-password-secret-xyz"
ASA_PSK = "asa-psk-secret-value"
ASA_ROUTES = {
    "/api/monitoring/device/components/version": {
        "asaVersion": "9.18(2)", "deviceType": "ASA5516"},
    "/api/objects/networkobjects": {"items": [
        {"kind": "object#NetworkObj", "objectId": "obj1",
         "name": "WEB", "host": {"kind": "IPv4Address",
                                 "value": "10.0.0.5"}},
        {"kind": "object#NetworkObj", "objectId": "obj2",
         "name": "LAN", "subnet": {"kind": "IPv4Network",
                                   "value": "10.0.0.0/24"}}]},
    "/api/objects/networkobjectgroups": {"items": [
        {"kind": "object#NetworkObjGroup", "objectId": "grp1",
         "name": "SERVERS",
         "members": [{"kind": "objectRef#NetworkObj",
                      "objectId": "WEB"}]}]},
    "/api/objects/serviceobjects": {"items": [
        {"kind": "object#NetworkServiceObj", "objectId": "svc1",
         "name": "HTTPS-SVC", "value": "tcp/443"}]},
    "/api/access/global/rules": {"items": [
        {"kind": "object#ExtendedACE", "objectId": "ace1",
         "permit": True, "active": True,
         "sourceAddress": {"kind": "AnyIPAddress"},
         "destinationAddress": {"kind": "objectRef#NetworkObj",
                                "objectId": "WEB"},
         "destinationService": {"kind": "TcpUdpService",
                                "value": "tcp/443"},
         "logStatus": "informational"},
        {"kind": "object#ExtendedACE", "objectId": "ace2",
         "permit": False, "active": False,
         "sourceAddress": {"kind": "AnyIPAddress"},
         "destinationAddress": {"kind": "AnyIPAddress"},
         "destinationService": {"kind": "NetworkProtocol",
                                "value": "ip"}}]},
    "/api/interfaces/physical": {"items": [
        {"kind": "object#PhysicalInterface", "name": "GigabitEthernet0/0",
         "shutdown": False}]},
}

ASA_RUNNING = f"""
interface GigabitEthernet0/0
 nameif outside
 security-level 0
 ip address 203.0.113.2 255.255.255.0
!
interface GigabitEthernet0/1
 nameif inside
 security-level 100
 ip address 10.0.0.1 255.255.255.0
!
object network WEB
 host 10.0.0.5
 nat (inside,outside) static 203.0.113.5
object network LAN
 subnet 10.0.0.0 255.255.255.0
object-group network SERVERS
 network-object object WEB
 network-object 10.0.0.0 255.255.255.0
access-list OUTSIDE_IN remark Allow web in
access-list OUTSIDE_IN extended permit tcp any host 10.0.0.5 eq https log informational
access-list OUTSIDE_IN extended deny ip any any
access-list INSIDE_OUT extended permit tcp 10.0.0.0 255.255.255.0 any eq 443
access-group OUTSIDE_IN in interface outside
nat (inside,outside) source dynamic any interface
tunnel-group 198.51.100.1 type ipsec-l2l
tunnel-group 198.51.100.1 ipsec-attributes
 ikev2 remote-authentication pre-shared-key {ASA_PSK}
"""


def test_asa_rest_collect_shared_shape():
    seen = []

    def handler(request):
        seen.append(request)
        assert request.method == "GET"
        payload = ASA_ROUTES.get(request.url.path)
        if payload is None:
            return httpx.Response(404, json={})
        return httpx.Response(200, json=payload)

    result = asa.collect(
        _cred(ASA_SECRET), "fw.example.test",
        transport=httpx.MockTransport(handler))
    _assert_shape(result)
    assert result["authenticated"] is True
    assert "ASA5516" in result["evidence"]
    assert all(r.headers.get("authorization", "").startswith("Basic ")
               for r in seen)
    assert len(result["rules"]) == 2
    assert result["rules"][0]["destination"] == "WEB"
    assert result["rules"][0]["port"] == "443"
    assert result["rules"][0]["log"] is True
    assert result["rules"][1]["action"] == "deny"
    assert result["rules"][1]["enabled"] is False
    assert {o["name"] for o in result["objects"]} == \
        {"WEB", "LAN", "SERVERS", "HTTPS-SVC"}
    assert ASA_SECRET not in repr(result)


def test_asa_running_config_parser_and_redaction():
    parsed = asa.parse_running_config(ASA_RUNNING)
    assert len(parsed["rules"]) == 3
    web = parsed["rules"][0]
    assert (web["action"], web["port"], web["interface"]) == \
        ("allow", "https", "outside")
    assert web["description"] == "Allow web in"
    assert parsed["rules"][1]["action"] == "deny"
    assert parsed["rules"][2]["source"] == "10.0.0.0 255.255.255.0"
    kinds = [n["kind"] for n in parsed["nats"]]
    assert kinds == ["dnat", "snat"]
    assert parsed["nats"][0]["source"] == "WEB"
    assert parsed["nats"][0]["translated"] == "203.0.113.5"
    assert {o["name"] for o in parsed["objects"]} == \
        {"WEB", "LAN", "SERVERS"}
    assert {z["name"] for z in parsed["zones"]} == {"outside", "inside"}
    assert parsed["vpns"][0]["peer"] == "198.51.100.1"
    assert parsed["vpns"][0]["psk_set"] is True
    assert ASA_PSK not in repr(parsed)

    shown = asa.parse_access_list_output(
        "access-list OUTSIDE_IN line 1 extended permit tcp any host "
        "10.0.0.5 eq https (hitcnt=7) 0x1234abcd")
    assert shown[0]["hit_count"] == 7


def test_asa_ssh_fallback_when_rest_down():
    def runner(host, username, password, commands):
        assert all(c in asa.SSH_ALLOW_LIST for c in commands)
        return {"show running-config": ASA_RUNNING}

    def deny(request):
        return httpx.Response(401, json={})

    result = asa.collect(
        _cred(ASA_SECRET), "fw.example.test",
        transport=httpx.MockTransport(deny), ssh_runner=runner)
    assert result["authenticated"] is True
    assert len(result["rules"]) == 3
    assert ASA_PSK not in repr(result)
    assert ASA_SECRET not in repr(result)


# --------------------------------------------------------------------- FTD

FTD_SECRET = "fmc-password-secret-xyz"
FTD_TOKEN = "fmc-session-token-xyz"
FTD_DOMAIN = "domain-uuid-1"


def _ftd_handler(seen):
    def handler(request):
        seen.append(request)
        path = request.url.path
        if path.endswith("/auth/generatetoken"):
            assert request.method == "POST"
            return httpx.Response(204, headers={
                "X-auth-access-token": FTD_TOKEN,
                "DOMAIN_UUID": FTD_DOMAIN})
        assert request.method == "GET"
        assert request.headers.get("x-auth-access-token") == FTD_TOKEN
        assert f"/domain/{FTD_DOMAIN}/" in path
        if path.endswith("/policy/accesspolicies"):
            return httpx.Response(200, json={"items": [
                {"id": "pol1", "name": "Main Policy",
                 "type": "AccessPolicy"}]})
        if path.endswith("/accessrules"):
            return httpx.Response(200, json={"items": [
                {"id": "rule1", "name": "Allow Web", "action": "ALLOW",
                 "enabled": True, "logEnd": True,
                 "sourceNetworks": {"literals": [
                     {"value": "10.0.0.0/24"}]},
                 "destinationNetworks": {"objects": [
                     {"name": "WEB", "id": "o1"}]},
                 "destinationPorts": {"literals": [
                     {"protocol": "TCP", "port": "443"}]},
                 "sourceZones": {"objects": [{"name": "inside"}]},
                 "destinationZones": {"objects": [{"name": "outside"}]}},
                {"id": "rule2", "name": "Block Rest", "action": "BLOCK",
                 "enabled": False,
                 "sourceNetworks": {"literals": [{"value": "any"}]},
                 "destinationNetworks": {"literals": [{"value": "any"}]}}]})
        if path.endswith("/object/networks"):
            return httpx.Response(200, json={"items": [
                {"id": "o2", "name": "LAN", "value": "10.0.0.0/24"}]})
        if path.endswith("/object/hosts"):
            return httpx.Response(200, json={"items": [
                {"id": "o1", "name": "WEB", "value": "10.0.0.5"}]})
        if path.endswith("/object/networkgroups"):
            return httpx.Response(200, json={"items": [
                {"id": "o3", "name": "SERVERS",
                 "objects": [{"name": "WEB", "id": "o1"}]}]})
        if path.endswith("/object/protocolportobjects"):
            return httpx.Response(200, json={"items": [
                {"id": "o4", "name": "HTTPS", "protocol": "TCP",
                 "port": "443"}]})
        if path.endswith("/policy/ftdnatpolicies"):
            return httpx.Response(200, json={"items": [
                {"id": "natpol1", "name": "NAT Policy"}]})
        if path.endswith("/natrules"):
            return httpx.Response(200, json={"items": [
                {"id": "nat1", "name": "Web DNAT", "enabled": True,
                 "sourceInterface": {"name": "outside"},
                 "originalSource": {"name": "any"},
                 "originalDestination": {"name": "203.0.113.5"},
                 "translatedDestination": {"name": "WEB"}}]})
        if path.endswith("/devices/devicerecords"):
            return httpx.Response(200, json={"items": [
                {"id": "dev1", "name": "ftd-1", "model": "FPR-1010",
                 "sw_version": "7.4.0", "haStatus": "active"}]})
        if path.endswith("/physicalinterfaces"):
            return httpx.Response(200, json={"items": [
                {"id": "if1", "name": "GigabitEthernet0/0",
                 "ifname": "outside", "enabled": True,
                 "ipv4": {"static": {"address": "203.0.113.2"}}}]})
        return httpx.Response(404, json={})  # portobjectgroups absent
    return handler


def test_ftd_fmc_collect_shared_shape_and_redaction():
    seen = []
    result = ftd.collect(
        _cred(FTD_SECRET), "fmc.example.test",
        transport=httpx.MockTransport(_ftd_handler(seen)))
    _assert_shape(result)
    assert result["authenticated"] is True
    assert "FPR-1010" in result["evidence"]
    assert len(result["rules"]) == 2
    first = result["rules"][0]
    assert (first["name"], first["action"], first["port"]) == \
        ("Allow Web", "allow", "443")
    assert first["zone_from"] == "inside"
    assert first["log"] is True
    assert result["rules"][1]["action"] == "deny"
    assert result["rules"][1]["enabled"] is False
    assert {o["name"] for o in result["objects"]} == \
        {"LAN", "WEB", "SERVERS", "HTTPS"}
    assert result["nats"][0]["kind"] == "dnat"
    assert result["nats"][0]["translated"] == "WEB"
    assert result["interfaces"][0]["ifname"] == "outside"
    assert result["ha"][0]["status"] == "active"
    assert FTD_SECRET not in repr(result)
    assert FTD_TOKEN not in repr(result)


FTD_RUNNING = f"""
interface GigabitEthernet0/0
 nameif outside
 ip address 203.0.113.2 255.255.255.0
object network WEB
 host 10.0.0.5
 nat (inside,outside) static 203.0.113.5
access-list CSM_FW_ACL_ extended permit tcp any host 10.0.0.5 eq https
access-list CSM_FW_ACL_ extended deny ip any any
nat (inside,outside) source dynamic any interface
tunnel-group 198.51.100.1 type ipsec-l2l
tunnel-group 198.51.100.1 ipsec-attributes
 ikev2 remote-authentication pre-shared-key {ASA_PSK}
"""


def test_ftd_ssh_parser_and_fallback():
    parsed = ftd.parse_running_config(FTD_RUNNING)
    assert len(parsed["rules"]) == 2
    assert parsed["rules"][0]["port"] == "https"
    assert [n["kind"] for n in parsed["nats"]] == ["dnat", "snat"]
    assert parsed["vpns"][0]["psk_set"] is True
    assert ASA_PSK not in repr(parsed)

    def runner(host, username, password, commands):
        assert all(c in ftd.SSH_ALLOW_LIST for c in commands)
        return {"show running-config": FTD_RUNNING}

    def deny(request):
        return httpx.Response(401, json={})

    result = ftd.collect(
        _cred(FTD_SECRET), "fmc.example.test",
        transport=httpx.MockTransport(deny), ssh_runner=runner)
    assert result["authenticated"] is True
    assert len(result["rules"]) == 2
    assert ASA_PSK not in repr(result)


# ------------------------------------------- auth failure / unreachable

@pytest.mark.parametrize("module,secret", [
    (paloalto, PAN_SECRET), (fortios, FORTI_SECRET),
    (asa, ASA_SECRET), (ftd, FTD_SECRET)])
def test_auth_failure_is_plain_note_without_secret(module, secret):
    def deny(request):
        return httpx.Response(401, text="bad credentials")

    result = module.collect(
        _cred(secret), "fw.example.test",
        transport=httpx.MockTransport(deny))
    _assert_shape(result)
    assert result["authenticated"] is False
    assert result["evidence"] == ""
    assert result["rules"] == []
    assert any("authentication failed" in n for n in result["notes"])
    assert secret not in repr(result)


@pytest.mark.parametrize("module,secret", [
    (paloalto, PAN_SECRET), (fortios, FORTI_SECRET),
    (asa, ASA_SECRET), (ftd, FTD_SECRET)])
def test_unreachable_is_plain_note_without_secret(module, secret):
    def boom(request):
        raise httpx.ConnectError("connection refused", request=request)

    result = module.collect(
        _cred(secret), "fw.example.test",
        transport=httpx.MockTransport(boom))
    _assert_shape(result)
    assert result["authenticated"] is False
    assert result["evidence"] == ""
    assert result["notes"]
    assert secret not in repr(result)


# ------------------------------------------------------- read-only contract

WRITE_STRINGS = ("commit", "deploy", "apply", "action=set",
                 "action=edit", "action=delete", "configure terminal",
                 "write memory", "write erase", "factoryreset")


@pytest.mark.parametrize("module", MODULES,
                         ids=[m.VENDOR for m in MODULES])
def test_module_is_read_only_by_construction(module):
    assert module.VENDOR in ("paloalto", "fortios", "asa", "ftd")
    assert isinstance(module.FORBIDDEN_API_COMMANDS, tuple)
    assert module.FORBIDDEN_API_COMMANDS
    for command in module.SSH_ALLOW_LIST:
        assert command.split()[0] in ("show", "get", "cat"), command
    source = Path(module.__file__).read_text()
    stripped = re.sub(r"FORBIDDEN_API_COMMANDS = \(.*?\)\n", "",
                      source, flags=re.S)
    for verb in (".put(", ".patch(", ".delete("):
        assert verb not in stripped, verb
    lowered = stripped.lower()
    for word in WRITE_STRINGS:
        assert word not in lowered, word
