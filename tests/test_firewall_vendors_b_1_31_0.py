"""MosNIC 1.31.0 firewall vendors B: SRX, Check Point, Sophos.

Harness proof only (httpx.MockTransport + injected ssh_runner);
no live device is contacted.
"""
import ast
import json
import re
from urllib.parse import unquote_plus
from pathlib import Path

import httpx

from scanner.firewall_vendors import checkpoint, sophos, srx

SECRET = "Sup3rSecret!pw"
MODULES = {"srx": srx, "checkpoint": checkpoint, "sophos": sophos}
SHAPE_KEYS = {"rules", "nats", "objects", "vpns", "zones",
              "interfaces", "ha", "notes", "evidence", "authenticated"}


def _assert_shape(result):
    assert SHAPE_KEYS <= set(result)
    assert SECRET not in json.dumps(result, default=str)


# --------------------------------------------------------------------- SRX

SRX_SET = """\
set security zones security-zone trust interfaces ge-0/0/0.0
set security zones security-zone untrust interfaces ge-0/0/1.0
set interfaces ge-0/0/0 description LAN
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24
set security address-book global address WebServer 10.0.0.5/32
set security address-book global address-set LAN-Set address WebServer
set security policies from-zone trust to-zone untrust policy Allow-Web match source-address LAN-Set
set security policies from-zone trust to-zone untrust policy Allow-Web match destination-address any
set security policies from-zone trust to-zone untrust policy Allow-Web match application junos-http
set security policies from-zone trust to-zone untrust policy Allow-Web then permit
set security policies from-zone trust to-zone untrust policy Allow-Web then log session-init
set security policies from-zone untrust to-zone trust policy Block-All match source-address any
set security policies from-zone untrust to-zone trust policy Block-All match destination-address any
set security policies from-zone untrust to-zone trust policy Block-All match application any
set security policies from-zone untrust to-zone trust policy Block-All then deny
deactivate security policies from-zone untrust to-zone trust policy Block-All
set security nat source pool SNAT-Pool address 203.0.113.10/32
set security nat source rule-set RS-Out from zone trust
set security nat source rule-set RS-Out to zone untrust
set security nat source rule-set RS-Out rule SNAT-1 match source-address 10.0.0.0/24
set security nat source rule-set RS-Out rule SNAT-1 then source-nat pool SNAT-Pool
set security nat destination rule-set RS-In from zone untrust
set security nat destination rule-set RS-In rule DNAT-1 match destination-address 203.0.113.10/32
set security nat destination rule-set RS-In rule DNAT-1 match destination-port 443
set security nat destination rule-set RS-In rule DNAT-1 then destination-nat pool WebServer
set security ike policy IKE-Pol pre-shared-key ascii-text "$9$hiddenvalue"
set security ike gateway GW1 address 198.51.100.1
set security ike gateway GW1 ike-policy IKE-Pol
set security ipsec vpn VPN1 ike gateway GW1
set chassis cluster cluster-id 1
"""


def test_srx_set_config_parser():
    result = srx.parse_set_config(SRX_SET)
    _assert_shape(result)
    assert "hiddenvalue" not in json.dumps(result)
    assert [r["name"] for r in result["rules"]] == ["Allow-Web", "Block-All"]
    allow, block = result["rules"]
    assert allow["action"] == "allow" and allow["enabled"] is True
    assert allow["zone_from"] == "trust" and allow["zone_to"] == "untrust"
    assert allow["source"] == "LAN-Set" and allow["service"] == "junos-http"
    assert allow["log"] is True
    assert block["action"] == "deny" and block["enabled"] is False
    objects = {o["name"]: o for o in result["objects"]}
    assert objects["WebServer"]["value"] == "10.0.0.5/32"
    assert objects["LAN-Set"]["members"] == ["WebServer"]
    nats = {n["name"]: n for n in result["nats"]}
    assert nats["SNAT-1"]["kind"] == "snat"
    assert nats["SNAT-1"]["translated"] == "203.0.113.10/32"
    assert nats["DNAT-1"]["kind"] == "dnat"
    assert nats["DNAT-1"]["port"] == "443"
    assert {z["name"] for z in result["zones"]} == {"trust", "untrust"}
    assert any(i["name"] == "ge-0/0/0.0" for i in result["interfaces"])
    assert result["vpns"][0]["peer"] == "198.51.100.1"
    assert result["vpns"][0]["psk_set"] is True
    assert result["ha"] and result["ha"][0]["cluster_id"] == "1"


def test_srx_ssh_runner_collect():
    seen = {}

    def runner(host, username, password, commands):
        seen.update(host=host, username=username, commands=commands)
        assert all(c.startswith("show ") for c in commands)
        return {"show configuration | display set": SRX_SET}

    result = srx.collect({"username": "admin", "secret": SECRET},
                         "192.0.2.1", ssh_runner=runner)
    _assert_shape(result)
    assert result["authenticated"] is True
    assert len(result["rules"]) == 2
    assert seen["host"] == "192.0.2.1"


def test_srx_rest_collect_and_xml_parser():
    xml = """<configuration><security><policies><policy>
      <from-zone-name>trust</from-zone-name>
      <to-zone-name>untrust</to-zone-name>
      <policy><name>Allow-DNS</name><match>
        <source-address>any</source-address>
        <destination-address>any</destination-address>
        <application>junos-dns-udp</application></match>
        <then><permit/></then></policy></policy></policies>
      </security></configuration>"""
    parsed = srx.parse_xml_config(xml)
    assert parsed["rules"][0]["name"] == "Allow-DNS"
    assert parsed["rules"][0]["action"] == "allow"

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/rpc/get-configuration"
        assert request.headers.get("accept") == "application/json"
        assert request.headers.get("authorization", "").startswith("Basic ")
        payload = {"configuration": {"security": {"policies": {"policy": [
            {"from-zone-name": "trust", "to-zone-name": "untrust",
             "policy": [{"name": "Allow-Web",
                         "match": {"source-address": ["any"],
                                   "destination-address": ["any"],
                                   "application": ["junos-http"]},
                         "then": {"permit": {}}}]}]}}}}
        return httpx.Response(200, json=payload)

    result = srx.collect(
        {"username": "admin", "secret": SECRET,
         "base_url": "https://srx.example.test"},
        "srx.example.test", transport=httpx.MockTransport(handler))
    _assert_shape(result)
    assert result["authenticated"] is True
    assert result["rules"][0]["name"] == "Allow-Web"


def test_srx_auth_failure_note_without_secret():
    def handler(request):
        return httpx.Response(401, text="unauthorized")

    result = srx.collect(
        {"username": "admin", "secret": SECRET,
         "base_url": "https://srx.example.test"},
        "srx.example.test", transport=httpx.MockTransport(handler))
    _assert_shape(result)
    assert result["authenticated"] is False
    assert any("401" in n for n in result["notes"])


# -------------------------------------------------------------- Check Point

def _checkpoint_handler(state):
    def handler(request):
        path = request.url.path
        body = json.loads(request.content or b"{}")
        state.setdefault("paths", []).append(path)
        if path == "/web_api/login":
            assert body["user"] == "admin"
            assert body["password"] == SECRET
            assert body.get("domain") == "Domain1"
            return httpx.Response(200, json={"sid": "sid-value-123"})
        assert request.headers.get("x-chkp-sid") == "sid-value-123"
        if path == "/web_api/logout":
            state["logged_out"] = True
            return httpx.Response(200, json={})
        if path == "/web_api/show-access-layers":
            return httpx.Response(200, json={
                "objects": [{"name": "Network", "uid": "layer-1"}],
                "total": 1})
        if path == "/web_api/show-access-rulebase":
            assert body["details-level"] == "standard"
            assert body["use-object-dictionary"] is True
            assert body["show-hits"] is True
            assert body["limit"] == 500
            if body["name"] == "InlineLayer":
                return httpx.Response(200, json={
                    "rulebase": [{
                        "type": "access-rule", "uid": "r-inline",
                        "name": "Inline-Allow", "source": ["uid-host"],
                        "destination": ["uid-any"], "service": ["uid-https"],
                        "action": {"name": "Accept"}, "enabled": True,
                        "hits": {"value": 7}}],
                    "total": 1,
                    "objects-dictionary": [
                        {"uid": "uid-host", "name": "WebServer"},
                        {"uid": "uid-any", "name": "Any"},
                        {"uid": "uid-https", "name": "https"}]})
            # Two pages for the main layer: total 3, limit honoured
            # by offset slicing in this harness.
            all_entries = [
                {"type": "access-section", "name": "Section A",
                 "rulebase": [{
                     "type": "access-rule", "uid": "r1", "name": "Rule-One",
                     "source": ["uid-host"], "destination": ["uid-any"],
                     "service": ["uid-https"],
                     "action": {"name": "Accept"}, "enabled": True,
                     "track": {"type": "Log"}, "hits": {"value": 42}}]},
                {"type": "access-rule", "uid": "r2", "name": "Rule-Two",
                 "source": ["uid-any"], "destination": ["uid-any"],
                 "service": ["uid-any"], "action": {"name": "Drop"},
                 "enabled": False, "hits": {"value": 0}},
                {"type": "access-rule", "uid": "r3", "name": "Rule-Inline",
                 "source": ["uid-any"], "destination": ["uid-any"],
                 "service": ["uid-any"], "action": {"name": "Accept"},
                 "enabled": True, "hits": {"value": 3},
                 "inline-layer": {"name": "InlineLayer", "uid": "il-1"}},
            ]
            offset = body["offset"]
            # Harness page size 2 to exercise pagination despite the
            # requested limit of 500.
            page = all_entries[offset:offset + 2]
            return httpx.Response(200, json={
                "rulebase": page, "total": len(all_entries),
                "objects-dictionary": [
                    {"uid": "uid-host", "name": "WebServer"},
                    {"uid": "uid-any", "name": "Any"},
                    {"uid": "uid-https", "name": "https"}]})
        if path == "/web_api/show-nat-rulebase":
            return httpx.Response(200, json={
                "rulebase": [{
                    "type": "nat-rule", "uid": "n1", "name": "NAT-One",
                    "original-source": ["uid-host"],
                    "translated-source": ["uid-any"],
                    "original-destination": ["uid-any"],
                    "translated-destination": ["uid-any"],
                    "enabled": True}],
                "total": 1,
                "objects-dictionary": [
                    {"uid": "uid-host", "name": "WebServer"},
                    {"uid": "uid-any", "name": "Any"}]})
        objects = {
            "/web_api/show-hosts": [{"name": "WebServer",
                                     "ipv4-address": "10.0.0.5"}],
            "/web_api/show-networks": [{"name": "LAN", "subnet4": "10.0.0.0",
                                        "mask-length4": 24}],
            "/web_api/show-groups": [{"name": "Servers",
                                      "members": [{"name": "WebServer"}]}],
            "/web_api/show-services-tcp": [{"name": "https", "port": 443}],
            "/web_api/show-services-udp": [{"name": "dns", "port": 53}],
        }
        if path in objects:
            return httpx.Response(200, json={
                "objects": objects[path], "total": len(objects[path])})
        return httpx.Response(404, json={})

    return handler


def test_checkpoint_pagination_inline_layer_hits_and_logout():
    state = {}
    result = checkpoint.collect(
        {"username": "admin", "secret": SECRET,
         "identifiers": {"base_url": "https://mgmt.example.test",
                         "domain": "Domain1"}},
        "mgmt.example.test",
        transport=httpx.MockTransport(_checkpoint_handler(state)))
    _assert_shape(result)
    assert "sid-value-123" not in json.dumps(result)
    assert result["authenticated"] is True
    # Section flattened, inline layer spliced after its parent rule.
    assert [r["name"] for r in result["rules"]] == [
        "Rule-One", "Rule-Two", "Rule-Inline", "Inline-Allow"]
    assert [r["position"] for r in result["rules"]] == [0, 1, 2, 3]
    assert [r["order_index"] for r in result["rules"]] == [0, 1, 2, 3]
    assert result["rules"][0]["hit_count"] == 42
    assert result["rules"][0]["source"] == "WebServer"
    assert result["rules"][0]["layer"] == "Network"
    assert result["rules"][0]["log"] is True
    assert result["rules"][1]["action"] == "deny"
    assert result["rules"][1]["enabled"] is False
    assert result["rules"][3]["layer"] == "InlineLayer"
    assert result["rules"][3]["hit_count"] == 7
    # Pagination: main layer read at offset 0 then offset 2.
    assert state["paths"].count("/web_api/show-access-rulebase") == 3
    assert result["nats"][0]["kind"] == "snat"
    objects = {o["name"]: o for o in result["objects"]}
    assert objects["WebServer"]["value"] == "10.0.0.5"
    assert objects["LAN"]["value"] == "10.0.0.0/24"
    assert objects["Servers"]["members"] == ["WebServer"]
    assert objects["https"]["value"] == "tcp/443"
    assert state.get("logged_out") is True


def test_checkpoint_auth_failure_note_without_secret():
    def handler(request):
        return httpx.Response(401, json={"message": "wrong password"})

    result = checkpoint.collect(
        {"username": "admin", "secret": SECRET,
         "identifiers": {"base_url": "https://mgmt.example.test"}},
        "mgmt.example.test", transport=httpx.MockTransport(handler))
    _assert_shape(result)
    assert result["authenticated"] is False
    assert result["rules"] == []
    assert any("401" in n for n in result["notes"])


# ------------------------------------------------------------------ Sophos

SOPHOS_RULES_XML = """<?xml version="1.0" encoding="UTF-8"?>
<Response><Login><status>Authentication Successful</status></Login>
<FirewallRule><Name>LAN-to-WAN</Name><Status>Enable</Status>
<Action>Accept</Action><Description>Outbound</Description>
<SourceZones><Zone>LAN</Zone></SourceZones>
<DestinationZones><Zone>WAN</Zone></DestinationZones>
<SourceNetworks><Network>LAN-Network</Network></SourceNetworks>
<DestinationNetworks><Network>Any</Network></DestinationNetworks>
<Services><Service>HTTP</Service><Service>HTTPS</Service></Services>
<LogTraffic>Enable</LogTraffic></FirewallRule>
<FirewallRule><Name>Block-Telnet</Name><Status>Disable</Status>
<Action>Drop</Action>
<SourceZones><Zone>WAN</Zone></SourceZones>
<DestinationZones><Zone>LAN</Zone></DestinationZones>
<SourceNetworks><Network>Any</Network></SourceNetworks>
<DestinationNetworks><Network>LAN-Network</Network></DestinationNetworks>
<Services><Service>Telnet</Service></Services>
<LogTraffic>Disable</LogTraffic></FirewallRule>
</Response>"""


def _sophos_handler(state, fail_auth=False):
    def handler(request):
        assert request.url.path == "/webconsole/APIController"
        body = unquote_plus(request.content.decode())
        state.setdefault("bodies", []).append(body)
        if fail_auth:
            return httpx.Response(200, text=(
                "<Response><Login><status>Authentication Failure"
                "</status></Login></Response>"))
        if "FirewallRule" in body:
            return httpx.Response(200, text=SOPHOS_RULES_XML)
        if "IPHostGroup" in body:
            return httpx.Response(200, text=(
                "<Response><Login><status>Authentication Successful"
                "</status></Login><IPHostGroup><Name>Servers</Name>"
                "<HostList><Host>WebServer</Host></HostList>"
                "</IPHostGroup></Response>"))
        if "IPHost" in body:
            return httpx.Response(200, text=(
                "<Response><Login><status>Authentication Successful"
                "</status></Login><IPHost><Name>WebServer</Name>"
                "<IPAddress>10.0.0.5</IPAddress></IPHost></Response>"))
        if "<Services>" in body:
            return httpx.Response(200, text=(
                "<Response><Login><status>Authentication Successful"
                "</status></Login><Services><Name>HTTPS</Name>"
                "<ServiceDetails><ServiceDetail><Protocol>TCP</Protocol>"
                "<DestinationPort>443</DestinationPort></ServiceDetail>"
                "</ServiceDetails></Services></Response>"))
        if "<Zone>" in body:
            return httpx.Response(200, text=(
                "<Response><Login><status>Authentication Successful"
                "</status></Login><Zone><Name>LAN</Name><Type>LAN</Type>"
                "<InterfaceList><Interface>Port1</Interface>"
                "</InterfaceList></Zone></Response>"))
        if "VPNIPSecConnection" in body:
            return httpx.Response(200, text=(
                "<Response><Login><status>Authentication Successful"
                "</status></Login><VPNIPSecConnection><Name>SiteA</Name>"
                "<RemoteGateway>198.51.100.2</RemoteGateway>"
                "<Status>Active</Status>"
                "<PreSharedKey>hidden-psk-value</PreSharedKey>"
                "</VPNIPSecConnection></Response>"))
        return httpx.Response(200, text=(
            "<Response><Login><status>Authentication Successful"
            "</status></Login></Response>"))

    return handler


def test_sophos_xml_fixture_parse_and_redaction():
    parsed = sophos.parse_sophos_xml(SOPHOS_RULES_XML)
    assert [r["name"] for r in parsed["rules"]] == [
        "LAN-to-WAN", "Block-Telnet"]
    assert parsed["rules"][0]["action"] == "allow"
    assert parsed["rules"][0]["zone_from"] == "LAN"
    assert parsed["rules"][0]["service"] == "HTTP,HTTPS"
    assert parsed["rules"][0]["log"] is True
    assert parsed["rules"][1]["enabled"] is False
    assert parsed["rules"][1]["action"] == "deny"

    state = {}
    tricky = 'p<ss&word"'
    result = sophos.collect(
        {"username": "admin", "secret": tricky,
         "base_url": "https://sophos.example.test:4444"},
        "sophos.example.test",
        transport=httpx.MockTransport(_sophos_handler(state)))
    assert tricky not in json.dumps(result)
    assert "hidden-psk-value" not in json.dumps(result)
    assert result["authenticated"] is True
    assert len(result["rules"]) == 2
    objects = {o["name"]: o for o in result["objects"]}
    assert objects["WebServer"]["value"] == "10.0.0.5"
    assert objects["Servers"]["members"] == ["WebServer"]
    assert objects["HTTPS"]["value"] == "TCP/443"
    assert result["zones"][0]["name"] == "LAN"
    assert result["vpns"][0]["peer"] == "198.51.100.2"
    assert result["vpns"][0]["psk_set"] is True
    # Password XML-escaped in the request body, never raw.
    assert all("p<ss" not in b for b in state["bodies"])
    assert any("p&lt;ss&amp;word" in b for b in state["bodies"])


def test_sophos_auth_failure_note_without_secret():
    state = {}
    result = sophos.collect(
        {"username": "admin", "secret": SECRET,
         "base_url": "https://sophos.example.test:4444"},
        "sophos.example.test",
        transport=httpx.MockTransport(_sophos_handler(state, fail_auth=True)))
    _assert_shape(result)
    assert result["authenticated"] is False
    assert any("authentication failed" in n.lower()
               for n in result["notes"])


def test_sophos_security_policy_fallback():
    def handler(request):
        body = unquote_plus(request.content.decode())
        if "<SecurityPolicy>" in body:
            return httpx.Response(200, text=SOPHOS_RULES_XML.replace(
                "FirewallRule", "SecurityPolicy"))
        return httpx.Response(200, text=(
            "<Response><Login><status>Authentication Successful"
            "</status></Login></Response>"))

    result = sophos.collect(
        {"username": "admin", "secret": SECRET,
         "base_url": "https://sophos.example.test:4444"},
        "sophos.example.test", transport=httpx.MockTransport(handler))
    _assert_shape(result)
    assert result["authenticated"] is True
    assert len(result["rules"]) == 2


# ------------------------------------------------------------------ contract

def test_contract_surface_and_allow_lists():
    for slug, module in MODULES.items():
        assert module.VENDOR == slug
        assert module.FORBIDDEN_API_COMMANDS
        assert module.SSH_ALLOW_LIST
        for command in module.SSH_ALLOW_LIST:
            assert command.startswith(("show ", "show-", "get ", "cat ")), command


def test_no_write_calls_and_forbidden_only_in_tuple():
    root = Path(__file__).resolve().parents[1]
    for slug, module in MODULES.items():
        source = (root / "scanner" / "firewall_vendors"
                  / f"{slug}.py").read_text()
        for needle in (".put(", ".patch(", ".delete("):
            assert needle not in source, (slug, needle)
        tree = ast.parse(source)
        forbidden = set(module.FORBIDDEN_API_COMMANDS)
        forbidden_node_ids = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and any(
                    isinstance(t, ast.Name)
                    and t.id == "FORBIDDEN_API_COMMANDS"
                    for t in node.targets):
                forbidden_node_ids.update(
                    id(child) for child in ast.walk(node))
        for node in ast.walk(tree):
            if id(node) in forbidden_node_ids:
                continue
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for command in forbidden:
                    if " " in command or command.startswith("<"):
                        assert command not in node.value, (slug, command)
                    else:
                        assert not re.search(
                            rf"\b{re.escape(command)}\b", node.value), (
                            slug, command, node.value)
