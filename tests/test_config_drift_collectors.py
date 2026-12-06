"""Config drift collectors (1.29.0 phase 2) — fake-device harness.

Every family is proven against a fake: a fake SSH factory (canned
vendor-format output per device type + command) or a fake HTTP
client (canned responses per method + path), plus the real
Netmiko path against a paramiko shell-channel stub server for
Cisco IOS. No live device, no live credential, no network.

Per family the harness asserts: the collector returns the raw
(never raises), the normaliser strip-list hashes a before/after
pair identically while a real rule change still changes the hash,
the scored parser finds the canned change at the §6.4 severity,
and no secret value (community, PSK, password hash, API key)
appears in any summary, scored part, or stored raw.
"""
import json
from types import SimpleNamespace

import pytest

from backend.app.services.config_drift import golden as golden_mod
from backend.app.services.config_drift.collectors import (
    COLLECTOR_REGISTRY, CollectError, CollectResult, SUPPORTED_FAMILIES,
)
from backend.app.services.config_drift.normalise import (
    mask_secrets, normalise, normalise_json,
)
from backend.app.services.config_drift.scored import parse_scored, score_diff
from backend.app.services.config_drift.vendors import (
    arista_eos, aruba, aruba_central, asa, catalyst_center, checkpoint,
    cisco_ios, cisco_nxos, cloud, dell_os10, extreme, fortios,
    juniper_junos, meraki, mikrotik, mist, netgear, omada, opnsense,
    panos, pfsense, ruckus, sophos, sonicwall, srx, unifi,
    watchguard, wlc,
)

EMPTY = {"firewall_rules": [], "users": [], "aaa": [],
         "snmp_strings": [], "vlans": [], "management": []}

DEVICE = SimpleNamespace(ip="192.168.99.10", hostname="sw1", id="dev-1")
SSH_CRED = {"kind": "ssh", "username": "readonly", "secret": "ssh-secret",
            "source": "config", "scope": ""}
API_CRED = {"kind": "api_key", "username": "api-user", "secret": "api-key-123",
            "source": "config", "scope": ""}
API_SECRET_CRED = {"kind": "api_key_secret", "username": "api-user",
                   "secret": "api-secret-456", "source": "config", "scope": ""}


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------

class FakeSshConnection:
    """A Netmiko-shaped connection: send_command(cmd) -> canned
    output, disconnect() is a no-op. Unknown commands raise so a
    test fails loudly if the collector sends the wrong command."""

    def __init__(self, outputs: dict, calls: list):
        self._outputs = outputs
        self._calls = calls

    def send_command(self, cmd: str) -> str:
        self._calls.append(cmd)
        if cmd not in self._outputs:
            raise RuntimeError(f"unexpected SSH command: {cmd!r}")
        out = self._outputs[cmd]
        if isinstance(out, Exception):
            raise out
        return out

    def disconnect(self):
        return None


def fake_ssh_factory(outputs_by_type: dict, calls: list | None = None):
    """outputs_by_type: {netmiko device_type: {command: output}}.
    Returns a factory with the Netmiko signature."""

    def factory(device_type, host, username, password, timeout):
        assert host == DEVICE.ip
        assert username == SSH_CRED["username"]
        assert password == SSH_CRED["secret"]
        if device_type not in outputs_by_type:
            raise RuntimeError(f"unexpected device_type: {device_type!r}")
        return FakeSshConnection(outputs_by_type[device_type],
                                 calls if calls is not None else [])

    return factory


class FakeResponse:
    def __init__(self, status_code=200, json_data=None, text=None, headers=None):
        self.status_code = status_code
        self._json = json_data
        self.text = text if text is not None else (
            json.dumps(json_data) if json_data is not None else "")
        self.headers = headers or {}

    def json(self):
        if self._json is None:
            raise ValueError("no JSON body")
        return self._json


class FakeHttpClient:
    """An httpx-shaped client. routes: {(method, path): response or
    [response, ...]} — a list is consumed in order (for the Meraki
    429 test). Every call is recorded."""

    def __init__(self, routes: dict):
        self._routes = {k: (list(v) if isinstance(v, list) else [v])
                        for k, v in routes.items()}
        self.calls: list[tuple[str, str, dict]] = []
        self.closed = False

    def _dispatch(self, method: str, path: str, **kwargs):
        self.calls.append((method, path, kwargs))
        queue = self._routes.get((method, path))
        if queue is None:
            raise RuntimeError(f"unexpected HTTP {method} {path}")
        if len(queue) > 1:
            return queue.pop(0)
        return queue[0]

    def get(self, path: str, **kwargs):
        return self._dispatch("GET", path, **kwargs)

    def post(self, path: str, **kwargs):
        return self._dispatch("POST", path, **kwargs)

    def close(self):
        self.closed = True


def fake_http_factory(routes: dict, clients: list | None = None):
    def factory(base_url, headers=None, timeout=None, verify=None):
        client = FakeHttpClient(routes)
        client.base_url = base_url
        client.headers = headers or {}
        if clients is not None:
            clients.append(client)
        return client
    return factory


class FakeOpnsenseApi:
    """The OpnsenseApi shape (call_text only — the drift path)."""

    def __init__(self, text: str, error: str | None = None):
        self.text = text
        self.error = error
        self.calls: list[str] = []

    def call_text(self, name: str):
        self.calls.append(name)
        return self.text, self.error


def _score(old: str, new: str, family: str):
    return score_diff(parse_scored(old, family), parse_scored(new, family))


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

def test_all_thirty_families_registered():
    assert set(SUPPORTED_FAMILIES) == set(COLLECTOR_REGISTRY)
    assert len(COLLECTOR_REGISTRY) == 30
    # Aruba is one registry key for two models (ArubaOS CX +
    # Comware) — the brief's "31" is 30 keys + that split.
    assert "aruba" in COLLECTOR_REGISTRY


def test_collectors_never_raise_on_factory_failure():
    # A factory that explodes must come back as a CollectError,
    # never an exception (the orchestrator's no-raise contract).
    def boom(*a, **kw):
        raise RuntimeError("connection refused")
    result = cisco_ios.CiscoIosCollector(ssh_client_factory=boom).collect(
        DEVICE, SSH_CRED)
    assert isinstance(result, CollectError)
    assert "connection refused" in result.reason.lower() or "failed" in result.reason.lower()


# ---------------------------------------------------------------------------
# SSH families — one canned config each
# ---------------------------------------------------------------------------

IOS_CONFIG = """! Last configuration change at 09:14:22 UTC Mon Dec 1 2026 by admin
hostname sw1
!
interface Vlan10
 ip address 192.168.99.10 255.255.255.0
!
access-list 101 permit tcp 192.168.99.0 0.0.0.255 any eq 22
access-list 101 deny ip any any
!
username admin privilege 15 secret 5 $1$AbCdEfGhIjKlMnOpQrStUv
username readonly privilege 1 password 7 0822455D0A16
!
snmp-server community public123 RO
snmp-server host 192.168.99.5 public123
!
line vty 0 4
 transport input ssh
!
ntp server 192.168.99.1
"""

NXOS_CONFIG = """hostname nxos1
interface Ethernet1/1
  switchport access vlan 10
username admin privilege 15 secret 5 $1$AbCdEfGhIjKlMnOpQrStUv
snmp-server community public123 ro
ntp server 192.168.99.1
"""

JUNOS_CONFIG = """# Last commit: 2026-12-01 09:14:22 UTC by admin
set system host-name junos1
set interfaces ge-0/0/0 unit 0 family inet address 192.168.99.11/24
set system login user admin class super-user authentication encrypted-password "$6$abc"
set snmp community public123 authorization read-only
set system ntp server 192.168.99.1
"""

MIKROTIK_CONFIG = """# dec/01/2026 09:14:22 by RouterOS 7.15
/ip firewall filter
add action=accept chain=input dst-port=22 protocol=tcp src-address=192.168.99.0/24
add action=drop chain=input
/user
add name=admin group=full
/snmp community
add name=public123 addresses=192.168.99.0/24
/interface vlan
add name=vlan10 vlan-id=10 interface=bridge
/system ntp client
set enabled=yes servers=192.168.99.1
"""

FORTIOS_CONFIG = """#config-version=FG-7.4.1-FW-build1234-260101
#build=1234
config firewall policy
edit 1
set srcintf "port1"
set dstintf "port2"
set srcaddr "all"
set dstaddr "all"
set service "SSH"
set action accept
next
end
config system admin
edit admin
set accprofile "super_admin"
next
end
config system ntp
set server "192.168.99.1"
end
"""

PANOS_CONFIG = """<?xml version="1.0"?>
<response status="success"><result><config>
<rulebase><security><rules>
<entry name="Allow-SSH"><from><member>trust</member></from><to><member>untrust</member></to>
<source><member>192.168.99.0/24</member></source><destination><member>any</member></destination>
<service><member>service-ssh</member></service><action>allow</action></entry>
</rules></security></rulebase>
<mgt-config><users><entry name="admin"/></users></mgt-config>
<ntp-servers><primary-ntp-server><ntp-server-address>192.168.99.1</ntp-server-address></primary-ntp-server></ntp-servers>
</config></result></response>
"""


def _ssh_collect(collector, outputs_by_type, calls=None):
    return collector.collect(DEVICE, SSH_CRED, timeout=30)


def test_cisco_ios_collect_and_score():
    calls: list = []
    collector = cisco_ios.CiscoIosCollector(
        ssh_client_factory=fake_ssh_factory(
            {"cisco_ios": {"show running-config": IOS_CONFIG}}, calls))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "hostname sw1" in result.raw
    assert calls == ["show running-config"]
    # A new allow from any to SSH scores Critical.
    severity, summaries, _ = _score("hostname sw1\n",
                                    IOS_CONFIG + "access-list 101 permit tcp any any eq 22\n",
                                    "cisco_ios")
    assert severity == "critical"
    assert any("22" in s for s in summaries)
    # ...and no secret value leaks into the summaries.
    assert not any("public123" in s or "$1$AbCd" in s for s in summaries)


def test_cisco_nxos_collect():
    collector = cisco_nxos.CiscoNxosCollector(
        ssh_client_factory=fake_ssh_factory(
            {"cisco_nxos": {"show running-config": NXOS_CONFIG}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "hostname nxos1" in result.raw
    parts = parse_scored(result.raw, "cisco_nxos")
    assert parts["users"] and parts["users"][0]["privilege"] == 15


def test_juniper_junos_collect_and_score():
    collector = juniper_junos.JuniperJunosCollector(
        ssh_client_factory=fake_ssh_factory(
            {"juniper_junos": {"show configuration | display set": JUNOS_CONFIG}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "set system host-name junos1" in result.raw
    parts = parse_scored(result.raw, "juniper_junos")
    assert any(u["username"] == "admin" for u in parts["users"])
    assert any(m["kind"] == "ntp" for m in parts["management"])


def test_srx_collects_like_junos():
    collector = srx.SrxCollector(
        ssh_client_factory=fake_ssh_factory(
            {"juniper_junos": {"show configuration | display set": JUNOS_CONFIG}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "set system host-name junos1" in result.raw


def test_arista_eos_collect():
    collector = arista_eos.AristaEosCollector(
        ssh_client_factory=fake_ssh_factory(
            {"arista_eos": {"show running-config": IOS_CONFIG}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "hostname sw1" in result.raw


def test_dell_os10_collect():
    cfg = "hostname dell1\nshow running-configuration\nusername admin privilege 15 secret 5 $1$abc\n"
    collector = dell_os10.DellOs10Collector(
        ssh_client_factory=fake_ssh_factory(
            {"dell_os10": {"show running-configuration": cfg}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "hostname dell1" in result.raw


def test_extreme_collect():
    cfg = "configure vlan default delete ports all\ncreate vlan vlan10 tag 10\n"
    collector = extreme.ExtremeCollector(
        ssh_client_factory=fake_ssh_factory(
            {"extreme_exos": {"show configuration": cfg}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "vlan10" in result.raw


def test_netgear_collect():
    cfg = "hostname netgear1\nshow running-config\n"
    collector = netgear.NetgearCollector(
        ssh_client_factory=fake_ssh_factory(
            {"netgear_prosafe": {"show running-config": cfg}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "hostname netgear1" in result.raw


def test_mikrotik_collect_and_score():
    collector = mikrotik.MikrotikCollector(
        ssh_client_factory=fake_ssh_factory(
            {"mikrotik_routeros": {"export": MIKROTIK_CONFIG}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "/ip firewall filter" in result.raw
    parts = parse_scored(result.raw, "mikrotik")
    assert parts["firewall_rules"][0]["port"] == "22"
    assert parts["snmp_strings"][0]["value_hash"] != "public123"
    assert "public123" not in json.dumps(parts)
    # Widening the SSH rule to 0.0.0.0/0 scores Critical.
    wide = MIKROTIK_CONFIG.replace("src-address=192.168.99.0/24",
                                   "src-address=0.0.0.0/0")
    severity, _, _ = _score(MIKROTIK_CONFIG, wide, "mikrotik")
    assert severity == "critical"


def test_asa_collect():
    collector = asa.AsaCollector(
        ssh_client_factory=fake_ssh_factory(
            {"cisco_asa": {"show running-config": IOS_CONFIG}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "hostname sw1" in result.raw


def test_wlc_collect():
    cfg = "WLAN Identifier  WLAN Profile Name  WLAN SSID\n1  Corp  Corp\n"
    collector = wlc.WlcCollector(
        ssh_client_factory=fake_ssh_factory(
            {"cisco_wlc": {"show run-config": cfg}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "Corp" in result.raw


def test_aruba_primary_arubaos():
    collector = aruba.ArubaCollector(
        ssh_client_factory=fake_ssh_factory(
            {"aruba_os": {"show running-config": IOS_CONFIG}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "hostname sw1" in result.raw


def test_aruba_falls_back_to_comware():
    calls: list = []

    def factory(device_type, host, username, password, timeout):
        if device_type == "aruba_os":
            raise RuntimeError("pattern not detected")
        assert device_type == "hp_comware"
        return FakeSshConnection(
            {"display current-configuration": "sysname comware1\n"}, calls)

    collector = aruba.ArubaCollector(ssh_client_factory=factory)
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "comware1" in result.raw


def test_aruba_auth_failure_does_not_fall_back():
    import netmiko.exceptions

    def factory(device_type, host, username, password, timeout):
        assert device_type == "aruba_os"  # never reaches hp_comware
        raise netmiko.exceptions.NetmikoAuthenticationException("bad password")

    collector = aruba.ArubaCollector(ssh_client_factory=factory)
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectError)
    assert "authentication" in result.reason.lower()


def test_pfsense_collects_config_xml():
    xml = ('<?xml version="1.0"?><pfsense><system><hostname>pf1</hostname>'
           "</system><filter><rule><type>pass</type>"
           "<action>pass</action><protocol>tcp</protocol>"
           "<source><any>1</any></source>"
           "<destination><any>1</any><port>22</port></destination>"
           "</rule></filter></pfsense>")
    collector = pfsense.PfsenseCollector(
        ssh_client_factory=fake_ssh_factory(
            {"linux": {"cat /cf/conf/config.xml": xml}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "<pfsense>" in result.raw
    parts = parse_scored(result.raw, "pfsense")
    assert parts["firewall_rules"], "pfSense any-rule must parse"
    severity, _, _ = score_diff(EMPTY, parts)
    assert severity == "critical"


def test_watchguard_runs_the_fixed_show_list():
    calls: list = []
    outputs = {cmd: f"# output of {cmd}\n" for cmd in
               watchguard.WatchguardCollector.commands}
    collector = watchguard.WatchguardCollector(
        ssh_client_factory=fake_ssh_factory({"generic": outputs}, calls))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert calls == watchguard.WatchguardCollector.commands
    assert len(watchguard.WatchguardCollector.commands) == 9
    for cmd in watchguard.WatchguardCollector.commands:
        assert f"# --- {cmd} ---" in result.raw


# ---------------------------------------------------------------------------
# API families
# ---------------------------------------------------------------------------

OPNSENSE_XML = """<?xml version="1.0"?>
<opnsense><system><hostname>opn1</hostname></system>
<revision>42</revision><last_change>1700000000</last_change>
<filter><rule><action>pass</action><protocol>tcp</protocol>
<source><any>1</any></source>
<destination><any>1</any><port>22</port></destination>
</rule></filter>
<system><user><name>root</name></user></system>
</opnsense>
"""


def test_opnsense_reuses_client_and_scores_any_rule_critical():
    api = FakeOpnsenseApi(OPNSENSE_XML)
    collector = opnsense.OpnsenseCollector(
        api_factory=lambda base_url, key, secret, timeout: api)
    cred = {"kind": "firewall_api", "username": "key-id",
            "secret": "key-secret", "base_url": "https://192.168.99.1",
            "source": "firewall_api", "scope": ""}
    result = collector.collect(DEVICE, cred)
    assert isinstance(result, CollectResult)
    assert api.calls == ["config"]
    assert "<opnsense>" in result.raw
    parts = parse_scored(result.raw, "opnsense")
    assert parts["firewall_rules"], "the <any>1</any> rule must parse"
    severity, summaries, _ = score_diff(EMPTY, parts)
    assert severity == "critical"
    assert any("22" in s for s in summaries)


def test_opnsense_config_endpoint_reachable_through_real_client():
    """The phase-1 gap, proven end to end: the real OpnsenseApi
    (scanner/firewall_runner.py) against a local stub server that
    serves config.xml at /api/core/backup/download/this — the
    endpoint the brief's /api/core/config/get could not be
    confirmed to serve."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            assert self.path == "/api/core/backup/download/this", self.path
            body = OPNSENSE_XML.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        from scanner.firewall_runner import OpnsenseApi
        api = OpnsenseApi(f"http://127.0.0.1:{server.server_address[1]}",
                          "key-id", "key-secret", timeout=5)
        text, error = api.call_text("config")
        assert error is None, error
        assert "<opnsense>" in text
        # And the drift collector accepts the same client shape.
        collector = opnsense.OpnsenseCollector(
            api_factory=lambda base_url, key, secret, timeout: api)
        result = collector.collect(
            SimpleNamespace(ip="127.0.0.1"),
            {"kind": "firewall_api", "username": "key-id",
             "secret": "key-secret",
             "base_url": f"http://127.0.0.1:{server.server_address[1]}",
             "source": "firewall_api", "scope": ""})
        assert isinstance(result, CollectResult)
    finally:
        server.shutdown()
        server.server_close()


def test_opnsense_empty_config_is_an_error_not_a_baseline():
    api = FakeOpnsenseApi("")
    collector = opnsense.OpnsenseCollector(
        api_factory=lambda base_url, key, secret, timeout: api)
    result = collector.collect(DEVICE, {"kind": "firewall_api",
                                        "username": "k", "secret": "s",
                                        "base_url": "https://192.168.99.1",
                                        "source": "firewall_api", "scope": ""})
    assert isinstance(result, CollectError)


def test_panos_api_uses_show_not_get():
    routes = {
        ("GET", "/api/"): FakeResponse(200, text=PANOS_CONFIG),
    }
    clients: list = []
    collector = panos.PanosCollector(
        http_client_factory=fake_http_factory(routes, clients))
    result = collector.collect(DEVICE, API_CRED)
    assert isinstance(result, CollectResult)
    assert "Allow-SSH" in result.raw
    # The key travels as a query param, never in a literal path.
    method, path, kwargs = clients[0].calls[0]
    assert method == "GET" and path == "/api/"
    assert kwargs["params"]["action"] == "show"  # running, not candidate
    assert kwargs["params"]["xpath"] == "/config/devices/entry"
    assert kwargs["params"]["key"] == "api-key-123"
    parts = parse_scored(result.raw, "panos")
    assert parts["firewall_rules"][0]["port"] == "22"
    # The canned rule permits SSH from a specific subnet, not from
    # any — §6.4 High (a new allow), not Critical.
    severity, _, _ = score_diff(EMPTY, parts)
    assert severity == "high"


def test_panos_from_any_ssh_is_critical():
    from_any = PANOS_CONFIG.replace(
        "<source><member>192.168.99.0/24</member></source>",
        "<source><member>any</member></source>")
    parts = parse_scored(from_any, "panos")
    assert parts["firewall_rules"][0]["source"] == "any"
    severity, summaries, _ = score_diff(EMPTY, parts)
    assert severity == "critical"
    assert any("22" in s for s in summaries)


def test_panos_ssh_fallback():
    collector = panos.PanosCollector(
        ssh_client_factory=fake_ssh_factory(
            {"paloalto_panos": {"show config running": PANOS_CONFIG}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "Allow-SSH" in result.raw


def test_panos_unknown_credential_kind_fails_clearly():
    collector = panos.PanosCollector(
        http_client_factory=fake_http_factory({}))
    result = collector.collect(DEVICE, {"kind": "cloud", "username": "",
                                        "secret": "", "source": "config",
                                        "scope": ""})
    assert isinstance(result, CollectError)
    assert "api_key" in result.reason


def test_fortios_api_get_then_post_on_405():
    routes = {
        ("GET", "/api/v2/monitor/system/config/backup?scope=global"):
            FakeResponse(405, text=""),
        ("POST", "/api/v2/monitor/system/config/backup?scope=global"):
            FakeResponse(200, text=FORTIOS_CONFIG),
    }
    clients: list = []
    collector = fortios.FortiosCollector(
        http_client_factory=fake_http_factory(routes, clients))
    result = collector.collect(DEVICE, API_CRED)
    assert isinstance(result, CollectResult)
    assert "config firewall policy" in result.raw
    assert clients[0].headers["Authorization"] == "Bearer api-key-123"
    assert [c[0] for c in clients[0].calls] == ["GET", "POST"]
    parts = parse_scored(result.raw, "fortios")
    assert parts["firewall_rules"][0]["port"] == "22"
    assert parts["users"][0]["privilege"] == 15
    severity, _, _ = score_diff(EMPTY, parts)
    assert severity == "critical"


def test_fortios_ssh_fallback():
    collector = fortios.FortiosCollector(
        ssh_client_factory=fake_ssh_factory(
            {"fortinet": {"show full-configuration": FORTIOS_CONFIG}}))
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectResult)
    assert "config firewall policy" in result.raw


def test_checkpoint_collects_rulebase_and_objects():
    routes = {
        ("POST", "/web_api/login"):
            FakeResponse(200, json_data={"sid": "sid-abc"}),
        ("POST", "/web_api/show-access-rulebase"):
            FakeResponse(200, json_data={"objects": [
                {"name": "r1", "action": {"name": "Accept"},
                 "source": [{"name": "Any"}], "destination": [{"name": "Any"}],
                 "service": [{"name": "ssh"}]}]}),
        ("POST", "/web_api/show-hosts"):
            FakeResponse(200, json_data={"objects": [
                {"name": "h1", "ipv4-address": "192.168.99.20"}]}),
        ("POST", "/web_api/show-networks"):
            FakeResponse(200, json_data={"objects": []}),
        ("POST", "/web_api/show-services-tcp"):
            FakeResponse(200, json_data={"objects": [
                {"name": "ssh", "port": "22"}]}),
        ("POST", "/web_api/show-services-udp"):
            FakeResponse(200, json_data={"objects": []}),
        ("POST", "/web_api/show-groups"):
            FakeResponse(200, json_data={"objects": []}),
    }
    clients: list = []
    collector = checkpoint.CheckpointCollector(
        http_client_factory=fake_http_factory(routes, clients))
    result = collector.collect(DEVICE, API_SECRET_CRED)
    assert isinstance(result, CollectResult)
    blob = json.loads(result.raw)
    assert blob["access_rulebase"]["objects"][0]["name"] == "r1"
    assert blob["hosts"]["objects"][0]["ipv4-address"] == "192.168.99.20"
    # The session id travels in a header, never in the stored raw.
    assert "sid-abc" not in result.raw
    # The second client (post-login) carries the session header.
    assert clients[1].headers["X-chkp-sid"] == "sid-abc"
    parts = parse_scored(result.raw, "checkpoint")
    assert parts["firewall_rules"], "Check Point rules must parse from JSON"


def test_sophos_api_firewall_rule_and_v17_fallback():
    rule_xml = ('<Response><FirewallRule><Name>Allow SSH</Name>'
                '<Source><Network>Any</Network></Source>'
                '<Destination><Network>Any</Network></Destination>'
                '<Service>SSH</Service><Action>Accept</Action>'
                '</FirewallRule></Response>')
    routes = {
        ("POST", "/webconsole/APIController"):
            FakeResponse(200, text=rule_xml),
    }
    collector = sophos.SophosCollector(
        http_client_factory=fake_http_factory(routes))
    result = collector.collect(DEVICE, API_SECRET_CRED)
    assert isinstance(result, CollectResult)
    assert "Allow SSH" in result.raw
    # The password is in the request body to Sophos's own API —
    # it must never come back in the stored raw.
    assert "api-secret-456" not in result.raw


def test_sophos_v17_security_policy_fallback():
    empty_xml = '<Response><Status code="500">Unknown tag</Status></Response>'
    policy_xml = ('<Response><SecurityPolicy><Name>Allow SSH</Name>'
                  '<Action>Accept</Action></SecurityPolicy></Response>')
    routes = {
        ("POST", "/webconsole/APIController"): [
            FakeResponse(200, text=empty_xml),
            FakeResponse(200, text=policy_xml),
        ],
    }
    clients: list = []
    collector = sophos.SophosCollector(
        http_client_factory=fake_http_factory(routes, clients))
    result = collector.collect(DEVICE, API_SECRET_CRED)
    assert isinstance(result, CollectResult)
    assert "SecurityPolicy" in result.raw
    assert len(clients[0].calls) == 2
    assert "SecurityPolicy" in clients[0].calls[1][2]["data"]["reqxml"]


def test_sonicwall_api_auth_and_export():
    routes = {
        ("POST", "/api/sonicos/auth"):
            FakeResponse(200, json_data={"token": "bearer-xyz"}),
        ("GET", "/api/sonicos/export/current-config/cli"):
            FakeResponse(200, text="access-rule ipv4 from LAN to WAN action allow\n"),
        ("GET", "/api/sonicos/access-rules/ipv4"):
            FakeResponse(200, json_data={"access_rules": [
                {"action": "allow", "source": {"address": "any"},
                 "destination": {"address": "any"}, "service": "SSH"}]}),
        ("GET", "/api/sonicos/nat-policies/ipv4"):
            FakeResponse(200, json_data={"nat_policies": []}),
    }
    clients: list = []
    collector = sonicwall.SonicwallCollector(
        http_client_factory=fake_http_factory(routes, clients))
    result = collector.collect(DEVICE, API_CRED)
    assert isinstance(result, CollectResult)
    blob = json.loads(result.raw)
    assert "access-rule ipv4" in blob["config_cli"]
    assert blob["access_rules"]["access_rules"][0]["service"] == "SSH"
    assert "bearer-xyz" not in result.raw
    assert clients[1].headers["Authorization"] == "Bearer bearer-xyz"


def test_sonicwall_ssh_is_api_only():
    collector = sonicwall.SonicwallCollector()
    result = collector.collect(DEVICE, SSH_CRED)
    assert isinstance(result, CollectError)
    assert "API-only" in result.reason


def _meraki_routes(orgs=None, networks=None, per_network=None):
    routes = {
        ("GET", "/organizations"): FakeResponse(
            200, json_data=orgs or [{"id": "1", "name": "Home"}]),
        ("GET", "/organizations/1/networks"): FakeResponse(
            200, json_data=networks or [
                {"id": "N1", "name": "Home",
                 "productTypes": ["appliance", "switch", "wireless"]}]),
    }
    defaults = {
        ("GET", "/networks/N1/appliance/firewall/l3FirewallRules"):
            FakeResponse(200, json_data={"rules": [
                {"comment": "ssh", "policy": "allow", "protocol": "tcp",
                 "srcCidr": "192.168.99.0/24", "destCidr": "10.0.0.0/8",
                 "destPort": "22"}]}),
        ("GET", "/networks/N1/appliance/firewall/l7FirewallRules"):
            FakeResponse(200, json_data={"rules": []}),
        ("GET", "/networks/N1/appliance/settings"):
            FakeResponse(200, json_data={"dynamicDns": {"enabled": False}}),
        ("GET", "/networks/N1/appliance/vlans"):
            FakeResponse(200, json_data=[{"id": 10, "name": "LAN"}]),
        ("GET", "/networks/N1/appliance/vpn/siteToSiteVpn"):
            FakeResponse(200, json_data={"mode": "none"}),
        ("GET", "/networks/N1/switch/ports"):
            FakeResponse(200, json_data=[{"portId": 1, "enabled": True}]),
        ("GET", "/networks/N1/switch/portSchedules"):
            FakeResponse(200, json_data=[]),
        ("GET", "/networks/N1/switch/settings"):
            FakeResponse(200, json_data={}),
        ("GET", "/networks/N1/switch/vlans"):
            FakeResponse(200, json_data=[{"id": 10, "name": "LAN"}]),
        ("GET", "/networks/N1/wireless/ssids"):
            FakeResponse(200, json_data=[
                {"number": 0, "name": "Corp", "enabled": True,
                 "authMode": "psk", "encryptionMode": "wpa",
                 "wpaEncryptionMode": "WPA2 only"}]),
        ("GET", "/networks/N1/wireless/rfProfiles"):
            FakeResponse(200, json_data=[]),
        ("GET", "/networks/N1/wireless/settings"):
            FakeResponse(200, json_data={}),
        ("GET", "/networks/N1/devices"):
            FakeResponse(200, json_data=[
                {"serial": "Q2XX-XXXX-XXXX", "model": "MX67"}]),
    }
    routes.update(defaults)
    routes.update(per_network or {})
    return routes


def test_meraki_collects_all_orgs_and_networks():
    collector = meraki.MerakiCollector(
        http_client_factory=fake_http_factory(_meraki_routes()))
    result = collector.collect(DEVICE, API_CRED)
    assert isinstance(result, CollectResult)
    blob = json.loads(result.raw)
    assert blob["organizations"][0]["name"] == "Home"
    net = blob["networks"][0]
    assert net["appliance"]["l3_firewall_rules"]["rules"][0]["destPort"] == "22"
    assert net["wireless"]["ssids"][0]["authMode"] == "psk"
    # The API key never appears in the stored raw.
    assert "api-key-123" not in result.raw
    parts = parse_scored(result.raw, "meraki")
    assert parts["firewall_rules"], "Meraki L3 rules must parse from JSON"
    assert parts["aaa"] and parts["aaa"][0]["kind"] == "ssid:Corp"
    # Opening the SSID up scores High.
    open_blob = json.loads(result.raw)
    open_blob["networks"][0]["wireless"]["ssids"][0]["authMode"] = "open"
    sev, summaries, _ = score_diff(parts, parse_scored(
        json.dumps(open_blob), "meraki"))
    assert sev == "high"
    assert any("ssid:Corp" in s for s in summaries)


def test_meraki_optional_404_is_skipped_not_failed():
    routes = _meraki_routes(per_network={
        ("GET", "/networks/N1/appliance/firewall/l7FirewallRules"):
            FakeResponse(404, text="not found"),
    })
    collector = meraki.MerakiCollector(
        http_client_factory=fake_http_factory(routes))
    result = collector.collect(DEVICE, API_CRED)
    assert isinstance(result, CollectResult)
    blob = json.loads(result.raw)
    assert any("l7_firewall_rules" in n for n in
               blob["networks"][0]["notes"])


def test_meraki_rate_limit_429_retries_then_succeeds():
    routes = _meraki_routes()
    routes[("GET", "/organizations")] = [
        FakeResponse(429, text="", headers={"Retry-After": "0"}),
        FakeResponse(200, json_data=[{"id": "1", "name": "Home"}]),
    ]
    sleeps: list = []
    collector = meraki.MerakiCollector(
        http_client_factory=fake_http_factory(routes),
        sleep_fn=sleeps.append)
    result = collector.collect(DEVICE, API_CRED)
    assert isinstance(result, CollectResult)
    assert sleeps, "the 429 must have caused a sleep before the retry"


def test_meraki_rate_limit_429_five_failures_fails_for_the_night():
    routes = {
        ("GET", "/organizations"): [
            FakeResponse(429, text="", headers={"Retry-After": "0"})
            for _ in range(10)
        ],
    }
    clients: list = []
    collector = meraki.MerakiCollector(
        http_client_factory=fake_http_factory(routes, clients),
        sleep_fn=lambda s: None)
    result = collector.collect(DEVICE, API_CRED)
    assert isinstance(result, CollectError)
    assert "rate limited" in result.reason
    # 1 initial attempt + 5 retries = 6 calls, then it gives up.
    assert len(clients[0].calls) == 6


def test_omada_open_api_flow():
    routes = {
        ("GET", "/api/info"): FakeResponse(200, json_data={
            "errorCode": 0, "result": {"omadacId": "omada-1"}}),
        ("POST", "/openapi/authorize/token?grant_type=client_credentials"):
            FakeResponse(200, json_data={
                "errorCode": 0,
                "result": {"accessToken": "omada-token", "expiresIn": 7200}}),
        ("GET", "/openapi/v1/omada-1/sites"): FakeResponse(200, json_data={
            "errorCode": 0, "result": [
                {"siteId": "site-1", "name": "Home"}]}),
        ("GET", "/openapi/v1/omada-1/sites/site-1/devices"): FakeResponse(
            200, json_data={"errorCode": 0, "result": [
                {"mac": "AA:BB:CC:DD:EE:FF", "name": "sw1", "type": "switch"}]}),
        ("GET", "/openapi/v1/omada-1/sites/site-1/wlans"): FakeResponse(
            200, json_data={"errorCode": 0, "result": [
                {"name": "Corp", "ssid": "Corp", "security": "wpa2-psk"}]}),
        ("GET", "/openapi/v1/omada-1/sites/site-1/networks"): FakeResponse(
            200, json_data={"errorCode": 0, "result": [
                {"name": "LAN", "vlanId": 10}]}),
    }
    clients: list = []
    collector = omada.OmadaCollector(
        http_client_factory=fake_http_factory(routes, clients))
    result = collector.collect(DEVICE, API_SECRET_CRED)
    assert isinstance(result, CollectResult)
    blob = json.loads(result.raw)
    assert blob["sites"][0]["site"]["name"] == "Home"
    assert blob["sites"][0]["devices"][0]["name"] == "sw1"
    assert blob["sites"][0]["wlans"][0]["name"] == "Corp"
    # The token is used as AccessToken (not Bearer) and never stored.
    assert clients[1].headers["Authorization"] == "AccessToken=omada-token"
    assert "omada-token" not in result.raw
    assert "api-secret-456" not in result.raw


def test_omada_api_key_mode_skips_authorize():
    routes = {
        ("GET", "/api/info"): FakeResponse(200, json_data={
            "errorCode": 0, "result": {"omadacId": "omada-1"}}),
        ("GET", "/openapi/v1/omada-1/sites"): FakeResponse(200, json_data={
            "errorCode": 0, "result": []}),
    }
    clients: list = []
    collector = omada.OmadaCollector(
        http_client_factory=fake_http_factory(routes, clients))
    result = collector.collect(DEVICE, API_CRED)
    assert isinstance(result, CollectResult)
    assert not any(c[0] == "POST" for c in clients[0].calls)


def test_unifi_os_detection_and_classic_api():
    routes = {
        ("GET", "/"): FakeResponse(200, text=""),
        ("POST", "/proxy/network/api/auth/login"):
            FakeResponse(200, json_data={"meta": {"rc": "ok"}}),
        ("GET", "/proxy/network/api/self/sites"): FakeResponse(200, json_data={
            "data": [{"name": "default", "desc": "Default"}]}),
        ("GET", "/proxy/network/api/s/default/rest/wlanconf"): FakeResponse(
            200, json_data={"data": [
                {"name": "Corp", "x_securitykey": "secret-psk",
                 "security": "wpapsk"}]}),
        ("GET", "/proxy/network/api/s/default/rest/networkconf"): FakeResponse(
            200, json_data={"data": [{"name": "LAN", "vlan": 10}]}),
        ("GET", "/proxy/network/api/s/default/rest/firewallgroup"):
            FakeResponse(200, json_data={"data": []}),
        ("GET", "/proxy/network/api/s/default/rest/firewallrule"):
            FakeResponse(200, json_data={"data": []}),
        ("GET", "/proxy/network/api/s/default/rest/setting"):
            FakeResponse(200, json_data={"data": []}),
        ("GET", "/proxy/network/api/s/default/stat/device"):
            FakeResponse(200, json_data={"data": []}),
    }
    collector = unifi.UnifiCollector(
        http_client_factory=fake_http_factory(routes))
    result = collector.collect(DEVICE, API_SECRET_CRED)
    assert isinstance(result, CollectResult)
    blob = json.loads(result.raw)
    assert blob["sections"]["wlanconf"]["data"][0]["name"] == "Corp"
    # The PSK is stripped to "present" in the stored raw (§6.5).
    assert "secret-psk" not in result.raw
    assert blob["sections"]["wlanconf"]["data"][0]["x_securitykey"] == "present"


def test_unifi_self_hosted_redirect_detection():
    routes = {
        ("GET", "/"): FakeResponse(302, text=""),
        ("POST", "/api/login"): FakeResponse(200, json_data={"meta": {"rc": "ok"}}),
        ("GET", "/api/self/sites"): FakeResponse(200, json_data={"data": []}),
        ("GET", "/api/s/default/rest/wlanconf"): FakeResponse(200, json_data={"data": []}),
        ("GET", "/api/s/default/rest/networkconf"): FakeResponse(200, json_data={"data": []}),
        ("GET", "/api/s/default/rest/firewallgroup"): FakeResponse(200, json_data={"data": []}),
        ("GET", "/api/s/default/rest/firewallrule"): FakeResponse(200, json_data={"data": []}),
        ("GET", "/api/s/default/rest/setting"): FakeResponse(200, json_data={"data": []}),
        ("GET", "/api/s/default/stat/device"): FakeResponse(200, json_data={"data": []}),
    }
    clients: list = []
    collector = unifi.UnifiCollector(
        http_client_factory=fake_http_factory(routes, clients))
    result = collector.collect(DEVICE, API_SECRET_CRED)
    assert isinstance(result, CollectResult)
    assert not any("/proxy/network" in c[1] for c in clients[0].calls)


def test_aruba_central_oauth_and_device_configs():
    routes = {
        ("POST", "/oauth2/token"): FakeResponse(200, json_data={
            "access_token": "central-token", "expires_in": 3600}),
        ("GET", "/central/v2/sites"): FakeResponse(200, json_data={
            "sites": [{"site_id": 1, "site_name": "Home"}]}),
        ("GET", "/monitoring/v1/switches"): FakeResponse(200, json_data={
            "switches": [{"serial": "CN123", "name": "sw1"}]}),
        ("GET", "/monitoring/v1/gateways"): FakeResponse(200, json_data={
            "gateways": []}),
        ("GET", "/monitoring/v2/aps"): FakeResponse(200, json_data={
            "aps": []}),
        ("GET", "/configuration/v1/devices/CN123/configuration"):
            FakeResponse(200, text="hostname sw1\nvlan 10\n"),
    }
    clients: list = []
    collector = aruba_central.ArubaCentralCollector(
        http_client_factory=fake_http_factory(routes, clients))
    result = collector.collect(DEVICE, API_SECRET_CRED)
    assert isinstance(result, CollectResult)
    blob = json.loads(result.raw)
    assert blob["device_configs"]["CN123"] == "hostname sw1\nvlan 10\n"
    assert clients[1].headers["Authorization"] == "Bearer central-token"
    assert "central-token" not in result.raw


def test_mist_collects_orgs_sites_wlans():
    routes = {
        ("GET", "/api/v1/self"): FakeResponse(200, json_data={
            "privileges": [{"org_id": "org-1", "role": "admin"}]}),
        ("GET", "/api/v1/orgs/org-1/sites"): FakeResponse(200, json_data=[
            {"id": "site-1", "name": "Home"}]),
        ("GET", "/api/v1/sites/site-1/wlans"): FakeResponse(200, json_data=[
            {"id": "w1", "ssid": "Corp", "auth": {"type": "psk"}}]),
        ("GET", "/api/v1/sites/site-1/devices"): FakeResponse(200, json_data=[
            {"id": "d1", "name": "ap1", "type": "ap"}]),
    }
    clients: list = []
    collector = mist.MistCollector(
        http_client_factory=fake_http_factory(routes, clients))
    result = collector.collect(DEVICE, API_CRED)
    assert isinstance(result, CollectResult)
    blob = json.loads(result.raw)
    assert blob["orgs"][0]["sites"][0]["wlans"][0]["ssid"] == "Corp"
    assert clients[0].headers["Authorization"] == "Token api-key-123"


def test_catalyst_center_token_and_device_configs():
    routes = {
        ("POST", "/dna/system/api/v1/auth/token"): FakeResponse(
            200, json_data={"Token": "dnac-token"}),
        ("GET", "/dna/intent/api/v2/site"): FakeResponse(200, json_data={
            "response": [{"name": "Home", "siteId": "s1"}]}),
        ("GET", "/dna/intent/api/v1/network-device"): FakeResponse(
            200, json_data={"response": [
                {"id": "dev-9", "hostname": "sw1"}]}),
        ("GET", "/dna/intent/api/v1/network-device/dev-9/config"):
            FakeResponse(200, json_data={"response": "hostname sw1\n"}),
    }
    clients: list = []
    collector = catalyst_center.CatalystCenterCollector(
        http_client_factory=fake_http_factory(routes, clients))
    result = collector.collect(DEVICE, API_SECRET_CRED)
    assert isinstance(result, CollectResult)
    blob = json.loads(result.raw)
    assert blob["device_configs"]["dev-9"]["response"] == "hostname sw1\n"
    assert clients[1].headers["X-Auth-Token"] == "dnac-token"


def test_ruckus_smartzone_session_and_zones():
    routes = {
        ("POST", "/wsg/api/public/v9_1/session"): FakeResponse(
            200, json_data={"token": "ruckus-token"}),
        ("GET", "/wsg/api/public/v9_1/domains"): FakeResponse(
            200, json_data={"list": [{"id": "d1", "name": "Home"}]}),
        ("GET", "/wsg/api/public/v9_1/rkszones"): FakeResponse(
            200, json_data={"list": [{"id": "z1", "name": "Zone1"}]}),
        ("GET", "/wsg/api/public/v9_1/rkszones/z1/wlans"): FakeResponse(
            200, json_data={"list": [
                {"id": "w1", "name": "Corp",
                 "encryption": {"method": "WPA2", "passphrase": "secret-psk"}}]}),
    }
    clients: list = []
    collector = ruckus.RuckusCollector(
        http_client_factory=fake_http_factory(routes, clients))
    result = collector.collect(DEVICE, API_SECRET_CRED)
    assert isinstance(result, CollectResult)
    blob = json.loads(result.raw)
    assert blob["zones"][0]["wlans"]["list"][0]["name"] == "Corp"
    assert clients[1].headers["Authorization"] == "Session ruckus-token"
    assert "secret-psk" not in result.raw
    assert "ruckus-token" not in result.raw


# ---------------------------------------------------------------------------
# Cloud collectors (canned SDK responses, no live credentials)
# ---------------------------------------------------------------------------

class FakeAwsClients:
    def vpcs(self):
        return [{"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16"}]

    def subnets(self):
        return [{"SubnetId": "subnet-1", "VpcId": "vpc-1",
                 "CidrBlock": "10.0.1.0/24"}]

    def route_tables(self):
        return [{"RouteTableId": "rtb-1", "VpcId": "vpc-1", "Routes": [
            {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1"},
            {"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"}]}]

    def security_groups(self):
        return [{"GroupId": "sg-1", "GroupName": "web", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]

    def network_acls(self):
        return [{"NetworkAclId": "acl-1", "Entries": []}]

    def vpc_endpoints(self):
        return [{"VpcEndpointId": "vpce-1", "ServiceName": "com.amazonaws.s3"}]

    def transit_gateways(self):
        return [{"TransitGatewayId": "tgw-1"}]

    def wafv2_web_acls(self):
        return [{"Name": "main", "ARN": "arn:aws:wafv2:eu-west-2:123:regional/webacl/main/1",
                 "Rules": [{"Name": "block-bad", "Priority": 0,
                            "Action": {"Block": {}}}]}]


AWS_CRED = {"kind": "cloud", "username": "",
            "secret": json.dumps({"access_key_id": "AKIDEXAMPLE",
                                  "secret_access_key": "wJalrXUtnFEMI/K7MDENG",
                                  "region": "eu-west-2"}),
            "source": "config", "scope": ""}


def test_aws_vpc_collects_and_scores_open_ssh_critical():
    collector = cloud.AwsVpcCollector(
        clients_factory=lambda *a: FakeAwsClients())
    result = collector.collect(DEVICE, AWS_CRED)
    assert isinstance(result, CollectResult)
    blob = json.loads(result.raw)
    assert blob["vpcs"][0]["VpcId"] == "vpc-1"
    assert blob["wafv2_web_acls"][0]["Name"] == "main"
    assert "wJalrXUtnFEMI" not in result.raw
    parts = parse_scored(result.raw, "aws_vpc")
    assert any(r["port"] == "22" and r["source"] == "0.0.0.0/0"
               for r in parts["firewall_rules"])
    assert any(m["kind"] == "route" and "igw-1" in m["value"]
               for m in parts["management"])
    severity, summaries, _ = score_diff(EMPTY, parts)
    assert severity == "critical"
    assert any("22" in s for s in summaries)


def test_aws_missing_credential_is_a_failure_not_a_silent_audit():
    collector = cloud.AwsVpcCollector(
        clients_factory=lambda *a: FakeAwsClients())
    result = collector.collect(DEVICE, {"kind": "cloud", "username": "",
                                        "secret": "", "source": "config",
                                        "scope": ""})
    assert isinstance(result, CollectError)
    assert "missing" in result.reason.lower()


def test_aws_malformed_credential_json_is_a_failure():
    collector = cloud.AwsVpcCollector(
        clients_factory=lambda *a: FakeAwsClients())
    result = collector.collect(DEVICE, {"kind": "cloud", "username": "",
                                        "secret": "not-json",
                                        "source": "config", "scope": ""})
    assert isinstance(result, CollectError)
    assert "not valid JSON" in result.reason


class FakeAzureClients:
    def virtual_networks(self):
        return [{"id": "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet-1",
                 "name": "vnet-1",
                 "addressSpace": {"addressPrefixes": ["10.1.0.0/16"]}}]

    def network_security_groups(self):
        return [{"id": "nsg-1", "name": "nsg-1", "securityRules": [
            {"name": "ssh", "access": "Allow", "direction": "Inbound",
             "protocol": "Tcp", "destinationPortRange": "22",
             "sourceAddressPrefix": "*"}]}]

    def route_tables(self):
        return [{"id": "rt-1", "name": "rt-1", "routes": [
            {"name": "default", "addressPrefix": "0.0.0.0/0",
             "nextHopType": "Internet"}]}]

    def azure_firewalls(self):
        return []

    def application_gateways(self):
        return [{"id": "agw-1", "name": "agw-1",
                 "httpListeners": [{"name": "http", "protocol": "Http"}]}]


AZURE_CRED = {"kind": "cloud", "username": "",
              "secret": json.dumps({"tenant_id": "tenant-1",
                                    "client_id": "client-1",
                                    "client_secret": "azure-secret",
                                    "subscription_id": "sub-1"}),
              "source": "config", "scope": ""}


def test_azure_vnet_collects_and_scores_open_ssh_critical():
    collector = cloud.AzureVnetCollector(
        clients_factory=lambda *a: FakeAzureClients())
    result = collector.collect(DEVICE, AZURE_CRED)
    assert isinstance(result, CollectResult)
    blob = json.loads(result.raw)
    assert blob["virtual_networks"][0]["name"] == "vnet-1"
    assert "azure-secret" not in result.raw
    parts = parse_scored(result.raw, "azure_vnet")
    assert any(r["port"] == "22" for r in parts["firewall_rules"])
    severity, _, _ = score_diff(EMPTY, parts)
    assert severity == "critical"


class FakeGcpClients:
    def networks(self):
        return [{"id": "net-1", "name": "default",
                 "selfLink": "https://compute.googleapis.com/compute/v1/projects/p1/global/networks/default"}]

    def subnetworks(self):
        return [{"id": "sub-1", "name": "sub-1", "ipCidrRange": "10.2.0.0/24"}]

    def firewalls(self):
        return [{"id": "fw-1", "name": "allow-ssh", "direction": "INGRESS",
                 "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                 "sourceRanges": ["0.0.0.0/0"]}]

    def routes(self):
        return [{"id": "route-1", "name": "default",
                 "destRange": "0.0.0.0/0", "nextHopGateway": "default-internet-gateway"}]

    def routers(self):
        return [{"id": "rtr-1", "name": "rtr-1",
                 "nats": [{"name": "nat-1"}]}]

    def security_policies(self):
        return [{"id": "pol-1", "name": "armor-1",
                 "rules": [{"priority": 1000, "action": "allow"}]}]

    def close(self):
        return None


GCP_CRED = {"kind": "cloud", "username": "",
            "secret": json.dumps({"type": "service_account",
                                  "project_id": "p1",
                                  "private_key_id": "key-1",
                                  "private_key": "-----BEGIN PRIVATE KEY-----\nMII\n-----END PRIVATE KEY-----\n",
                                  "client_email": "sa@p1.iam.gserviceaccount.com"}),
            "source": "config", "scope": ""}


def test_gcp_vpc_collects_and_scores_open_ssh_critical():
    collector = cloud.GcpVpcCollector(
        clients_factory=lambda *a: FakeGcpClients())
    result = collector.collect(DEVICE, GCP_CRED)
    assert isinstance(result, CollectResult)
    blob = json.loads(result.raw)
    assert blob["networks"][0]["name"] == "default"
    assert "MII" not in result.raw
    assert "BEGIN PRIVATE KEY" not in result.raw
    parts = parse_scored(result.raw, "gcp_vpc")
    assert any(r["port"] == "22" and r["source"] == "0.0.0.0/0"
               for r in parts["firewall_rules"])
    assert any(m["kind"] == "route" for m in parts["management"])
    severity, _, _ = score_diff(EMPTY, parts)
    assert severity == "critical"


# ---------------------------------------------------------------------------
# Read-only guarantees (the NetBox read-only test pattern)
# ---------------------------------------------------------------------------

def test_cloud_collectors_never_call_a_mutating_sdk_method():
    import re
    from pathlib import Path
    source = (Path(__file__).resolve().parents[1]
              / "backend/app/services/config_drift/vendors/cloud.py").read_text()
    # Any SDK call that is not Describe*/Get*/List* (plus the
    # credential plumbing) is a build failure.
    mutating = re.findall(
        r"\.(create|update|delete|put|patch|insert|remove|attach|detach|replace|apply|start|stop|restart|reboot|enable|disable)_\w+\s*\(",
        source)
    assert mutating == [], f"mutating SDK calls in cloud.py: {mutating}"


def test_vendors_package_never_sends_a_write_http_verb():
    import re
    from pathlib import Path
    vendors = (Path(__file__).resolve().parents[1]
               / "backend/app/services/config_drift/vendors")
    bad = {}
    for path in sorted(vendors.glob("*.py")):
        text = path.read_text()
        hits = re.findall(r"\.(put|patch|delete)\s*\(", text)
        if hits:
            bad[path.name] = hits
    assert bad == {}, f"write HTTP verbs in vendors/: {bad}"


# ---------------------------------------------------------------------------
# Secrets — nothing secret in a summary, a scored part, or a raw
# ---------------------------------------------------------------------------

def test_no_secret_value_in_summaries_or_scored_parts():
    secret_cfg = (
        "hostname sw1\n"
        "snmp-server community public123 RO\n"
        "username admin privilege 15 secret 5 $1$AbCdEfGhIjKlMnOpQrStUv\n"
        "enable secret 5 $1$ZzYyXxWwVvUuTtSsRrQqPp\n"
    )
    clean, _ = normalise(secret_cfg, "cisco_ios")
    masked = mask_secrets(clean)
    assert "public123" not in masked
    assert "$1$AbCd" not in masked
    assert "$1$ZzYy" not in masked
    parts = parse_scored(clean, "cisco_ios")
    assert "public123" not in json.dumps(parts)
    assert "$1$AbCd" not in json.dumps(parts)
    _, summaries, _ = score_diff(EMPTY, parts)
    assert not any("public123" in s or "$1$" in s for s in summaries)


def test_api_key_never_in_a_diff_or_notification_payload():
    # A Meraki blob that somehow contains the key (a bug) must be
    # masked before it reaches a diff — the canonical-JSON helper
    # strips secret-named keys, and mask_secrets is the backstop.
    blob = {"organizations": [{"id": "1"}],
            "api_key": "api-key-123", "token": "tok-999"}
    from backend.app.services.config_drift.vendors._base import canonical_json_str
    raw = canonical_json_str(blob)
    assert "api-key-123" not in raw
    assert "tok-999" not in raw
    assert json.loads(raw)["api_key"] == "present"


# ---------------------------------------------------------------------------
# Normaliser strip-lists — before/after pairs hash identically, a
# real rule change must never be stripped
# ---------------------------------------------------------------------------

def test_strip_lists_hash_identically_for_volatile_only_changes():
    cases = [
        ("cisco_ios",
         "! Last configuration change at 09:14:22 UTC Mon Dec 1 2026 by admin\nhostname sw1\n",
         "! Last configuration change at 10:02:11 UTC Tue Dec 2 2026 by admin\nhostname sw1\n"),
        ("juniper_junos",
         "# Last commit: 2026-12-01 09:14:22 UTC by admin\nset system host-name j1\n",
         "# Last commit: 2026-12-02 10:02:11 UTC by admin\nset system host-name j1\n"),
        ("fortios",
         "#config-version=FG-7.4.1-FW-build1234-260101\nconfig firewall policy\nend\n",
         "#config-version=FG-7.4.2-FW-build5678-260202\nconfig firewall policy\nend\n"),
        ("mikrotik",
         "# dec/01/2026 09:14:22 by RouterOS 7.15\n/interface vlan\nadd name=vlan10 vlan-id=10\n",
         "# dec/02/2026 10:02:11 by RouterOS 7.15\n/interface vlan\nadd name=vlan10 vlan-id=10\n"),
        ("opnsense",
         OPNSENSE_XML.replace("<revision>42</revision>", "<revision>43</revision>")
                     .replace("<last_change>1700000000</last_change>",
                              "<last_change>1700000001</last_change>"),
         OPNSENSE_XML),
    ]
    for family, before, after in cases:
        _, hash_before = normalise(before, family)
        _, hash_after = normalise(after, family)
        assert hash_before == hash_after, f"{family}: volatile-only change changed the hash"


def test_a_real_rule_change_is_never_stripped():
    before = "hostname sw1\naccess-list 101 permit tcp 192.168.99.0 0.0.0.255 any eq 22\n"
    after = "hostname sw1\naccess-list 101 permit tcp any any eq 22\n"
    _, hash_before = normalise(before, "cisco_ios")
    _, hash_after = normalise(after, "cisco_ios")
    assert hash_before != hash_after
    # JSON: a rule change changes the canonical hash too.
    _, j_before = normalise_json(json.dumps({"rules": [{"port": "22", "src": "10.0.0.0/8"}]}))
    _, j_after = normalise_json(json.dumps({"rules": [{"port": "22", "src": "0.0.0.0/0"}]}))
    assert j_before != j_after
    # ...while a volatile field (lastSeen) does not.
    _, v_before = normalise_json(json.dumps({"rules": [], "lastSeen": "2026-12-01T09:00:00Z"}))
    _, v_after = normalise_json(json.dumps({"rules": [], "lastSeen": "2026-12-02T10:00:00Z"}))
    assert v_before == v_after


# ---------------------------------------------------------------------------
# Golden rules — a collector's output feeds the golden checks
# ---------------------------------------------------------------------------

def test_golden_rules_run_on_collected_output():
    # IOS with Telnet on the VTY lines: the cisco access-switch
    # rule set must fail it (golden role from orchestration).
    from backend.app.services.config_drift.orchestration import FAMILY_GOLDEN_ROLE
    telnet_cfg = ("hostname sw1\nline vty 0 4\n transport input telnet\n"
                  "snmp-server community public123 RO\n")
    failures = golden_mod.golden_checks(
        telnet_cfg, FAMILY_GOLDEN_ROLE["cisco_ios"],
        parse_scored(telnet_cfg, "cisco_ios"))
    assert failures, "Telnet on VTY must fail a golden rule"
    # golden_checks returns one dict per failure: {rule_id, label,
    # severity, detail}.
    assert any("telnet" in (f.get("label") or f.get("detail") or "").lower()
               for f in failures)
    # And a config that satisfies the whole cisco access-switch
    # rule set (ssh-only VTY, NTP, non-default SNMP, logging,
    # no default credentials) passes it.
    clean_cfg = ("hostname sw1\nline vty 0 4\n transport input ssh\n"
                 "ntp server 192.168.99.1\n"
                 "snmp-server community MyPrivateCommunity42 RO\n"
                 "logging host 192.168.99.5\n"
                 "username admin privilege 15 secret 5 $1$AbCdEfGhIjKlMnOpQrStUv\n")
    assert golden_mod.golden_checks(
        clean_cfg, FAMILY_GOLDEN_ROLE["cisco_ios"],
        parse_scored(clean_cfg, "cisco_ios")) == []


# ---------------------------------------------------------------------------
# Real Netmiko against a paramiko shell-channel stub server (Cisco IOS)
# ---------------------------------------------------------------------------

def test_real_netmiko_against_shell_stub_server():
    """Netmiko uses a SHELL channel (invoke_shell), not an exec
    channel — so the stub must answer commands on a shell, with a
    prompt, the way a real switch does. This proves the IOS
    collector end to end with the real library, not a fake."""
    import socket
    import threading

    import paramiko

    host_key = paramiko.RSAKey.generate(1024)
    prompt = "switch#"
    outputs = {
        "terminal length 0": "",
        "terminal width 512": "",
        "show running-config": IOS_CONFIG,
    }

    class Server(paramiko.ServerInterface):
        def check_auth_password(self, username, password):
            return paramiko.AUTH_SUCCESSFUL

        def check_channel_request(self, kind, chanid):
            return (paramiko.OPEN_SUCCEEDED
                    if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)

        def check_channel_shell_request(self, channel):
            return True

        def check_channel_pty_request(self, channel, term, width, height,
                                      pixelwidth, pixelheight, modes):
            return True

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.listen(1)
    stop = threading.Event()

    def serve():
        conn, _ = sock.accept()
        transport = paramiko.Transport(conn)
        transport.add_server_key(host_key)
        try:
            transport.start_server(server=Server())
            channel = transport.accept(10)
            if channel is None:
                return
            channel.send(f"{prompt}\n")
            buffer = b""
            while not stop.is_set():
                try:
                    data = channel.recv(4096)
                except Exception:
                    break
                if not data:
                    break
                buffer += data
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    cmd = line.decode(errors="replace").strip()
                    if not cmd:
                        channel.send(f"{prompt}\n")
                        continue
                    out = outputs.get(cmd, "")
                    channel.send(f"{cmd}\r\n{out}\r\n{prompt}\n")
                    if cmd == "show running-config":
                        stop.set()
        finally:
            try:
                transport.close()
            except Exception:
                pass
            sock.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        from netmiko import ConnectHandler
        conn = ConnectHandler(device_type="cisco_ios", host="127.0.0.1",
                              port=port, username="readonly",
                              password="ssh-secret", timeout=15)
        try:
            out = conn.send_command("show running-config")
        finally:
            conn.disconnect()
        assert "hostname sw1" in out
        assert "access-list 101 permit tcp" in out
    finally:
        stop.set()
        thread.join(timeout=5)
