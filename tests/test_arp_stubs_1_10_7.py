"""1.10.7 ARP-sync stub-responder tests (brief §7.2).

Real stub servers, real clients, full sync path
(``test_source`` + ``run_sync_for_source``):

- Fake OPNsense HTTP responder: serves canned ``getArp`` JSON
  (both endpoint forms — ``get_arp`` 403s so the ``getArp``
  fallback is exercised, and a second responder where ``get_arp``
  works) plus canned Kea DHCP leases. Test values only.
- Fake SSH responder: a paramiko-based server returning canned
  per-platform output (IOS ``show ip arp``, ASA ``show arp``,
  NX-OS ``show ip arp vrf all``, OPNsense ``arp -an``, and an
  L2-only Catalyst returning (almost) nothing). Canned outputs
  are the vendor-format samples from test_arp_parsers_1_10_7.py
  (Cisco command references / FreeBSD arp(8)).
- Fake SNMP responder: a real pysnmp 7.1.21 agent engine
  (``SnmpEngine`` + a custom ``MibInstrumController``) serving
  canned ``ipNetToMediaTable`` (.22) / ``ipNetToPhysicalTable``
  (.35) rows for IOS and NX-OS, plus an ASA-shaped agent serving
  NO ARP table. NOTE on scope: this VM blocks ALL UDP sendto,
  even loopback (documented in ``scanner/snmp_runner.py``), so a
  live UDP walk cannot be exercised here — the test drives the
  agent's MIB instrumentation directly (a real pysnmp walk over
  the served rows, minus the UDP transport) and injects those
  varbinds into the client's walk boundary for the full-path
  test. The UDP transport itself is the one part stub-verified
  only at the instrumentation level; live verification against a
  real agent is due when a Cisco box arrives.

Test IPs are 192.168.99.x — RFC1918, never the real inventory.
"""
from __future__ import annotations

import asyncio
import base64
import io
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from backend.app.database import SessionLocal
from backend.app.models import ArpEntry, ArpSyncRun, Device, ArpSource
from backend.app.services import arp_clients, arp_sync
from backend.app.services.arp_clients import (
    ArpClientError,
    SUPPORTED_METHODS,
    build_snmp_auth,
    fetch_opnsense_api,
    fetch_rows_for_source,
    fetch_snmp,
    parse_snmp_varbinds,
)
from backend.app.services.arp_sync import run_sync_for_source
from backend.app.services.secrets import encrypt_secret

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _db():
    return SessionLocal()


def _device(db, ip, mac=None, hostname=None):
    dev = Device(ip=ip, mac_address=mac, hostname=hostname, status="active")
    db.add(dev)
    db.commit()
    db.refresh(dev)
    return dev


def _source(db, name, kind, method, host, port, secret=None, api_key=None,
            username=None, ssh_key=None):
    src = ArpSource(name=name, kind=kind, method=method, host=host, port=port,
                    username=username, api_key=api_key,
                    secret_encrypted=encrypt_secret(secret) if secret else None,
                    ssh_key_encrypted=encrypt_secret(ssh_key) if ssh_key else None,
                    enabled=True, priority=0)
    db.add(src)
    db.commit()
    db.refresh(src)
    return src


# ---------------------------------------------------------------------------
# Fake OPNsense HTTP responder
# ---------------------------------------------------------------------------

# Canned ARP table (OPNsense Diagnostics / getArp flat-row shape):
# three LAN rows, one WAN row (ISP gateway — must be scoped out),
# one malformed row (no MAC — skipped, counted).
OPNSENSE_ARP_ROWS = [
    {"ip": "192.168.99.30", "mac": "b8:27:eb:00:11:22", "interface": "lan"},
    {"ip": "192.168.99.31", "mac": "00:11:22:33:44:55", "interface": "opt1"},
    {"ip": "192.168.99.32", "mac": "0011.2233.4466", "interface": "lan"},
    {"ip": "203.0.113.1", "mac": "aa:bb:cc:dd:ee:01", "interface": "wan"},
    {"ip": "192.168.99.33", "interface": "lan"},
]
OPNSENSE_KEA_LEASES = {"rows": [
    {"address": "192.168.99.30", "hostname": "pi-hole"},
    {"address": "192.168.99.31", "hostname": "printer-lease"},
]}

STUB_API_KEY = "stub-api-key"
STUB_API_SECRET = "stub-api-secret"


def _make_opnsense_handler(get_arp_status: int):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep test output clean
            pass

        def _auth_ok(self):
            want = "Basic " + base64.b64encode(
                f"{STUB_API_KEY}:{STUB_API_SECRET}".encode()).decode()
            return self.headers.get("Authorization") == want

        def _send_json(self, status, payload):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if not self._auth_ok():
                return self._send_json(401, {"error": "unauthorized"})
            if self.path.endswith("/get_arp"):
                if get_arp_status != 200:
                    return self._send_json(get_arp_status, {"error": "forbidden"})
                return self._send_json(200, OPNSENSE_ARP_ROWS)
            if self.path.endswith("/getArp"):
                return self._send_json(200, OPNSENSE_ARP_ROWS)
            return self._send_json(404, {"error": "not found"})

        def do_POST(self):
            if not self._auth_ok():
                return self._send_json(401, {"error": "unauthorized"})
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            if self.path.endswith("/kea/leases4/search"):
                return self._send_json(200, OPNSENSE_KEA_LEASES)
            return self._send_json(404, {"error": "not found"})
    return Handler


@pytest.fixture()
def opnsense_stub():
    """get_arp 403s (the #9093 gotcha) so getArp is the fallback."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_opnsense_handler(403))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture()
def opnsense_stub_snake():
    """get_arp works — the primary form."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_opnsense_handler(200))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def test_opnsense_stub_falls_back_to_get_arp_camel(db, opnsense_stub):
    s = _db()
    src = _source(s, "stub-opn", "opnsense", "api", "127.0.0.1", opnsense_stub,
                  secret=STUB_API_SECRET, api_key=STUB_API_KEY)
    out = arp_sync.test_source(s, src)
    assert out["ok"] is True
    assert out["endpoint_form"] == "getArp"  # get_arp 403'd, fallback worked
    assert out["rows_would_return"] == 4  # 3 LAN + 1 WAN; malformed row skipped
    # Test writes no run row and no entries.
    assert s.query(ArpSyncRun).count() == 0
    assert s.query(ArpEntry).count() == 0
    s.close()


def test_opnsense_stub_primary_get_arp_form(db, opnsense_stub_snake):
    s = _db()
    src = _source(s, "stub-opn2", "opnsense", "api", "127.0.0.1",
                  opnsense_stub_snake, secret=STUB_API_SECRET, api_key=STUB_API_KEY)
    out = arp_sync.test_source(s, src)
    assert out["ok"] is True and out["endpoint_form"] == "get_arp"
    s.close()


def test_opnsense_full_sync_path(db, opnsense_stub):
    s = _db()
    src = _source(s, "stub-opn", "opnsense", "api", "127.0.0.1", opnsense_stub,
                  secret=STUB_API_SECRET, api_key=STUB_API_KEY)
    _device(s, "192.168.99.30")                       # gains a MAC + vendor + hostname
    _device(s, "192.168.99.31", mac="E8:0A:B9:12:34:56")  # conflict (different MAC)
    run = run_sync_for_source(s, src, triggered_by="test")
    assert run.status == "completed"
    assert (run.rows_seen, run.rows_new_mac, run.rows_updated,
            run.rows_conflicted, run.rows_skipped) == (4, 1, 0, 1, 2)
    dev30 = s.query(Device).filter(Device.ip == "192.168.99.30").one()
    assert dev30.mac_address == "B8:27:EB:00:11:22"
    assert dev30.mac_vendor == "Raspberry Pi Foundation"
    assert dev30.hostname == "pi-hole"  # Kea DHCP enrichment
    dev31 = s.query(Device).filter(Device.ip == "192.168.99.31").one()
    assert dev31.mac_address == "E8:0A:B9:12:34:56"  # kept
    assert dev31.hostname == "printer-lease"  # enrichment fills empty hostname
    # WAN row never entered the inventory; unknown-LAN IP is entry-only.
    assert s.query(ArpEntry).filter(ArpEntry.ip == "203.0.113.1").count() == 0
    assert s.query(Device).filter(Device.ip == "192.168.99.32").count() == 0
    assert s.query(ArpEntry).filter(ArpEntry.ip == "192.168.99.32").count() == 1
    assert s.query(ArpEntry).filter(ArpEntry.ip == "192.168.99.33").count() == 0
    conflicts = arp_sync.list_conflicts(s)
    assert len(conflicts) == 1 and conflicts[0]["ip"] == "192.168.99.31"
    s.close()


def test_opnsense_api_refuses_plain_http_to_public_host():
    import httpx
    src = ArpSource(name="x", kind="opnsense", method="api", host="203.0.113.1",
                    port=80, api_key="k",
                    secret_encrypted=encrypt_secret("s"))
    with pytest.raises(ArpClientError, match="plain http"):
        fetch_opnsense_api(src, base_url="http://203.0.113.1:80",
                           http_client=httpx.Client(trust_env=False))


def test_opnsense_api_bad_credential_fails_plainly(db, opnsense_stub):
    s = _db()
    src = _source(s, "stub-opn-bad", "opnsense", "api", "127.0.0.1",
                  opnsense_stub, secret="wrong-secret", api_key=STUB_API_KEY)
    out = arp_sync.test_source(s, src)
    assert out["ok"] is False
    assert "401" in out["message"] or "rejected" in out["message"]
    assert STUB_API_SECRET not in out["message"] and "wrong-secret" not in out["message"]
    s.close()


# ---------------------------------------------------------------------------
# Fake SSH responder (paramiko server)
# ---------------------------------------------------------------------------

IOS_OUTPUT = """\
Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  192.168.99.40            0   0011.2233.4455  ARPA   GigabitEthernet0/0
Internet  192.168.99.41          12   aabb.ccdd.eeff  ARPA   Vlan12
Internet  192.168.99.42           -   Incomplete      ARPA   Vlan12
"""
ASA_OUTPUT = """\
        inside 192.168.99.43 aabb.ccdd.eeff  5
        inside 192.168.99.44 0011.2233.4455  12
        outside 203.0.113.1 0011.2233.4466  3
"""
NXOS_OUTPUT = """\
IP ARP Table for all VRFs
Total number of entries: 2
Address         Age       MAC Address     Interface  VRF
192.168.99.45   00:00:05  0011.2233.4455  Ethernet1/1  default
192.168.99.46   00:01:12  aabb.ccdd.eeff  Vlan12  management
"""
BSD_OUTPUT = """\
? (192.168.99.47) at aa:bb:cc:dd:ee:ff on em0 expires in 1179 seconds [ethernet]
? (192.168.99.48) at 00:11:22:33:44:55 on em0 expires in 900 seconds [ethernet]
"""
L2_ONLY_OUTPUT = """\
Protocol  Address          Age (min)  Hardware Addr   Type   Interface
"""


def _start_ssh_stub(outputs: dict):
    """Serve `outputs[command]` per exec request. Returns the port.
    Accepts any password and any public key (test stub only)."""
    import paramiko
    host_key = paramiko.RSAKey.generate(1024)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    port = srv.getsockname()[1]
    stop = threading.Event()

    class Server(paramiko.ServerInterface):
        def __init__(self):
            self.command = None

        def check_channel_request(self, kind, chanid):
            return paramiko.OPEN_SUCCEEDED

        def check_auth_password(self, username, password):
            return paramiko.AUTH_SUCCESSFUL

        def check_auth_publickey(self, username, key):
            return paramiko.AUTH_SUCCESSFUL

        def check_channel_exec_request(self, channel, command):
            self.command = command.decode("utf-8", errors="replace")
            return True

    def handle(conn):
        try:
            transport = paramiko.Transport(conn)
            transport.add_server_key(host_key)
            server = Server()
            transport.start_server(server=server)
            chan = transport.accept(10)
            if chan is None:
                return
            deadline = time.time() + 5
            while server.command is None and time.time() < deadline:
                time.sleep(0.01)
            text = outputs.get((server.command or "").strip(), "")
            chan.send(text.encode())
            chan.send_exit_status(0)
            time.sleep(0.05)
            chan.close()
            transport.close()
        except Exception:
            pass

    def accept_loop():
        while not stop.is_set():
            try:
                srv.settimeout(0.2)
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()
    return port, stop, srv


@pytest.fixture()
def ssh_stub():
    port, stop, srv = _start_ssh_stub({
        "show ip arp": IOS_OUTPUT,
        "show arp": ASA_OUTPUT,
        "show ip arp vrf all": NXOS_OUTPUT,
        "arp -an": BSD_OUTPUT,
    })
    yield port
    stop.set()
    srv.close()


@pytest.fixture()
def ssh_stub_l2():
    port, stop, srv = _start_ssh_stub({"show ip arp": L2_ONLY_OUTPUT})
    yield port
    stop.set()
    srv.close()


def test_ssh_ios_full_sync_path(db, ssh_stub):
    s = _db()
    src = _source(s, "stub-ios", "cisco-ios", "ssh", "127.0.0.1", ssh_stub,
                  secret="stub-password", username="mosnic")
    _device(s, "192.168.99.40")
    _device(s, "192.168.99.41")
    run = run_sync_for_source(s, src, triggered_by="test")
    assert run.status == "completed"
    assert (run.rows_seen, run.rows_new_mac, run.rows_conflicted,
            run.rows_skipped) == (2, 2, 0, 1)  # Incomplete skipped
    dev40 = s.query(Device).filter(Device.ip == "192.168.99.40").one()
    assert dev40.mac_address == "00:11:22:33:44:55"
    dev41 = s.query(Device).filter(Device.ip == "192.168.99.41").one()
    assert dev41.mac_address == "AA:BB:CC:DD:EE:FF"
    s.close()


def test_ssh_asa_full_sync_path(db, ssh_stub):
    s = _db()
    src = _source(s, "stub-asa", "cisco-asa", "ssh", "127.0.0.1", ssh_stub,
                  secret="stub-password", username="mosnic")
    _device(s, "192.168.99.43")
    _device(s, "192.168.99.44")
    run = run_sync_for_source(s, src, triggered_by="test")
    assert run.status == "completed"
    # The outside/WAN row is seen then scoped out.
    assert run.rows_seen == 3 and run.rows_skipped == 1
    assert s.query(ArpEntry).filter(ArpEntry.ip == "203.0.113.1").count() == 0
    assert s.query(Device).filter(Device.ip == "192.168.99.43").one().mac_address == "AA:BB:CC:DD:EE:FF"
    s.close()


def test_ssh_nxos_full_sync_path(db, ssh_stub):
    s = _db()
    src = _source(s, "stub-nxos", "cisco-nxos", "ssh", "127.0.0.1", ssh_stub,
                  secret="stub-password", username="mosnic")
    _device(s, "192.168.99.45")
    _device(s, "192.168.99.46")
    run = run_sync_for_source(s, src, triggered_by="test")
    assert run.status == "completed" and run.rows_new_mac == 2
    entry = s.query(ArpEntry).filter(ArpEntry.ip == "192.168.99.46").one()
    assert entry.interface == "Vlan12 (VRF management)"
    s.close()


def test_ssh_opnsense_bsd_full_sync_path(db, ssh_stub):
    s = _db()
    src = _source(s, "stub-opn-ssh", "opnsense", "ssh", "127.0.0.1", ssh_stub,
                  secret="stub-password", username="mosnic")
    _device(s, "192.168.99.47")
    _device(s, "192.168.99.48")
    run = run_sync_for_source(s, src, triggered_by="test")
    assert run.status == "completed" and run.rows_new_mac == 2
    s.close()


def test_ssh_l2_only_completes_with_zero_rows_and_note(db, ssh_stub_l2):
    s = _db()
    src = _source(s, "stub-l2", "cisco-catalyst", "ssh", "127.0.0.1",
                  ssh_stub_l2, secret="stub-password", username="mosnic")
    out = arp_sync.test_source(s, src)
    assert out["ok"] is True
    assert out["rows_would_return"] == 0
    assert out["note"] and "Layer 2 only" in out["note"]
    run = run_sync_for_source(s, src, triggered_by="test")
    assert run.status == "completed" and run.rows_seen == 0
    s.close()


def test_ssh_key_auth_full_sync_path(db, ssh_stub):
    import paramiko
    s = _db()
    key = paramiko.RSAKey.generate(1024)
    buf = io.StringIO()
    key.write_private_key(buf)
    src = _source(s, "stub-ios-key", "cisco-ios", "ssh", "127.0.0.1", ssh_stub,
                  username="mosnic", ssh_key=buf.getvalue())
    _device(s, "192.168.99.40")
    run = run_sync_for_source(s, src, triggered_by="test")
    assert run.status == "completed" and run.rows_new_mac == 1
    s.close()


def test_ssh_host_key_fingerprint_recorded(db, ssh_stub):
    s = _db()
    src = _source(s, "stub-ios-fp", "cisco-ios", "ssh", "127.0.0.1", ssh_stub,
                  secret="stub-password", username="mosnic")
    result = fetch_rows_for_source(src)
    assert result.host_key_fingerprint is not None
    assert len(result.host_key_fingerprint.split(":")) == 16  # MD5-style fp
    assert result.note and "first sight" in result.note
    s.close()


# ---------------------------------------------------------------------------
# Fake SNMP responder (pysnmp agent)
# ---------------------------------------------------------------------------

# Canned rows, keyed by full OID tuple:
# .35 ipNetToPhysicalTable (IOS): col 3 physAddress, col 4 netAddress.
# .22 ipNetToMediaTable (NX-OS): col 2 physAddress, col 3 netAddress.
SNMP_ROWS_35 = {
    (1, 3, 6, 1, 2, 1, 4, 35, 1, 3, 3, 1, 192, 168, 99, 50): bytes.fromhex("aabbccddeeff"),
    (1, 3, 6, 1, 2, 1, 4, 35, 1, 4, 3, 1, 192, 168, 99, 50): "192.168.99.50",
    (1, 3, 6, 1, 2, 1, 4, 35, 1, 3, 1, 1, 192, 168, 99, 51): bytes.fromhex("001122334455"),
    (1, 3, 6, 1, 2, 1, 4, 35, 1, 4, 1, 1, 192, 168, 99, 51): "192.168.99.51",
}
SNMP_ROWS_22 = {
    (1, 3, 6, 1, 2, 1, 4, 22, 1, 2, 2, 192, 168, 99, 52): bytes.fromhex("001122334466"),
    (1, 3, 6, 1, 2, 1, 4, 22, 1, 3, 2, 192, 168, 99, 52): "192.168.99.52",
}


def _start_snmp_agent(rows: dict, port: int):
    """A real pysnmp agent engine serving `rows` from a custom MIB
    instrumentation controller. Runs its dispatcher in a daemon
    thread (the dispatcher loop is the agent's event loop)."""
    from pysnmp.entity import engine, config
    from pysnmp.entity.rfc3413 import cmdrsp, context
    from pysnmp.carrier.asyncio.dgram import udp
    from pysnmp.proto.api import v2c
    from pysnmp.smi import instrum

    class FakeInstrum(instrum.MibInstrumController):
        def read_variables(self, *varBinds, **ctx):
            out = []
            for oid, _val in varBinds:
                key = tuple(oid)
                out.append((oid, rows.get(key, v2c.NoSuchObject())))
            return out

        def read_next_variables(self, *varBinds, **ctx):
            keys = sorted(rows)
            out = []
            for oid, _val in varBinds:
                nxt = [k for k in keys if k > tuple(oid)]
                if nxt:
                    out.append((v2c.ObjectIdentifier(nxt[0]), rows[nxt[0]]))
                else:
                    out.append((oid, v2c.EndOfMibView()))
            return out

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    snmp_engine = engine.SnmpEngine()
    config.add_v1_system(snmp_engine, "public", "public")
    config.addSocketTransport(
        snmp_engine, udp.DOMAIN_NAME,
        udp.UdpAsyncioTransport().open_server_mode(("127.0.0.1", port)))
    snmp_context = context.SnmpContext(snmp_engine)
    instrum_obj = FakeInstrum(snmp_engine.get_mib_builder())
    snmp_engine.message_dispatcher.mib_instrum_controller = instrum_obj
    cmdrsp.GetCommandResponder(snmp_engine, snmp_context)
    cmdrsp.NextCommandResponder(snmp_engine, snmp_context)
    cmdrsp.BulkCommandResponder(snmp_engine, snmp_context)
    snmp_engine.transport_dispatcher.job_started(1)
    thread = threading.Thread(target=snmp_engine.open_dispatcher, daemon=True)
    thread.start()
    time.sleep(0.3)
    return instrum_obj


def _walk_instrum(instrum_obj, base_oid: str):
    """Walk the agent's instrumentation the way a GETNEXT walk
    would: repeated read_next_variables until EndOfMibView or the
    OID leaves the subtree. Returns [(oid_str, value)]."""
    from pysnmp.proto.api import v2c
    base = tuple(int(p) for p in base_oid.split("."))
    current = v2c.ObjectIdentifier(base)
    out = []
    for _ in range(100):
        (oid, value), = instrum_obj.read_next_variables((current, v2c.Null()))
        if isinstance(value, v2c.EndOfMibView):
            break
        if tuple(oid)[:len(base)] != base:
            break
        out.append((str(oid), value))
        current = oid
    return out


@pytest.fixture(scope="module")
def snmp_agents():
    """One IOS-shaped agent (.35 rows) and one ASA-shaped agent
    (no ARP table at all). Module-scoped: the dispatcher threads
    are daemons and die with the process."""
    ios = _start_snmp_agent(SNMP_ROWS_35, 11619)
    asa = _start_snmp_agent({}, 11620)
    nxos = _start_snmp_agent(SNMP_ROWS_22, 11621)
    yield {"ios": ios, "asa": asa, "nxos": nxos}


def test_snmp_agent_serves_physical_table_rows(snmp_agents):
    varbinds = _walk_instrum(snmp_agents["ios"], "1.3.6.1.2.1.4.35")
    assert len(varbinds) == 4
    rows, skipped, table = parse_snmp_varbinds(varbinds)
    assert table == ".35" and skipped == 0
    assert {r.ip: r.mac for r in rows} == {
        "192.168.99.50": "AA:BB:CC:DD:EE:FF",
        "192.168.99.51": "00:11:22:33:44:55",
    }


def test_snmp_agent_serves_media_table_rows(snmp_agents):
    varbinds = _walk_instrum(snmp_agents["nxos"], "1.3.6.1.2.1.4.22")
    assert len(varbinds) == 2
    rows, skipped, table = parse_snmp_varbinds(varbinds)
    assert table == ".22" and skipped == 0
    assert {r.ip: r.mac for r in rows} == {"192.168.99.52": "00:11:22:33:44:66"}


def test_snmp_asa_agent_serves_no_arp_table(snmp_agents):
    assert _walk_instrum(snmp_agents["asa"], "1.3.6.1.2.1.4.35") == []
    assert _walk_instrum(snmp_agents["asa"], "1.3.6.1.2.1.4.22") == []
    # …and the client layer never asks an ASA for SNMP ARP at all.
    assert "snmp" not in SUPPORTED_METHODS["cisco-asa"]
    src = ArpSource(name="asa", kind="cisco-asa", method="snmp",
                    host="127.0.0.1", port=161)
    with pytest.raises(ArpClientError, match="cannot retrieve ARP.*ASA"):
        fetch_snmp(src)


def test_snmp_full_sync_path_via_agent_varbinds(db, monkeypatch, snmp_agents):
    """Full sync path for an IOS SNMP source, with the varbinds
    taken from the real pysnmp agent above (the UDP transport is
    the one hop this VM cannot exercise — see module docstring)."""
    s = _db()
    ios_varbinds = _walk_instrum(snmp_agents["ios"], "1.3.6.1.2.1.4.35")

    async def fake_walk(source, secret, base_oid):
        if base_oid.endswith(".35"):
            return ios_varbinds
        return []

    monkeypatch.setattr(arp_clients, "_pysnmp_walk_varbinds", fake_walk)
    src = _source(s, "stub-ios-snmp", "cisco-ios", "snmp", "127.0.0.1", 161,
                  secret="public")
    _device(s, "192.168.99.50")
    _device(s, "192.168.99.51")
    run = run_sync_for_source(s, src, triggered_by="test")
    assert run.status == "completed"
    assert (run.rows_seen, run.rows_new_mac) == (2, 2)
    assert s.query(Device).filter(Device.ip == "192.168.99.50").one().mac_address == "AA:BB:CC:DD:EE:FF"
    s.close()


def test_snmp_empty_walk_reports_view_note(db, monkeypatch):
    """An empty walk on a box that should have ARP entries says
    why — never just '0 rows'."""

    async def fake_walk(source, secret, base_oid):
        return []

    monkeypatch.setattr(arp_clients, "_pysnmp_walk_varbinds", fake_walk)
    s = _db()
    src = _source(s, "stub-empty", "cisco-ios", "snmp", "127.0.0.1", 161,
                  secret="public")
    out = arp_sync.test_source(s, src)
    assert out["ok"] is True and out["rows_would_return"] == 0
    assert out["note"] and "SNMP view" in out["note"]
    s.close()


def test_snmp_auth_builder_v2c_and_v3():
    from pysnmp.hlapi.v3arch.asyncio import CommunityData, UsmUserData
    v2c_src = ArpSource(name="v2", kind="cisco-ios", method="snmp",
                        host="127.0.0.1")
    auth = build_snmp_auth(v2c_src, "public")
    assert isinstance(auth, CommunityData)
    assert auth.message_processing_model == 1  # v2c (mpModel)

    v3_src = ArpSource(name="v3", kind="cisco-ios", method="snmp",
                       host="127.0.0.1", username="mosnic",
                       auth_protocol="SHA-256", priv_protocol="3DES",
                       security_level="authPriv",
                       ssh_key_encrypted=encrypt_secret("priv-pass"))
    auth3 = build_snmp_auth(v3_src, "auth-pass")
    assert isinstance(auth3, UsmUserData)
    # 3DES must be present (Deep Discovery §2.1: another service lacked it).
    from pysnmp.hlapi.v3arch.asyncio import usm3DESEDEPrivProtocol
    assert auth3.privacy_protocol == usm3DESEDEPrivProtocol

    bad_src = ArpSource(name="bad", kind="cisco-ios", method="snmp",
                        host="127.0.0.1", username="mosnic",
                        auth_protocol="SHA-999", security_level="authNoPriv")
    with pytest.raises(ArpClientError, match="auth protocol"):
        build_snmp_auth(bad_src, "auth-pass")


def test_snmp_v3_requires_priv_password():
    src = ArpSource(name="v3np", kind="cisco-ios", method="snmp",
                    host="127.0.0.1", username="mosnic",
                    auth_protocol="SHA", priv_protocol="AES-128",
                    security_level="authPriv")
    with pytest.raises(ArpClientError, match="priv password"):
        build_snmp_auth(src, "auth-pass")
