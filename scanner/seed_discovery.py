"""Seed discovery stage — SNMP / CDP / LLDP / WMI (A9, Round 2).

Runs AFTER nmap in the scan pipeline (see scanner/nmap_runner.run_scan),
against ONLY the hosts THIS scan discovered, and ONLY the protocols the
scan turned on. Every toggle defaults OFF; with all four off the stage
is never even called (the runner logs "seed discovery: all protocols
off" and sends nothing). Each protocol's code path re-checks its own
flag, so a flag cannot be bypassed by calling the runner directly.

BASELINE (audited 2026-11-28 before writing this file): MosNIC had no
seed discovery. The only SNMP traces were the `snmp-info` NSE script
sitting unused in nmap_runner.ALLOWED_NSE_SCRIPTS (no profile ever
selected it), a -5 posture penalty for open port 161, and an explicit
exclusion of snmp_enum-with-community in the Metasploit module policy.
No neighbour data, no sysDescr storage, no WMI anywhere.

What each protocol does, honestly:

SNMP — read-only SNMPv2c GET of sysDescr / sysName / sysObjectID
(UDP 161) on each discovered host, pure-stdlib BER encode/decode
(no net-snmp dependency). The community string comes from the vault
(kind snmp_v1v2c, Settings → Credentials — 1.30.1 D4; the legacy
`snmp_community` setting is the fallback only when the vault holds
no snmp_v1v2c row); when no community is stored the stage probes
NOTHING unless the user explicitly enabled "use the default
community public" (`snmp_use_default_community`, default false).
One attempt per host, 1.5 s timeout, at most 32 hosts per scan.

CDP / LLDP — what a containerised scanner CAN observe:
  CDP and LLDP advertisements are L2 multicast frames
  (01:00:0c:cc:cc:cc / 01:80:c2:00:00:0e). The scanner runs on the
  Docker bridge network (mosnic-net), not on the LAN segment, so
  those frames never reach it — a raw-socket listener in this
  container would hear nothing, and no listener is attempted.
  What IS observable is the neighbour table the device itself
  exposes over SNMP: CISCO-CDP-MIB cdpCacheTable and LLDP-MIB
  lldpRemTable, read with GETNEXT walks. So CDP/LLDP discovery rides
  on SNMP: enabling CDP or LLDP without SNMP (or without a community)
  records "needs SNMP" and probes nothing. Neighbours are stored in
  device_neighbours and shown on the device detail page and as
  "neighbour (CDP/LLDP)" edges on the topology map — but ONLY when
  the neighbour IP matches a known device (otherwise the row is
  still listed on the device page, unlinked).
  A switch that does not expose these MIBs yields no neighbours —
  that is reported, not invented.

WMI — Windows Management Instrumentation over DCOM (TCP 135/445),
via impacket (lazy import; without it the stage records "impacket
not installed" and probes nothing). CREDENTIAL-GATED: without a
username + password in the vault (kind `wmi`, Settings →
Credentials — 1.30.1 D4) the stage sends NO packets at all — the
toggle alone is not enough.
With credentials it queries Win32_OperatingSystem (Caption) and
Win32_ComputerSystem (Name) on hosts where nmap found TCP 135 or
445 open, one attempt per host, 20 s bound per host (thread join
timeout — impacket has no socket timeout of its own). A per-host
failure (auth rejected, host not Windows, unreachable) is recorded
in the notes and never fails the scan; only a bug in this stage's
own code raises (the caller then fails the scan loudly, like every
other post-Nmap stage).

Scope: targets are re-validated by the runner before nmap runs, and
this stage only touches hosts nmap discovered in THIS scan — it
cannot reach outside the scan's scope. The 1024-host cap is enforced
at scan creation (services/scope.py); this stage additionally caps
its own SNMP probes at 32 hosts per scan so a /24 sweep does not
turn into 254 sequential SNMP timeouts.

Secrets: the community string and WMI password are NEVER logged
(the log lines name the protocol and the host only) and NEVER
returned by any API (Settings GET masks them like smtp_password).
"""
from __future__ import annotations

import logging
import socket
import sys
import threading
from datetime import datetime
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

logger = logging.getLogger("mosnic.seed_discovery")

SNMP_PORT = 161
SNMP_TIMEOUT_SECONDS = 1.5
SNMP_MAX_HOSTS_PER_SCAN = 32
SNMP_MAX_WALK_ROWS = 50

# System MIB — the read-only identity every SNMP agent is supposed to answer.
OID_SYSDESCR = "1.3.6.1.2.1.1.1.0"
OID_SYSNAME = "1.3.6.1.2.1.1.5.0"
OID_SYSOBJECTID = "1.3.6.1.2.1.1.2.0"
# CISCO-CDP-MIB cdpCacheTable (1.3.6.1.4.1.9.9.23.1.2.1.1):
#   .6 cdpCacheDeviceId, .7 cdpCacheAddress, .8 cdpCacheDevicePort.
# The table index is (cdpCacheIfIndex, cdpCacheDeviceIndex).
OID_CDP_BASE = "1.3.6.1.4.1.9.9.23.1.2.1.1"
OID_CDP_DEVICE_ID = OID_CDP_BASE + ".6"
OID_CDP_ADDRESS = OID_CDP_BASE + ".7"
OID_CDP_PORT = OID_CDP_BASE + ".8"
# LLDP-MIB lldpRemTable (1.0.8802.1.1.2.1.4.1.1):
#   .4 lldpRemChassisId, .5 lldpRemSysName, .7 lldpRemSysDesc,
#   .8 lldpRemPortId, .9 lldpRemPortDesc.
# The table index is (lldpRemTimeMark, lldpRemLocalPortNum, lldpRemIndex).
OID_LLDP_BASE = "1.0.8802.1.1.2.1.4.1.1"
OID_LLDP_SYSNAME = OID_LLDP_BASE + ".5"
OID_LLDP_SYSDESC = OID_LLDP_BASE + ".7"
OID_LLDP_PORTID = OID_LLDP_BASE + ".8"
OID_LLDP_PORTDESC = OID_LLDP_BASE + ".9"

WMI_TIMEOUT_SECONDS = 20
WMI_PORTS = (135, 445)

SEED_PROTOCOLS = ("snmp", "cdp", "lldp", "wmi")


# --------------------------------------------------------------------------
# Settings (the legacy credential rows live here; env vars are NOT
# read here — the community string and WMI password must only ever
# live in the vault since 1.30.1 D4, masked on read like the other
# secrets; the settings rows are the fallback only).
# --------------------------------------------------------------------------

def load_seed_config(db) -> dict:
    """Read the seed-discovery settings. Returns
    {snmp_community, snmp_use_default_community, wmi_username,
    wmi_password, wmi_domain}. Missing rows mean "not configured".
    Callers must NEVER log the returned secrets.

    1.30.1 D4: these rows are LEGACY — the UI no longer edits
    them and the vault is the home (snmp_v1v2c / wmi rows). The
    loader stays because the resolvers
    (services/credentials) read the rows as a last-resort
    fallback until a vault row exists, and because
    snmp_use_default_community is still a live toggle (it only
    applies when no vault row and no stored community exist)."""
    from backend.app.models import Setting

    cfg = {"snmp_community": "", "snmp_use_default_community": False,
           "wmi_username": "", "wmi_password": "", "wmi_domain": ""}
    try:
        rows = db.query(Setting).filter(
            Setting.key.in_(list(cfg.keys()))).all()
    except Exception:
        return cfg
    for row in rows:
        if row.key == "snmp_use_default_community":
            cfg[row.key] = str(row.value or "").strip().lower() == "true"
        else:
            cfg[row.key] = str(row.value or "")
    return cfg


def effective_snmp_community(cfg: dict) -> str | None:
    """The community to use, or None when SNMP must not probe:
    a stored community wins; otherwise "public" ONLY when the user
    explicitly enabled snmp_use_default_community.

    1.30.1 D4: the LEGACY path — resolve_seed_snmp_community in
    services/credentials is the live one (vault first, this
    function only for the stored-community / default-switch
    fallback). Kept pure and unchanged so its tests still pin
    the switch semantics."""
    if cfg.get("snmp_community"):
        return cfg["snmp_community"]
    if cfg.get("snmp_use_default_community"):
        return "public"
    return None


# --------------------------------------------------------------------------
# Minimal SNMPv2c BER codec (pure stdlib — no net-snmp dependency).
# Only what GET / GETNEXT needs: INTEGER, OCTET STRING, NULL, OID,
# IpAddress, Counter32/64, Gauge32, TimeTicks, and the noSuch*/
# endOfMibView exception tags.
# --------------------------------------------------------------------------

def _enc_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _enc_len(len(content)) + content


def _enc_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        # base-128, high bit set on all but the last byte
        stack = [p & 0x7F]
        p >>= 7
        while p:
            stack.append(0x80 | (p & 0x7F))
            p >>= 7
        out.extend(reversed(stack))
    return _tlv(0x06, bytes(out))


def _enc_int(n: int) -> bytes:
    if n == 0:
        return _tlv(0x02, b"\x00")
    # minimal two's-complement, positive only (request-ids / versions)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _tlv(0x02, b)


def _enc_varbind(oid: str, value_tag: int = 0x05, value: bytes = b"") -> bytes:
    return _tlv(0x30, _enc_oid(oid) + _tlv(value_tag, value))


def build_snmp_request(community: str, oids: list[str], request_id: int = 1,
                       pdu_tag: int = 0xA0) -> bytes:
    """One SNMPv2c GET (0xA0) or GETNEXT (0xA1) request for the given
    OIDs (NULL values — a GETNEXT asks for the next OID after each).
    Deterministic for a given request_id (see the literal-bytes test
    in tests/test_seed_discovery.py)."""
    pdu = _tlv(pdu_tag, _enc_int(request_id) + _enc_int(0) + _enc_int(0)
               + _tlv(0x30, b"".join(_enc_varbind(o) for o in oids)))
    msg = _tlv(0x30, _enc_int(1)  # SNMPv2c
               + _tlv(0x04, community.encode())
               + pdu)
    return msg


def _read_tlv(data: bytes, pos: int):
    """Parse one TLV at pos. Returns (tag, value_bytes, next_pos).
    Raises ValueError on truncation / bad length."""
    if pos >= len(data):
        raise ValueError("truncated TLV")
    tag = data[pos]
    pos += 1
    if pos >= len(data):
        raise ValueError("truncated length")
    ln = data[pos]
    pos += 1
    if ln & 0x80:
        nbytes = ln & 0x7F
        if nbytes == 0 or pos + nbytes > len(data):
            raise ValueError("bad long-form length")
        ln = int.from_bytes(data[pos:pos + nbytes], "big")
        pos += nbytes
    if pos + ln > len(data):
        raise ValueError("truncated value")
    return tag, data[pos:pos + ln], pos + ln


def _decode_oid(content: bytes) -> str:
    if not content:
        return ""
    parts = [content[0] // 40, content[0] % 40]
    val = 0
    for b in content[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def _decode_value(tag: int, content: bytes):
    """Decode one SNMP value to a plain Python value. OCTET STRINGs are
    returned as text when they decode as UTF-8, else as hex (binary
    addresses are handled by the caller, not here)."""
    if tag == 0x02:  # INTEGER
        return int.from_bytes(content, "big", signed=True) if content else 0
    if tag == 0x04:  # OCTET STRING
        try:
            return content.decode("utf-8")
        except UnicodeDecodeError:
            return content.hex()
    if tag == 0x06:  # OID
        return _decode_oid(content)
    if tag == 0x40:  # IpAddress
        return ".".join(str(b) for b in content) if len(content) == 4 else content.hex()
    if tag in (0x41, 0x42, 0x43, 0x46):  # Counter32 / Gauge32 / TimeTicks / Counter64
        return int.from_bytes(content, "big") if content else 0
    if tag == 0x05:
        return None
    if tag in (0x80, 0x81, 0x82):  # noSuchObject / noSuchInstance / endOfMibView
        return None
    return content.hex() if content else ""


def decode_snmp_response(data: bytes, expect_request_id: int | None = None):
    """Parse a GetResponse PDU. Returns a list of
    (oid, value, value_tag). Raises ValueError on malformed input or
    a non-zero error-status; an error-status is reported as a
    ValueError naming the status (the caller treats it as "agent
    refused / no such object", never as a scan failure)."""
    tag, msg, _ = _read_tlv(data, 0)
    if tag != 0x30:
        raise ValueError("response is not a SEQUENCE")
    pos = 0
    _t, _version, pos = _read_tlv(msg, pos)
    _t, _community, pos = _read_tlv(msg, pos)
    pdu_tag, pdu, pos = _read_tlv(msg, pos)
    if pdu_tag != 0xA2:  # GetResponse
        raise ValueError(f"unexpected PDU tag 0x{pdu_tag:02x} (expected GetResponse 0xa2)")
    ppos = 0
    _t, req_id_b, ppos = _read_tlv(pdu, ppos)
    req_id = int.from_bytes(req_id_b, "big", signed=True)
    if expect_request_id is not None and req_id != expect_request_id:
        raise ValueError("response request-id does not match the request")
    _t, err_b, ppos = _read_tlv(pdu, ppos)
    err_status = int.from_bytes(err_b, "big", signed=True) if err_b else 0
    if err_status:
        raise ValueError(f"SNMP agent returned error-status {err_status}")
    _t, _err_idx, ppos = _read_tlv(pdu, ppos)
    _t, varbinds, ppos = _read_tlv(pdu, ppos)
    out = []
    vpos = 0
    while vpos < len(varbinds):
        _t, vb, vpos = _read_tlv(varbinds, vpos)
        bpos = 0
        _t, oid_b, bpos = _read_tlv(vb, bpos)
        vtag, val_b, bpos = _read_tlv(vb, bpos)
        out.append((_decode_oid(oid_b), _decode_value(vtag, val_b), vtag))
    return out


def _make_udp_socket():
    """One UDP socket for SNMP. A module-level factory (not an inline
    socket.socket call) so tests can substitute a fake transport: the
    build environment's sandbox blocks UDP sendto, so the fake-agent tests
    monkeypatch this instead of opening a real socket. Production
    always uses a real socket."""
    return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)


def snmp_get(ip: str, community: str, oids: list[str],
             timeout: float = SNMP_TIMEOUT_SECONDS) -> dict[str, object]:
    """One SNMPv2c GET. Returns {oid: value} for the varbinds that came
    back with a real value (noSuch*/endOfMibView are skipped).
    Raises on timeout / unreachable / agent error — the caller catches
    per host and records it in the notes, never failing the scan."""
    req = build_snmp_request(community, oids, request_id=1, pdu_tag=0xA0)
    sock = _make_udp_socket()
    try:
        sock.settimeout(timeout)
        sock.sendto(req, (ip, SNMP_PORT))
        data, _addr = sock.recvfrom(65535)
    finally:
        sock.close()
    rows = decode_snmp_response(data, expect_request_id=1)
    return {oid: val for oid, val, tag in rows if tag not in (0x80, 0x81, 0x82)}


def snmp_walk(ip: str, community: str, base_oid: str,
              timeout: float = SNMP_TIMEOUT_SECONDS,
              max_rows: int = SNMP_MAX_WALK_ROWS) -> list[tuple[str, object]]:
    """GETNEXT walk under base_oid. Returns [(oid, value)] in walk
    order, stopping at the first OID outside the subtree, an
    endOfMibView, or max_rows. Raises like snmp_get on transport /
    agent errors."""
    rows: list[tuple[str, object]] = []
    current = base_oid
    req_id = 1
    sock = _make_udp_socket()
    try:
        sock.settimeout(timeout)
        while len(rows) < max_rows:
            req_id += 1
            req = build_snmp_request(community, [current], request_id=req_id,
                                     pdu_tag=0xA1)
            sock.sendto(req, (ip, SNMP_PORT))
            data, _addr = sock.recvfrom(65535)
            resp = decode_snmp_response(data, expect_request_id=req_id)
            if not resp:
                break
            oid, val, tag = resp[0]
            if tag == 0x82:  # endOfMibView
                break
            if not (oid == base_oid or oid.startswith(base_oid + ".")):
                break
            if tag in (0x80, 0x81):
                break
            rows.append((oid, val))
            current = oid
    finally:
        sock.close()
    return rows


# --------------------------------------------------------------------------
# Neighbour tables (CDP / LLDP over SNMP)
# --------------------------------------------------------------------------

def _cdp_address_to_ip(raw) -> str | None:
    """cdpCacheAddress is an OCTET STRING: [type=1 (IP)] + 4 address
    bytes, or (some agents) just the 4 bytes. Anything else -> None
    (the neighbour is still recorded by name)."""
    if isinstance(raw, str):
        # _decode_value already turned printable bytes into text; a
        # 4-byte IP is not printable UTF-8, so it arrives as hex.
        try:
            b = bytes.fromhex(raw)
        except ValueError:
            return None
    elif isinstance(raw, (bytes, bytearray)):
        b = bytes(raw)
    else:
        return None
    if len(b) == 5 and b[0] == 1:
        b = b[1:]
    if len(b) == 4:
        return ".".join(str(x) for x in b)
    return None


def _table_rows(walked: list[tuple[str, object]], base_oid: str):
    """Group a walked table by its index suffix: {suffix: {column: value}}.
    Column = the OID segment right after the base (e.g. '.6' for
    cdpCacheDeviceId)."""
    out: dict[str, dict[str, object]] = {}
    for oid, val in walked:
        rest = oid[len(base_oid):].strip(".")
        parts = rest.split(".")
        if len(parts) < 2:
            continue
        col, suffix = parts[0], ".".join(parts[1:])
        out.setdefault(suffix, {})[col] = val
    return out


def _store_neighbours(db, scan, device, protocol: str,
                      neighbours: list[dict]) -> int:
    """Insert neighbour rows (dedupe within this scan: an identical
    (protocol, neighbour_ip/name, neighbour_port) is stored once)."""
    from backend.app.models import DeviceNeighbour

    count = 0
    for nb in neighbours:
        existing = db.query(DeviceNeighbour).filter(
            DeviceNeighbour.device_id == device.id,
            DeviceNeighbour.scan_id == scan.id,
            DeviceNeighbour.protocol == protocol,
            DeviceNeighbour.neighbour_ip == nb.get("neighbour_ip"),
            DeviceNeighbour.neighbour_name == nb.get("neighbour_name"),
            DeviceNeighbour.neighbour_port == nb.get("neighbour_port"),
        ).first()
        if existing:
            continue
        db.add(DeviceNeighbour(
            device_id=device.id, scan_id=scan.id, protocol=protocol,
            neighbour_ip=nb.get("neighbour_ip"),
            neighbour_name=nb.get("neighbour_name"),
            neighbour_port=nb.get("neighbour_port"),
            local_port=nb.get("local_port"),
            discovered_at=datetime.utcnow()))
        count += 1
    if count:
        db.commit()
    return count


# --------------------------------------------------------------------------
# WMI (impacket, credential-gated)
# --------------------------------------------------------------------------

def _wmi_query_host(ip: str, username: str, password: str, domain: str,
                    timeout: float = WMI_TIMEOUT_SECONDS) -> dict:
    """One WMI query: Win32_OperatingSystem.Caption +
    Win32_ComputerSystem.Name via DCOM. Runs in a thread with a join
    timeout (impacket has no socket timeout of its own) — a hung
    target must not hang the scan. Raises on any failure (auth,
    unreachable, not Windows, impacket missing); the caller catches
    per host. Returns {os_name, hostname} (either may be None)."""
    result: dict = {}
    error: list = []

    def _run():
        try:
            from impacket.dcerpc.v5.dcomrt import DCOMConnection, NULL
            from impacket.dcerpc.v5.dcom import wmi
            dcom = DCOMConnection(ip, username, password, domain,
                                  oxidResolver=True)
            try:
                iInterface = dcom.CoCreateInstanceEx(
                    wmi.CLSID_WbemLevel1Login, wmi.IID_IWbemLevel1Login)
                login = wmi.IWbemLevel1Login(iInterface)
                services = login.NTLMLogin("//" + ip + "/root/cimv2",
                                           NULL, NULL)

                def _first_value(query: str, prop: str):
                    try:
                        enum = services.ExecQuery(query)
                        items = enum.Next(0xFFFFFFFF, 1)
                    except Exception:
                        return None
                    if not items:
                        return None
                    props = items[0].getProperties()
                    # getProperties() returns {name: {"value": v, ...}}
                    # (older shapes: {name: v} or a list of pairs) —
                    # accept all three, never raise on shape.
                    if isinstance(props, dict):
                        entry = props.get(prop)
                        if isinstance(entry, dict):
                            return entry.get("value")
                        return entry
                    for name, val in props or []:
                        if name == prop:
                            return val.get("value") if isinstance(val, dict) else val
                    return None

                result["os_name"] = _first_value(
                    "SELECT Caption FROM Win32_OperatingSystem", "Caption")
                result["hostname"] = _first_value(
                    "SELECT Name FROM Win32_ComputerSystem", "Name")
            finally:
                try:
                    dcom.disconnect()
                except Exception:
                    pass
        except Exception as e:  # noqa: BLE001 — per-host failure, recorded by caller
            error.append(e)

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    t.join(timeout=timeout)
    if t.is_alive():
        raise TimeoutError(f"WMI query to {ip} timed out after {timeout}s")
    if error:
        raise error[0]
    return result


# --------------------------------------------------------------------------
# Stage entry point (the (db, scan, hosts) runner contract from
# scanner/nmap_runner._run_post_nmap_stage).
# --------------------------------------------------------------------------

def seed_flags(scan) -> dict[str, bool]:
    """The four toggles for a scan row (old rows pre-0022 have NULL —
    getattr defaults them to False, never True)."""
    return {p: bool(getattr(scan, f"{p}_discovery", False) or False)
            for p in SEED_PROTOCOLS}


def run_seed_discovery_stage(db, scan, hosts: list[dict]) -> dict:
    """Probe the protocols this scan enabled, on the hosts THIS scan
    discovered (hosts are nmap_runner's parsed host dicts:
    {"ip": ..., "ports": [{"port", "protocol", "state", "service"}]}).
    Stores sysDescr/WMI data on Device rows and neighbours in
    device_neighbours. Returns {"findings": n, "progress_note": str,
    "attempts": {...}, "notes": [...]}. Per-host failures are noted,
    never raised; only a bug in this stage's own code raises (and the
    caller then fails the scan loudly)."""
    flags = seed_flags(scan)
    logger.info("seed discovery scan %s: snmp=%s cdp=%s lldp=%s wmi=%s",
                scan.id, flags["snmp"], flags["cdp"], flags["lldp"], flags["wmi"])
    attempts = {"snmp": 0, "cdp": 0, "lldp": 0, "wmi": 0}
    notes: list[str] = []
    enriched = 0
    neighbours = 0

    if not any(flags.values()):
        # The runner normally skips the stage entirely when all four
        # are off; this is the defence-in-depth guard for direct calls.
        return {"findings": 0,
                "progress_note": "Seed discovery off — no protocols enabled, no packets sent.",
                "attempts": attempts, "notes": notes}

    from backend.app.models import Device
    from backend.app.services.credentials import (
        resolve_seed_snmp_community, wmi_credential_for_host)

    cfg = load_seed_config(db)
    # 1.30.1 D4: the community resolves per host from the vault
    # (device > group > global; seed discovery is a scan stage,
    # not an engine, so no engine tier) with the legacy settings
    # as fallback. The host=None value gates the stage.
    community = resolve_seed_snmp_community(db) if flags["snmp"] else None
    snmp_available = False
    if flags["snmp"]:
        if community is None:
            notes.append("SNMP is on but no community string is configured "
                         "(Settings → Credentials) — no SNMP packets sent. "
                         "Enter a community, or enable 'use the default "
                         "community public'.")
        else:
            snmp_available = True
    if (flags["cdp"] or flags["lldp"]) and not snmp_available:
        protos = " and ".join(p.upper() for p in ("cdp", "lldp")
                              if flags[p])
        notes.append(f"{protos} need SNMP (neighbour tables are read over "
                     "SNMP — raw L2 frames do not reach this container) — "
                     "enable SNMP and configure a community first.")

    ips = []
    for h in hosts or []:
        ip = h.get("ip")
        if ip and ip not in ips:
            ips.append(ip)

    # --- SNMP (+ CDP/LLDP neighbour tables, which ride on SNMP) ---
    if snmp_available:
        for ip in ips[:SNMP_MAX_HOSTS_PER_SCAN]:
            attempts["snmp"] += 1
            device = db.query(Device).filter(Device.ip == ip).first()
            if device is None:
                continue
            # 1.30.1 D4: per-host community — a device- or
            # group-scoped vault row beats the global one.
            host_community = (resolve_seed_snmp_community(db, host=ip)
                              or community)
            try:
                vals = snmp_get(ip, host_community, [OID_SYSDESCR, OID_SYSNAME,
                                                 OID_SYSOBJECTID])
            except Exception as e:  # noqa: BLE001 — per-host, noted only
                notes.append(f"SNMP {ip}: no answer ({e})")
                continue
            if vals.get(OID_SYSDESCR) is not None:
                device.snmp_sysdescr = str(vals[OID_SYSDESCR])[:2000]
            if vals.get(OID_SYSNAME) is not None:
                device.snmp_sysname = str(vals[OID_SYSNAME])[:255]
            if vals.get(OID_SYSOBJECTID) is not None:
                device.snmp_sysobjectid = str(vals[OID_SYSOBJECTID])[:255]
            db.commit()
            enriched += 1
            logger.info("seed discovery: SNMP answered on %s", ip)
            # CDP neighbours (CISCO-CDP-MIB cdpCacheTable).
            if flags["cdp"]:
                attempts["cdp"] += 1
                try:
                    walked = snmp_walk(ip, host_community, OID_CDP_BASE)
                    rows = _table_rows(walked, OID_CDP_BASE)
                    found = []
                    for _suffix, cols in rows.items():
                        name = cols.get("6")
                        raw_addr = cols.get("7")
                        found.append({
                            "neighbour_name": str(name)[:255] if name is not None else None,
                            "neighbour_ip": _cdp_address_to_ip(raw_addr),
                            "neighbour_port": str(cols.get("8"))[:100] if cols.get("8") is not None else None,
                            "local_port": None,
                        })
                    neighbours += _store_neighbours(db, scan, device, "cdp", found)
                    if found:
                        logger.info("seed discovery: CDP found %d neighbour(s) on %s",
                                    len(found), ip)
                except Exception as e:  # noqa: BLE001 — per-host, noted only
                    notes.append(f"CDP {ip}: neighbour table unreadable ({e})")
            # LLDP neighbours (LLDP-MIB lldpRemTable).
            if flags["lldp"]:
                attempts["lldp"] += 1
                try:
                    walked = snmp_walk(ip, host_community, OID_LLDP_BASE)
                    rows = _table_rows(walked, OID_LLDP_BASE)
                    found = []
                    for _suffix, cols in rows.items():
                        found.append({
                            "neighbour_name": str(cols.get("5"))[:255] if cols.get("5") is not None else None,
                            "neighbour_ip": None,
                            "neighbour_port": str(cols.get("8"))[:100] if cols.get("8") is not None else None,
                            "local_port": None,
                        })
                    neighbours += _store_neighbours(db, scan, device, "lldp", found)
                    if found:
                        logger.info("seed discovery: LLDP found %d neighbour(s) on %s",
                                    len(found), ip)
                except Exception as e:  # noqa: BLE001 — per-host, noted only
                    notes.append(f"LLDP {ip}: neighbour table unreadable ({e})")
        if len(ips) > SNMP_MAX_HOSTS_PER_SCAN:
            notes.append(f"SNMP probed the first {SNMP_MAX_HOSTS_PER_SCAN} of "
                         f"{len(ips)} discovered hosts (per-scan cap).")

    # --- WMI (credential-gated) ---
    if flags["wmi"]:
        # 1.30.1 D4: the login comes from the vault (kind wmi) with
        # the legacy settings as fallback; seed discovery is a scan
        # stage, not an engine, so no engine tier.
        seed_wmi = wmi_credential_for_host(db, engine=None)
        if seed_wmi is None:
            notes.append("WMI is on but no Windows credentials are configured "
                         "(Settings → Credentials) — no WMI packets sent.")
        else:
            try:
                import impacket  # noqa: F401 — presence check only
            except ImportError:
                notes.append("WMI is on and credentials are configured, but "
                             "the impacket library is not installed in the "
                             "scanner image — no WMI packets sent.")
                impacket = None
            if impacket is not None:
                for h in hosts or []:
                    ip = h.get("ip")
                    if not ip:
                        continue
                    open_ports = {(p.get("port"), (p.get("protocol") or "tcp").lower())
                                  for p in (h.get("ports") or [])
                                  if p.get("state") == "open"}
                    if not any((port, "tcp") in open_ports for port in WMI_PORTS):
                        continue
                    attempts["wmi"] += 1
                    device = db.query(Device).filter(Device.ip == ip).first()
                    if device is None:
                        continue
                    # 1.30.1 D4: per-host login — a device- or
                    # group-scoped vault row beats the global one.
                    host_wmi = (wmi_credential_for_host(db, host=ip, engine=None)
                                or seed_wmi)
                    try:
                        info = _wmi_query_host(ip, host_wmi["username"],
                                               host_wmi["password"],
                                               host_wmi.get("domain") or "")
                    except Exception as e:  # noqa: BLE001 — per-host, noted only
                        notes.append(f"WMI {ip}: query failed ({e})")
                        continue
                    if info.get("os_name"):
                        device.wmi_os_name = str(info["os_name"])[:255]
                    if info.get("hostname"):
                        device.wmi_hostname = str(info["hostname"])[:255]
                    db.commit()
                    enriched += 1
                    logger.info("seed discovery: WMI answered on %s", ip)

    parts = []
    if flags["snmp"]:
        parts.append(f"SNMP: {attempts['snmp']} host(s) probed"
                     + (f", {enriched} enriched" if enriched else ", no answers"))
    if flags["cdp"]:
        parts.append(f"CDP: {neighbours} neighbour(s) recorded"
                     if neighbours else "CDP: no neighbours found")
    if flags["lldp"]:
        parts.append(f"LLDP: {neighbours} neighbour(s) recorded"
                     if neighbours else "LLDP: no neighbours found")
    if flags["wmi"]:
        parts.append(f"WMI: {attempts['wmi']} host(s) queried")
    note = "Seed discovery: " + ("; ".join(parts) if parts else "nothing enabled") + "."
    if notes:
        note += " " + " ".join(notes[:3])
        if len(notes) > 3:
            note += f" (+{len(notes) - 3} more — see scan notes)"
    return {"findings": enriched + neighbours, "progress_note": note,
            "attempts": attempts, "notes": notes}
