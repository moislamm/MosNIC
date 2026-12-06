"""NetFlow / sFlow / IPFIX listener (MosNIC 1.27.0 Deep Discovery, §2.7).

One UDP listener process on the configured ports (2055 NetFlow v5/v9,
6343 sFlow, 4739 IPFIX — unicast UDP to a published port, which works
from the container). The user points exporters at MosNIC; the Settings
page shows the exact collector address.

SEMANTICS (hard rule): flows ENRICH topology; they NEVER replace
SNMP/CDP/LLDP truth. A flow edge is OBSERVED (see
scanner/snmp_deep.classify_link / upgrade_link — a flow never
upgrades a link, never creates a device). A flow from an unknown IP
does not create a device — it is listed as an unknown flow source
until a discovery method identifies it. This module imports NO
Device model and writes NO device row, ever.

RETENTION: flow_records is a bounded ring (default 7 days /
1,000,000 rows, whichever comes first). enforce_retention() is the
periodic cleanup task that enforces it — the listener never fills
the disk by hoping.

SESSIONS, NOT RUNS: the listener has start/stop state
(flow_sessions). start_flow_session() / stop_flow_session() manage
it; listen_flows() is the bounded collection loop used by the
session task. The flow_* models are migration 0038 (coordinator);
if they are not in this build yet, the session functions raise a
plain RuntimeError naming the missing model instead of silently
dropping flows — the pure parsers below work standalone regardless.

ENTRY POINT: run_flow_listener(session_id) is the Celery task body
(worker.celery_app.run_flow_listener). It reads the FlowSession row
for its ports, loops poll_once() + store_flow_records() in batches,
and re-reads the session row every loop — POST /flow/stop flips the
row and the loop exits without killing the task.

ENRICHMENT (§2.7): store_flow_records() enriches each flow with its
owning device (IP -> device, read-only lookup) and the IOC verdict
against the LOCAL IOC cache (services.ioc.lookup_ioc — no network,
private IPs never matched). NOTE: flow_records has no device/verdict
columns in migration 0038, so the enrichment rides on the record
dicts (and the run summary's ioc_hits count) — it is NOT persisted
on the row. Persisting it needs a migration adding the columns
(coordinator-owned); until then the API can enrich at read time.
"""
from __future__ import annotations

import errno
import logging
import socket
import struct
import time
from datetime import datetime, timedelta

logger = logging.getLogger("mosnic.flow")

FLOW_VERSION = "flow 1.27.0"
DEFAULT_PORTS = (2055, 6343, 4739)
DEFAULT_RETENTION_DAYS = 7
DEFAULT_MAX_ROWS = 1_000_000

# 1.30.1 G19 — staleness threshold: a session that is still marked
# "listening" but has received no flow record in this many minutes is
# treated as stale (dead listener, most likely a worker restart that
# killed the task without touching the row). Justification: OPNsense
# softflowd expires idle flows within seconds and caps a flow's
# lifetime at 30 minutes, so any live exporter emits records at
# least every few minutes while there is any traffic at all — and
# the live home network runs at ~700 records/minute, so 10 silent
# minutes is ~7,000 missing records, far outside normal operation.
# A session younger than the threshold is never stale (grace period
# for the first export to arrive). A genuinely silent network (e.g.
# 03:00, every device asleep) can trip the warning — it is a
# warning, not an action: the auto-resume below only re-binds when
# the UDP ports are actually free, so a live listener is never
# disturbed by a false positive.
FLOW_STALE_AFTER_MINUTES = 10

_PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp", 47: "gre", 50: "esp",
                51: "ah", 89: "ospf", 132: "sctp"}
_PROTO_NUMBERS = {v: k for k, v in _PROTO_NAMES.items()}


def _proto_number(value) -> int | None:
    """Coerce a protocol value to its IANA number (flow_records.
    protocol is an Integer in the 0038 model). Names map back to
    numbers; unknown values become None, never a crash."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return _PROTO_NUMBERS.get(str(value).lower())


def _ip4(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def _ip6(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6, raw)


# ---------------------------------------------------------------------------
# Enrichment: owning device (IP -> device) + IOC verdict (§2.7)
# ---------------------------------------------------------------------------

IOC_VERDICT_MALICIOUS = "malicious"
IOC_VERDICT_CLEAN = "clean"
IOC_VERDICT_NOT_CHECKED = "not_checked"

_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _normalise_ports(raw) -> tuple[int, ...]:
    """Session ports arrive in two shapes: the API stores
    {"ports": [...]} (strings, from the flow_ports setting);
    start_flow_session() stores a plain list of ints. Either shape
    — or None — normalises to a tuple of ints; anything unusable
    falls back to DEFAULT_PORTS."""
    values = None
    if isinstance(raw, dict):
        values = raw.get("ports")
    elif isinstance(raw, (list, tuple)):
        values = raw
    ports: list[int] = []
    for value in values or []:
        try:
            port = int(value)
        except (TypeError, ValueError):
            continue
        if 1 <= port <= 65535:
            ports.append(port)
    return tuple(ports) if ports else DEFAULT_PORTS


def load_ioc_cache() -> dict | None:
    """Best-effort load of the local IOC cache (backend.app.services.
    ioc.load_cache — the same cache the syslog matcher uses). Returns
    None when the feeds were never fetched or the service is
    unavailable — the verdict is then "not_checked", never an error."""
    try:
        from backend.app.services import ioc as ioc_svc
        cache = ioc_svc.load_cache()
    except Exception:
        logger.warning("flow: IOC cache unavailable; verdicts not_checked",
                       exc_info=True)
        return None
    if not cache or not cache.get("fetched_at"):
        return None  # feeds never fetched: nothing to match against
    return cache


def _device_map(db) -> dict[str, str]:
    """IP -> device id for the whole inventory (one query). Read-only:
    an unknown IP maps to nothing and NEVER creates a device."""
    from backend.app.models import Device
    try:
        return {str(row.ip): str(row.id)
                for row in db.query(Device.id, Device.ip).all()}
    except Exception:
        logger.warning("flow: device lookup failed; flows stay unattributed",
                       exc_info=True)
        return {}


def enrich_flow_records(db, records: list[dict], *, ioc_cache=None,
                        device_map: dict | None = None) -> list[dict]:
    """Attach the owning device + IOC verdict to each parsed flow dict
    (in place). Called by store_flow_records — enrichment lives at
    storage time, not in the loop, so every stored flow is enriched
    exactly once.

    * ``src_device_id`` / ``dst_device_id``: Device.id for the IP, or
      None when the IP is not in the inventory. A flow NEVER creates
      a device — an unknown IP stays unknown.
    * ``ioc_verdict``: "malicious" when either endpoint matches the
      local IOC cache, "clean" when the cache was consulted and
      neither endpoint matched, "not_checked" when no cache was
      supplied (feeds never fetched / IOC service unavailable).
      Private IPs are never matched (lookup_ioc says so);
      ``ioc_severity`` is the highest match severity, or None.
    """
    if device_map is None:
        device_map = _device_map(db)
    ioc = None
    if ioc_cache is not None:
        try:
            from backend.app.services import ioc as ioc_svc
            ioc = ioc_svc
        except Exception:
            ioc = None
    for rec in records or []:
        if not isinstance(rec, dict):
            continue
        rec["src_device_id"] = device_map.get(str(rec.get("src_ip") or ""))
        rec["dst_device_id"] = device_map.get(str(rec.get("dst_ip") or ""))
        verdict = IOC_VERDICT_NOT_CHECKED
        severity = None
        if ioc is not None:
            worst = None
            for ip in (rec.get("src_ip"), rec.get("dst_ip")):
                if not ip:
                    continue
                try:
                    result = ioc.lookup_ioc(ioc_cache, ip=str(ip))
                except Exception:
                    continue
                if result.get("found"):
                    verdict = IOC_VERDICT_MALICIOUS
                    for match in result.get("matches") or []:
                        sev = match.get("severity")
                        if sev and _SEVERITY_ORDER.get(sev, 0) > _SEVERITY_ORDER.get(worst, 0):
                            worst = sev
            if verdict != IOC_VERDICT_MALICIOUS:
                verdict = IOC_VERDICT_CLEAN
            severity = worst
        rec["ioc_verdict"] = verdict
        rec["ioc_severity"] = severity
    return records


# ---------------------------------------------------------------------------
# NetFlow v5
# ---------------------------------------------------------------------------

def _utc_from_sysup(secs: int, sysup_ms: int, since_boot_ms: int) -> str:
    """Wall-clock ISO time for a sysUpTime-relative millisecond value
    (NetFlow v5 First/Last, v9/IPFIX first/last-switched): the
    exporter's unix-secs minus the (sysUpTime - value) offset, in
    milliseconds so sub-second offsets survive."""
    base = datetime.utcfromtimestamp(secs)
    return (base - timedelta(milliseconds=sysup_ms - since_boot_ms)).isoformat()


def parse_netflow_v5(data: bytes, exporter_ip: str) -> list[dict]:
    """Parse a NetFlow v5 datagram -> flow record dicts. Malformed
    datagrams return [] (dropped, never a finding)."""
    try:
        if len(data) < 24:
            return []
        version, count = struct.unpack(">HH", data[:4])
        if version != 5:
            return []
        _sysup, secs, _nsecs, _seq = struct.unpack(">IIII", data[4:20])
        out: list[dict] = []
        for i in range(count):
            off = 24 + i * 48
            if off + 48 > len(data):
                break
            rec = struct.unpack(">IIIHHIIIIHHBBBBHHBBH", data[off:off + 48])
            src, dst = _ip4(data[off:off + 4]), _ip4(data[off + 4:off + 8])
            d_pkts, d_octets = rec[5], rec[6]
            first, last = rec[7], rec[8]
            src_port, dst_port = rec[9], rec[10]
            proto = rec[13]
            out.append({
                "src_ip": src, "dst_ip": dst, "src_port": src_port,
                "dst_port": dst_port,
                "protocol": proto,
                "protocol_name": _PROTO_NAMES.get(proto, str(proto)),
                "bytes": d_octets, "packets": d_pkts,
                # 1.30.0 (audit G8): First/Last are milliseconds since
                # the exporter booted (sysUpTime-relative), NOT
                # epoch-relative — the wall-clock time is the packet's
                # unix-secs minus the (sysUpTime - First) offset. The
                # old formula (secs - first // 1000) treated First as
                # epoch-relative and produced start AFTER end. Computed
                # in milliseconds (timedelta) so sub-second offsets
                # survive: with sysUpTime=1000, First=900, Last=1000,
                # secs=1700000000, start is 1699999999.9 and end is
                # 1700000000. A falsy First/Last/sysUpTime still yields
                # None, as before.
                "start_time": (_utc_from_sysup(secs, _sysup, first)
                               if first and _sysup else None),
                "end_time": (_utc_from_sysup(secs, _sysup, last)
                             if last and _sysup else None),
                "exporter_ip": exporter_ip, "flow_version": "netflow5"})
        return out
    except (struct.error, ValueError, OSError):
        return []


# ---------------------------------------------------------------------------
# NetFlow v9 / IPFIX (template-based)
# ---------------------------------------------------------------------------

# IANA IPFIX information-element id -> (field name, struct size).
# Only the elements MosNIC stores (or must skip by length) are listed.
_IPFIX_FIELDS = {
    1: ("bytes", 4), 2: ("packets", 4), 4: ("protocol", 1),
    7: ("src_port", 2), 8: ("src_ip", 4), 11: ("dst_port", 2),
    12: ("dst_ip", 4), 15: ("next_hop", 4), 21: ("last_switched", 4),
    22: ("first_switched", 4), 27: ("src_ip6", 16), 28: ("dst_ip6", 16),
    56: ("src_mac", 6), 57: ("dst_mac", 6), 32: ("icmp_type", 1),
    10: ("input_snmp", 4), 14: ("output_snmp", 4), 16: ("src_as", 4),
    17: ("dst_as", 4), 61: ("flow_direction", 1), 5: ("src_tos", 1),
    6: ("tcp_flags", 1), 9: ("src_mask", 1), 13: ("dst_mask", 1),
    3: ("flows", 4), 19: ("dst_as", 4), 20: ("bgp_next_hop", 4),
    182: ("src_port", 2), 183: ("dst_port", 2),
}


class TemplateParser:
    """Stateful NetFlow v9 / IPFIX template cache, keyed by
    (exporter_ip, source_id, template_id). Templates are learned from
    template flowsets; data flowsets are decoded against them."""

    def __init__(self, flow_version: str):
        self.flow_version = flow_version
        self.templates: dict[tuple, list[tuple[int, int]]] = {}

    def _decode_record(self, data: bytes, off: int, fields: list[tuple[int, int]],
                       exporter_ip: str, export_time: int) -> tuple[dict | None, int]:
        rec: dict = {"exporter_ip": exporter_ip, "flow_version": self.flow_version,
                     "src_ip": None, "dst_ip": None, "src_port": None,
                     "dst_port": None, "protocol": None, "bytes": 0,
                     "packets": 0, "start_time": None, "end_time": None}
        pos = off
        try:
            for field_id, length in fields:
                chunk = data[pos:pos + length]
                if len(chunk) < length:
                    return None, pos
                pos += length
                name, _size = _IPFIX_FIELDS.get(field_id, (None, length))
                if name is None:
                    continue  # unknown element: skipped by length
                if name in ("src_ip", "dst_ip"):
                    rec[name] = _ip4(chunk) if len(chunk) == 4 else _ip6(chunk)
                elif name in ("src_ip6",):
                    rec["src_ip"] = _ip6(chunk)
                elif name in ("dst_ip6",):
                    rec["dst_ip"] = _ip6(chunk)
                elif name == "protocol":
                    rec["protocol"] = chunk[0]  # IANA number (flow_records.protocol is Integer)
                    rec["protocol_name"] = _PROTO_NAMES.get(chunk[0], str(chunk[0]))
                elif name in ("first_switched", "last_switched"):
                    rec["start_time" if name == "first_switched" else "end_time"] = (
                        datetime.utcfromtimestamp(export_time).isoformat())
                elif name in ("bytes", "packets", "src_port", "dst_port"):
                    rec[name] = int.from_bytes(chunk, "big")
                # other elements (MACs, ASNs, masks) are not stored
        except (struct.error, ValueError, OSError):
            return None, pos
        return rec, pos

    def parse(self, data: bytes, exporter_ip: str) -> list[dict]:
        try:
            if len(data) < 16:
                return []
            version, length = struct.unpack(">HH", data[:4])
            if version not in (9, 10):
                return []
            export_time = struct.unpack(">I", data[8:12])[0]
            if version == 9:
                _seq, source_id = struct.unpack(">II", data[12:20])
            else:  # IPFIX: sequence + observation domain, 16-byte header
                source_id = struct.unpack(">I", data[12:16])[0]
            out: list[dict] = []
            pos = 20 if version == 9 else 16
            while pos + 4 <= len(data):
                set_id, set_len = struct.unpack(">HH", data[pos:pos + 4])
                if set_len < 4 or pos + set_len > len(data):
                    break
                body = data[pos + 4:pos + set_len]
                if set_id == 0 or (version == 10 and set_id == 2):
                    # Template flowset.
                    tpos = 0
                    while tpos + 4 <= len(body):
                        template_id, field_count = struct.unpack(">HH", body[tpos:tpos + 4])
                        tpos += 4
                        fields: list[tuple[int, int]] = []
                        for _ in range(field_count):
                            if tpos + 4 > len(body):
                                break
                            fid, flen = struct.unpack(">HH", body[tpos:tpos + 4])
                            tpos += 4
                            fields.append((fid, flen))
                        self.templates[(exporter_ip, source_id, template_id)] = fields
                elif set_id >= 256:
                    fields = self.templates.get((exporter_ip, source_id, set_id))
                    if not fields:
                        pass  # data before its template: dropped, not guessed
                    else:
                        dpos = 0
                        while dpos < len(body):
                            rec, npos = self._decode_record(
                                body, dpos, fields, exporter_ip,
                                export_time or int(time.time()))
                            if rec is None or npos == dpos:
                                break
                            dpos = npos
                            if rec.get("src_ip") and rec.get("dst_ip"):
                                out.append(rec)
                pos += set_len
            return out
        except (struct.error, ValueError, OSError):
            return []


# ---------------------------------------------------------------------------
# sFlow
# ---------------------------------------------------------------------------

def _parse_ip_header(header: bytes, exporter_ip: str) -> dict | None:
    """Parse the IP header inside an sFlow raw-packet record."""
    try:
        if len(header) < 20 or (header[0] >> 4) != 4:
            return None
        ihl = (header[0] & 0x0F) * 4
        proto = header[9]
        src, dst = _ip4(header[12:16]), _ip4(header[16:20])
        src_port = dst_port = None
        if proto in (6, 17) and len(header) >= ihl + 4:
            src_port, dst_port = struct.unpack(">HH", header[ihl:ihl + 4])
        return {"src_ip": src, "dst_ip": dst, "src_port": src_port,
                "dst_port": dst_port,
                "protocol": proto,
                "protocol_name": _PROTO_NAMES.get(proto, str(proto)),
                "bytes": len(header), "packets": 1,
                "start_time": None, "end_time": None,
                "exporter_ip": exporter_ip, "flow_version": "sflow"}
    except (struct.error, IndexError):
        return None


def parse_sflow(data: bytes, exporter_ip: str) -> list[dict]:
    """Parse an sFlow datagram -> flow record dicts (raw packet header
    + sampled IPv4 records). Malformed datagrams return []."""
    try:
        if len(data) < 24:
            return []
        version = struct.unpack(">I", data[:4])[0]
        if version != 5:
            return []
        pos = 4
        addr_type = struct.unpack(">I", data[pos:pos + 4])[0]
        pos += 4
        if addr_type == 1:
            pos += 4
        elif addr_type == 2:
            pos += 16
        else:
            return []
        pos += 12  # sub-agent id, sequence number, uptime (3 x 4 bytes)
        sample_count = struct.unpack(">I", data[pos:pos + 4])[0]
        pos += 4
        out: list[dict] = []
        for _ in range(sample_count):
            if pos + 8 > len(data):
                break
            sample_type, sample_len = struct.unpack(">II", data[pos:pos + 8])
            pos += 8
            sample_end = pos + sample_len
            fmt = sample_type & 0xFFF
            if fmt == 1:  # flow sample
                if pos + 28 > len(data):
                    break
                pos += 28  # seq, source id, rate, pool, drops, in/out if
                rec_count = struct.unpack(">I", data[pos:pos + 4])[0]
                pos += 4
                for _ in range(rec_count):
                    if pos + 8 > sample_end:
                        break
                    rec_type, rec_len = struct.unpack(">II", data[pos:pos + 8])
                    pos += 8
                    rec_end = pos + rec_len
                    rec_fmt = rec_type & 0xFFF
                    if rec_fmt == 1:  # raw packet header
                        if pos + 16 > len(data):
                            break
                        _hdr_proto, _frame_len, _stripped, hdr_len = struct.unpack(
                            ">IIII", data[pos:pos + 16])
                        header = data[pos + 16:pos + 16 + hdr_len]
                        parsed = _parse_ip_header(header, exporter_ip)
                        if parsed:
                            out.append(parsed)
                    elif rec_fmt == 3:  # sampled IPv4
                        if pos + 24 <= len(data):
                            # layout: length(4) src(4) dst(4) srcport(4)
                            # dstport(4) protocol(4) ...
                            vals = struct.unpack(">IIIIII", data[pos:pos + 24])
                            out.append({"src_ip": _ip4(data[pos + 4:pos + 8]),
                                        "dst_ip": _ip4(data[pos + 8:pos + 12]),
                                        "src_port": vals[3] & 0xFFFF,
                                        "dst_port": vals[4] & 0xFFFF,
                                        "protocol": vals[5],
                                        "protocol_name": _PROTO_NAMES.get(vals[5], str(vals[5])),
                                        "bytes": 0, "packets": 1,
                                        "start_time": None, "end_time": None,
                                        "exporter_ip": exporter_ip,
                                        "flow_version": "sflow"})
                    pos = rec_end
            pos = sample_end
        return out
    except (struct.error, IndexError):
        return []


# ---------------------------------------------------------------------------
# Listener + sessions + retention
# ---------------------------------------------------------------------------

class FlowListener:
    """Bounded UDP listener for NetFlow v5/v9, sFlow and IPFIX.
    listen() runs for `duration_seconds` (None = until stop() is
    called) and returns the parsed records. Port 2055 -> NetFlow,
    6343 -> sFlow, 4739 -> IPFIX."""

    PORT_PROTOCOL = {2055: "netflow", 6343: "sflow", 4739: "ipfix"}

    def __init__(self, ports: tuple[int, ...] = DEFAULT_PORTS):
        self.ports = tuple(ports)
        self.sockets: list[socket.socket] = []
        self._stop = False
        self._v9 = TemplateParser("netflow9")
        self._ipfix = TemplateParser("ipfix")
        self.records_received = 0

    def __enter__(self):
        # 1.30.1 G19: NO SO_REUSEADDR. With it, two UDP listeners can
        # bind the same port and the kernel silently splits the
        # datagrams between them — a resumed listener racing a live
        # one would steal half the traffic instead of failing. UDP
        # has no TIME_WAIT, so a rebind after the old socket closes
        # works without it, and a second bind now fails with
        # EADDRINUSE, which run_flow_listener() treats as
        # "already bound" (leave the row alone) instead of an error.
        # Partial binds are unwound: if port N fails, the sockets
        # already bound are closed, or a failed resume would leave
        # ports held by a dead process and block every later resume.
        bound: list[socket.socket] = []
        try:
            for port in self.ports:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.bind(("0.0.0.0", int(port)))
                sock.settimeout(0.5)
                bound.append(sock)
        except OSError:
            for sock in bound:
                try:
                    sock.close()
                except OSError:
                    pass
            raise
        self.sockets = bound
        return self

    def __exit__(self, *exc):
        for sock in self.sockets:
            try:
                sock.close()
            except OSError:
                pass
        self.sockets = []

    def stop(self) -> None:
        self._stop = True

    def poll_once(self, timeout: float = 0.5) -> list[dict]:
        """One non-blocking-ish poll across all sockets."""
        out: list[dict] = []
        deadline = time.monotonic() + timeout
        for sock in self.sockets:
            while time.monotonic() < deadline and not self._stop:
                try:
                    data, addr = sock.recvfrom(65535)
                except socket.timeout:
                    break
                except OSError:
                    break
                port = sock.getsockname()[1]
                proto = self.PORT_PROTOCOL.get(port, "netflow")
                if proto == "sflow":
                    recs = parse_sflow(data, addr[0])
                elif proto == "ipfix":
                    recs = self._ipfix.parse(data, addr[0])
                else:
                    version = struct.unpack(">H", data[:2])[0] if len(data) >= 2 else 0
                    recs = (parse_netflow_v5(data, addr[0]) if version == 5
                            else self._v9.parse(data, addr[0]))
                out.extend(recs)
                self.records_received += len(recs)
        return out

    def listen(self, duration_seconds: float | None = None) -> list[dict]:
        """Collect for duration_seconds (None = until stop())."""
        out: list[dict] = []
        end = time.monotonic() + duration_seconds if duration_seconds else None
        with self:
            while not self._stop and (end is None or time.monotonic() < end):
                out.extend(self.poll_once(timeout=0.5))
        return out


def _flow_models():
    """flow_sessions / flow_records (migration 0038, coordinator).
    Raises a plain RuntimeError naming the missing model when the
    migration has not landed yet — flows are never silently dropped."""
    try:
        from backend.app.models import FlowRecord, FlowSession
    except (ImportError, AttributeError) as exc:
        raise RuntimeError(
            "flow_records / flow_sessions models are not present yet "
            "(migration 0038 has not landed) — the flow listener cannot "
            "store records in this build") from exc
    return FlowSession, FlowRecord


def store_flow_records(db, records: list[dict], *, ioc_cache=None,
                       device_map: dict | None = None) -> int:
    """Insert parsed flow records. Enrichment (owning device + IOC
    verdict) runs first, inside this function — the loop just polls
    and stores, and every stored flow is enriched exactly once.
    Pass a cache loaded once via load_ioc_cache() when the caller has
    one; without it the verdict is "not_checked" (device attribution
    still runs). No device is created, no link is upgraded — this is
    storage only. An enrichment failure never blocks storage: the
    rows still land, with verdict "not_checked"."""
    _FlowSession, FlowRecord = _flow_models()
    try:
        enrich_flow_records(db, records, ioc_cache=ioc_cache,
                            device_map=device_map)
    except Exception:
        logger.warning("flow: enrichment failed; storing raw records",
                       exc_info=True)
        for rec in records or []:
            if isinstance(rec, dict):
                rec.setdefault("ioc_verdict", IOC_VERDICT_NOT_CHECKED)
    _FlowSession, FlowRecord = _flow_models()
    # 1.30.5 disk guard level 1 (§3.4): stop writing raw flow
    # records while the disk is low — rollups continue from what is
    # already stored. The guard level lives in traffic_meta (set by
    # the traffic aggregator's check); a read failure degrades to
    # "guard off" so a meta problem never stops capture. The
    # dropped rows are counted, not silently lost — the caller logs
    # them via the returned count (stored == 0 with records given).
    try:
        from backend.app.services.traffic import disk_guard_active
        if disk_guard_active(db) >= 1:
            logger.warning("flow: disk guard active — %d raw flow "
                           "record(s) dropped, rollups continue",
                           len(records or []))
            return 0
    except Exception:
        pass
    stored = 0
    for rec in records or []:
        if not rec.get("src_ip") or not rec.get("dst_ip"):
            continue
        db.add(FlowRecord(
            src_ip=str(rec["src_ip"]), dst_ip=str(rec["dst_ip"]),
            src_port=rec.get("src_port"), dst_port=rec.get("dst_port"),
            protocol=_proto_number(rec.get("protocol")),
            bytes=int(rec.get("bytes") or 0), packets=int(rec.get("packets") or 0),
            start_time=_parse_dt(rec.get("start_time")),
            end_time=_parse_dt(rec.get("end_time")),
            exporter_ip=str(rec.get("exporter_ip") or ""),
            flow_version=str(rec.get("flow_version") or "")))
        stored += 1
    if stored:
        db.commit()
    return stored


def _parse_dt(value):
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None


def start_flow_session(db, ports: tuple[int, ...] = DEFAULT_PORTS) -> dict:
    """Open a flow session (status listening). One live session at a
    time: an existing listening session is returned, not duplicated."""
    FlowSession, _FlowRecord = _flow_models()
    existing = db.query(FlowSession).filter(
        FlowSession.status == "listening").first()
    if existing is not None:
        return {"session_id": str(existing.id), "status": "listening",
                "ports": existing.ports, "already_running": True}
    session = FlowSession(status="listening", ports=list(ports),
                          started_at=datetime.utcnow(), records_received=0)
    db.add(session)
    db.commit()
    return {"session_id": str(session.id), "status": "listening",
            "ports": list(ports), "already_running": False}


def stop_flow_session(db, session_id: str | None = None) -> dict:
    """Stop a flow session (status stopped). Stored records remain
    until retention drops them."""
    FlowSession, _FlowRecord = _flow_models()
    if session_id:
        import uuid as _uuid
        session = db.query(FlowSession).filter(
            FlowSession.id == _uuid.UUID(str(session_id))).first()
    else:
        session = db.query(FlowSession).filter(
            FlowSession.status == "listening").first()
    if session is None:
        return {"stopped": False, "reason": "no listening session"}
    session.status = "stopped"
    session.stopped_at = datetime.utcnow()
    db.commit()
    return {"stopped": True, "session_id": str(session.id),
            "records_received": session.records_received}


def flow_session_staleness(db, session, threshold_minutes: int = FLOW_STALE_AFTER_MINUTES) -> dict:
    """Is a "listening" session actually receiving records? Derived
    from the flow_records table — no schema change, no new column
    (FlowRecord has no session_id, so the window is the session's
    own lifetime: records with created_at >= session.started_at).
    A record from an earlier session never counts for this one.
    Returns {"stale", "last_record_at", "minutes_since_last_record",
    "threshold_minutes"}. A session younger than the threshold with
    no records yet is NOT stale (grace period for the first export).
    """
    from sqlalchemy import func as _func
    _FlowSession, FlowRecord = _flow_models()
    now = datetime.utcnow()
    q = db.query(_func.max(FlowRecord.created_at))
    if session.started_at is not None:
        q = q.filter(FlowRecord.created_at >= session.started_at)
    last = q.scalar()
    if last is None:
        age = ((now - session.started_at).total_seconds() / 60.0
               if session.started_at is not None else None)
        stale = age is not None and age > threshold_minutes
        minutes = age
    else:
        minutes = (now - last).total_seconds() / 60.0
        stale = minutes > threshold_minutes
    return {"stale": bool(stale),
            "last_record_at": last.isoformat() if last else None,
            "minutes_since_last_record": (
                round(minutes, 1) if minutes is not None else None),
            "threshold_minutes": threshold_minutes}


def _port_bound(port: int) -> bool:
    """True if some process in THIS container holds the UDP port.
    Binds WITHOUT SO_REUSEADDR: the bind fails with EADDRINUSE iff
    any socket is bound to the port. The probe socket is closed
    immediately — binding it briefly disturbs nothing. Raises on any
    error other than EADDRINUSE (e.g. permission), so a probe that
    cannot tell is never silently read as "free"."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("0.0.0.0", int(port)))
        return False
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            return True
        raise
    finally:
        try:
            sock.close()
        except OSError:
            pass


def resume_stale_flow_listeners(db, *, enqueue, probe=None) -> dict:
    """Re-bind every "listening" session whose listener is not
    actually bound. This is the G19 auto-resume: called from the
    worker_ready hook (immediate, on every worker start) and from
    the 5-minute beat sweep (backstop for a listener that dies
    without a worker restart).

    Liveness is the bind probe, not the row: a session is resumed
    only when NONE of its ports is bound in this container. When a
    port is bound the listener is alive and the session is skipped —
    so a false-positive staleness reading can never disturb a live
    listener. `enqueue(session_id)` re-queues run_flow_listener for
    the SAME session row (records_received is preserved; no
    duplicate session is created). A resume racing a live listener
    is safe twice over: the probe skips it, and if the race still
    lands, the second task exits "already_bound" without touching
    the row. A foreign process holding one of the ports reads as
    "alive" and is skipped — the staleness warning still shows and
    the operator can stop/start; resuming into a stolen port would
    be worse than skipping.

    MUST run in the scanner container (the scans queue): the probe
    only sees sockets in its own network namespace, and the
    listener binds there. `probe` is injectable for tests."""
    FlowSession, _FlowRecord = _flow_models()
    check_bound = probe or _port_bound
    checked = 0
    resumed: list[str] = []
    skipped: list[dict] = []
    for session in db.query(FlowSession).filter(
            FlowSession.status == "listening").all():
        checked += 1
        session_id = str(session.id)
        ports = _normalise_ports(session.ports)
        try:
            alive = any(check_bound(p) for p in ports)
        except Exception as exc:
            logger.warning("flow: resume probe failed for session %s: %s",
                           session_id, exc)
            skipped.append({"session_id": session_id,
                            "reason": f"probe_failed: {exc}"})
            continue
        if alive:
            skipped.append({"session_id": session_id,
                            "reason": "listener_bound"})
            continue
        try:
            enqueue(session_id)
        except Exception as exc:  # pragma: no cover — broker failure
            logger.warning("flow: resume enqueue failed for session %s: %s",
                           session_id, exc)
            skipped.append({"session_id": session_id,
                            "reason": f"enqueue_failed: {exc}"})
            continue
        logger.warning("flow: resuming listening session %s (ports %s) — "
                       "listener was not bound", session_id, list(ports))
        resumed.append(session_id)
    return {"status": "ok", "checked": checked, "resumed": resumed,
            "skipped": skipped}


def enforce_retention(db, retention_days: int = DEFAULT_RETENTION_DAYS,
                      max_rows: int = DEFAULT_MAX_ROWS) -> dict:
    """Bounded-ring cleanup: drop records older than retention_days,
    then the oldest rows over max_rows. Returns counts. This is the
    task that keeps the listener from filling the disk."""
    _FlowSession, FlowRecord = _flow_models()
    cutoff = datetime.utcnow() - timedelta(days=int(retention_days))
    old = db.query(FlowRecord).filter(FlowRecord.created_at < cutoff).delete(
        synchronize_session=False)
    total = db.query(FlowRecord).count()
    over = 0
    if total > max_rows:
        over = total - max_rows
        oldest = db.query(FlowRecord).order_by(FlowRecord.created_at.asc()).limit(over).all()
        for row in oldest:
            db.delete(row)
    db.commit()
    return {"deleted_old": int(old or 0), "deleted_over_max": int(over),
            "remaining": int(total - over)}


def run_flow_listener(session_id: str, db_factory=None,
                      listener_factory=None, poll_timeout: float = 0.5,
                      device_map_ttl_seconds: float = 60.0,
                      max_consecutive_errors: int = 30) -> dict:
    """Celery entry point (worker.celery_app.run_flow_listener): run
    one flow session until its row is no longer "listening".

    Reads the FlowSession row for its ports (the API stores
    {"ports": [...]}, start_flow_session() a plain list — both are
    accepted), loads the IOC cache once, then loops poll_once() +
    store_flow_records() in batches. The session row is re-read every
    loop: POST /flow/stop flips it to "stopped" and the loop exits
    without killing the task. On exit records_received and stopped_at
    are updated (stopped_at only when the stop endpoint has not
    already stamped it) and a summary dict is returned:
    {session_id, records_received, status, ports, ioc_hits}.

    A listener that keeps failing (or fails to bind) never leaves the
    session "listening" forever: after max_consecutive_errors loop
    errors — or a startup failure — the row is marked stopped and
    the summary carries an "error" note. The one exception is
    EADDRINUSE at bind time (1.30.1 G19): another listener already
    holds the ports, so the row belongs to a live listener and is
    left alone — the summary returns status "already_bound". A
    missing session returns status "not_found"; an already-stopped
    session returns at once without binding any port.

    db_factory / listener_factory are injectable so tests can run the
    loop without a real database session factory or real UDP sockets.
    """
    import uuid as _uuid

    try:
        wanted = _uuid.UUID(str(session_id))
    except (ValueError, AttributeError, TypeError):
        return {"session_id": str(session_id), "records_received": 0,
                "status": "not_found"}
    if db_factory is None:
        from backend.app.database import SessionLocal as db_factory
    db = db_factory()
    try:
        FlowSession, _FlowRecord = _flow_models()
        session = db.query(FlowSession).filter(
            FlowSession.id == wanted).first()
        if session is None:
            return {"session_id": str(session_id), "records_received": 0,
                    "status": "not_found"}
        total = int(session.records_received or 0)
        if session.status != "listening":
            return {"session_id": str(session.id),
                    "records_received": total, "status": session.status}
        ports = _normalise_ports(session.ports)
        ioc_cache = load_ioc_cache()
        device_map = _device_map(db)
        map_refreshed = time.monotonic()
        ioc_hits = 0
        errors = 0
        exit_reason = "stopped"  # stopped | deleted | error
        error_note = None
        make_listener = listener_factory or FlowListener
        try:
            with make_listener(ports) as listener:
                while True:
                    try:
                        recs = listener.poll_once(timeout=poll_timeout)
                        if recs:
                            stored = store_flow_records(
                                db, recs, ioc_cache=ioc_cache,
                                device_map=device_map)
                            ioc_hits += sum(
                                1 for r in recs
                                if isinstance(r, dict)
                                and r.get("ioc_verdict") == IOC_VERDICT_MALICIOUS)
                            total += stored
                            session.records_received = total
                            db.commit()
                        if time.monotonic() - map_refreshed > device_map_ttl_seconds:
                            device_map = _device_map(db)
                            map_refreshed = time.monotonic()
                        errors = 0
                    except Exception:
                        errors += 1
                        logger.exception(
                            "flow: listener loop error %d/%d",
                            errors, max_consecutive_errors)
                        if errors >= max_consecutive_errors:
                            exit_reason = "error"
                            error_note = (
                                "listener aborted after "
                                f"{max_consecutive_errors} consecutive "
                                "loop errors")
                            break
                        time.sleep(1)
                        continue
                    # Re-read the session row every loop: the stop
                    # endpoint flips it, and the loop must notice
                    # without a restart.
                    fresh = db.query(FlowSession).filter(
                        FlowSession.id == wanted).first()
                    if fresh is None:
                        session = None
                        exit_reason = "deleted"
                        break
                    session = fresh
                    if fresh.status != "listening":
                        exit_reason = "stopped"
                        break
                    # Close the read transaction: the SELECT above holds
                    # a snapshot/lock until commit, and the stop endpoint
                    # (another connection) must be able to UPDATE this
                    # row while the listener is polling. On SQLite a
                    # lingering read lock blocks that writer outright.
                    db.commit()
        except OSError as exc:  # bind failure / listener startup
            # 1.30.1 G19: EADDRINUSE means ANOTHER listener already
            # holds these ports — a resume racing the live listener,
            # or two resumes landing together. The session row
            # belongs to that live listener: leave it exactly alone
            # (do NOT mark it stopped — the old code did, which
            # would have killed the live session's row out from
            # under it) and exit quietly. Any other startup error
            # keeps the old behaviour: mark the session stopped so
            # it never sits "listening" forever.
            if exc.errno == errno.EADDRINUSE:
                logger.warning(
                    "flow: ports %s already bound for session %s — "
                    "another listener is running; leaving the row "
                    "listening", list(ports), session_id)
                return {"session_id": str(session_id),
                        "records_received": total,
                        "status": "already_bound",
                        "ports": list(ports)}
            logger.exception("flow: listener failed to start: %s", exc)
            exit_reason = "error"
            error_note = f"listener failed to start: {exc}"
        except Exception as exc:  # bind failure / listener startup
            logger.exception("flow: listener failed to start: %s", exc)
            exit_reason = "error"
            error_note = f"listener failed to start: {exc}"
        if session is not None:
            if exit_reason == "error" and session.status == "listening":
                # Never leave a session "listening" forever.
                session.status = "stopped"
            session.records_received = total
            if session.stopped_at is None:
                session.stopped_at = datetime.utcnow()
            db.commit()
            final_status = session.status
        else:
            final_status = "deleted"
        summary = {"session_id": str(session_id),
                   "records_received": total,
                   "status": final_status, "ports": list(ports),
                   "ioc_hits": ioc_hits}
        if error_note:
            summary["error"] = error_note
        return summary
    finally:
        db.close()
