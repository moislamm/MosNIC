"""NetFlow traffic analysis (1.30.5, netflow-brief.md Rev. 2).

The collector/parser already exist (scanner/flow_listener.py writes
flow_records); this service is the aggregator + rollups + joins over
that table. The pattern is the syslog ingest aggregator
(services/syslog_ingest.py): a watermark, a per-tick lock, a
set-based upsert, an hourly roll, retention purge, a disk guard and
a meta run record. The rollups are the dataset — no view queries
flow_records directly.

Classification is computed at aggregation and stored on the row
(brief §3.2): ownership (the syslog owned-networks rule), device
match by IP, app label (port guess / Suricata-observed) and domain
(DNS-answer / TLS-SNI join from the already-parsed syslog rollups).
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import secrets
import shutil
from datetime import datetime, timedelta

from sqlalchemy import and_, case, func, or_, select

from backend.app.models import (
    Device, FlowRecord, TrafficCollector, TrafficMeta,
    TrafficRollup5m, TrafficRollupHourly,
)

logger = logging.getLogger("mosnic.traffic")

# --- settings ---------------------------------------------------------------

TRAFFIC_DEFAULTS = {
    "traffic_enabled": "false",
    "traffic_5m_retention_days": "90",
    "traffic_hourly_retention_days": "365",
    "traffic_raw_retention_hours": "168",
    "traffic_raw_cap_rows": "1000000",
    "traffic_ioc_matching": "true",
}


def get_traffic_setting(db, key: str, default: str = "") -> str:
    """Read one traffic_* setting; fall back to the built-in default
    (or `default`) when no row is stored. Never raises."""
    try:
        from backend.app.models import Setting
        row = db.query(Setting).filter(Setting.key == key).first()
        if row is not None and row.value is not None:
            return str(row.value)
    except Exception:
        pass
    return str(TRAFFIC_DEFAULTS.get(key, default))


def get_traffic_int(db, key: str, default: int) -> int:
    try:
        return int(get_traffic_setting(db, key, str(default)))
    except (TypeError, ValueError):
        return default


def get_traffic_bool(db, key: str, default: bool) -> bool:
    v = get_traffic_setting(db, key, "true" if default else "false")
    return str(v).strip().lower() == "true"


def traffic_enabled(db) -> bool:
    return get_traffic_bool(db, "traffic_enabled", False)


# --- meta (the syslog_ingest_meta pattern) ----------------------------------

def get_meta(db, key: str, default=None):
    """Read one traffic_meta value (JSON). Never raises."""
    try:
        row = db.query(TrafficMeta).filter(TrafficMeta.key == key).first()
        if row is None:
            return default
        return row.value if row.value is not None else default
    except Exception:
        return default


def set_meta(db, key: str, value) -> None:
    """Upsert one traffic_meta value (JSON). Commits."""
    row = db.query(TrafficMeta).filter(TrafficMeta.key == key).first()
    if row is None:
        db.add(TrafficMeta(key=key, value=value))
    else:
        row.value = value
    db.commit()


def _set_meta_nocommit(db, key: str, value) -> None:
    """Upsert one traffic_meta value WITHOUT committing — for the
    per-chunk aggregation transaction (rollups + watermark land in
    ONE commit, so a crash mid-tick can neither double-count nor
    lose rows). The caller owns the commit."""
    row = db.query(TrafficMeta).filter(TrafficMeta.key == key).first()
    if row is None:
        db.add(TrafficMeta(key=key, value=value))
    else:
        row.value = value


# Aggregation chunk size (1.30.9): one chunk of Core column tuples
# is ~2-3 MiB — two orders of magnitude under the 512 MiB cap —
# while keeping the per-chunk query/upsert count low (20 chunks
# for a full 200k-row tick). Tests monkeypatch it small to force
# multi-chunk behaviour on a small fixture.
_AGGREGATE_CHUNK_ROWS = 10000


# --- app recognition (§4.2) -------------------------------------------------
# Tier 1: a port guess, labelled as a guess. Tier 2 (Suricata
# app_proto) overrides the guess at aggregation; tier 3 (endpoint
# agent) does not exist yet (§2.3) and is not invented here.

PORT_APPS = {
    53: "DNS", 80: "HTTP", 443: "HTTPS", 22: "SSH", 23: "Telnet",
    25: "SMTP", 110: "POP3", 143: "IMAP", 993: "IMAPS", 995: "POP3S",
    123: "NTP", 161: "SNMP", 389: "LDAP", 636: "LDAPS",
    445: "SMB", 139: "NetBIOS", 137: "NetBIOS", 138: "NetBIOS",
    3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
    8080: "HTTP (alt)", 8443: "HTTPS (alt)", 8000: "HTTP (alt)",
    8888: "HTTP (alt)", 9000: "HTTP (alt)",
    67: "DHCP", 68: "DHCP", 69: "TFTP", 514: "Syslog",
    1194: "OpenVPN", 51820: "WireGuard", 1701: "L2TP", 500: "IKE",
    4500: "IKE (NAT-T)", 5060: "SIP", 5061: "SIP (TLS)",
    1935: "RTMP", 554: "RTSP", 1883: "MQTT", 8883: "MQTT (TLS)",
    5222: "XMPP", 6667: "IRC", 21: "FTP", 20: "FTP (data)",
    873: "rsync", 2049: "NFS", 3389: "RDP", 5900: "VNC",
    5353: "mDNS", 1900: "SSDP", 8008: "HTTP (alt)", 8009: "HTTP (alt)",
    3478: "STUN", 5349: "STUN (TLS)", 853: "DNS (TLS)", 5355: "LLMNR",
}

# Suricata app_proto values are lowercase protocol names; the same
# display names as the port map where they overlap.
_SURICATA_APP_NAMES = {
    "tls": "HTTPS", "http": "HTTP", "dns": "DNS", "ssh": "SSH",
    "smtp": "SMTP", "ftp": "FTP", "smb": "SMB", "dcerpc": "DCERPC",
    "nfs": "NFS", "ntp": "NTP", "dhcp": "DHCP", "sip": "SIP",
    "snmp": "SNMP", "ldap": "LDAP", "imap": "IMAP", "pop3": "POP3",
    "mqtt": "MQTT", "rdp": "RDP", "vnc": "VNC", "quic": "QUIC",
    "http2": "HTTP/2", "websocket": "WebSocket", "krb5": "Kerberos",
    "modbus": "Modbus", "dnp3": "DNP3", "enip": "EtherNet/IP",
}


def port_guess_label(dst_port: int | None, protocol: int | None) -> str:
    """Tier-1 label. A bare port number never appears on the default
    view: an unknown port is 'Unknown', an ICMP flow with no port is
    'ICMP' (protocol 1) or 'Unknown'."""
    if protocol == 1:
        return "ICMP"
    if dst_port is None:
        return "Unknown"
    name = PORT_APPS.get(int(dst_port))
    if name:
        return f"{name} (port guess)"
    return f"Unknown (port {dst_port})"


def suricata_label(app_proto: str | None) -> str | None:
    """Tier-2 label from a Suricata app_proto value, or None when
    there is no usable value."""
    if not app_proto:
        return None
    key = str(app_proto).strip().lower()
    if not key:
        return None
    name = _SURICATA_APP_NAMES.get(key) or key.upper()
    return f"{name} (observed — Suricata)"


# --- ownership (§3.2: the syslog rule) ---------------------------------------

def classify_flow_ownership(src_ip: str, dst_ip: str | None,
                            owned_nets: list) -> str:
    """internal (both sides owned), outbound (owned -> external),
    inbound (external -> owned), unknown (anything else — including
    a private address that is not in the owned list, which is never
    silently treated as owned or external)."""
    from backend.app.services.syslog_ingest import classify_syslog_ip
    src_cls = classify_syslog_ip(src_ip, owned_nets)
    dst_cls = classify_syslog_ip(dst_ip, owned_nets) if dst_ip else "unknown"
    if src_cls == "owned" and dst_cls == "owned":
        return "internal"
    if src_cls == "owned" and dst_cls == "external":
        return "outbound"
    if src_cls == "external" and dst_cls == "owned":
        return "inbound"
    return "unknown"


def _owned_networks(db) -> list:
    """The global owned-networks list syslog uses (brief §3.2). A
    resolution failure degrades to an empty list (nothing is owned)
    rather than failing the tick."""
    try:
        from backend.app.services.syslog_ingest import (
            parse_owned_networks, resolve_owned_networks,
            get_syslog_ingest_setting)
        entries = parse_owned_networks(
            get_syslog_ingest_setting(db, "syslog_ingest_owned_networks", ""))
        return resolve_owned_networks(db, entries)
    except Exception as e:
        logger.warning("traffic: owned-network resolution failed: %s", e)
        return []


# --- disk guard (§3.4, copied from syslog) -----------------------------------

DISK_GUARD_L1_BYTES = 2 * 1024 ** 3      # < 2 GiB: stop raw writes
DISK_GUARD_L2_BYTES = 500 * 1024 ** 2    # < 500 MiB: stop aggregation writes too
DISK_GUARD_RESUME_BYTES = 3 * 1024 ** 3  # > 3 GiB: resume


def disk_guard_level(free_bytes: int | None = None) -> int:
    """0 = fine, 1 = raw capture paused, 2 = aggregation paused too."""
    if free_bytes is None:
        try:
            free_bytes = shutil.disk_usage("/").free
        except Exception:
            return 0
    if free_bytes < DISK_GUARD_L2_BYTES:
        return 2
    if free_bytes < DISK_GUARD_L1_BYTES:
        return 1
    return 0


def check_disk_guard(db, now: datetime | None = None) -> dict:
    """Evaluate the guard, persist the level in traffic_meta, audit
    on change. Never raises — a failed check is level 0 (the tick
    continues; the failure is logged)."""
    from backend.app.services.audit import write_audit
    now = now or datetime.utcnow()
    try:
        free = shutil.disk_usage("/").free
    except Exception as e:
        logger.warning("traffic: disk check failed: %s", e)
        return {"level": 0, "free_bytes": None}
    level = disk_guard_level(free)
    prev = get_meta(db, "disk_guard") or {}
    prev_level = int(prev.get("level") or 0) if isinstance(prev, dict) else 0
    # Auto-resume only above 3 GiB (hysteresis — the guard must not
    # flap when the disk hovers at the 2 GiB line).
    if level == 0 and prev_level > 0 and free < DISK_GUARD_RESUME_BYTES:
        level = prev_level
    if level != prev_level:
        set_meta(db, "disk_guard", {"level": level, "free_bytes": free,
                                    "at": now.isoformat()})
        try:
            if level == 0:
                write_audit(db, action="traffic_disk_guard",
                            component="traffic",
                            description="Disk space recovered — raw flow "
                                        "capture and aggregation resumed.",
                            username="system")
            else:
                write_audit(db, action="traffic_disk_guard",
                            component="traffic",
                            description=(f"Disk low ({free / 1024 ** 3:.2f} GiB free) — "
                                         + ("raw flow capture paused; rollups continue."
                                            if level == 1 else
                                            "aggregation paused too; collector heartbeat only.")),
                            username="system", severity="error")
        except Exception:
            pass
    return {"level": level, "free_bytes": free}


def disk_guard_active(db) -> int:
    """The level the flow listener consults before writing raw
    records (level 1+ = stop). Never raises."""
    try:
        state = get_meta(db, "disk_guard") or {}
        return int(state.get("level") or 0) if isinstance(state, dict) else 0
    except Exception:
        return 0


# --- upsert (dialect-aware: Postgres live, SQLite in tests) ------------------

def _upsert_rollups(db, model, values: list[dict], key_columns: list[str],
                    commit: bool = True) -> int:
    """One multi-row INSERT ... ON CONFLICT per chunk — set-based,
    no read-modify-write (the syslog pattern). bytes/packets/
    flow_count add; first_seen takes the earlier, last_seen the
    later.

    SQLite cannot do this with ON CONFLICT: it treats NULLs as
    distinct in a unique index, and collector_id is NULL on every
    listener-derived row (and dst_ip is NULL on ICMP rows) — so a
    second tick would INSERT a duplicate instead of adding. The
    live DB is Postgres (NULLS NOT DISTINCT, migration 0046), where
    ON CONFLICT is correct. On SQLite (the test DB) the same
    function does a NULL-safe read-then-merge instead: one SELECT
    per row with explicit IS NULL equality, then an update or an
    insert. Slower, but correct — and the upsert-add behaviour is
    a §3.2 correctness property the suite must be able to prove.
    """
    if not values:
        return 0
    dialect = getattr(getattr(db, "bind", None), "dialect", None)
    name = getattr(dialect, "name", "") if dialect is not None else ""
    if name == "sqlite":
        return _upsert_rollups_sqlite(db, model, values, key_columns,
                                      commit=commit)
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    for i in range(0, len(values), 2000):
        chunk = values[i:i + 2000]
        stmt = pg_insert(model).values(chunk)
        stmt = stmt.on_conflict_do_update(
            index_elements=key_columns,
            set_={
                "bytes": model.bytes + stmt.excluded.bytes,
                "packets": model.packets + stmt.excluded.packets,
                "flow_count": model.flow_count + stmt.excluded.flow_count,
                "first_seen": case(
                    (model.first_seen > stmt.excluded.first_seen,
                     stmt.excluded.first_seen),
                    else_=model.first_seen),
                "last_seen": case(
                    (model.last_seen < stmt.excluded.last_seen,
                     stmt.excluded.last_seen),
                    else_=model.last_seen),
            })
        db.execute(stmt)
    if commit:
        db.commit()
    return len(values)


def _upsert_rollups_sqlite(db, model, values: list[dict],
                           key_columns: list[str],
                           commit: bool = True) -> int:
    """NULL-safe merge for SQLite (see _upsert_rollups): match the
    key with IS NULL for NULL parts, add the counters on a match,
    insert otherwise. One SELECT per row — fine for the test DB;
    the live DB never takes this path."""
    from sqlalchemy import and_
    for value in values:
        conds = []
        for col in key_columns:
            v = value.get(col)
            attr = getattr(model, col)
            conds.append(attr.is_(None) if v is None else attr == v)
        existing = db.query(model).filter(and_(*conds)).first()
        if existing is None:
            db.add(model(**{k: v for k, v in value.items()
                            if hasattr(model, k)}))
            continue
        existing.bytes = int(existing.bytes or 0) + int(value.get("bytes") or 0)
        existing.packets = int(existing.packets or 0) + int(value.get("packets") or 0)
        existing.flow_count = int(existing.flow_count or 0) + int(value.get("flow_count") or 0)
        if value.get("first_seen") and (
                not existing.first_seen
                or value["first_seen"] < existing.first_seen):
            existing.first_seen = value["first_seen"]
        if value.get("last_seen") and (
                not existing.last_seen
                or value["last_seen"] > existing.last_seen):
            existing.last_seen = value["last_seen"]
    if commit:
        db.commit()
    return len(values)


_ROLLUP_5M_KEYS = ["collector_id", "bucket_5m", "src_ip", "dst_ip",
                   "dst_port", "protocol", "src_device_id", "ownership",
                   "app_label", "domain"]
_ROLLUP_HOURLY_KEYS = ["collector_id", "hour", "src_ip", "dst_ip",
                       "dst_port", "protocol", "src_device_id",
                       "ownership", "app_label", "domain"]


def upsert_5m_rollups(db, values: list[dict],
                      commit: bool = True) -> int:
    return _upsert_rollups(db, TrafficRollup5m, values, _ROLLUP_5M_KEYS,
                           commit=commit)


def upsert_hourly_rollups(db, values: list[dict],
                          commit: bool = True) -> int:
    return _upsert_rollups(db, TrafficRollupHourly, values,
                           _ROLLUP_HOURLY_KEYS, commit=commit)


# --- joins from the already-parsed syslog rollups (§4.2/§4.3) --------------
# The traffic aggregator does NOT re-parse syslog: it reads the
# SyslogMinuteRollup rows, whose `extra` carries the Suricata /
# Unbound parse (services/syslog_ingest.py). Two caveats, recorded
# here rather than hidden:
#   * The syslog upsert never overwrites `extra` on conflict, so a
#     rollup cell's extra is the FIRST record's — a TLS cell's SNI
#     is the first TLS record's SNI in that minute, and a DNS cell's
#     answers are the first DNS record's answers.
#   * The join window is the tick's window widened by one 5-minute
#     bucket each side (brief §4.3): a DNS answer that arrived just
#     before a bucket boundary still joins the flow after it.

def _syslog_join_maps(db, start: datetime, end: datetime) -> tuple[dict, dict, dict]:
    """(app_by_key, dns_map, sni_map) from syslog minute rollups in
    [start, end]:
      app_by_key[(src_ip, dst_ip, dst_port)] = app_proto label
        (Suricata app_proto, tier 2)
      dns_map[(src_ip, dst_ip)] = domain
        (a DNS answer for that destination, learned via DNS)
      sni_map[(src_ip, dst_ip)] = domain
        (a TLS SNI / HTTP hostname for that destination)
    Rows without the relevant `extra` keys are skipped. Never
    raises — a failed join degrades to port guesses + bare IPs."""
    from backend.app.models import SyslogMinuteRollup
    app_by_key: dict = {}
    dns_map: dict = {}
    sni_map: dict = {}
    try:
        rows = db.query(
            SyslogMinuteRollup.src_ip, SyslogMinuteRollup.dst_ip,
            SyslogMinuteRollup.dst_port, SyslogMinuteRollup.action,
            SyslogMinuteRollup.extra).filter(
            SyslogMinuteRollup.minute >= start,
            SyslogMinuteRollup.minute < end).all()
    except Exception as e:
        logger.warning("traffic: syslog join read failed: %s", e)
        return app_by_key, dns_map, sni_map
    for src_ip, dst_ip, dst_port, action, extra in rows:
        if not isinstance(extra, dict) or not src_ip:
            continue
        action = (action or "").lower()
        # Suricata app_proto (tier 2) — tls/http/flow/ssh/smtp rows.
        proto = extra.get("suricata_app_proto")
        if proto and dst_ip is not None and dst_port is not None:
            key = (src_ip, dst_ip, int(dst_port))
            label = suricata_label(proto)
            if label and key not in app_by_key:
                app_by_key[key] = label
        # TLS SNI / HTTP hostname -> domain for this (src, dst).
        sni = extra.get("suricata_sni") or extra.get("suricata_http_host")
        if sni and dst_ip:
            key = (src_ip, dst_ip)
            if key not in sni_map:
                sni_map[key] = str(sni).rstrip(".").lower()
        # DNS answers -> domain for (client, answer IP). Suricata
        # dns rows carry suricata_dns_answers (list of answer IPs);
        # Unbound reply rows carry unbound_answer_ip (one IP).
        qname = extra.get("suricata_qname") or extra.get("unbound_qname")
        if qname:
            qname = str(qname).rstrip(".").lower()
            answers = extra.get("suricata_dns_answers") or []
            if extra.get("unbound_answer_ip"):
                answers = list(answers) + [extra["unbound_answer_ip"]]
            for ans in answers:
                if not ans:
                    continue
                key = (src_ip, str(ans))
                if key not in dns_map:
                    dns_map[key] = qname
    return app_by_key, dns_map, sni_map


def _device_map(db, ips: set[str]) -> dict:
    """Map ip -> device id for the given IPs (one query)."""
    if not ips:
        return {}
    rows = db.query(Device.ip, Device.id).filter(
        Device.ip.in_(list(ips))).all()
    return {ip: dev_id for ip, dev_id in rows}


def _bucket_5m(dt: datetime) -> datetime:
    return dt.replace(minute=(dt.minute // 5) * 5, second=0, microsecond=0)


def _now() -> datetime:
    return datetime.utcnow()


# --- aggregation (§3.2) ------------------------------------------------------

def aggregate_traffic(db, now: datetime | None = None, *,
                      force: bool = False,
                      max_rows: int = 200000) -> dict:
    """One aggregation tick. Reads flow_records since the watermark,
    groups into 5-minute rollups (ownership / device / app / domain
    computed and stored), upserts, rolls the previous completed hour
    into hourly rollups, advances the watermark, purges, records the
    run, checks the disk guard. Returns a summary dict. The
    watermark lock means a tick never piles up on a running one."""
    started = _now()
    now = now or started
    result = {"status": "ok", "rows_read": 0, "rows_aggregated": 0,
              "parse_failures": 0, "seconds": 0.0, "skipped": False}
    if not traffic_enabled(db) and not force:
        result["status"] = "disabled"
        return result
    # Disk guard level 2 stops aggregation writes entirely (§3.4).
    guard = check_disk_guard(db, now)
    if guard["level"] >= 2:
        result["status"] = "disk_guard"
        result["disk_guard_level"] = 2
        set_meta(db, "last_run", {**result, "at": started.isoformat()})
        return result
    # Watermark lock (§3.2, the syslog pattern): one task at a time.
    lock = get_meta(db, "aggregation_lock")
    if lock and isinstance(lock, dict):
        locked_at = lock.get("at")
        try:
            locked_dt = datetime.fromisoformat(str(locked_at))
        except (TypeError, ValueError):
            locked_dt = None
        if locked_dt and (started - locked_dt) < timedelta(minutes=10):
            result["status"] = "skipped"
            result["skipped"] = True
            logger.info("traffic: aggregation skipped, previous tick "
                        "still running (locked %s)", locked_at)
            return result
    set_meta(db, "aggregation_lock", {"at": started.isoformat()})
    try:
        return _aggregate_locked(db, now, started, result, max_rows)
    finally:
        try:
            set_meta(db, "aggregation_lock", None)
        except Exception:
            pass


def _aggregate_locked(db, now, started, result, max_rows) -> dict:
    # (1) Watermark.
    watermark = get_meta(db, "watermark")
    watermark_dt = None
    if watermark and isinstance(watermark, dict) and watermark.get("at"):
        try:
            watermark_dt = datetime.fromisoformat(str(watermark["at"]))
        except (TypeError, ValueError):
            watermark_dt = None
    # (2) Read raw flow records since the watermark, oldest first,
    # in keyset-paginated chunks of Core column tuples (1.30.9 —
    # the old .all() of ORM objects loaded up to 200k rows plus a
    # full identity map, ~350-450 MiB transient). One transaction
    # per chunk: rollups + watermark commit together, so a crash
    # mid-tick can neither double-count nor lose rows (the old
    # two-commit sequence had exactly that hole). The lock is
    # refreshed after every chunk so a long backlog tick is not
    # mistaken for a dead one at the 10-minute expiry.
    owned_nets = _owned_networks(db)
    total_read = 0
    # Distinct rollup cells touched this tick. A cell can be
    # upserted in several chunks (a 5-minute bucket straddles a
    # chunk boundary), so the per-chunk upsert counts must NOT be
    # summed — the pre-patch single-pass tick reported the number
    # of distinct cells, and this metric is user-visible (health
    # detail "last aggregation N …").
    seen_keys: set[tuple] = set()
    last_created = None
    last_id = None
    while total_read < max_rows:
        chunk_n = min(_AGGREGATE_CHUNK_ROWS, max_rows - total_read)
        stmt = (select(FlowRecord.id, FlowRecord.src_ip,
                       FlowRecord.dst_ip, FlowRecord.dst_port,
                       FlowRecord.protocol, FlowRecord.bytes,
                       FlowRecord.packets, FlowRecord.created_at)
                .where(FlowRecord.created_at.isnot(None)))
        if watermark_dt is not None:
            stmt = stmt.where(FlowRecord.created_at > watermark_dt)
        if last_created is not None:
            stmt = stmt.where(or_(
                FlowRecord.created_at > last_created,
                and_(FlowRecord.created_at == last_created,
                     FlowRecord.id > last_id)))
        stmt = stmt.order_by(FlowRecord.created_at,
                             FlowRecord.id).limit(chunk_n)
        chunk = db.execute(stmt).all()
        if not chunk:
            break
        # (3) Joins, per chunk: the syslog app/domain maps over
        # this chunk's window widened by one 5-minute bucket each
        # side (§4.3 — same widening rule as the old tick-wide
        # window, so join semantics are unchanged), plus the device
        # map for this chunk's IPs only.
        chunk_created = [r[7] for r in chunk]
        chunk_max = max(chunk_created)
        chunk_min = min(chunk_created)
        ips: set[str] = set()
        for r in chunk:
            if r[1]:
                ips.add(r[1])
            if r[2]:
                ips.add(r[2])
        devices = _device_map(db, ips)
        win_start = chunk_min - timedelta(minutes=5)
        win_end = chunk_max + timedelta(minutes=5)
        app_by_key, dns_map, sni_map = _syslog_join_maps(
            db, win_start, win_end)
        # (4) Group this chunk into 5-minute rollups in Python.
        grouped: dict[tuple, dict] = {}
        ownership_cache: dict[str, str] = {}

        def _ownership(src_ip: str, dst_ip: str | None) -> str:
            key = (src_ip, dst_ip)
            if key not in ownership_cache:
                ownership_cache[key] = classify_flow_ownership(
                    src_ip, dst_ip, owned_nets)
            return ownership_cache[key]

        for _rid, src_ip, dst_ip, dst_port, protocol, nbytes, \
                npackets, created in chunk:
            bucket = _bucket_5m(created or now)
            # App label: Suricata-observed wins; otherwise the port guess.
            app_label = None
            app_source = "port_guess"
            if dst_ip is not None and dst_port is not None:
                app_label = app_by_key.get((src_ip, dst_ip, int(dst_port)))
                if app_label:
                    app_source = "suricata"
            if app_label is None:
                app_label = port_guess_label(dst_port, protocol)
            # Domain: DNS answer first, then TLS SNI.
            domain = None
            domain_source = None
            if dst_ip:
                domain = dns_map.get((src_ip, dst_ip))
                if domain:
                    domain_source = "dns"
                else:
                    domain = sni_map.get((src_ip, dst_ip))
                    if domain:
                        domain_source = "sni"
            ownership = _ownership(src_ip, dst_ip)
            key = (None, bucket, src_ip, dst_ip, dst_port, protocol,
                   devices.get(src_ip), ownership, app_label, domain)
            cell = grouped.get(key)
            if cell is None:
                cell = {"collector_id": None, "bucket_5m": bucket,
                        "src_ip": src_ip, "dst_ip": dst_ip,
                        "dst_port": dst_port, "protocol": protocol,
                        "src_device_id": devices.get(src_ip),
                        "dst_device_id": devices.get(dst_ip) if dst_ip else None,
                        "ownership": ownership, "app_label": app_label,
                        "app_source": app_source, "domain": domain,
                        "domain_source": domain_source,
                        "bytes": 0, "packets": 0, "flow_count": 0,
                        "first_seen": created or now,
                        "last_seen": created or now}
                grouped[key] = cell
            cell["bytes"] += int(nbytes or 0)
            cell["packets"] += int(npackets or 0)
            cell["flow_count"] += 1
            if created:
                if created < cell["first_seen"]:
                    cell["first_seen"] = created
                if created > cell["last_seen"]:
                    cell["last_seen"] = created
        # (5) Upsert this chunk's rollups + advance the watermark
        # past the newest row read — ONE commit for both.
        upsert_5m_rollups(db, list(grouped.values()), commit=False)
        _set_meta_nocommit(db, "watermark", {"at": chunk_max.isoformat()})
        db.commit()
        total_read += len(chunk)
        seen_keys.update(grouped.keys())
        last_created, last_id = chunk[-1][7], chunk[-1][0]
        # Refresh the watermark lock so a long backlog tick is not
        # mistaken for a dead one (10-minute expiry backstop).
        try:
            set_meta(db, "aggregation_lock", {"at": _now().isoformat()})
        except Exception:
            pass
    result["rows_read"] = total_read
    result["rows_aggregated"] = len(seen_keys)
    # (6) Hourly roll + purge + run record.
    _finish_aggregation(db, now, started, result)
    return result


def _finish_aggregation(db, now, started, result) -> None:
    """Steps 7-8: roll the previous completed hour, purge, record
    the run in meta (§3.2)."""
    try:
        rolled = roll_hourly(db, now)
        result["hours_rolled"] = rolled
    except Exception as e:
        logger.warning("traffic: hourly roll failed: %s", e)
        result["hours_rolled"] = 0
    try:
        purged = purge_traffic_data(db, now=now)
        result["purged"] = purged
    except Exception as e:
        logger.warning("traffic: purge failed: %s", e)
        result["purged"] = {}
    result["seconds"] = round((datetime.utcnow() - started).total_seconds(), 2)
    try:
        set_meta(db, "last_run", {**result, "at": started.isoformat()})
    except Exception:
        pass


def roll_hourly(db, now: datetime | None = None) -> int:
    """Roll every completed hour not yet rolled from the 5-minute
    table into the hourly table. Returns the number of hours rolled.
    The watermark is traffic_meta 'hourly_rolled_through' (the last
    completed hour rolled); a re-run over an already-rolled hour is
    a no-op because the upsert adds — so the marker, not the upsert,
    is what makes this idempotent."""
    now = now or _now()
    current_hour = now.replace(minute=0, second=0, microsecond=0)
    last_completed = current_hour - timedelta(hours=1)
    marker = get_meta(db, "hourly_rolled_through")
    try:
        rolled_through = (datetime.fromisoformat(str(marker["at"]))
                          if isinstance(marker, dict) and marker.get("at")
                          else None)
    except (TypeError, ValueError):
        rolled_through = None
    if rolled_through is None:
        # First run: roll the last 24 completed hours only (older
        # 5-minute rows stay queryable at 5-minute grain; the hourly
        # table backfills forward, it does not rewrite history).
        start_hour = last_completed - timedelta(hours=23)
    else:
        start_hour = rolled_through + timedelta(hours=1)
    rolled = 0
    hour = start_hour
    while hour <= last_completed:
        nxt = hour + timedelta(hours=1)
        # 1.30.9: group in SQL (GROUP BY the rollup key, sums +
        # min/max), not by .all()ing the hour's 5-minute rows into
        # Python. GROUP BY treats NULLs as one group on both
        # Postgres and SQLite, so NULL collector_id / dst_ip cells
        # group exactly as the Python dict key did. dst_device_id /
        # app_source / domain_source were "first row wins" in the
        # old code (arbitrary .all() order) — MIN is the
        # deterministic equivalent; both are display metadata, and
        # app_source is in any case determined by app_label.
        rows = (db.query(
            TrafficRollup5m.collector_id,
            TrafficRollup5m.src_ip, TrafficRollup5m.dst_ip,
            TrafficRollup5m.dst_port, TrafficRollup5m.protocol,
            TrafficRollup5m.src_device_id,
            TrafficRollup5m.ownership, TrafficRollup5m.app_label,
            TrafficRollup5m.domain,
            func.min(TrafficRollup5m.dst_device_id).label("dst_device_id"),
            func.min(TrafficRollup5m.app_source).label("app_source"),
            func.min(TrafficRollup5m.domain_source).label("domain_source"),
            func.sum(TrafficRollup5m.bytes).label("b"),
            func.sum(TrafficRollup5m.packets).label("p"),
            func.sum(TrafficRollup5m.flow_count).label("f"),
            func.min(TrafficRollup5m.first_seen).label("first_seen"),
            func.max(TrafficRollup5m.last_seen).label("last_seen"))
            .filter(TrafficRollup5m.bucket_5m >= hour,
                    TrafficRollup5m.bucket_5m < nxt)
            .group_by(TrafficRollup5m.collector_id,
                      TrafficRollup5m.src_ip, TrafficRollup5m.dst_ip,
                      TrafficRollup5m.dst_port, TrafficRollup5m.protocol,
                      TrafficRollup5m.src_device_id,
                      TrafficRollup5m.ownership, TrafficRollup5m.app_label,
                      TrafficRollup5m.domain)
            .all())
        if rows:
            values = [{
                "collector_id": r[0], "hour": hour,
                "src_ip": r[1], "dst_ip": r[2],
                "dst_port": r[3], "protocol": r[4],
                "src_device_id": r[5], "dst_device_id": r[9],
                "ownership": r[6], "app_label": r[7],
                "app_source": r[10], "domain": r[8],
                "domain_source": r[11],
                "bytes": int(r[12] or 0), "packets": int(r[13] or 0),
                "flow_count": int(r[14] or 0),
                "first_seen": r[15], "last_seen": r[16],
            } for r in rows]
            upsert_hourly_rollups(db, values)
        set_meta(db, "hourly_rolled_through", {"at": hour.isoformat()})
        rolled += 1
        hour = nxt
    return rolled


_PURGE_THROTTLE = timedelta(minutes=30)


def _purge_throttled(db, now, meta_key="last_purge") -> bool:
    """True when a purge ran within the throttle window (meta-stored,
    so it holds across worker restarts). Manual purge passes
    force=True and always runs."""
    raw = get_meta(db, meta_key) or {}
    at = raw.get("at") if isinstance(raw, dict) else None
    if not at:
        return False
    try:
        last = datetime.fromisoformat(str(at))
    except ValueError:
        return False
    return (now - last) < _PURGE_THROTTLE


def purge_traffic_data(db, now: datetime | None = None,
                       force: bool = False) -> dict:
    """The purge step only (§3.3): 5-minute rollups past
    traffic_5m_retention_days, hourly past
    traffic_hourly_retention_days, and the raw ring via the
    flow listener's enforce_retention() — the function the brief
    found with no Beat caller. The aggregator tick IS its caller
    now (every 5 minutes), with the traffic_* settings mapped onto
    the live ring (7 days / 1,000,000 rows by default). Never
    deletes a rollup inside its retention window, never deletes a
    collector's data (there is no per-collector purge here)."""
    now = now or _now()
    out: dict = {}
    # 1.35.3: the aggregator tick (every 5 min) used to run the
    # full retention deletes + raw-ring count every tick. Automatic
    # purges throttle to 30 min; manual purge-raw forces.
    if not force and _purge_throttled(db, now):
        return {"rollups_5m_deleted": 0, "rollups_hourly_deleted": 0,
                "raw_deleted_old": 0, "raw_deleted_over_max": 0,
                "skipped": "throttled"}
    days_5m = get_traffic_int(db, "traffic_5m_retention_days", 90)
    days_hourly = get_traffic_int(db, "traffic_hourly_retention_days", 365)
    cutoff_5m = now - timedelta(days=max(1, days_5m))
    cutoff_hourly = now - timedelta(days=max(1, days_hourly))
    out["rollups_5m_deleted"] = int(db.query(TrafficRollup5m).filter(
        TrafficRollup5m.bucket_5m < cutoff_5m).delete(
        synchronize_session=False) or 0)
    out["rollups_hourly_deleted"] = int(db.query(TrafficRollupHourly).filter(
        TrafficRollupHourly.hour < cutoff_hourly).delete(
        synchronize_session=False) or 0)
    db.commit()
    # Raw ring: enforce_retention() was written with no scheduled
    # caller — this tick is the schedule. Hours map to days by
    # truncation (168 h = 7 d exactly at the default).
    raw_hours = get_traffic_int(db, "traffic_raw_retention_hours", 168)
    raw_cap = get_traffic_int(db, "traffic_raw_cap_rows", 1000000)
    try:
        from scanner.flow_listener import enforce_retention
        ring = enforce_retention(db, retention_days=max(1, raw_hours // 24),
                                 max_rows=max(1, raw_cap))
        out["raw_deleted_old"] = int(ring.get("deleted_old") or 0)
        out["raw_deleted_over_max"] = int(ring.get("deleted_over_max") or 0)
        out["raw_remaining"] = int(ring.get("remaining") or 0)
    except Exception as e:
        logger.warning("traffic: raw-ring purge failed: %s", e)
        out["raw_error"] = str(e)[:200]
    try:
        set_meta(db, "last_purge", {"at": now.isoformat()})
    except Exception:
        pass
    return out


# --- queries (the API reads rollups, never raw rows) -------------------------

def _range_model(start: datetime | None, end: datetime | None):
    """5-minute grain for ranges up to 7 days, hourly beyond —
    the hourly table is what covers a year (§3.3). Returns the
    model and the bucket COLUMN NAME (a string — every caller does
    getattr(model, bucket_col); returning the attribute itself
    broke all four query paths with a TypeError).

    Hourly only when the range is EXPLICITLY longer than 7 days.
    An open-ended range (start None — the Explorer's default) is
    5-minute grain: the hourly table only holds completed hours,
    so reading it for "recent traffic" would miss everything
    since the last completed hour."""
    if start is not None and end is not None and \
            (end - start) > timedelta(days=7):
        return TrafficRollupHourly, "hour"
    return TrafficRollup5m, "bucket_5m"


def _apply_filters(query, model, *, src_ip=None, dst_ip=None,
                   dst_port=None, protocol=None, ownership=None,
                   app=None, domain=None, collector_id=None,
                   device_id=None):
    if src_ip:
        query = query.filter(model.src_ip == src_ip)
    if dst_ip:
        query = query.filter(model.dst_ip == dst_ip)
    if dst_port is not None:
        query = query.filter(model.dst_port == dst_port)
    if protocol is not None:
        query = query.filter(model.protocol == protocol)
    if ownership:
        query = query.filter(model.ownership == ownership)
    if app:
        query = query.filter(model.app_label == app)
    if domain:
        query = query.filter(model.domain == domain)
    if collector_id:
        query = query.filter(model.collector_id == collector_id)
    if device_id:
        query = query.filter(model.src_device_id == device_id)
    return query


def _rollup_out(r, bucket_col: str = "bucket_5m") -> dict:
    bucket = getattr(r, bucket_col, None)
    return {
        "id": str(r.id), "collector_id": (str(r.collector_id)
                                          if r.collector_id else None),
        "bucket_5m": bucket.isoformat() if bucket else None,
        "src_ip": r.src_ip, "dst_ip": r.dst_ip,
        "dst_port": r.dst_port, "protocol": r.protocol,
        "src_device_id": (str(r.src_device_id) if r.src_device_id else None),
        "dst_device_id": (str(r.dst_device_id) if r.dst_device_id else None),
        "ownership": r.ownership, "app_label": r.app_label,
        "app_source": r.app_source, "domain": r.domain,
        "domain_source": r.domain_source,
        "bytes": int(r.bytes or 0), "packets": int(r.packets or 0),
        "flow_count": int(r.flow_count or 0),
        "first_seen": r.first_seen.isoformat() if r.first_seen else None,
        "last_seen": r.last_seen.isoformat() if r.last_seen else None,
    }


def list_rollups(db, *, start=None, end=None, src_ip=None, dst_ip=None,
                 dst_port=None, protocol=None, ownership=None, app=None,
                 domain=None, collector_id=None, device_id=None,
                 limit=50, offset=0) -> tuple[list[dict], int]:
    """Paginated rollups, deterministic order (the 1.10.2 lesson —
    `value` alone is not a total order): bucket desc, bytes desc,
    then the key columns. Returns (rows, total)."""
    model, bucket_col = _range_model(start, end)
    bucket_attr = getattr(model, bucket_col)
    q = db.query(model)
    if start is not None:
        q = q.filter(bucket_attr >= start)
    if end is not None:
        q = q.filter(bucket_attr < end)
    q = _apply_filters(q, model, src_ip=src_ip, dst_ip=dst_ip,
                       dst_port=dst_port, protocol=protocol,
                       ownership=ownership, app=app, domain=domain,
                       collector_id=collector_id, device_id=device_id)
    total = q.count()
    rows = q.order_by(bucket_attr.desc(), model.bytes.desc(),
                      model.src_ip, model.dst_ip,
                      model.dst_port).offset(offset).limit(limit).all()
    return [_rollup_out(r, bucket_col) for r in rows], total


def overview(db, *, start=None, end=None) -> dict:
    """Traffic overview: totals, top talkers / apps / domains,
    bytes-over-time series, collector health. All from rollups."""
    model, bucket_col = _range_model(start, end)
    bucket_attr = getattr(model, bucket_col)
    base = db.query(model)
    if start is not None:
        base = base.filter(bucket_attr >= start)
    if end is not None:
        base = base.filter(bucket_attr < end)
    totals = base.with_entities(
        func.coalesce(func.sum(model.bytes), 0),
        func.coalesce(func.sum(model.packets), 0),
        func.coalesce(func.sum(model.flow_count), 0),
        func.count()).first()
    total_bytes, total_packets, total_flows, row_count = (
        int(totals[0] or 0), int(totals[1] or 0),
        int(totals[2] or 0), int(totals[3] or 0))
    talkers = (base.with_entities(
        model.src_ip, model.src_device_id,
        func.coalesce(func.sum(model.bytes), 0).label("b"),
        func.coalesce(func.sum(model.flow_count), 0).label("f"))
        .group_by(model.src_ip, model.src_device_id)
        .order_by(func.sum(model.bytes).desc()).limit(10).all())
    _talker_ids = [dev_id for _ip, dev_id, _b, _f in talkers if dev_id]
    devices = ({str(did): hostname for did, hostname in
                db.query(Device.id, Device.hostname)
                .filter(Device.id.in_(_talker_ids)).all()}
               if _talker_ids else {})
    apps = (base.with_entities(
        model.app_label, model.app_source,
        func.coalesce(func.sum(model.bytes), 0).label("b"),
        func.coalesce(func.sum(model.flow_count), 0).label("f"))
        .group_by(model.app_label, model.app_source)
        .order_by(func.sum(model.bytes).desc()).limit(10).all())
    domains = (base.with_entities(
        model.domain, model.domain_source,
        func.coalesce(func.sum(model.bytes), 0).label("b"),
        func.coalesce(func.sum(model.flow_count), 0).label("f"))
        .filter(model.domain.isnot(None))
        .group_by(model.domain, model.domain_source)
        .order_by(func.sum(model.bytes).desc()).limit(10).all())
    series_rows = (base.with_entities(
        bucket_attr, func.coalesce(func.sum(model.bytes), 0).label("b"))
        .group_by(bucket_attr).order_by(bucket_attr).all())
    unknown_bytes = (base.with_entities(
        func.coalesce(func.sum(model.bytes), 0))
        .filter(model.app_label.like("Unknown%")).scalar() or 0)
    collectors = db.query(TrafficCollector).order_by(
        TrafficCollector.name).all()
    return {
        "total_bytes": total_bytes, "total_packets": total_packets,
        "total_flows": total_flows, "rollup_rows": row_count,
        "unknown_app_bytes": int(unknown_bytes or 0),
        "top_talkers": [{
            "src_ip": ip,
            "device_id": str(dev_id) if dev_id else None,
            "device_name": (devices.get(str(dev_id)) if dev_id else None),
            "bytes": int(b or 0), "flow_count": int(f or 0),
        } for ip, dev_id, b, f in talkers],
        # 1.30.8: top_apps/top_domains MUST carry flow_count and share
        # — the frontend TrafficApp/TrafficDomain types promise both
        # and the Applications/Domains tabs render flow_count with
        # toLocaleString(), so omitting them crashed the page
        # (ErrorBoundary) as soon as the aggregator produced rows.
        # share is bytes / total bytes in the window (0 when empty);
        # flow_count is the summed rollup flow_count, never invented.
        "top_apps": [{
            "app_label": label, "app_source": src,
            "bytes": int(b or 0), "flow_count": int(f or 0),
            "share": (int(b or 0) / total_bytes) if total_bytes else 0.0,
        } for label, src, b, f in apps],
        "top_domains": [{
            "domain": dom, "domain_source": src, "bytes": int(b or 0),
            "flow_count": int(f or 0),
            "share": (int(b or 0) / total_bytes) if total_bytes else 0.0,
        } for dom, src, b, f in domains],
        "series": [{
            "bucket": (bk.isoformat() if hasattr(bk, "isoformat") else str(bk)),
            "bytes": int(b or 0),
        } for bk, b in series_rows],
        "collectors": [{
            "id": str(c.id), "name": c.name, "kind": c.kind,
            "status": c.status,
            "last_seen_at": c.last_seen_at.isoformat() if c.last_seen_at else None,
            "flows_received": int(c.flows_received or 0),
        } for c in collectors],
    }


def device_traffic(db, device_id, *, start=None, end=None) -> dict:
    """Per-host traffic for a device page (§5.2): top apps, top
    destinations (with domains where known), bytes in/out, series.
    A device with no flows says so plainly (the caller renders
    'No traffic seen in this period')."""
    from backend.app.models import Device as _Device
    device = db.query(_Device).filter(_Device.id == device_id).first()
    if device is None:
        return {"found": False}
    ip = device.ip
    model, bucket_col = _range_model(start, end)
    bucket_attr = getattr(model, bucket_col)
    out_q = db.query(model).filter(model.src_ip == ip)
    in_q = db.query(model).filter(model.dst_ip == ip)
    if start is not None:
        out_q = out_q.filter(bucket_attr >= start)
        in_q = in_q.filter(bucket_attr >= start)
    if end is not None:
        out_q = out_q.filter(bucket_attr < end)
        in_q = in_q.filter(bucket_attr < end)
    bytes_out = int(out_q.with_entities(
        func.coalesce(func.sum(model.bytes), 0)).scalar() or 0)
    bytes_in = int(in_q.with_entities(
        func.coalesce(func.sum(model.bytes), 0)).scalar() or 0)
    flows_out = int(out_q.with_entities(
        func.coalesce(func.sum(model.flow_count), 0)).scalar() or 0)
    flows_in = int(in_q.with_entities(
        func.coalesce(func.sum(model.flow_count), 0)).scalar() or 0)
    apps = (out_q.with_entities(
        model.app_label, model.app_source,
        func.coalesce(func.sum(model.bytes), 0).label("b"),
        func.coalesce(func.sum(model.flow_count), 0).label("f"))
        .group_by(model.app_label, model.app_source)
        .order_by(func.sum(model.bytes).desc()).limit(10).all())
    dests = (out_q.with_entities(
        model.dst_ip, model.domain, model.domain_source,
        func.coalesce(func.sum(model.bytes), 0).label("b"))
        .group_by(model.dst_ip, model.domain, model.domain_source)
        .order_by(func.sum(model.bytes).desc()).limit(10).all())
    series_rows = (out_q.with_entities(
        bucket_attr, func.coalesce(func.sum(model.bytes), 0).label("b"))
        .group_by(bucket_attr).order_by(bucket_attr).all())
    return {
        "found": True, "device_id": str(device.id), "ip": ip,
        "hostname": device.hostname,
        "bytes_in": bytes_in, "bytes_out": bytes_out,
        "total_bytes": bytes_in + bytes_out,
        "flows_in": flows_in, "flows_out": flows_out,
        "total_flows": flows_in + flows_out,
        # 1.30.8: same TrafficApp shape as overview() — flow_count
        # and share (of this device's outbound bytes) included so a
        # future render of these rows cannot hit the missing-field
        # crash the Applications tab hit.
        "top_apps": [{"app_label": a, "app_source": s,
                      "bytes": int(b or 0), "flow_count": int(f or 0),
                      "share": (int(b or 0) / bytes_out)
                      if bytes_out else 0.0}
                     for a, s, b, f in apps],
        "top_destinations": [{
            "dst_ip": d, "domain": dom, "domain_source": ds,
            "bytes": int(b or 0),
        } for d, dom, ds, b in dests],
        "series": [{
            "bucket": (bk.isoformat() if hasattr(bk, "isoformat") else str(bk)),
            "bytes": int(b or 0),
        } for bk, b in series_rows],
    }


# --- unidentified devices (§5.2, review-first) ------------------------------

def get_ignored_ips(db) -> set[str]:
    """IPs the design chose to ignore in the unidentified-devices list
    (traffic_meta 'ignored_ips'). Never raises."""
    raw = get_meta(db, "ignored_ips") or []
    if isinstance(raw, dict):
        raw = raw.get("ips") or []
    if not isinstance(raw, list):
        return set()
    return {str(x) for x in raw if x}


def set_ignored_ips(db, ips) -> None:
    set_meta(db, "ignored_ips", {"ips": sorted(set(str(x) for x in ips))})


def _unidentified_query(db, start, end):
    """Rollup rows whose src_ip has NO inventory device (anti-join
    in SQL, 1.35.3 — was: load every device IP + top-200 talkers,
    filter in Python, so a quiet unidentified host never appeared
    and the overview count was capped/biased)."""
    from sqlalchemy import select as _select
    known = _select(Device.ip).where(Device.ip.isnot(None))
    q = (db.query(TrafficRollup5m)
         .filter(TrafficRollup5m.bucket_5m >= start,
                 TrafficRollup5m.bucket_5m < end,
                 ~TrafficRollup5m.src_ip.in_(known)))
    ignored = get_ignored_ips(db)
    if ignored:
        q = q.filter(~TrafficRollup5m.src_ip.in_(sorted(ignored)))
    return q


def unidentified_count(db, *, start=None, end=None) -> int:
    """Distinct unidentified src IPs in range (anti-join count)."""
    if start is None:
        start = _now() - timedelta(days=7)
    if end is None:
        end = _now()
    q = _unidentified_query(db, start, end)
    return int(q.with_entities(
        func.count(func.distinct(TrafficRollup5m.src_ip))).scalar() or 0)


def unidentified_devices(db, *, start=None, end=None, limit=50) -> list[dict]:
    """IPs that appear in flows but are not in inventory (§5.2):
    IP, first/last seen, bytes, top ports. Derived from the
    5-minute rollups — never auto-added to inventory (the ARP-sync
    rule). Ignored IPs (traffic_meta) are excluded. 1.35.3:
    anti-join + one batched top-ports query (was N+1 per IP)."""
    if start is None:
        start = _now() - timedelta(days=7)
    if end is None:
        end = _now()
    base = _unidentified_query(db, start, end)
    rows = (base.with_entities(
        TrafficRollup5m.src_ip,
        func.coalesce(func.sum(TrafficRollup5m.bytes), 0).label("b"),
        func.min(TrafficRollup5m.first_seen).label("first"),
        func.max(TrafficRollup5m.last_seen).label("last"))
        .group_by(TrafficRollup5m.src_ip)
        .order_by(func.sum(TrafficRollup5m.bytes).desc())
        .limit(limit).all())
    ips = [r[0] for r in rows]
    ports_by_ip: dict[str, list] = {}
    if ips:
        port_rows = (db.query(
            TrafficRollup5m.src_ip, TrafficRollup5m.dst_port,
            func.coalesce(func.sum(TrafficRollup5m.bytes), 0).label("b"))
            .filter(TrafficRollup5m.bucket_5m >= start,
                    TrafficRollup5m.bucket_5m < end,
                    TrafficRollup5m.src_ip.in_(ips),
                    TrafficRollup5m.dst_port.isnot(None))
            .group_by(TrafficRollup5m.src_ip, TrafficRollup5m.dst_port)
            .order_by(TrafficRollup5m.src_ip,
                      func.sum(TrafficRollup5m.bytes).desc()).all())
        for ip, port, _b in port_rows:
            lst = ports_by_ip.setdefault(ip, [])
            if len(lst) < 3:
                lst.append(int(port))
    return [{
        "ip": ip, "bytes": int(b or 0),
        "first_seen": first.isoformat() if first else None,
        "last_seen": last.isoformat() if last else None,
        "top_ports": ports_by_ip.get(ip, []),
    } for ip, b, first, last in rows]


# --- collectors (§2.4: per-collector token auth) -----------------------------

def hash_collector_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_collector_token() -> str:
    """A fresh token (shown once — only the hash is stored)."""
    return secrets.token_urlsafe(32)


def verify_collector_token(db, token: str | None):
    """The collector row for a token, or None. Constant-time
    comparison; a missing/empty token never matches."""
    if not token:
        return None
    rows = db.query(TrafficCollector).filter(
        TrafficCollector.token_hash.isnot(None)).all()
    for row in rows:
        if hmac.compare_digest(row.token_hash or "",
                               hash_collector_token(token)):
            return row
    return None


def validate_collect_rows(rows) -> list[dict]:
    """Validate a POST /traffic/collect batch. A batch that fails
    validation is rejected WHOLE with the offending row named, never
    partially applied (§2.4). Returns normalised rows."""
    if not isinstance(rows, list) or not rows:
        raise ValueError("rows must be a non-empty list")
    if len(rows) > 5000:
        raise ValueError("batch too large — at most 5000 rows per request")
    out = []
    for i, raw in enumerate(rows):
        if not isinstance(raw, dict):
            raise ValueError(f"row {i}: not an object")
        bucket = raw.get("bucket_5m")
        try:
            bucket_dt = datetime.fromisoformat(str(bucket))
        except (TypeError, ValueError):
            raise ValueError(f"row {i}: bucket_5m must be an ISO timestamp")
        if bucket_dt.minute % 5 or bucket_dt.second or bucket_dt.microsecond:
            raise ValueError(f"row {i}: bucket_5m must align to a 5-minute boundary")
        src_ip = str(raw.get("src_ip") or "").strip()
        dst_ip = raw.get("dst_ip")
        dst_ip = str(dst_ip).strip() if dst_ip else None
        try:
            ipaddress.ip_address(src_ip)
            if dst_ip:
                ipaddress.ip_address(dst_ip)
        except ValueError:
            raise ValueError(f"row {i}: src_ip/dst_ip must be valid IPs")
        try:
            dst_port = raw.get("dst_port")
            dst_port = int(dst_port) if dst_port is not None else None
            protocol = raw.get("protocol")
            protocol = int(protocol) if protocol is not None else None
            nbytes = int(raw.get("bytes") or 0)
            npackets = int(raw.get("packets") or 0)
            flow_count = int(raw.get("flow_count") or 0)
        except (TypeError, ValueError):
            raise ValueError(f"row {i}: dst_port/protocol/bytes/packets/flow_count must be integers")
        if nbytes < 0 or npackets < 0 or flow_count < 0:
            raise ValueError(f"row {i}: bytes/packets/flow_count must not be negative")
        if dst_port is not None and not 0 <= dst_port <= 65535:
            raise ValueError(f"row {i}: dst_port must be 0-65535")
        ownership = str(raw.get("ownership") or "unknown").strip().lower()
        if ownership not in ("internal", "outbound", "inbound", "unknown"):
            raise ValueError(f"row {i}: ownership must be internal, outbound, inbound or unknown")
        first_seen = raw.get("first_seen") or bucket_dt.isoformat()
        last_seen = raw.get("last_seen") or bucket_dt.isoformat()
        try:
            first_dt = datetime.fromisoformat(str(first_seen))
            last_dt = datetime.fromisoformat(str(last_seen))
        except (TypeError, ValueError):
            raise ValueError(f"row {i}: first_seen/last_seen must be ISO timestamps")
        out.append({
            "bucket_5m": bucket_dt,
            "src_ip": src_ip, "dst_ip": dst_ip,
            "dst_port": dst_port, "protocol": protocol,
            "src_device_id": None, "dst_device_id": None,
            "ownership": ownership,
            "app_label": str(raw.get("app_label") or "Unknown")[:255],
            "app_source": str(raw.get("app_source") or "port_guess")[:20],
            "domain": (str(raw.get("domain"))[:255]
                       if raw.get("domain") else None),
            "domain_source": (str(raw.get("domain_source"))[:20]
                              if raw.get("domain_source") else None),
            "bytes": nbytes, "packets": npackets,
            "flow_count": flow_count,
            "first_seen": first_dt, "last_seen": last_dt,
        })
    return out


def apply_collect_batch(db, collector: TrafficCollector, rows: list[dict]) -> dict:
    """Upsert a validated batch under one collector id. The caller
    owns validation (validate_collect_rows) — this only writes."""
    values = []
    for r in rows:
        v = dict(r)
        v["collector_id"] = collector.id
        values.append(v)
    upsert_5m_rollups(db, values)
    collector.last_seen_at = _now()
    collector.flows_received = int(collector.flows_received or 0) + len(values)
    collector.status = "active"
    db.commit()
    return {"rows": len(values), "collector": collector.name}


# --- executive one-liner (§5.3) ----------------------------------------------

def traffic_exec_summary(db, *, start=None, end=None) -> dict:
    """The executive report's one line (§5.3): busiest device (name
    + GB), top application, known-bad addresses seen in traffic
    (misp-ioc findings whose text says they were seen in traffic
    flows) with the critical count. Counts and names only — no IPs
    in the executive tier (the 1.30.1 D7 rule)."""
    if start is None:
        end = end or _now()
        start = end - timedelta(days=7)
    model, bucket_col = _range_model(start, end)
    bucket_attr = getattr(model, bucket_col)
    base = db.query(model)
    if start is not None:
        base = base.filter(bucket_attr >= start)
    if end is not None:
        base = base.filter(bucket_attr < end)
    top = (base.with_entities(
        model.src_ip, model.src_device_id,
        func.coalesce(func.sum(model.bytes), 0).label("b"))
        .group_by(model.src_ip, model.src_device_id)
        .order_by(func.sum(model.bytes).desc()).first())
    top_app = (base.with_entities(
        model.app_label,
        func.coalesce(func.sum(model.bytes), 0).label("b"))
        .group_by(model.app_label)
        .order_by(func.sum(model.bytes).desc()).first())
    busiest = None
    busiest_gb = 0.0
    if top is not None:
        ip, dev_id, b = top
        busiest_gb = round(int(b or 0) / 1024 ** 3, 2)
        if dev_id:
            dev = db.query(Device).filter(Device.id == dev_id).first()
            busiest = (dev.hostname or ip) if dev else ip
        else:
            busiest = ip
    from backend.app.models import VulnerabilityFinding
    ioc_q = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.source == "misp-ioc",
        VulnerabilityFinding.archived == False,  # noqa: E712
        VulnerabilityFinding.description.like("%traffic flows%"))
    ioc_total = ioc_q.count()
    ioc_critical = ioc_q.filter(
        VulnerabilityFinding.severity == "critical").count()
    return {
        "busiest_device": busiest, "busiest_gb": busiest_gb,
        "top_application": (top_app[0] if top_app is not None else None),
        "ioc_flow_matches": int(ioc_total),
        "ioc_flow_critical": int(ioc_critical),
    }
