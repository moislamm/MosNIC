"""Syslog / SIEM streaming (1.12.0, Alembic 0032).

MosNIC events stream to a SIEM as syslog: two disjoint channels
(events from ``deliver_event_notifications`` + audit from
``write_audit``) sharing one formatter and one sender, so no event
is ever sent twice. Formats: RFC 3164, RFC 5424 (structured data
only with a user-supplied IANA PEN — MosNIC has none — otherwise
the 5424 envelope carries a JSON MSG), CEF, and JSON over RFC 5424.
Transports: UDP / TCP (RFC 6587 octet counting) / TLS, via a small
dedicated sender using raw sockets + ``ssl`` — NOT stdlib
``SysLogHandler`` (no TLS, no 5424 structured data, newline
framing many receivers mishandle).

Hard rule (brief §3.2): a SIEM outage must NEVER block scans or
the app. Producers only enqueue a Celery task (``deliver_syslog``)
and return; enqueue failure is logged and swallowed. Delivery
retries 3 times (30s / 60s / 120s), then the failure is recorded
in ``syslog_deliveries`` and surfaced in Settings. The queue is
bounded: dispatch refuses to enqueue when a destination has
``syslog_max_queued`` (default 10,000) messages pending, logs a
warning, writes a ``syslog_queue_overflow`` audit row, and drops
the new message.

No secrets in any message — by construction (formatters build
from a named field list, never by dumping a row or a config dict)
plus a scrubber over the finished message (§6). Delivery logs
record destination, event, byte count and result only — never a
full message (the Telegram-precedent test case).
"""
from __future__ import annotations

import json
import logging
import re
import socket
import ssl
from datetime import datetime, timezone

logger = logging.getLogger("mosnic.syslog")

# --- Limits (brief §2.5) -------------------------------------------
MAX_3164_BYTES = 1024
MAX_MSG_BYTES = 8192
DEFAULT_MAX_QUEUED = 10000
RESPONSE_SNIPPET_LEN = 500
# Delivery retries (brief §3.2): 3 attempts, backoff 30s / 60s /
# 120s — mirroring deliver_webhook.
MAX_ATTEMPTS = 3

# The 5424 structured-data ID is shown only when the user supplies
# a PEN (brief §2.2). MosNIC has no IANA PEN and must not apply for
# one on the user's behalf.
SD_ID_TEMPLATE = "mosnic@{pen}"

# --- Severity mapping (brief §2.4) ----------------------------------
# (syslog severity, CEF 0-10). Mapped from the event, not just from
# the audit row's severity (which is almost always the default
# "info").
_SEVERITY_BY_EVENT = {
    "critical_finding": (2, 10),
    "scan_failed": (3, 8),
    "scheduled_scan_failed": (3, 8),
    "engine_run_failed": (3, 8),
    "master_scan_failed": (3, 8),
    "login_locked": (3, 8),
    "rogue_device": (4, 5),
    "login_failed": (4, 5),
    "login_totp_failed": (4, 5),
    "scan_completed": (6, 1),
    "engine_run_completed": (6, 1),
    "master_scan_completed": (6, 1),
    "login": (6, 1),
    "logout": (6, 1),
    "syslog_test": (6, 1),
}
_AUDIT_SEVERITY = {"error": (3, 8), "warning": (4, 5), "info": (6, 1)}

# Audit actions that are bulk deletes (warning, not info) even
# though their audit severity is the default "info".
_BULK_DELETE_PREFIXES = (
    "scans_bulk_deleted", "scans_purged", "devices_bulk_deleted",
    "devices_purged", "findings_bulk_deleted", "findings_purged",
    "reports_bulk_deleted", "logs_purged",
)


def syslog_severity(event: str, payload: dict | None = None,
                    audit_severity: str | None = None) -> tuple[int, int]:
    """(syslog severity, CEF 0-10) for an event (brief §2.4)."""
    p = payload or {}
    if event == "vulnerability_found":
        sev = str(p.get("severity") or "").lower()
        if sev == "critical":
            return (2, 10)
        if sev == "high":
            return (3, 8)
        return (6, 1)
    if event == "pentest_finding":
        sev = str(p.get("severity") or "").lower()
        if sev == "critical":
            return (2, 10)
        if sev == "high":
            return (3, 8)
        return (4, 5)
    if event in _SEVERITY_BY_EVENT:
        return _SEVERITY_BY_EVENT[event]
    sev = str(audit_severity).lower() if audit_severity else None
    # A bulk delete is a warning by rule even though its audit
    # severity is the default "info" — but an explicit error/warning
    # on the row still wins (it was set deliberately).
    if event.startswith(_BULK_DELETE_PREFIXES) and sev in (None, "info"):
        return (4, 5)
    if sev in _AUDIT_SEVERITY:
        return _AUDIT_SEVERITY[sev]
    return (6, 1)


# --- Audit categories (brief §1.2) ----------------------------------
# Derived from the action prefix at format time — no schema change
# to audit_logs. Anything unmapped falls back to "system" so it is
# still delivered to a destination subscribed to all categories.
_AUDIT_CATEGORY_PREFIXES = (
    ("auth", ("login", "login_failed", "login_locked", "login_totp_",
              "login_radius", "logout", "change_password", "totp_")),
    ("config", ("settings_updated", "my_settings_updated", "branding_",
                "radius_test", "netbox_test", "webhook_", "target_preset_",
                "asset_class_", "tag_", "notification_setting_",
                "syslog_", "arp_source_")),
    ("scans", ("scan_created", "scan_cancelled", "scan_deleted",
               "scan_restarted", "scan_archived", "scan_restored",
               "scans_bulk_", "scans_purged")),
    ("inventory", ("device_", "devices_bulk_", "devices_purged",
                   "findings_bulk_", "findings_purged", "report_",
                   "reports_bulk_", "profiles_bulk_")),
    ("users", ("user_", "role_", "api_key_")),
    ("system", ("upgrade_", "rollback_", "snapshot_", "vuln_data_",
                "msf_image_", "exposure_check_run", "logs_purged",
                "setup_completed")),
)


def audit_category(action: str) -> str:
    """Category bucket for an audit action (brief §1.2)."""
    action = str(action or "")
    for category, prefixes in _AUDIT_CATEGORY_PREFIXES:
        for prefix in prefixes:
            if action == prefix.rstrip("_") or action.startswith(prefix):
                return category
    return "system"


# --- Event normalisation (§1.4) --------------------------------------
# Every message carries these fields; per-event extras are the
# payload fields the producers already define. The formatter never
# dumps a whole DB row or a settings dict — fields are picked by
# name here.

_COMMON_FIELDS = (
    "scan_id", "run_id", "device_id", "finding_id", "targets",
    "resolved_targets", "status", "outcome", "hosts", "ports",
    "new_hosts", "duration_s", "host", "port", "protocol", "name",
    "severity", "template_id", "reference", "description",
    "remediation", "ip", "hostname", "mac_address", "first_seen",
    "schedule_name", "error", "engine", "scan_url", "message",
    "counts", "mode", "has_failures",
)

# Human-readable one-liners per event (the MSG / msg field).
_EVENT_MESSAGES = {
    "scan_completed": lambda p: (
        f"Scan completed: {p.get('hosts', '—')} hosts, "
        f"{p.get('ports', '—')} open ports"),
    "scan_failed": lambda p: f"Scan failed: {p.get('error', '—')}",
    "scheduled_scan_failed": lambda p: (
        f"Scheduled scan failed: {p.get('schedule_name', p.get('name', 'schedule'))}"),
    "engine_run_completed": lambda p: (
        f"Engine run completed: {p.get('engine', '—')}"),
    "engine_run_failed": lambda p: (
        f"Engine run failed: {p.get('engine', '—')}: {p.get('error', '—')}"),
    "vulnerability_found": lambda p: (
        f"Vulnerability found: {p.get('name', 'finding')} "
        f"({p.get('severity', '')}) on {p.get('host', '—')}"),
    "critical_finding": lambda p: (
        f"Critical finding: {p.get('name', 'finding')} on {p.get('host', '—')}"),
    "pentest_finding": lambda p: (
        f"Pen-test finding: {p.get('name', 'finding')} "
        f"({p.get('severity', '')}) on {p.get('host', '—')}"),
    "rogue_device": lambda p: (
        f"Rogue device discovered: {p.get('ip', p.get('host', '—'))}"),
    "syslog_test": lambda p: "MosNIC syslog test event",
}


def build_event(event: str, payload: dict | None = None, *,
                channel: str = "events", category: str | None = None,
                user: str | None = None, src_ip: str | None = None,
                audit_severity: str | None = None,
                timestamp: datetime | None = None,
                hostname: str = "mosnic", version: str = "") -> dict:
    """Normalise one event into the §1.4 field set. `payload` is the
    producer's dict (scan counts, finding fields, ...); only the
    named fields below are carried — everything else is dropped, so
    a secret can never ride along as an extra payload key."""
    p = dict(payload or {})
    sev, cef_sev = syslog_severity(event, p, audit_severity)
    if category is None:
        category = "event" if channel == "events" else audit_category(event)
    out = {
        "event": event,
        "channel": channel,
        "category": category,
        "severity": sev,
        "cef_severity": cef_sev,
        "user": user if user is not None else p.get("user") or p.get("username"),
        "src_ip": src_ip if src_ip is not None else p.get("src_ip"),
        "timestamp": (timestamp or datetime.now(timezone.utc)),
        "hostname": hostname,
        "version": version,
    }
    for key in _COMMON_FIELDS:
        # "severity" is already the mapped (syslog severity, CEF)
        # int pair — a payload severity string ("critical") must
        # never overwrite it (it is rendered by name in JSON/CEF).
        if key == "severity":
            continue
        if key in p and p[key] is not None:
            out[key] = p[key]
    # The entity is the thing the event is about: scan/run/device/
    # finding UUID, always the UUID, never a display name alone.
    entity = (out.get("scan_id") or out.get("run_id") or out.get("device_id")
              or out.get("finding_id"))
    if entity is not None:
        out["entity"] = str(entity)
    if "message" not in out:
        fn = _EVENT_MESSAGES.get(event)
        out["message"] = fn(p) if fn else f"MosNIC event: {event}"
    return out


# --- Timestamps ---------------------------------------------------------
_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def _ts_3164(ts: datetime) -> str:
    """`Mmm dd hh:mm:ss` — no year, no timezone (RFC 3164)."""
    ts = ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    return f"{_MONTHS[ts.month - 1]} {ts.day:2d} {ts.hour:02d}:{ts.minute:02d}:{ts.second:02d}"


def _ts_3339(ts: datetime) -> str:
    """RFC 3339 with milliseconds, UTC."""
    ts = ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
    return ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z"


def _priority(facility: int, severity: int) -> int:
    return int(facility) * 8 + int(severity)


def _severity_name(sev: int) -> str:
    return {0: "emergency", 1: "alert", 2: "critical", 3: "error",
            4: "warning", 5: "notice", 6: "info", 7: "debug"}.get(sev, "info")


def _flat(value) -> str:
    """A pair value: lists become comma-joined, everything else str."""
    if isinstance(value, (list, tuple)):
        return ",".join(str(v) for v in value)
    return str(value)


def _pairs_3164(ev: dict) -> list[tuple[str, str]]:
    """Key=value pairs for the 3164 body, in the brief §2.1 order:
    the event name is the first token (not a pair), then scan (the
    scan_id, aliased — the brief's example uses `scan=`), targets,
    hosts, ports, new_hosts, duration_s, user, outcome, then the
    other present fields. Severity is NOT a pair (it is already in
    the priority), hostname is NOT a pair (it is in the header),
    version is NOT a pair, and entity is NOT a pair (it duplicates
    the scan/run/device id already listed)."""
    pairs = []
    for key in ("scan_id", "targets", "hosts", "ports", "new_hosts",
                "duration_s", "user", "outcome", "run_id", "device_id",
                "finding_id", "host", "port", "protocol", "name",
                "template_id", "reference", "error", "engine", "mode",
                "schedule_name", "src_ip", "ip", "mac_address"):
        if key in ev and ev[key] is not None:
            name = "scan" if key == "scan_id" else key
            pairs.append((name, _flat(ev[key])))
    return pairs


def _pairs_sd(ev: dict) -> list[tuple[str, str]]:
    """Structured-data pairs for 5424, in the brief §2.1 order:
    event, category, severity (name), user, scan_id, targets,
    hosts, ports, new_hosts, duration_s, outcome, version, then
    the other present fields. Hostname is NOT a pair (it is in the
    header) and entity is NOT a pair (it duplicates an id already
    listed). Description is NOT a pair — long text belongs in the
    MSG / JSON, not in structured data."""
    pairs = [("event", str(ev["event"])),
             ("category", str(ev["category"])),
             ("severity", _severity_name(ev["severity"]))]
    if ev.get("user"):
        pairs.append(("user", str(ev["user"])))
    for key in ("scan_id", "targets", "hosts", "ports", "new_hosts",
                "duration_s", "outcome", "version"):
        if key in ev and ev[key] is not None:
            pairs.append((key, _flat(ev[key])))
    for key in ("run_id", "device_id", "finding_id", "host", "port",
                "protocol", "name", "template_id", "reference",
                "error", "engine", "mode", "schedule_name", "src_ip",
                "ip", "mac_address"):
        if key in ev and ev[key] is not None:
            pairs.append((key, _flat(ev[key])))
    return pairs


def _json_msg(ev: dict) -> str:
    """The JSON MSG, field order per the brief §2.1 example:
    event, category, severity (name), user, scan_id, targets,
    hosts, ports, new_hosts, duration_s, outcome, version,
    message, then per-event extras. Timestamp and hostname are NOT
    in the JSON — they are in the 5424 envelope around it — and
    entity is NOT in it (it duplicates an id already listed).
    Keys are in insertion order (not sorted), matching the brief."""
    data: dict = {"event": ev["event"], "category": ev["category"],
                  "severity": _severity_name(ev["severity"])}
    if ev.get("user"):
        data["user"] = ev["user"]
    for key in ("scan_id", "targets", "hosts", "ports", "new_hosts",
                "duration_s", "outcome", "version"):
        if key in ev and ev[key] is not None:
            data[key] = ev[key]
    data["message"] = ev.get("message")
    for key in _COMMON_FIELDS:
        if key in ("severity", "scan_id", "targets", "hosts", "ports",
                   "new_hosts", "duration_s", "outcome", "version",
                   "message", "timestamp", "hostname", "entity"):
            continue
        if key in ev and ev[key] is not None:
            data[key] = ev[key]
    if ev.get("src_ip"):
        data["src_ip"] = ev["src_ip"]
    return json.dumps(data, default=str)


def _truncate_3164(header: str, first: str,
                   pairs: list[tuple[str, str]]) -> str:
    """Cap a 3164 message at 1024 bytes total (brief §2.5): truncate
    the longest value first (values may contain spaces, so the
    truncation works on the pairs, not on whitespace — the leading
    event token is never truncated), then hard-truncate with
    [truncated]."""
    def _render(prs):
        body = first
        if prs:
            body += " " + " ".join(f"{k}={v}" for k, v in prs)
        return header + body

    full = _render(pairs)
    if len(full.encode("utf-8")) <= MAX_3164_BYTES:
        return full
    truncated = False
    work = [[k, v] for k, v in pairs]
    for _ in range(40):
        if len(_render(work).encode("utf-8")) <= MAX_3164_BYTES:
            break
        longest = max(range(len(work)),
                      key=lambda i: len(str(work[i][1]).encode("utf-8")))
        if len(str(work[longest][1])) <= 8:
            break
        truncated = True
        work[longest][1] = str(work[longest][1])[:len(str(work[longest][1])) // 2]
    full = _render(work)
    encoded = full.encode("utf-8")
    if len(encoded) > MAX_3164_BYTES:
        truncated = True
        suffix = " [truncated]"
        allowed = MAX_3164_BYTES - len(suffix.encode("utf-8"))
        full = encoded[:allowed].decode("utf-8", errors="ignore") + suffix
    elif truncated:
        # Values were shortened to fit: say so, staying in budget.
        suffix = " [truncated]"
        encoded = full.encode("utf-8")
        if len(encoded) + len(suffix.encode("utf-8")) > MAX_3164_BYTES:
            allowed = MAX_3164_BYTES - len(suffix.encode("utf-8"))
            full = encoded[:allowed].decode("utf-8", errors="ignore") + suffix
        else:
            full = full + suffix
    return full


def _cap_bytes(text: str, *, truncated_flag: str = "") -> str:
    """Cap a 5424 / CEF / JSON message at 8 KiB (brief §2.5). The
    caller inserts the truncation marker into its own structure;
    this is the byte-level backstop."""
    encoded = text.encode("utf-8")
    if len(encoded) <= MAX_MSG_BYTES:
        return text
    return encoded[:MAX_MSG_BYTES].decode("utf-8", errors="ignore")


# --- Formatters ---------------------------------------------------------

def format_3164(ev: dict, facility: int) -> bytes:
    """RFC 3164 (BSD syslog): <PRI>Mmm dd hh:mm:ss HOST MosNIC:
    EVENT k=v k=v ... — 1024-byte total limit. The body is the
    brief §2.1 shape: the event name first, then the pairs."""
    pri = _priority(facility, ev["severity"])
    header = f"<{pri}>{_ts_3164(ev['timestamp'])} {ev['hostname']} MosNIC: "
    return _truncate_3164(header, str(ev["event"]),
                           _pairs_3164(ev)).encode("utf-8")


def format_5424(ev: dict, facility: int, pen: str | None = None) -> bytes:
    """RFC 5424: <PRI>1 TIMESTAMP HOSTNAME MosNIC - MSGID SD MSG.
    With a user-supplied PEN the fields go in structured data
    ([mosnic@PEN ...]) and MSG is the human sentence; without a PEN
    SD is `-` and MSG is the JSON object (brief §2.2 — the honest
    form, identical to the `json` format)."""
    pri = _priority(facility, ev["severity"])
    ts = _ts_3339(ev["timestamp"])
    if pen:
        sd = "[mosnic@" + str(pen) + " " + " ".join(
            f'{k}="{str(v).replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}"'
            for k, v in _pairs_sd(ev)) + "]"
        msg = str(ev.get("message") or "")
    else:
        sd = "-"
        msg = _json_msg(ev)
    text = (f"<{pri}>1 {ts} {ev['hostname']} MosNIC - {ev['event']} "
            f"{sd} {msg}")
    return _cap_bytes(text).encode("utf-8")


def format_json(ev: dict, facility: int) -> bytes:
    """JSON over RFC 5424: the 5424 envelope with SD `-` and a JSON
    MSG — the format for Elastic / Splunk (brief §2.2)."""
    pri = _priority(facility, ev["severity"])
    ts = _ts_3339(ev["timestamp"])
    text = (f"<{pri}>1 {ts} {ev['hostname']} MosNIC - {ev['event']} - "
            f"{_json_msg(ev)}")
    return _cap_bytes(text).encode("utf-8")


def format_cef(ev: dict, facility: int) -> bytes:
    """CEF (Common Event Format) as the syslog MSG inside a 5424
    envelope (brief §2.1: CEF is normally sent as the syslog MSG
    with a 3164 or 5424 header in front of it — the 5424 envelope
    is used here because it carries a year + MSGID)."""
    pri = _priority(facility, ev["severity"])
    ts = _ts_3339(ev["timestamp"])
    name = str(ev.get("message") or ev["event"])
    # CEF header fields must not contain a bare | or \ — escape them.
    def _esc(value: str) -> str:
        return (str(value).replace("\\", "\\\\").replace("|", "\\|")
                .replace("=", "\\="))
    # Extensions in the brief §2.1 order: src, duser, msg, cnt,
    # cn1 + label, cs1 + label, outcome. src is the actor IP when
    # known, else the scan targets (the brief's example puts the
    # target network in src for scan_completed). cs1 is the scan id
    # ("Scan ID") when there is one, else the entity id.
    extensions = []
    src = ev.get("src_ip")
    if not src and ev.get("targets"):
        targets = ev["targets"]
        src = (",".join(str(t) for t in targets)
               if isinstance(targets, (list, tuple)) else str(targets))
    if src:
        extensions.append(f"src={_esc(src)}")
    if ev.get("user"):
        extensions.append(f"duser={_esc(ev['user'])}")
    extensions.append(f"msg={_esc(ev.get('message') or '')}")
    if ev.get("hosts") is not None:
        extensions.append(f"cnt={ev['hosts']}")
    if ev.get("ports") is not None:
        extensions.append(f"cn1={ev['ports']} cn1Label=Open ports")
    if ev.get("scan_id"):
        extensions.append(f"cs1={_esc(ev['scan_id'])} cs1Label=Scan ID")
    elif ev.get("entity"):
        extensions.append(f"cs1={_esc(ev['entity'])} cs1Label=Entity ID")
    if ev.get("outcome"):
        extensions.append(f"outcome={_esc(ev['outcome'])}")
    cef = (f"CEF:0|MosNIC|MosNIC|{ev.get('version') or ''}|{ev['event']}|"
           f"{_esc(name)}|{ev['cef_severity']}|" + " ".join(extensions))
    text = (f"<{pri}>1 {ts} {ev['hostname']} MosNIC - {ev['event']} - "
            f"{cef}")
    return _cap_bytes(text).encode("utf-8")


FORMATTERS = {
    "rfc3164": format_3164,
    "rfc5424": format_5424,
    "cef": format_cef,
    "json": format_json,
}


def format_message(ev: dict, fmt: str, facility: int,
                   pen: str | None = None) -> bytes:
    """Format one normalised event for a destination (brief §2)."""
    fn = FORMATTERS.get(fmt)
    if fn is None:
        raise ValueError(f"unknown syslog format: {fmt!r}")
    if fmt == "rfc5424":
        return fn(ev, facility, pen)
    return fn(ev, facility)


# --- Scrubber (§6) -------------------------------------------------------
# Regexes for secret SHAPES (values are never known in advance):
# Telegram bot tokens, key=value assignments, SNMP communities in
# text. Literal secret VALUES (loaded from settings + webhook rows
# at delivery time) are scrubbed too, when >= 8 chars — a short
# value (e.g. the default community "public") would mangle ordinary
# words if replaced literally.

_SCRUB_PATTERNS = [
    # Telegram bot token: bot<digits>:<35+ chars>
    re.compile(r"bot\d{5,}:[A-Za-z0-9_-]{30,}"),
    # key=value assignments for the usual secret names
    re.compile(r"(?i)(password|passwd|secret|token|api[-_]?key|"
               r"community|private[-_]?key|client[-_]?secret)\s*=\s*"
               r"[^\s\"'\",;]+"),
    # Basic-auth in a URL
    re.compile(r"(?i)(https?://)[^/\s:@]+:[^/\s:@]+@"),
    # Bearer tokens
    re.compile(r"(?i)Bearer\s+[A-Za-z0-9._~+/-]{16,}"),
]

# JSON `"key": "value"` form — the replacement keeps the key and
# redacts only the value, so the JSON stays parseable.
_SCRUB_JSON_VALUE = re.compile(
    r"(?i)(\"(?:password|passwd|secret|token|api[-_]?key|community|"
    r"private[-_]?key|client[-_]?secret)\"\s*:\s*\")[^\"]*(\")")


def scrub_message(text: str, secret_values: list[str] | None = None) -> str:
    """Replace secret shapes and known secret values with
    [redacted]. Never raises — a scrubber failure must not block a
    delivery, it just logs."""
    try:
        out = str(text)
        for pattern in _SCRUB_PATTERNS:
            out = pattern.sub("[redacted]", out)
        out = _SCRUB_JSON_VALUE.sub(r"\1[redacted]\2", out)
        for value in (secret_values or []):
            if value and len(str(value)) >= 8:
                out = out.replace(str(value), "[redacted]")
        return out
    except Exception:
        logger.warning("Syslog scrubber failed; returning unscrubbed text",
                       exc_info=True)
        return str(text)


# --- Settings -----------------------------------------------------------

def load_syslog_settings(db) -> dict:
    """Global syslog settings (brief §5.2): enabled (default False —
    off until the user turns it on), hostname (default "mosnic"),
    pen (None = no structured data in 5424), max_queued (default
    10,000). Missing rows = defaults; a missing settings table
    (tests that never created it) also = defaults."""
    out = {"enabled": False, "hostname": "mosnic",
           "pen": None, "max_queued": DEFAULT_MAX_QUEUED}
    try:
        from ..models import Setting
        rows = db.query(Setting).filter(Setting.key.in_(
            ("syslog_enabled", "syslog_hostname", "syslog_pen",
             "syslog_max_queued"))).all()
        values = {r.key: r.value for r in rows}
    except Exception:
        return out
    if str(values.get("syslog_enabled", "false")).lower() == "true":
        out["enabled"] = True
    hostname = str(values.get("syslog_hostname") or "").strip()
    if hostname:
        out["hostname"] = hostname
    pen = str(values.get("syslog_pen") or "").strip()
    if pen.isdigit():
        out["pen"] = pen
    try:
        out["max_queued"] = max(1, int(values.get("syslog_max_queued")
                                       or DEFAULT_MAX_QUEUED))
    except (TypeError, ValueError):
        pass
    return out


_SECRET_SETTING_KEYS = (
    "telegram_bot_token", "smtp_password", "radius_secret",
    "snmp_community", "snmp_communities", "wmi_password",
    "netbox_token", "nvd_api_key",
)


def load_secret_values(db) -> list[str]:
    """Every stored secret value (settings + webhook HMAC secrets)
    for the scrubber's literal-value pass. Short values (< 8 chars)
    are dropped here — replacing e.g. "public" literally would
    mangle ordinary words. Never raises."""
    values: list[str] = []
    try:
        from ..models import Setting, Webhook
        rows = db.query(Setting).filter(
            Setting.key.in_(_SECRET_SETTING_KEYS)).all()
        for row in rows:
            raw = str(row.value or "")
            if not raw or raw == "********":
                continue
            if row.key == "snmp_communities":
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, list):
                        values.extend(str(v) for v in parsed if v)
                        continue
                except (ValueError, TypeError):
                    pass
                values.extend(p.strip() for p in raw.split(",") if p.strip())
            else:
                values.append(raw)
        for hook in db.query(Webhook).all():
            if getattr(hook, "secret", None):
                values.append(str(hook.secret))
    except Exception:
        logger.warning("Could not load secret values for syslog scrubber",
                       exc_info=True)
    return [v for v in values if v and len(str(v)) >= 8]


# --- Sender (§3.1) -------------------------------------------------------
# Raw sockets + ssl (stdlib, no new dependency). UDP: one datagram,
# fire-and-forget, no retry. TCP: RFC 6587 octet counting
# ("<len> <message>", no trailing newline). TLS: TCP + TLS with
# verification per the destination's tls_verify mode. A certificate
# failure is recorded distinctly as tls_verify_failed and is NEVER
# silently downgraded to plaintext.

def _tls_context(dest):
    mode = str(getattr(dest, "tls_verify", None) or "verify")
    if mode == "insecure":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if mode == "verify_custom_ca":
        return ssl.create_default_context(cadata=getattr(dest, "tls_ca_cert", None) or "")
    return ssl.create_default_context()


def send_bytes(dest, data: bytes, timeout: float = 10) -> tuple[bool, str | None]:
    """Send one framed message to a destination. Returns
    (ok, error): error is None on success, a short string on
    failure ("tls_verify_failed: ..." for certificate failures).
    Never raises, never logs the message."""
    host = str(dest.host)
    port = int(dest.port)
    protocol = str(dest.protocol or "tcp")
    try:
        if protocol == "udp":
            infos = socket.getaddrinfo(host, port, socket.AF_INET,
                                       socket.SOCK_DGRAM)
            if not infos:
                return False, f"cannot resolve {host}"
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.settimeout(timeout)
                sock.sendto(data, infos[0][4])
            finally:
                sock.close()
            return True, None
        raw = socket.create_connection((host, port), timeout=timeout)
        try:
            if protocol == "tls":
                try:
                    raw = _tls_context(dest).wrap_socket(
                        raw, server_hostname=host)
                except ssl.SSLCertVerificationError as e:
                    raw.close()
                    return False, f"tls_verify_failed: {e}"
            # RFC 6587 octet counting: "<len> <message>".
            raw.sendall(str(len(data)).encode("ascii") + b" " + data)
        finally:
            try:
                raw.close()
            except Exception:
                pass
        return True, None
    except ssl.SSLCertVerificationError as e:
        return False, f"tls_verify_failed: {e}"
    except Exception as e:
        return False, str(e)[:RESPONSE_SNIPPET_LEN]


# --- Delivery -----------------------------------------------------------

def _app_version() -> str:
    try:
        from ..version import get_app_version
        return get_app_version()
    except Exception:
        return ""


def deliver_to_destination(db, dest, event: str, payload: dict | None = None,
                           *, channel: str = "events", category: str | None = None,
                           user: str | None = None, src_ip: str | None = None,
                           audit_severity: str | None = None,
                           delivery=None, timeout: float = 10,
                           attempt: int | None = None) -> dict:
    """Format + scrub + send one event to one destination. Used by
    the Celery task and by the synchronous test endpoint. When a
    delivery row is given it is updated (attempts +1, status,
    error). Logs destination, event, byte count and result only —
    never the message.

    Row status rule (found live 2026-11-30, 1.12.0 pass 2): a failed
    attempt marks the row ``failed`` ONLY on the final attempt
    (``attempt`` is the Celery attempt number, 1-based; ``None``
    means a synchronous single attempt, which is final). On a
    non-final failure the row stays ``queued`` with the error
    recorded, so the queue cap (which counts ``queued`` rows) and
    the status endpoint's pending count see retries in flight —
    before this fix the first failure flipped the row to ``failed``
    immediately and the cap could never engage.
    """
    settings = load_syslog_settings(db)
    ev = build_event(event, payload, channel=channel, category=category,
                     user=user, src_ip=src_ip, audit_severity=audit_severity,
                     hostname=settings["hostname"], version=_app_version())
    raw = format_message(ev, dest.format, dest.facility, settings["pen"])
    scrubbed = scrub_message(raw.decode("utf-8", errors="replace"),
                             load_secret_values(db)).encode("utf-8")
    ok, error = send_bytes(dest, scrubbed, timeout=timeout)
    logger.info("Syslog %s -> %s (%s/%s): %s (%d bytes)",
                event, dest.name, dest.protocol, dest.format,
                "sent" if ok else f"failed: {error}", len(scrubbed))
    if delivery is not None:
        try:
            delivery.attempts = int(delivery.attempts or 0) + 1
            if ok:
                delivery.status = "sent"
                delivery.error = None
            elif attempt is None or attempt >= MAX_ATTEMPTS:
                # Final attempt (or a synchronous single attempt):
                # the failure is terminal.
                delivery.status = "failed"
                delivery.error = error or "send failed"
            else:
                # A retry is still coming: stay queued so the cap
                # and the pending count see this message in flight.
                delivery.status = "queued"
                delivery.error = error or "send failed"
            delivery.updated_at = datetime.now(timezone.utc)
            db.commit()
        except Exception:
            db.rollback()
            logger.warning("Could not update syslog delivery row %s",
                           getattr(delivery, "id", "?"))
    return {"status": "sent" if ok else "failed",
            "error": error, "bytes": len(scrubbed)}


def _write_overflow_audit(db, dest, cap: int) -> None:
    """Write the syslog_queue_overflow audit row DIRECTLY (not via
    write_audit) — the overflow path is called from inside the audit
    hook, so going through write_audit would recurse."""
    try:
        from ..models import AuditLog
        db.add(AuditLog(
            action="syslog_queue_overflow", component="syslog",
            severity="warning",
            description=(f"Syslog destination {dest.name}: {cap} messages "
                         f"already queued — new message dropped"),
            username=None, ip_address=None))
        db.commit()
    except Exception:
        db.rollback()
        logger.warning("Could not write syslog_queue_overflow audit row",
                       exc_info=True)


def dispatch_syslog(db, event: str, payload: dict | None = None, *,
                    channel: str = "events", category: str | None = None,
                    user: str | None = None, src_ip: str | None = None,
                    audit_severity: str | None = None) -> dict:
    """Enqueue one ``deliver_syslog`` Celery task per enabled
    destination subscribed to this event (channel + category).
    Mirrors ``dispatch_webhooks``: best-effort, a broker failure is
    logged and never raises into the caller. Each dispatch writes a
    `queued` SyslogDelivery row first (that is what the queue cap
    counts); the task updates it to sent/failed. Returns
    {"dispatched": [delivery ids], "event": ...}."""
    from ..models import SyslogDelivery, SyslogDestination

    # Celery JSON-serialises task args: normalise the payload so a
    # datetime (or any other non-JSON value) can never break the
    # enqueue.
    try:
        payload = json.loads(json.dumps(payload or {}, default=str))
    except Exception:
        payload = {}
    try:
        settings = load_syslog_settings(db)
    except Exception as e:
        logger.warning("Syslog dispatch failed (cannot load settings): %s", e)
        return {"dispatched": [], "event": event}
    if not settings["enabled"]:
        return {"dispatched": [], "event": event}
    try:
        dests = db.query(SyslogDestination).filter(
            SyslogDestination.enabled == True).all()  # noqa: E712
    except Exception as e:
        logger.warning("Syslog dispatch failed (cannot list destinations): %s", e)
        return {"dispatched": [], "event": event}
    cat = category or ("event" if channel == "events" else audit_category(event))
    dispatched: list[str] = []
    for dest in dests:
        if channel not in (dest.channels or []):
            continue
        cats = dest.categories or []
        if cats and cat not in cats:
            continue
        try:
            pending = db.query(SyslogDelivery).filter(
                SyslogDelivery.destination_id == dest.id,
                SyslogDelivery.status == "queued").count()
        except Exception:
            pending = 0
        if pending >= settings["max_queued"]:
            logger.warning(
                "Syslog destination %s has %d messages queued (>= %d) — "
                "dropping %s", dest.name, pending, settings["max_queued"], event)
            _write_overflow_audit(db, dest, settings["max_queued"])
            continue
        try:
            row = SyslogDelivery(destination_id=dest.id, event=event,
                                 format=dest.format, transport=dest.protocol,
                                 status="queued", attempts=0)
            db.add(row)
            db.commit()
        except Exception as e:
            db.rollback()
            logger.warning("Could not log queued syslog delivery for %s: %s",
                           dest.id, e)
            continue
        try:
            from worker.celery_app import celery_app
            celery_app.send_task(
                "worker.celery_app.deliver_syslog",
                args=[str(dest.id), str(row.id), event, payload, channel,
                      cat, user, src_ip, audit_severity],
                queue="notifications")
            dispatched.append(str(row.id))
        except Exception as e:
            logger.warning("Could not enqueue syslog delivery %s (%s): %s",
                           dest.id, event, e)
            try:
                row.status = "failed"
                row.error = f"could not enqueue: {str(e)[:200]}"
                row.updated_at = datetime.now(timezone.utc)
                db.commit()
            except Exception:
                db.rollback()
    return {"dispatched": dispatched, "event": event}


def dispatch_audit_syslog(db, audit_row) -> dict:
    """Fan one audit_logs row out to the audit channel. Called from
    write_audit() after commit; best-effort, never raises."""
    try:
        action = str(getattr(audit_row, "action", "") or "")
        payload = {
            "user": getattr(audit_row, "username", None),
            "src_ip": getattr(audit_row, "ip_address", None),
            "action": action,
            "component": getattr(audit_row, "component", None),
            "description": getattr(audit_row, "description", None),
            "message": (getattr(audit_row, "description", None) or action),
        }
        return dispatch_syslog(
            db, action, payload, channel="audit",
            category=audit_category(action),
            user=getattr(audit_row, "username", None),
            src_ip=getattr(audit_row, "ip_address", None),
            audit_severity=getattr(audit_row, "severity", None))
    except Exception as e:
        logger.warning("Syslog audit dispatch failed for %s: %s",
                       getattr(audit_row, "action", "?"), e)
        return {"dispatched": [], "event": str(getattr(audit_row, "action", ""))}


# --- Destination status (§5.2) ------------------------------------------

def destination_status(db, dest) -> dict:
    """Live status for one destination: last sent at, last error,
    sent/failed counts (24 h), pending (queued) count, state
    (ok / failing / degraded after 10 consecutive failures /
    disabled)."""
    from datetime import timedelta

    from ..models import SyslogDelivery

    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=24)
    rows = (db.query(SyslogDelivery)
            .filter(SyslogDelivery.destination_id == dest.id)
            .order_by(SyslogDelivery.created_at.desc())
            .limit(500).all())
    sent_24h = failed_24h = pending = 0
    last_sent = last_error = None
    consecutive_failures = 0
    for row in rows:
        created = row.created_at
        if created is not None and created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        in_window = created is not None and created >= since
        if row.status == "queued":
            pending += 1
            continue
        if row.status == "sent":
            if in_window:
                sent_24h += 1
            if last_sent is None and created is not None:
                last_sent = created
        elif row.status == "failed":
            if in_window:
                failed_24h += 1
            if last_error is None:
                last_error = row.error
    # Consecutive failures: the leading failed rows in newest-first
    # order; a sent row breaks the streak.
    for row in rows:
        if row.status == "queued":
            continue
        if row.status == "failed":
            consecutive_failures += 1
        else:
            break
    if not dest.enabled:
        state = "disabled"
    elif consecutive_failures >= 10:
        state = "degraded"
    elif consecutive_failures >= 1:
        state = "failing"
    else:
        state = "ok"
    return {
        "state": state,
        "last_sent_at": last_sent.isoformat() if last_sent else None,
        "last_error": last_error,
        "sent_24h": sent_24h,
        "failed_24h": failed_24h,
        "pending": pending,
        "consecutive_failures": consecutive_failures,
    }
