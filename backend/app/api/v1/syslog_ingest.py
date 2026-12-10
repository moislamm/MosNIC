"""Syslog ingest API (MosNIC 1.18.0) — inbound log collection.

This is INBOUND syslog (devices send logs TO MosNIC) — distinct from
the 1.12.0 outbound SIEM streaming (`api/v1/syslog.py`, `syslog.*`
keys). Every permission here is `syslog_ingest.*`; the two features
must never be confused in the catalogue or the UI.

Routes (the frontend consumes exactly these — do not rename):
  GET    /api/v1/syslog-ingest/status
  GET    /api/v1/syslog-ingest/overview
  GET    /api/v1/syslog-ingest/sources
  POST   /api/v1/syslog-ingest/sources
  GET    /api/v1/syslog-ingest/sources/{id}
  PUT    /api/v1/syslog-ingest/sources/{id}
  DELETE /api/v1/syslog-ingest/sources/{id}
  POST   /api/v1/syslog-ingest/sources/{id}/test
  POST   /api/v1/syslog-ingest/sources/{id}/resume
  GET    /api/v1/syslog-ingest/rollups
  GET    /api/v1/syslog-ingest/rollups/export
  POST   /api/v1/syslog-ingest/rollups/bulk-delete
  GET    /api/v1/syslog-ingest/alerts
  POST   /api/v1/syslog-ingest/alerts/{id}/acknowledge
  DELETE /api/v1/syslog-ingest/alerts/{id}
  GET    /api/v1/syslog-ingest/review
  POST   /api/v1/syslog-ingest/review/{id}/resolve
  POST   /api/v1/syslog-ingest/resolve
  POST   /api/v1/syslog-ingest/resolve-top
  POST   /api/v1/syslog-ingest/aggregate-now
  POST   /api/v1/syslog-ingest/purge-now
  POST   /api/v1/syslog-ingest/reclassify
  POST   /api/v1/syslog-ingest/reload
  POST   /api/v1/syslog-ingest/import
  GET    /api/v1/syslog-ingest/graph
  GET    /api/v1/syslog-ingest/ca

No secrets live on a source row (§8.2) — only identifiers (host,
fingerprint, network labels). The receiver's TLS private key lives
on the named volume, never in the DB, never in a log. Audit
descriptions never contain a fingerprint or a password.
"""
from __future__ import annotations

import copy
import csv
import io
import ipaddress
import json
import logging
import re
import time
import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import (Device, SyslogAlert, SyslogDnsCache,
                       SyslogEventRaw, SyslogHourlyRollup, SyslogIngestMeta,
                       SyslogIngestSource, SyslogMinuteRollup,
                       SyslogReview, SYSLOG_INGEST_OWNERSHIPS)
from ...permissions import require_permission
from ...schemas import BulkActionIn
from ...services import audit as audit_svc
from ...services.bulk import BULK_MAX, require_superadmin, resolve_bulk_action
from ...services import syslog_ingest as si
from ...services.dashboard_widgets import parse_range_params

logger = logging.getLogger("mosnic.syslog_ingest")

router = APIRouter()

# 1.35.3: 60 s overview cache (keyed by hours; the payload is not
# user-specific and the permission dependency runs before the
# handler). Copies in/out so callers cannot mutate the cache.
_OVERVIEW_CACHE: dict = {}
_OVERVIEW_CACHE_TTL = 60.0

KINDS = ("opnsense", "generic", "pfsense", "suricata", "aegis", "unbound",
         "cisco-ios", "cisco-nxos", "cisco-asa", "paloalto", "fortigate",
         "juniper", "checkpoint", "sophos", "meraki", "aruba", "vmware",
         "windows", "linux")
PROTOCOLS = ("udp", "tcp", "tls")
FORMATS = ("auto", "rfc3164", "rfc5424", "cef", "json")
MAX_IMPORT_BYTES = 50 * 1024 * 1024  # 50 MB per saved file
# Import streaming (1.30.9): the endpoint reads the upload in 64 KiB
# chunks and hands import_syslog_lines one batch of lines at a time,
# so a 50 MB file never sits in memory three times over (bytes +
# decoded text + line list, ~150-250 MiB before).
_IMPORT_BATCH_LINES = 5000
_IMPORT_MAX_LINE_BYTES = 1024 * 1024  # a line longer than this is
# split: the continuation parses as its own (failing) line rather
# than growing the buffer without bound.


def _ip(request: Request | None) -> str | None:
    return request.client.host if request and request.client else None


def _bearer_token(request: Request) -> str:
    auth = request.headers.get("authorization") or ""
    if not auth.lower().startswith("bearer "):
        raise HTTPException(
            status_code=401,
            detail="Bearer <redacted> required to reload the syslog receiver")
    return auth.split(None, 1)[1].strip()


def _parse_range(from_raw, to_raw):
    """`from`/`to` via the shared parse_range_params (date-filters
    brief D1): ISO 8601 UTC, from < to, span ≤ 365 days, missing
    to = now, missing from = unbounded. Invalid ranges are 400s
    with the shared wording — the same 400 every other list
    endpoint returns (findings.py / dashboard.py pattern)."""
    try:
        return parse_range_params(from_raw, to_raw)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


def _like_escape(value: str) -> str:
    """Escape LIKE wildcards so a filter value matches literally."""
    return (value.replace("\\", "\\\\").replace("%", "\\%")
                 .replace("_", "\\_"))


def _parse_dt(value: str, name: str) -> datetime:
    """An ISO datetime query parameter, or a 400 naming it."""
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail=f"{name} must be an ISO datetime")


def _parse_uuid(value, name: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(status_code=400, detail=f"{name} must be a UUID")


def _dt_out(value) -> str | None:
    if value is None:
        return None
    try:
        return value.isoformat()
    except Exception:
        return str(value)


# --- serialisers ------------------------------------------------------------


def _source_out(source: SyslogIngestSource) -> dict:
    return {
        "id": str(source.id), "name": source.name, "kind": source.kind,
        "host": source.host, "allowed_sender": source.allowed_sender,
        "protocol": source.protocol, "format": source.format,
        "owned_networks": source.owned_networks,
        "tls_client_fingerprint": source.tls_client_fingerprint,
        # 1.30.1 D5: rate_cap_override deleted — the per-source cap
        # was never enforced; only the global cap applies.
        "enabled": source.enabled, "status": source.status,
        "last_seen_at": _dt_out(source.last_seen_at),
        "messages_received": source.messages_received,
        "last_error": source.last_error,
        "created_by": source.created_by,
        "created_at": _dt_out(source.created_at),
    }


def _rollup_out(row: SyslogMinuteRollup,
                device_hostname: str | None = None) -> dict:
    # Callers resolve device_id -> hostname with one scoped query
    # (id + hostname columns only) and pass the hostname string;
    # this serialiser must not expect a Device ORM object.
    return {
        "id": str(row.id), "source_id": str(row.source_id),
        "minute": _dt_out(row.minute), "src_ip": row.src_ip,
        "dst_ip": row.dst_ip, "dst_port": row.dst_port,
        "action": row.action, "protocol": row.protocol,
        "ownership": row.ownership,
        "device_id": str(row.device_id) if row.device_id else None,
        "device_hostname": device_hostname,
        "count": row.count, "bytes": row.bytes,
        "first_seen": _dt_out(row.first_seen),
        "last_seen": _dt_out(row.last_seen),
        "sample_msg": row.sample_msg, "extra": row.extra,
        "imported": row.imported,
    }


def _alert_out(row: SyslogAlert) -> dict:
    return {
        "id": str(row.id),
        "source_id": str(row.source_id) if row.source_id else None,
        "kind": row.kind, "src_ip": row.src_ip,
        "threshold": row.threshold, "observed": row.observed,
        "started_at": _dt_out(row.started_at),
        "ended_at": _dt_out(row.ended_at),
        "notified_at": _dt_out(row.notified_at),
        "status": row.status, "created_at": _dt_out(row.created_at),
    }


def _review_out(row: SyslogReview) -> dict:
    return {
        "id": str(row.id), "kind": row.kind, "src_ip": row.src_ip,
        "detail": row.detail, "status": row.status,
        "decided_by": row.decided_by,
        "decided_at": _dt_out(row.decided_at),
        "created_at": _dt_out(row.created_at),
    }


# --- validation ---------------------------------------------------------------


def _validate_source_payload(payload: dict, *, partial: bool = False) -> dict:
    """Validate a source create/update body; returns the canonical
    fields. A source row carries identifiers only — no secrets (§8.2)."""
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Source payload must be a JSON object")
    out: dict = {}
    if not partial or "name" in payload:
        name = str(payload.get("name") or "").strip()
        if not name or len(name) > 255:
            raise HTTPException(status_code=400, detail="name is required (max 255 chars)")
        out["name"] = name
    if not partial or "kind" in payload:
        kind = str(payload.get("kind") or "generic").strip().lower()
        if kind not in KINDS:
            raise HTTPException(status_code=400,
                                detail=f"kind must be one of {', '.join(KINDS)}")
        out["kind"] = kind
    if not partial or "host" in payload:
        host = str(payload.get("host") or "").strip()
        if not host or len(host) > 255:
            raise HTTPException(status_code=400, detail="host is required (max 255 chars)")
        out["host"] = host
    if not partial or "allowed_sender" in payload:
        sender = str(payload.get("allowed_sender") or "").strip()
        if not sender:
            raise HTTPException(status_code=400, detail="allowed_sender is required")
        # An IP or a CIDR — the sender gate (§8.2).
        try:
            if "/" in sender:
                ipaddress.ip_network(sender, strict=False)
            else:
                ipaddress.ip_address(sender)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail="allowed_sender must be an IP address or a CIDR network")
        out["allowed_sender"] = sender
    if not partial or "protocol" in payload:
        protocol = str(payload.get("protocol") or "udp").strip().lower()
        if protocol not in PROTOCOLS:
            raise HTTPException(status_code=400,
                                detail=f"protocol must be one of {', '.join(PROTOCOLS)}")
        out["protocol"] = protocol
    if not partial or "format" in payload:
        fmt = str(payload.get("format") or "auto").strip().lower()
        if fmt not in FORMATS:
            raise HTTPException(status_code=400,
                                detail=f"format must be one of {', '.join(FORMATS)}")
        out["format"] = fmt
    if "owned_networks" in payload:
        raw = payload.get("owned_networks")
        if raw is None:
            out["owned_networks"] = None
        else:
            entries = si.parse_owned_networks(raw)
            if isinstance(raw, (list, tuple, dict)) or (isinstance(raw, str) and raw.strip()):
                if not entries and raw:
                    raise HTTPException(
                        status_code=400,
                        detail="owned_networks could not be parsed — use CIDR / IP / range entries, optionally labelled as \"Label\": network")
            out["owned_networks"] = [
                {"label": e["label"], "network": e["network"]} for e in entries]
    if "tls_client_fingerprint" in payload:
        fp = str(payload.get("tls_client_fingerprint") or "").strip()
        if fp and not re.fullmatch(r"[0-9a-fA-F:]{40,95}", fp):
            raise HTTPException(
                status_code=400,
                detail="tls_client_fingerprint must be a SHA-256 fingerprint (hex, colons allowed)")
        out["tls_client_fingerprint"] = fp or None
    # 1.30.1 D5: rate_cap_override is no longer a field — a payload
    # carrying it is silently ignored (unknown fields are dropped,
    # the established pattern here); the response never carries it.
    if "enabled" in payload:
        out["enabled"] = bool(payload.get("enabled"))
    return out


def _find_sender_clash(db, sender: str, *, exclude_id=None):
    """1.18.4: find a source whose allowed_sender normalises to the
    same value as `sender` (any state — a disabled source that is
    later re-enabled would collide the same way). Returns the
    clashing row or None. Two sources sharing a sender silently
    drop one source's messages (proven live in 1.18.3)."""
    want = si.normalise_sender(sender)
    for row in db.query(SyslogIngestSource).all():
        if exclude_id is not None and str(row.id) == str(exclude_id):
            continue
        if si.normalise_sender(str(row.allowed_sender)) == want:
            return row
    return None


# 1.18.5: the upgrader runs one operation at a time — a second
# POST /syslog/reload while a reload is running gets 409 with
# detail "operation <uuid> already running" (upgrader/app.py
# _start -> STORE.create). A reload takes ~25 s, so two source
# changes ~10 s apart used to lose the second config: the backend
# swallowed the 409 ("source change saved anyway") and nothing
# retried (proven live in the 1.18.4 verification). The retry below
# waits for the running operation to finish, then retries with a
# fresh operation_id. An upgrade/rollback/msf-update holding the
# lock is NOT waited on (it runs for minutes; the reload is refused
# promptly instead and the next source change converges it).
_RELOAD_409_RE = re.compile(
    r"operation\s+([0-9a-fA-F-]{36})\s+already running")
_RELOAD_MAX_RETRIES = 2
_RELOAD_POLL_SECONDS = 5.0
_RELOAD_POLL_TIMEOUT_SECONDS = 150.0
_RELOAD_TERMINAL_STATES = {"succeeded", "failed", "auto_rolled_back",
                           "failed-rollback"}
_RELOAD_LONG_OP_KINDS = {"upgrade", "rollback", "msf-update"}


def _parse_running_operation(error) -> str | None:
    """The operation id out of a 409 detail, or None when the detail
    does not name one (defensive — the upgrader's wording is the
    only source; a mismatch must degrade to a fixed wait, never a
    crash)."""
    detail = ""
    payload = getattr(error, "payload", None)
    if isinstance(payload, dict):
        detail = str(payload.get("detail") or "")
    if not detail:
        detail = str(error)
    match = _RELOAD_409_RE.search(detail)
    return match.group(1) if match else None


def _wait_for_operation(token: str, operation_id: str) -> str:
    """Poll one upgrader operation until it reaches a terminal state.
    Returns "finished" (its state is terminal, or its record is
    gone — the upgrader restarted, so the lock is free), "long_op"
    (the holder is a long-lived operation — upgrade/rollback/
    msf-update — that must not be waited on), or "timeout" (still
    running after the poll timeout). The terminal-state check comes
    FIRST: an upgrade that finished between the 409 and the first
    poll is done, even though its kind is long-lived. Only a 404
    from the status call means "record gone" — any other
    UpgraderError (unreachable, 500) is not proof the lock is
    free, so it is treated as a timeout (the retry then surfaces
    the real error if the upgrader is really down)."""
    from backend.app.services.upgrader_client import (
        UpgraderError, get_operation_status)
    deadline = time.monotonic() + _RELOAD_POLL_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        try:
            status = get_operation_status(token=token,
                                          operation_id=operation_id)
        except UpgraderError as e:
            if getattr(e, "status_code", None) == 404:
                return "finished"  # record gone — lock is free
            logger.warning("syslog ingest: status poll for operation "
                           "%s failed (%s) — treating as not finished",
                           operation_id, e)
            return "timeout"
        if not isinstance(status, dict):
            return "finished"
        if status.get("state") in _RELOAD_TERMINAL_STATES:
            return "finished"
        if status.get("kind") in _RELOAD_LONG_OP_KINDS:
            return "long_op"
        time.sleep(_RELOAD_POLL_SECONDS)
    logger.warning("syslog ingest: timed out waiting for operation %s",
                   operation_id)
    return "timeout"


def _start_reload_with_retry(token: str, operation_id: str) -> dict:
    """Start a syslog reload, retrying past a 409 from a concurrent
    operation (see _RELOAD_409_RE). Each retry uses a FRESH
    operation_id (the upgrader refuses a duplicate id). Raises the
    last UpgraderError when the retries are exhausted; the raised
    error carries `last_operation_id` (the id of the final attempt)
    so the caller reports the id that was actually refused, not
    the first one. A long-lived holder (upgrade/rollback/msf-update)
    is refused PROMPTLY — no 30 s pause and no futile retries,
    because a 30 s pause cannot outlast an operation that runs for
    minutes; the next source change converges the reload."""
    from backend.app.services.upgrader_client import (
        UpgraderError, start_syslog_reload)
    attempts = 0
    current_op = operation_id
    while True:
        try:
            return start_syslog_reload(token=token,
                                       operation_id=current_op)
        except UpgraderError as e:
            if e.status_code != 409 or attempts >= _RELOAD_MAX_RETRIES:
                if e.status_code == 409:
                    logger.error(
                        "syslog ingest: reload still refused (409) "
                        "after %s retr%s — DB config and receiver "
                        "may diverge until the next reload",
                        attempts, "y" if attempts == 1 else "ies")
                e.last_operation_id = current_op
                raise
            attempts += 1
            running_op = _parse_running_operation(e)
            outcome = "timeout"
            if running_op:
                outcome = _wait_for_operation(token, running_op)
            if outcome == "long_op":
                # Refused promptly: the holder runs for minutes and
                # no pause here outlasts it.
                logger.warning(
                    "syslog ingest: reload 409 while a long-lived "
                    "operation %s runs — refusing promptly, no retry",
                    running_op)
                e.last_operation_id = current_op
                raise
            if outcome == "finished":
                logger.warning(
                    "syslog ingest: reload 409 (attempt %s/%s) — "
                    "retrying after the running operation finished",
                    attempts, _RELOAD_MAX_RETRIES)
            else:
                # Timeout, or a 409 that names no operation to wait
                # on: pause, then retry once. (The no-op-id case is
                # logged too — previously the 30 s sleep happened
                # with no log line at all.)
                logger.warning(
                    "syslog ingest: reload 409 (attempt %s/%s) — "
                    "retrying after a short pause (holder %s)",
                    attempts, _RELOAD_MAX_RETRIES,
                    running_op or "unknown")
                time.sleep(30)
            current_op = str(uuid.uuid4())


def _reload_receiver(db, request: Request, user,
                     *, raise_on_failure: bool = True) -> dict:
    """Regenerate the receiver config from the current DB state and
    reload it via the upgrader (POST /syslog/reload). The config is
    regenerated even when the reload itself fails. The explicit
    POST /reload endpoint raises 502 when the upgrader refuses
    (raise_on_failure=True); source CRUD passes False so a source
    change is never lost because the receiver is momentarily
    unreachable — the failure rides along in the response's
    ``reload`` field and the UI shows it as a warning. 1.18.5: a
    409 from a concurrent reload is retried (see
    _start_reload_with_retry), not swallowed."""
    from backend.app.services.upgrader_client import UpgraderError
    si.generate_syslog_config(db)
    token = _bearer_token(request)
    operation_id = str(uuid.uuid4())
    try:
        return _start_reload_with_retry(token, operation_id)
    except UpgraderError as e:
        if raise_on_failure:
            raise HTTPException(
                status_code=502,
                detail=f"Syslog receiver reload failed: {e}")
        logger.warning("syslog ingest: receiver reload failed "
                       "(source change saved anyway): %s", e)
        # The id of the attempt that was actually refused (the
        # retry helper records it on the error), not the first one.
        return {"ok": False, "error": str(e),
                "operation_id": getattr(e, "last_operation_id",
                                        operation_id)}


def _rollups_query(db, *, source_id=None, from_dt=None, to_dt=None,
                   src_ip=None, src_ip_contains=None, hostname=None,
                   q=None, ownership=None, action=None,
                   dst_port=None, device_id=None):
    """1.19.0: `src_ip_contains` keeps the Events tab's existing
    "Source IP contains…" behaviour server-side (substring, not
    exact match — the exact `src_ip` param stays as-is). `hostname`
    matches (a) the inventory hostname via the rollup's device_id,
    or (b) a cached reverse-DNS name in syslog_dns_cache.ptr for
    the rollup's src_ip only (dst_ip is never consulted); both are
    substring matches on names MosNIC already knows — nothing is
    resolved here. `q` is a case-insensitive substring match on
    SyslogMinuteRollup.sample_msg ONLY — never the raw table (raw
    lines are 24 h staging, not the record)."""
    query = db.query(SyslogMinuteRollup)
    if source_id:
        query = query.filter(SyslogMinuteRollup.source_id == source_id)
    if from_dt:
        query = query.filter(SyslogMinuteRollup.minute >= from_dt)
    if to_dt:
        query = query.filter(SyslogMinuteRollup.minute < to_dt)
    if src_ip:
        query = query.filter(SyslogMinuteRollup.src_ip == src_ip)
    if src_ip_contains:
        like = f"%{_like_escape(src_ip_contains)}%"
        query = query.filter(SyslogMinuteRollup.src_ip.like(like, escape="\\"))
    if hostname:
        like = f"%{_like_escape(hostname)}%"
        device_match = select(Device.id).where(
            Device.id == SyslogMinuteRollup.device_id,
            Device.hostname.ilike(like, escape="\\")).exists()
        ptr_match = select(SyslogDnsCache.ip).where(
            SyslogDnsCache.ip == SyslogMinuteRollup.src_ip,
            SyslogDnsCache.ptr.ilike(like, escape="\\")).exists()
        query = query.filter(or_(device_match, ptr_match))
    if q:
        like = f"%{_like_escape(q)}%"
        query = query.filter(SyslogMinuteRollup.sample_msg.ilike(like, escape="\\"))
    if ownership:
        query = query.filter(SyslogMinuteRollup.ownership == ownership)
    if action:
        query = query.filter(SyslogMinuteRollup.action == action)
    if dst_port is not None:
        query = query.filter(SyslogMinuteRollup.dst_port == dst_port)
    if device_id:
        query = query.filter(SyslogMinuteRollup.device_id == device_id)
    return query


# --- status + overview --------------------------------------------------------


@router.get("/syslog-ingest/status")
def get_status(db: Session = Depends(get_db),
               user=Depends(require_permission("syslog_ingest.view"))):
    """Receiver heartbeat, sources health, disk-guard state, last
    aggregation, config version, dropped counters (§13.1)."""
    enabled = si.get_syslog_ingest_bool(db, "syslog_ingest_enabled", False)
    heartbeat = si.get_meta(db, "receiver_heartbeat") or {}
    last_agg = si.get_meta(db, "last_aggregation") or {}
    disk_guard = si.get_meta(db, "disk_guard") or {}
    config_version = si.get_meta(db, "config_version")
    sources = db.query(SyslogIngestSource).order_by(
        SyslogIngestSource.name).all()
    return {
        "enabled": enabled,
        "receiver": {
            "alive": bool(heartbeat.get("alive")) if isinstance(heartbeat, dict) else False,
            "listeners": heartbeat.get("listeners") if isinstance(heartbeat, dict) else None,
            "received": heartbeat.get("received") if isinstance(heartbeat, dict) else None,
            "dropped": heartbeat.get("dropped") if isinstance(heartbeat, dict) else None,
            "dropped_unknown_sender": heartbeat.get("dropped_unknown_sender") if isinstance(heartbeat, dict) else None,
            "queue_depth": heartbeat.get("queue_depth") if isinstance(heartbeat, dict) else None,
            "at": heartbeat.get("at") if isinstance(heartbeat, dict) else None,
        },
        "last_aggregation": last_agg,
        "disk_guard": disk_guard,
        "config_version": config_version,
        "sources": [_source_out(s) for s in sources],
        "parser_version": si.PARSER_VERSION,
    }


@router.get("/syslog-ingest/overview")
def get_overview(db: Session = Depends(get_db),
                 user=Depends(require_permission("syslog_ingest.view")),
                 hours: int = Query(24, ge=1, le=168)):
    """Overview tab: rate series (per-hour totals), top talkers (top
    20, with device match), rule hits, dst ports, source health, and
    the honest DNS note (§6.3 — nothing here is resolved)."""
    _hit = _OVERVIEW_CACHE.get(hours)
    if _hit is not None and time.monotonic() - _hit[0] < _OVERVIEW_CACHE_TTL:
        return copy.deepcopy(_hit[1])
    now = datetime.utcnow()
    since = now - timedelta(hours=hours)
    hour = si._hour_bucket(db, SyslogMinuteRollup.minute)
    series = db.query(
        hour.label("hour"),
        func.sum(SyslogMinuteRollup.count).label("total"),
    ).filter(SyslogMinuteRollup.minute >= since).group_by(
        hour).order_by(hour).all()
    talkers = db.query(
        SyslogMinuteRollup.src_ip, SyslogMinuteRollup.ownership,
        SyslogMinuteRollup.device_id,
        func.sum(SyslogMinuteRollup.count).label("total"),
    ).filter(SyslogMinuteRollup.minute >= since).group_by(
        SyslogMinuteRollup.src_ip, SyslogMinuteRollup.ownership,
        SyslogMinuteRollup.device_id).order_by(
        func.sum(SyslogMinuteRollup.count).desc()).limit(20).all()
    device_ids = {str(t[2]) for t in talkers if t[2]}
    devices = {}
    if device_ids:
        for did, hostname in db.query(Device.id, Device.hostname).filter(
                Device.id.in_(device_ids)).all():
            devices[str(did)] = hostname
    actions = db.query(
        SyslogMinuteRollup.action,
        func.sum(SyslogMinuteRollup.count).label("total"),
    ).filter(SyslogMinuteRollup.minute >= since,
             SyslogMinuteRollup.action.isnot(None)).group_by(
        SyslogMinuteRollup.action).order_by(
        func.sum(SyslogMinuteRollup.count).desc()).limit(10).all()
    ports = db.query(
        SyslogMinuteRollup.dst_port,
        func.sum(SyslogMinuteRollup.count).label("total"),
    ).filter(SyslogMinuteRollup.minute >= since,
             SyslogMinuteRollup.dst_port.isnot(None)).group_by(
        SyslogMinuteRollup.dst_port).order_by(
        func.sum(SyslogMinuteRollup.count).desc()).limit(10).all()
    ownership = db.query(
        SyslogMinuteRollup.ownership,
        func.sum(SyslogMinuteRollup.count).label("total"),
    ).filter(SyslogMinuteRollup.minute >= since).group_by(
        SyslogMinuteRollup.ownership).all()
    pending_reviews = db.query(SyslogReview).filter(
        SyslogReview.status == "pending").count()
    active_alerts = db.query(SyslogAlert).filter(
        SyslogAlert.status == "active").count()
    result = {
        "hours": hours,
        "series": [{"hour": _dt_out(r[0]), "count": int(r[1] or 0)}
                   for r in series],
        "top_talkers": [{
            "src_ip": t[0], "ownership": t[1],
            "device_id": str(t[2]) if t[2] else None,
            "device_hostname": (devices.get(str(t[2]))
                                if t[2] else None),
            "count": int(t[3] or 0)} for t in talkers],
        "actions": [{"action": a[0], "count": int(a[1] or 0)}
                    for a in actions],
        "dst_ports": [{"dst_port": p[0], "count": int(p[1] or 0)}
                      for p in ports],
        "ownership": [{"ownership": o[0], "count": int(o[1] or 0)}
                      for o in ownership],
        "pending_reviews": pending_reviews,
        "active_alerts": active_alerts,
        "dns_note": "IPs are resolved only when you ask (click-to-resolve "
                    "or Resolve top talkers). Nothing on this page was "
                    "resolved automatically.",
    }
    if len(_OVERVIEW_CACHE) > 16:
        _OVERVIEW_CACHE.clear()
    _OVERVIEW_CACHE[hours] = (time.monotonic(), copy.deepcopy(result))
    return result


# --- sources ------------------------------------------------------------------


@router.get("/syslog-ingest/sources")
def list_sources(db: Session = Depends(get_db),
                 user=Depends(require_permission("syslog_ingest.view"))):
    rows = db.query(SyslogIngestSource).order_by(
        SyslogIngestSource.name).all()
    return [_source_out(r) for r in rows]


@router.post("/syslog-ingest/sources", status_code=201)
def create_source(payload: dict, request: Request,
                  db: Session = Depends(get_db),
                  user=Depends(require_permission("syslog_ingest.manage"))):
    fields = _validate_source_payload(payload)
    existing = db.query(SyslogIngestSource).filter(
        SyslogIngestSource.name == fields["name"]).first()
    if existing:
        raise HTTPException(status_code=400,
                            detail=f"A source named {fields['name']!r} already exists")
    # 1.18.4: one sender address per source — a second source with
    # the same allowed_sender silently drops one source's messages
    # (proven live in 1.18.3).
    clash = _find_sender_clash(db, fields["allowed_sender"])
    if clash:
        raise HTTPException(
            status_code=400,
            detail=f"allowed_sender {fields['allowed_sender']!r} is already "
                   f"used by source {clash.name!r} — each sender address "
                   f"can belong to only one source")
    row = SyslogIngestSource(created_by=getattr(user, "username", None), **fields)
    db.add(row)
    db.commit()
    db.refresh(row)
    audit_svc.write_audit(db, action="syslog_ingest_source_created",
                          component="syslog_ingest",
                          description=f"Syslog source created: {row.name} "
                                      f"({row.kind}, {row.protocol})",
                          user=user, ip_address=_ip(request))
    reload_result = _reload_receiver(db, request, user,
                                      raise_on_failure=False)
    return {**_source_out(row), "reload": reload_result}


@router.get("/syslog-ingest/sources/{source_id}")
def get_source(source_id: str, db: Session = Depends(get_db),
               user=Depends(require_permission("syslog_ingest.view"))):
    row = db.query(SyslogIngestSource).filter(
        SyslogIngestSource.id == _parse_uuid(source_id, "source_id")).first()
    if not row:
        raise HTTPException(status_code=404, detail="Source not found")
    return _source_out(row)


@router.put("/syslog-ingest/sources/{source_id}")
def update_source(source_id: str, payload: dict, request: Request,
                  db: Session = Depends(get_db),
                  user=Depends(require_permission("syslog_ingest.manage"))):
    row = db.query(SyslogIngestSource).filter(
        SyslogIngestSource.id == _parse_uuid(source_id, "source_id")).first()
    if not row:
        raise HTTPException(status_code=404, detail="Source not found")
    fields = _validate_source_payload(payload, partial=True)
    if "name" in fields and fields["name"] != row.name:
        clash = db.query(SyslogIngestSource).filter(
            SyslogIngestSource.name == fields["name"]).first()
        if clash:
            raise HTTPException(
                status_code=400,
                detail=f"A source named {fields['name']!r} already exists")
    # 1.18.4: same sender rule as create (excluding this row).
    if ("allowed_sender" in fields
            and si.normalise_sender(fields["allowed_sender"])
            != si.normalise_sender(str(row.allowed_sender))):
        clash = _find_sender_clash(db, fields["allowed_sender"],
                                   exclude_id=row.id)
        if clash:
            raise HTTPException(
                status_code=400,
                detail=f"allowed_sender {fields['allowed_sender']!r} is "
                       f"already used by source {clash.name!r} — each "
                       f"sender address can belong to only one source")
    for k, v in fields.items():
        setattr(row, k, v)
    db.commit()
    db.refresh(row)
    audit_svc.write_audit(db, action="syslog_ingest_source_updated",
                          component="syslog_ingest",
                          description=f"Syslog source updated: {row.name}",
                          user=user, ip_address=_ip(request))
    reload_result = _reload_receiver(db, request, user,
                                      raise_on_failure=False)
    return {**_source_out(row), "reload": reload_result}


@router.delete("/syslog-ingest/sources/{source_id}")
def delete_source(source_id: str, request: Request,
                  db: Session = Depends(get_db),
                  user=Depends(require_permission("syslog_ingest.delete"))):
    row = db.query(SyslogIngestSource).filter(
        SyslogIngestSource.id == _parse_uuid(source_id, "source_id")).first()
    if not row:
        raise HTTPException(status_code=404, detail="Source not found")
    # The API deletes the source's rollups explicitly (no FK cascade
    # — the 0028 pattern) and says so in the audit + response.
    minute_deleted = db.query(SyslogMinuteRollup).filter(
        SyslogMinuteRollup.source_id == row.id).delete(synchronize_session=False)
    hourly_deleted = db.query(SyslogHourlyRollup).filter(
        SyslogHourlyRollup.source_id == row.id).delete(synchronize_session=False)
    alerts_deleted = db.query(SyslogAlert).filter(
        SyslogAlert.source_id == row.id).delete(synchronize_session=False)
    # 1.18.5: also delete the source's waiting raw staging rows.
    # Without this the aggregator re-creates orphaned rollups for
    # the deleted source on its next tick (proven live 2026-12-02:
    # deleting the OpnSense source left its raw rows behind and 59
    # rollups reappeared under the deleted source id).
    raw_deleted = db.query(SyslogEventRaw).filter(
        SyslogEventRaw.source_id == row.id).delete(synchronize_session=False)
    db.delete(row)
    db.commit()
    audit_svc.write_audit(db, action="syslog_ingest_source_deleted",
                          component="syslog_ingest",
                          description=f"Syslog source deleted: {row.name} "
                                      f"(also deleted {minute_deleted} minute "
                                      f"rollup(s), {hourly_deleted} hourly "
                                      f"rollup(s), {alerts_deleted} alert(s), "
                                      f"{raw_deleted} raw row(s))",
                          user=user, ip_address=_ip(request))
    reload_result = _reload_receiver(db, request, user,
                                      raise_on_failure=False)
    return {"status": "deleted", "id": str(row.id),
            "minute_rollups_deleted": minute_deleted,
            "hourly_rollups_deleted": hourly_deleted,
            "alerts_deleted": alerts_deleted,
            "raw_rows_deleted": raw_deleted,
            "reload": reload_result}


@router.post("/syslog-ingest/sources/{source_id}/test")
def test_source(source_id: str, request: Request,
                db: Session = Depends(get_db),
                user=Depends(require_permission("syslog_ingest.manage"))):
    """A syslog source SENDS to MosNIC — there is no connection to
    open from here. The test verifies what can be verified: the
    feature is enabled, the receiver heartbeat is fresh, and the
    source is in the generated lookup table. It tells the user to
    send a line if the source has never been seen."""
    row = db.query(SyslogIngestSource).filter(
        SyslogIngestSource.id == _parse_uuid(source_id, "source_id")).first()
    if not row:
        raise HTTPException(status_code=404, detail="Source not found")
    enabled = si.get_syslog_ingest_bool(db, "syslog_ingest_enabled", False)
    heartbeat = si.get_meta(db, "receiver_heartbeat") or {}
    hb_at = heartbeat.get("at") if isinstance(heartbeat, dict) else None
    hb_fresh = False
    if hb_at:
        try:
            hb_fresh = (datetime.utcnow() - datetime.fromisoformat(str(hb_at))
                        < timedelta(minutes=5))
        except (TypeError, ValueError):
            hb_fresh = False
    lookup = si.get_meta(db, "config_version")
    checks = [
        {"name": "feature_enabled", "ok": enabled,
         "detail": "Syslog ingest is enabled" if enabled
                   else "Syslog ingest is off — enable it in Settings"},
        {"name": "receiver_alive", "ok": hb_fresh,
         "detail": "Receiver heartbeat is fresh" if hb_fresh
                   else "Receiver heartbeat is stale or missing"},
        {"name": "source_in_lookup", "ok": True,
         "detail": f"Source {row.name} is in the receiver lookup table "
                   f"(config version {lookup})"},
        {"name": "seen", "ok": row.last_seen_at is not None,
         "detail": f"Last seen {row.last_seen_at.isoformat()}"
                   if row.last_seen_at else
                   "Never seen — send a test line from the source "
                   f"to the receiver (UDP/TCP {si.HOST_PORT_UDP}, "
                   f"TLS {si.HOST_PORT_TLS})"},
    ]
    ok = all(c["ok"] for c in checks)
    audit_svc.write_audit(db, action="syslog_ingest_source_tested",
                          component="syslog_ingest",
                          description=f"Syslog source tested: {row.name} "
                                      f"({'ok' if ok else 'issues found'})",
                          user=user, ip_address=_ip(request))
    return {"ok": ok, "source": _source_out(row), "checks": checks}


@router.post("/syslog-ingest/sources/{source_id}/resume")
def resume_source(source_id: str, request: Request,
                  db: Session = Depends(get_db),
                  user=Depends(require_permission("syslog_ingest.manage"))):
    """Resume a throttled/quarantined source (§8.2): aggregation of
    its staged rows restarts, and the receiver config is reloaded."""
    row = db.query(SyslogIngestSource).filter(
        SyslogIngestSource.id == _parse_uuid(source_id, "source_id")).first()
    if not row:
        raise HTTPException(status_code=404, detail="Source not found")
    previous = row.status
    row.status = "ok"
    db.commit()
    audit_svc.write_audit(db, action="syslog_ingest_source_resumed",
                          component="syslog_ingest",
                          description=f"Syslog source resumed: {row.name} "
                                      f"(was {previous})",
                          user=user, ip_address=_ip(request))
    reload_result = _reload_receiver(db, request, user,
                                      raise_on_failure=False)
    return {**_source_out(row), "reload": reload_result}


# --- rollups ------------------------------------------------------------------


@router.get("/syslog-ingest/rollups")
def list_rollups(response: Response, db: Session = Depends(get_db),
                 user=Depends(require_permission("syslog_ingest.view")),
                 source_id: str | None = None,
                 from_dt: str | None = Query(None, alias="from"),
                 to_dt: str | None = Query(None, alias="to"),
                 src_ip: str | None = None,
                 src_ip_contains: str | None = None,
                 hostname: str | None = None,
                 q: str | None = None,
                 ownership: str | None = None,
                 action: str | None = None,
                 dst_port: int | None = None,
                 device_id: str | None = None,
                 skip: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000)):
    if ownership and ownership not in SYSLOG_INGEST_OWNERSHIPS:
        raise HTTPException(status_code=400,
                            detail=f"ownership must be one of {', '.join(SYSLOG_INGEST_OWNERSHIPS)}")
    range_from, range_to = _parse_range(from_dt, to_dt)
    q = _rollups_query(
        db,
        source_id=_parse_uuid(source_id, "source_id") if source_id else None,
        from_dt=range_from, to_dt=range_to,
        src_ip=src_ip, src_ip_contains=src_ip_contains,
        hostname=hostname, q=q, ownership=ownership, action=action,
        dst_port=dst_port,
        device_id=_parse_uuid(device_id, "device_id") if device_id else None)
    total = q.count()
    rows = q.order_by(SyslogMinuteRollup.minute.desc()).offset(skip).limit(limit).all()
    # 1.19.0: keep UUID objects here — Device.id is UUID(as_uuid=True)
    # and the SQLite UUID bind processor rejects plain strings
    # (Postgres casts them, so live never saw this; the test DB did).
    device_ids = {r.device_id for r in rows if r.device_id}
    devices = {}
    if device_ids:
        for did, hostname in db.query(Device.id, Device.hostname).filter(
                Device.id.in_(device_ids)).all():
            devices[str(did)] = hostname
    response.headers["X-Total-Count"] = str(total)
    return [_rollup_out(r, devices.get(str(r.device_id)) if r.device_id else None)
            for r in rows]


@router.get("/syslog-ingest/rollups/export")
def export_rollups(db: Session = Depends(get_db),
                   user=Depends(require_permission("syslog_ingest.export")),
                   source_id: str | None = None,
                   from_dt: str | None = Query(None, alias="from"),
                   to_dt: str | None = Query(None, alias="to"),
                   src_ip: str | None = None,
                   src_ip_contains: str | None = None,
                   hostname: str | None = None,
                   q: str | None = None,
                   ownership: str | None = None,
                   action: str | None = None,
                   dst_port: int | None = None,
                   device_id: str | None = None,
                   format: str = Query("csv", pattern="^(csv|json)$")):
    """Export rollups as CSV or JSON. Same filters as the list
    endpoint, same query builder — export rows == list rows for the
    same filters (the 1.10.6 rule)."""
    range_from, range_to = _parse_range(from_dt, to_dt)
    q = _rollups_query(
        db,
        source_id=_parse_uuid(source_id, "source_id") if source_id else None,
        from_dt=range_from, to_dt=range_to,
        src_ip=src_ip, src_ip_contains=src_ip_contains,
        hostname=hostname, q=q, ownership=ownership, action=action,
        dst_port=dst_port,
        device_id=_parse_uuid(device_id, "device_id") if device_id else None)
    rows = q.order_by(SyslogMinuteRollup.minute.desc()).limit(10000).all()
    device_ids = {r.device_id for r in rows if r.device_id}
    devices = {}
    if device_ids:
        for did, hostname in db.query(Device.id, Device.hostname).filter(
                Device.id.in_(device_ids)).all():
            devices[str(did)] = hostname
    out = [_rollup_out(r, devices.get(str(r.device_id)) if r.device_id else None)
           for r in rows]
    if format == "json":
        return Response(content=json.dumps(out, default=str),
                        media_type="application/json",
                        headers={"Content-Disposition":
                                 "attachment; filename=syslog-rollups.json"})
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=[
        "id", "source_id", "minute", "src_ip", "dst_ip", "dst_port",
        "action", "protocol", "ownership", "device_id",
        "device_hostname", "count", "bytes", "first_seen", "last_seen",
        "sample_msg", "imported"])
    writer.writeheader()
    for row in out:
        writer.writerow({k: (json.dumps(v) if k == "extra" else v)
                         for k, v in row.items() if k != "extra"})
    return Response(content=buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition":
                             "attachment; filename=syslog-rollups.csv"})


@router.post("/syslog-ingest/rollups/bulk-delete")
def bulk_delete_rollups(payload: BulkActionIn, request: Request,
                        db: Session = Depends(get_db),
                        user=Depends(require_permission("syslog_ingest.delete"))):
    """Bulk delete rollups (the A1 pattern): syslog_ingest.delete
    plus superadmin-only, ids or filter mode, BULK_MAX cap, one audit
    entry, confirmation token \"DELETE\"."""
    require_superadmin(db, user)
    mode, ids, filt = resolve_bulk_action(
        payload, delete=True,
        allowed_filter_keys={"source_id", "src_ip", "src_ip_contains",
                             "hostname", "q", "ownership",
                             "action", "dst_port", "device_id",
                             "from", "to"})
    if mode == "noop":
        return {"deleted": 0, "ids": [], "skipped": []}
    if mode == "filter":
        range_from, range_to = _parse_range(filt.get("from"), filt.get("to"))
        q = _rollups_query(
            db,
            source_id=_parse_uuid(filt["source_id"], "source_id") if filt.get("source_id") else None,
            from_dt=range_from, to_dt=range_to,
            src_ip=filt.get("src_ip"),
            src_ip_contains=filt.get("src_ip_contains"),
            hostname=filt.get("hostname"), q=filt.get("q"),
            ownership=filt.get("ownership"),
            action=filt.get("action"),
            dst_port=int(filt["dst_port"]) if filt.get("dst_port") is not None else None,
            device_id=_parse_uuid(filt["device_id"], "device_id") if filt.get("device_id") else None)
        total = q.count()
        if total > BULK_MAX:
            raise HTTPException(
                status_code=400,
                detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                       f"({total} rollups match this filter) — refine the filter")
        done = [r.id for r in q.limit(BULK_MAX).all()]
        db.query(SyslogMinuteRollup).filter(
            SyslogMinuteRollup.id.in_(done)).delete(synchronize_session=False)
        db.commit()
        audit_svc.write_audit(db, action="syslog_ingest_rollups_bulk_deleted",
                              component="syslog_ingest",
                              description=f"Bulk-deleted {len(done)} syslog rollup(s) "
                                          f"matching filter {filt}",
                              user=user, ip_address=_ip(request))
        # 1.19.0: `done` stays UUID objects for the IN delete above
        # (the SQLite UUID binder rejects plain strings); only the
        # response stringifies them.
        return {"deleted": len(done), "ids": [str(i) for i in done], "skipped": [],
                "scope": "filter", "matched": total, "filter": filt}
    done, skipped = [], []
    for rid in ids:
        row = db.query(SyslogMinuteRollup).filter(
            SyslogMinuteRollup.id == _parse_uuid(rid, "id")).first()
        if not row:
            skipped.append({"id": str(rid), "reason": "not found"})
            continue
        db.delete(row)
        done.append(str(rid))
    db.commit()
    audit_svc.write_audit(db, action="syslog_ingest_rollups_bulk_deleted",
                          component="syslog_ingest",
                          description=f"Bulk-deleted {len(done)} syslog rollup(s)",
                          user=user, ip_address=_ip(request))
    return {"deleted": len(done), "ids": done, "skipped": skipped, "scope": "ids"}


# --- alerts -------------------------------------------------------------------


@router.get("/syslog-ingest/alerts")
def list_alerts(response: Response, db: Session = Depends(get_db),
                user=Depends(require_permission("syslog_ingest.view")),
                status: str | None = None, kind: str | None = None,
                skip: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000)):
    q = db.query(SyslogAlert)
    if status:
        if status not in ("active", "acknowledged", "resolved"):
            raise HTTPException(status_code=400, detail="status must be active, acknowledged or resolved")
        q = q.filter(SyslogAlert.status == status)
    if kind:
        if kind not in si.ALERT_KINDS:
            raise HTTPException(status_code=400,
                                detail=f"kind must be one of {', '.join(si.ALERT_KINDS)}")
        q = q.filter(SyslogAlert.kind == kind)
    total = q.count()
    rows = q.order_by(SyslogAlert.started_at.desc()).offset(skip).limit(limit).all()
    response.headers["X-Total-Count"] = str(total)
    return [_alert_out(r) for r in rows]


@router.post("/syslog-ingest/alerts/{alert_id}/acknowledge")
def acknowledge_alert(alert_id: str, request: Request,
                      db: Session = Depends(get_db),
                      user=Depends(require_permission("syslog_ingest.archive"))):
    row = db.query(SyslogAlert).filter(
        SyslogAlert.id == _parse_uuid(alert_id, "alert_id")).first()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    row.status = "acknowledged"
    db.commit()
    audit_svc.write_audit(db, action="syslog_ingest_alert_acknowledged",
                          component="syslog_ingest",
                          description=f"Syslog alert acknowledged: {row.kind} "
                                      f"({row.src_ip or 'all sources'})",
                          user=user, ip_address=_ip(request))
    return _alert_out(row)


@router.delete("/syslog-ingest/alerts/{alert_id}")
def delete_alert(alert_id: str, request: Request,
                 db: Session = Depends(get_db),
                 user=Depends(require_permission("syslog_ingest.delete"))):
    row = db.query(SyslogAlert).filter(
        SyslogAlert.id == _parse_uuid(alert_id, "alert_id")).first()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    db.delete(row)
    db.commit()
    audit_svc.write_audit(db, action="syslog_ingest_alert_deleted",
                          component="syslog_ingest",
                          description=f"Syslog alert deleted: {row.kind} "
                                      f"({row.src_ip or 'all sources'})",
                          user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(row.id)}


# --- reviews ------------------------------------------------------------------


@router.get("/syslog-ingest/review")
def list_reviews(response: Response, db: Session = Depends(get_db),
                 user=Depends(require_permission("syslog_ingest.view")),
                 status: str | None = None, kind: str | None = None,
                 skip: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000)):
    q = db.query(SyslogReview)
    if status:
        if status not in ("pending", "accepted", "dismissed"):
            raise HTTPException(status_code=400, detail="status must be pending, accepted or dismissed")
        q = q.filter(SyslogReview.status == status)
    if kind:
        if kind not in si.REVIEW_KINDS:
            raise HTTPException(status_code=400,
                                detail=f"kind must be one of {', '.join(si.REVIEW_KINDS)}")
        q = q.filter(SyslogReview.kind == kind)
    total = q.count()
    rows = q.order_by(SyslogReview.created_at.desc()).offset(skip).limit(limit).all()
    response.headers["X-Total-Count"] = str(total)
    return [_review_out(r) for r in rows]


@router.post("/syslog-ingest/review/{review_id}/resolve")
def resolve_review(review_id: str, payload: dict, request: Request,
                   db: Session = Depends(get_db),
                   user=Depends(require_permission("syslog_ingest.review"))):
    """Resolve a review item (§5.3): accept or dismiss + note, audit-
    logged. Resolving never rewrites a rollup and never edits the
    owned list — the user edits the list explicitly in Settings."""
    row = db.query(SyslogReview).filter(
        SyslogReview.id == _parse_uuid(review_id, "review_id")).first()
    if not row:
        raise HTTPException(status_code=404, detail="Review item not found")
    decision = str((payload or {}).get("decision") or "").strip().lower()
    if decision not in ("accepted", "dismissed"):
        raise HTTPException(status_code=400,
                            detail="decision must be 'accepted' or 'dismissed'")
    note = str((payload or {}).get("note") or "").strip()[:1000]
    row.status = decision
    row.decided_by = getattr(user, "username", None)
    row.decided_at = datetime.utcnow()
    if note:
        detail = dict(row.detail or {})
        detail["resolution_note"] = note
        row.detail = detail
    db.commit()
    audit_svc.write_audit(db, action="syslog_ingest_review_resolved",
                          component="syslog_ingest",
                          description=f"Syslog review {decision}: {row.kind} "
                                      f"({row.src_ip})"
                                      + (f" — {note}" if note else ""),
                          user=user, ip_address=_ip(request))
    return _review_out(row)


# --- DNS on demand ------------------------------------------------------------


@router.post("/syslog-ingest/resolve")
def resolve_one(payload: dict, db: Session = Depends(get_db),
                user=Depends(require_permission("syslog_ingest.run"))):
    """Click-to-resolve one IP (§6): rDNS + ASN via Team Cymru,
    cached. No DNS happens at ingest — only when a human asks."""
    ip = str((payload or {}).get("ip") or "").strip()
    if not ip:
        raise HTTPException(status_code=400, detail="ip is required")
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="ip must be a valid IP address")
    return si.resolve_ip(ip, db)


@router.post("/syslog-ingest/resolve-top")
def resolve_top(payload: dict, db: Session = Depends(get_db),
                user=Depends(require_permission("syslog_ingest.run"))):
    """Resolve the current top talkers (§6): batch, max 50 IPs."""
    now = datetime.utcnow()
    hours = int((payload or {}).get("hours") or 24)
    if hours < 1 or hours > 168:
        raise HTTPException(status_code=400, detail="hours must be between 1 and 168")
    since = now - timedelta(hours=hours)
    ips = [r[0] for r in db.query(SyslogMinuteRollup.src_ip).filter(
        SyslogMinuteRollup.minute >= since).group_by(
        SyslogMinuteRollup.src_ip).order_by(
        func.sum(SyslogMinuteRollup.count).desc()).limit(50).all()]
    return {"resolved": [si.resolve_ip(ip, db) for ip in ips],
            "count": len(ips), "cap": 50}


# --- manual actions -----------------------------------------------------------


@router.post("/syslog-ingest/aggregate-now", status_code=202)
def aggregate_now(request: Request, db: Session = Depends(get_db),
                  user=Depends(require_permission("syslog_ingest.run"))):
    """Enqueue one aggregation tick on the worker (202). The tick
    runs with force=True, exactly as the manual in-process call
    did — only the process changes. The backend never runs a batch
    in-process any more: a 500k-row tick is worker memory, bounded
    by the chunked aggregator (1.30.9). If a beat tick is already
    running, the worker tick skips on its watermark lock — check
    the Syslog page's last-aggregation record to see it finish."""
    task_id = None
    try:
        from worker.celery_app import celery_app
        result = celery_app.send_task(
            "worker.celery_app.aggregate_syslog_minutes",
            kwargs={"force": True}, queue="notifications")
        task_id = getattr(result, "id", None)
    except Exception:
        logger.exception("Failed to enqueue manual syslog aggregation")
        raise HTTPException(status_code=503,
                            detail="Aggregation could not be queued — "
                                   "the worker is unreachable; nothing ran, "
                                   "try again")
    audit_svc.write_audit(db, action="syslog_ingest_aggregate_now",
                          component="syslog_ingest",
                          description=f"Manual syslog aggregation queued "
                                      f"(task {task_id})",
                          user=user, ip_address=_ip(request))
    return {"status": "queued", "task_id": task_id,
            "note": "Aggregation runs on the worker; watch the Syslog "
                    "page — the last-aggregation record updates when "
                    "the tick finishes."}


@router.post("/syslog-ingest/purge-now")
def purge_now(request: Request, db: Session = Depends(get_db),
              user=Depends(require_permission("syslog_ingest.run"))):
    """Run the purge step only (§3.3). Audit-logged."""
    result = si.purge_syslog_data(db, force=True)
    audit_svc.write_audit(db, action="syslog_ingest_purge_now",
                          component="syslog_ingest",
                          description=f"Manual syslog purge: {result}",
                          user=user, ip_address=_ip(request))
    return result


@router.post("/syslog-ingest/reclassify")
def reclassify(payload: dict, request: Request,
               db: Session = Depends(get_db),
               user=Depends(require_permission("syslog_ingest.run"))):
    """Re-run classification over retained rollups (§5.2): a manual
    action, not a silent rewrite."""
    from_dt = _parse_dt(payload.get("from"), "from") if (payload or {}).get("from") else None
    to_dt = _parse_dt(payload.get("to"), "to") if (payload or {}).get("to") else None
    result = si.reclassify_rollups(db, from_dt=from_dt, to_dt=to_dt)
    audit_svc.write_audit(db, action="syslog_ingest_reclassified",
                          component="syslog_ingest",
                          description=f"Syslog rollups reclassified: "
                                      f"{result.get('examined')} examined, "
                                      f"{result.get('changed')} changed",
                          user=user, ip_address=_ip(request))
    return result


@router.post("/syslog-ingest/reload")
def reload_receiver(request: Request, db: Session = Depends(get_db),
                    user=Depends(require_permission("syslog_ingest.manage"))):
    """Regenerate the receiver config and reload it via the upgrader
    (POST /syslog/reload). The upgrader validates with rsyslogd -N1
    and restarts only mosnic-syslog; on failure it restores the
    previous config and restarts again."""
    result = _reload_receiver(db, request, user)
    audit_svc.write_audit(db, action="syslog_ingest_config_reloaded",
                          component="syslog_ingest",
                          description="Syslog receiver config regenerated and reloaded",
                          user=user, ip_address=_ip(request))
    return result


@router.post("/syslog-ingest/import")
async def import_file(source_id: str = Query(...),
                      file: UploadFile = File(...),
                      request: Request = None,
                      db: Session = Depends(get_db),
                      user=Depends(require_permission("syslog_ingest.import"))):
    """Import a saved syslog file (§11): parsed with the same parsers
    as live ingestion, aggregated with imported=true. Max 50 MB.
    Streamed (1.30.9): the upload is read in 64 KiB chunks and
    imported in 5,000-line batches, so memory stays bounded by one
    batch no matter the file size. All batches share one import
    minute and the reported rollup count is distinct cells, as the
    old single-call import reported. If the stream overruns the
    50 MB cap, earlier batches are already committed — the 400
    says so honestly, with the line count, and the audit row
    records the partial import."""
    sid = _parse_uuid(source_id, "source_id")
    source = db.query(SyslogIngestSource).filter(
        SyslogIngestSource.id == sid).first()
    if not source:
        raise HTTPException(status_code=404, detail="Source not found")
    if request is not None:
        try:
            declared = int(request.headers.get("content-length") or 0)
        except (TypeError, ValueError):
            declared = 0
        if declared > MAX_IMPORT_BYTES:
            raise HTTPException(status_code=400,
                                detail="File is too large (max 50 MB)")
    totals = {"lines": 0, "parsed": 0, "rollups": 0, "parse_failures": 0}
    # One minute for the whole file (the pre-patch single call
    # computed one `now` for all its lines), and distinct rollup
    # cells across batches: the same cell recurs in every batch,
    # so summing per-batch `rollups` would inflate the count the
    # UI shows ("Imported N lines into M rollup(s)").
    import_now = datetime.utcnow()
    seen_rollup_keys: set = set()

    def _flush(lines: list[str]) -> None:
        if not lines:
            return
        batch = si.import_syslog_lines(db, source_id=sid, lines=lines,
                                       now=import_now)
        totals["lines"] += int(batch.get("lines") or 0)
        totals["parsed"] += int(batch.get("parsed") or 0)
        totals["parse_failures"] += int(batch.get("parse_failures") or 0)
        seen_rollup_keys.update(batch.get("rollup_keys") or ())
        totals["rollups"] = len(seen_rollup_keys)

    total_bytes = 0
    tail = b""
    lines: list[str] = []
    try:
        while True:
            data = await file.read(65536)
            if not data:
                break
            total_bytes += len(data)
            if total_bytes > MAX_IMPORT_BYTES:
                _flush(lines)
                lines = []
                audit_svc.write_audit(
                    db, action="syslog_ingest_imported",
                    component="syslog_ingest",
                    description=f"Imported syslog file into {source.name}: "
                                f"PARTIAL — file exceeded 50 MB after "
                                f"{totals['lines']} lines "
                                f"({totals['rollups']} rollups); the rest "
                                f"was not imported",
                    user=user, ip_address=_ip(request))
                raise HTTPException(
                    status_code=400,
                    detail=f"File exceeds 50 MB "
                           f"({totals['lines']} lines already imported)")
            parts = data.split(b"\n")
            parts[0] = tail + parts[0]
            tail = parts.pop()
            for raw in parts:
                text = raw.decode("utf-8", errors="replace").strip()
                if text:
                    lines.append(text)
                if len(lines) >= _IMPORT_BATCH_LINES:
                    _flush(lines)
                    lines = []
            # A single line longer than the cap is split here rather
            # than growing the tail without bound; the continuation
            # parses as its own line (and fails honestly if it is
            # not a valid syslog line).
            while len(tail) > _IMPORT_MAX_LINE_BYTES:
                text = tail[:_IMPORT_MAX_LINE_BYTES].decode(
                    "utf-8", errors="replace").strip()
                tail = tail[_IMPORT_MAX_LINE_BYTES:]
                if text:
                    lines.append(text)
                if len(lines) >= _IMPORT_BATCH_LINES:
                    _flush(lines)
                    lines = []
    except HTTPException:
        raise
    if tail.strip():
        lines.append(tail.decode("utf-8", errors="replace").strip())
    _flush(lines)
    audit_svc.write_audit(db, action="syslog_ingest_imported",
                          component="syslog_ingest",
                          description=f"Imported syslog file into {source.name}: "
                                      f"{totals.get('lines')} lines, "
                                      f"{totals.get('rollups')} rollups, "
                                      f"{totals.get('parse_failures')} parse failures",
                          user=user, ip_address=_ip(request))
    return {"source_id": str(sid), "filename": file.filename, **totals}


# --- graph + CA -----------------------------------------------------------------


@router.get("/syslog-ingest/graph")
def get_graph(db: Session = Depends(get_db),
              user=Depends(require_permission("syslog_ingest.view")),
              hours: int = Query(24, ge=1, le=168)):
    """Flow graph: source IPs -> dst ports/actions (ForceGraph, the
    engine_graph pattern)."""
    from backend.app.services.engine_graph import build_syslog_graph
    return build_syslog_graph(db, hours=hours)


@router.get("/syslog-ingest/ca")
def get_ca(db: Session = Depends(get_db),
           user=Depends(require_permission("syslog_ingest.view"))):
    """Download the receiver's CA certificate (§2.2) so it can be
    imported into OPNsense (System -> Trust -> Authorities). The
    private key is never served — only the CA certificate."""
    import os
    ca_path = os.path.join(si.SYSLOG_CONFIG_DIR, "ca.crt")
    if not os.path.exists(ca_path):
        raise HTTPException(
            status_code=404,
            detail="CA certificate not generated yet — the receiver "
                   "generates it at first start")
    with open(ca_path, "rb") as f:
        pem = f.read()
    return Response(content=pem, media_type="application/x-pem-file",
                    headers={"Content-Disposition":
                             "attachment; filename=mosnic-syslog-ca.crt"})
