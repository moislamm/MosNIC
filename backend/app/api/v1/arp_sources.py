"""ARP sources API (MosNIC 1.10.7) — thin wrapper over
services/arp_sync.py (owned by the B2 agent: sync service + clients
+ merge).

Routes (the frontend consumes exactly these — do not rename):
  GET    /api/v1/arp-sources
  POST   /api/v1/arp-sources
  GET    /api/v1/arp-sources/{id}
  PUT    /api/v1/arp-sources/{id}
  DELETE /api/v1/arp-sources/{id}
  POST   /api/v1/arp-sources/{id}/test
  POST   /api/v1/arp-sources/{id}/sync-now
  POST   /api/v1/arp-sources/sync-all
  GET    /api/v1/arp-sources/runs
  GET    /api/v1/arp-sources/entries      (1.17.11: §5.1 filters,
    X-Total-Count, device join for vendor + device id)
  GET    /api/v1/arp-sources/retention    (1.17.11: the live
    arp_runs_keep_last value for the runs-table note)
  POST   /api/v1/arp-sources/entries/purge (1.17.11: scoped purge,
    purge.run; unscoped is a 400; pending conflicts skipped)
  POST   /api/v1/arp-sources/runs/purge    (1.17.11: scoped purge,
    purge.run; unscoped is a 400; running runs skipped)
  GET    /api/v1/arp-sources/conflicts
  POST   /api/v1/arp-sources/conflicts/{entry_id}/resolve
  GET    /api/v1/arp-sources/interfaces  (1.16.0: distinct interface/VLAN
    labels for the ARP report form's dropdown)

Secrets: stored Fernet-encrypted (services/secrets.py) and NEVER
returned — responses carry the masked placeholder "********" for
any credential that is set. On PUT, a masked value means
"unchanged"; a new value re-encrypts; an empty string clears.
Credential payload fields:
  * secret — the primary credential: OPNsense API secret, SSH
    password, SNMP v2c community, or SNMPv3 auth password.
  * ssh_key — SSH private key material (method ssh only).
  * priv_password — SNMPv3 priv password (method snmp only).
    Stored encrypted in the source row's second-credential column
    (ssh_key_encrypted) — the two passwords of an SNMPv3 pair never
    share a field; the service reads it back with
    decrypt_secret(source.ssh_key_encrypted) when method is snmp.
  * api_key — OPNsense API key (a username, not a secret, but
    treated as sensitive: masked in responses, never in logs).
Audit descriptions never contain a secret, community string or key.
Audit split (one row per event, brief §5.2): the API audits source
created/updated/deleted/tested here; the service (arp_sync.py)
audits each finished sync (arp_sync_completed/failed) and each
conflict resolution (arp_conflict_resolved) — the API deliberately
does NOT re-audit those, or every sync would log twice.

Kind/method rules (ARP-sync brief §2): cisco-asa accepts SSH only —
SNMP cannot read the ARP table on an ASA (Cisco's own ASA docs say
so), so ASA+snmp is a 400 in plain language. OPNsense accepts
api|ssh|snmp; cisco-ios/cisco-catalyst accept snmp|ssh; cisco-nxos
accepts ssh|snmp.

Service import: the service module is owned by agent B2 and may not
exist yet when this module is imported, so the import is guarded —
the app must still boot and the CRUD endpoints must still work.
Endpoints that need the service answer 503 until it lands; once it
does, the calls below use the contract signatures with no code
change. This module never stubs the service itself.
"""
from __future__ import annotations

import re
import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import ArpEntry, ArpSource, ArpSyncRun, Device
from ...permissions import require_permission
from ...schemas import ArpPurgeIn
from ...services import audit as audit_svc
from ...services.secrets import encrypt_secret

try:
    from ...services import arp_sync as _arp_sync
except ImportError:  # B2 (sync service) has not landed yet — see docstring
    _arp_sync = None

router = APIRouter()

MASKED = "********"

KINDS = ("opnsense", "cisco-ios", "cisco-asa", "cisco-nxos", "cisco-catalyst")
METHODS_BY_KIND = {
    "opnsense": ("api", "ssh", "snmp"),
    "cisco-ios": ("snmp", "ssh"),
    "cisco-asa": ("ssh",),
    "cisco-nxos": ("ssh", "snmp"),
    "cisco-catalyst": ("snmp", "ssh"),
}
# Default port per method when the caller omits it.
DEFAULT_PORTS = {"api": 8443, "ssh": 22, "snmp": 161}
MIN_INTERVAL_MINUTES = 5

SNMP_AUTH_PROTOCOLS = ("MD5", "SHA", "SHA-224", "SHA-256", "SHA-384", "SHA-512")
SNMP_PRIV_PROTOCOLS = ("DES", "3DES", "AES-128", "AES-192", "AES-256")
SNMP_SECURITY_LEVELS = ("noAuthNoPriv", "authNoPriv", "authPriv")


def _require_service():
    """The B2 service module, or a plain 503 until it lands."""
    if _arp_sync is None:
        raise HTTPException(
            status_code=503,
            detail="ARP sync service is not available yet — the sync engine has not been installed")
    return _arp_sync


def _ip(request: Request | None) -> str | None:
    return request.client.host if request and request.client else None


# --- serialisers ------------------------------------------------------------

def _source_out(source: ArpSource) -> dict:
    """Secrets are masked, never the real value (api_key included —
    it is a username, but treated as sensitive)."""
    is_snmp = source.method == "snmp"
    is_ssh = source.method == "ssh"
    return {
        "id": str(source.id), "name": source.name, "kind": source.kind,
        "method": source.method, "host": source.host, "port": source.port,
        "username": source.username,
        "api_key": MASKED if source.api_key else None,
        "secret": MASKED if source.secret_encrypted else None,
        "ssh_key": MASKED if (is_ssh and source.ssh_key_encrypted) else None,
        "priv_password": MASKED if (is_snmp and source.ssh_key_encrypted) else None,
        "auth_protocol": source.auth_protocol,
        "priv_protocol": source.priv_protocol,
        "security_level": source.security_level,
        "context": source.context, "engine_id": source.engine_id,
        "tls_fingerprint": source.tls_fingerprint,
        "enabled": source.enabled, "priority": source.priority,
        "interval_minutes": source.interval_minutes,
        "last_sync_at": source.last_sync_at.isoformat() if source.last_sync_at else None,
        "last_sync_status": source.last_sync_status,
        "last_sync_rows": source.last_sync_rows,
        "last_error": source.last_error,
        "created_by": source.created_by,
        "created_at": source.created_at.isoformat() if source.created_at else None,
    }


def _run_out(run: ArpSyncRun) -> dict:
    return {
        "id": str(run.id), "source_id": str(run.source_id),
        "status": run.status,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "ended_at": run.ended_at.isoformat() if run.ended_at else None,
        "rows_seen": run.rows_seen, "rows_new_mac": run.rows_new_mac,
        "rows_updated": run.rows_updated,
        "rows_conflicted": run.rows_conflicted,
        "rows_skipped": run.rows_skipped, "error": run.error,
    }


def _entry_out(entry: ArpEntry, device: Device | None) -> dict:
    """One ARP entry row, with the device join from §5.1: the vendor
    lives on the device row, and an entry with no device renders
    "Unknown vendor" and no device link — never a guessed vendor."""
    return {
        "id": str(entry.id), "ip": entry.ip, "mac": entry.mac,
        "source_id": str(entry.source_id),
        "interface": entry.interface, "hostname": entry.hostname,
        "first_seen_at": entry.first_seen_at.isoformat() if entry.first_seen_at else None,
        "last_seen_at": entry.last_seen_at.isoformat() if entry.last_seen_at else None,
        "conflict_status": entry.conflict_status,
        "device_id": str(device.id) if device is not None else None,
        "vendor": (device.mac_vendor or "Unknown vendor") if device is not None else "Unknown vendor",
    }


def _parse_dt(value: str, name: str) -> datetime:
    """An ISO datetime query parameter, or a 400 naming it."""
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail=f"{name} must be an ISO datetime")


def _normalise_mac_filter(value: str) -> str:
    """A MAC filter, normalised the same way entries are stored
    (brief §5.1): non-hex characters stripped, uppercased. A value
    with no hex digits at all is a 400 with the brief's wording."""
    norm = re.sub(r"[^0-9a-fA-F]", "", str(value or "")).upper()
    if not norm:
        raise HTTPException(status_code=400, detail="That does not look like a MAC address.")
    return norm


def _parse_uuid(value, name: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(status_code=400, detail=f"{name} must be a UUID")


def _apply_entry_filters(q, *, source_id=None, q_text=None, mac=None,
                         ip=None, device_id=None, interface=None,
                         conflict_status=None, date_from=None,
                         date_to=None, db: Session | None = None):
    """The §5.1 entries filters, shared by GET /entries and the
    entries purge ("purge what this filter matches"). All parameters
    combine with AND. `db` is needed only for device_id (the device
    row's IP is the filter)."""
    if source_id is not None:
        q = q.filter(ArpEntry.source_id == source_id)
    if q_text:
        like = f"%{q_text}%"
        q = q.filter(or_(ArpEntry.ip.ilike(like),
                         ArpEntry.hostname.ilike(like),
                         ArpEntry.mac.ilike(like)))
    if mac is not None:
        # Stored MACs carry colons ("AA:BB:CC:..."); the normalised
        # filter has none, so compare colon-free to colon-free —
        # aa-bb-cc, aa:bb:cc and aabbcc all match the same entry,
        # and a partial MAC matches as a prefix (brief §12).
        norm = _normalise_mac_filter(mac)
        q = q.filter(func.replace(ArpEntry.mac, ":", "").like(f"%{norm}%"))
    if ip:
        q = q.filter(ArpEntry.ip.like(f"%{ip}%"))
    if device_id is not None:
        device = db.query(Device).filter(Device.id == device_id).first() if db is not None else None
        if device is None:
            raise HTTPException(status_code=404, detail="Device not found")
        q = q.filter(ArpEntry.ip == device.ip)
    if interface:
        q = q.filter(ArpEntry.interface == interface)
    if conflict_status is not None:
        if conflict_status == "none":
            q = q.filter(ArpEntry.conflict_status.is_(None))
        elif conflict_status in ("pending", "accepted", "kept"):
            q = q.filter(ArpEntry.conflict_status == conflict_status)
        else:
            raise HTTPException(
                status_code=400,
                detail="conflict_status must be one of: pending, accepted, kept, none")
    if date_from is not None:
        q = q.filter(ArpEntry.last_seen_at >= date_from)
    if date_to is not None:
        q = q.filter(ArpEntry.last_seen_at <= date_to)
    return q


# --- validation -------------------------------------------------------------

def _validate_kind_method(kind: str, method: str) -> None:
    if kind not in KINDS:
        raise HTTPException(
            status_code=400,
            detail=f"kind must be one of: {', '.join(KINDS)}")
    allowed = METHODS_BY_KIND[kind]
    if method not in allowed:
        if kind == "cisco-asa" and method == "snmp":
            raise HTTPException(
                status_code=400,
                detail="SNMP cannot read the ARP table on a Cisco ASA — "
                       "Cisco's ASA documentation states it does not support "
                       "retrieval of ARP information over SNMP. Use SSH instead.")
        raise HTTPException(
            status_code=400,
            detail=f"method {method!r} is not available for kind {kind!r} "
                   f"(allowed: {', '.join(allowed)})")


def _validate_interval(value) -> int | None:
    if value is None:
        return None
    try:
        minutes = int(value)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="interval_minutes must be an integer")
    if minutes < MIN_INTERVAL_MINUTES:
        raise HTTPException(
            status_code=400,
            detail=f"interval_minutes must be at least {MIN_INTERVAL_MINUTES} minutes")
    return minutes


def _validate_snmp_fields(payload: dict) -> dict:
    """Normalise optional SNMPv3 fields; 400 on unknown values."""
    out = {}
    auth = payload.get("auth_protocol")
    if auth is not None:
        auth = str(auth).strip().upper()
        if auth not in SNMP_AUTH_PROTOCOLS:
            raise HTTPException(
                status_code=400,
                detail=f"auth_protocol must be one of: {', '.join(SNMP_AUTH_PROTOCOLS)}")
        out["auth_protocol"] = auth
    priv = payload.get("priv_protocol")
    if priv is not None:
        priv = str(priv).strip().upper()
        if priv not in SNMP_PRIV_PROTOCOLS:
            raise HTTPException(
                status_code=400,
                detail=f"priv_protocol must be one of: {', '.join(SNMP_PRIV_PROTOCOLS)}")
        out["priv_protocol"] = priv
    level = payload.get("security_level")
    if level is not None:
        level = str(level).strip()
        match = next((s for s in SNMP_SECURITY_LEVELS if s.lower() == level.lower()), None)
        if match is None:
            raise HTTPException(
                status_code=400,
                detail=f"security_level must be one of: {', '.join(SNMP_SECURITY_LEVELS)}")
        out["security_level"] = match
    return out


def _apply_credential(payload: dict, field: str, current: str | None,
                      *, encrypt: bool = True) -> str | None:
    """One credential field from a create/PUT payload.

    Absent or masked ("********") means "unchanged"; an empty string
    clears it; any other value is stored (encrypted when asked).
    Returns the value to store (or the current value when unchanged).
    """
    if field not in payload:
        return current
    value = payload.get(field)
    if value is None or value == MASKED:
        return current
    value = str(value).strip()
    if not value:
        return None
    return encrypt_secret(value) if encrypt else value


def _apply_credentials_to(source: ArpSource, payload: dict) -> None:
    """Store credential fields from a payload onto a source row.
    ssh_key (SSH private key) and priv_password (SNMPv3 priv
    password) share the second-credential column — one credential at
    a time, never both (validated by the caller)."""
    method = payload.get("method", source.method)
    if "ssh_key" in payload and payload.get("ssh_key") not in (None, MASKED) \
            and str(payload.get("ssh_key") or "").strip() and method != "ssh":
        raise HTTPException(status_code=400, detail="ssh_key only applies to SSH sources")
    if "priv_password" in payload and payload.get("priv_password") not in (None, MASKED) \
            and str(payload.get("priv_password") or "").strip() and method != "snmp":
        raise HTTPException(status_code=400, detail="priv_password only applies to SNMP sources")
    source.secret_encrypted = _apply_credential(payload, "secret", source.secret_encrypted)
    source.api_key = _apply_credential(payload, "api_key", source.api_key, encrypt=False)
    second = _apply_credential(payload, "ssh_key", source.ssh_key_encrypted)
    second = _apply_credential(payload, "priv_password", second)
    source.ssh_key_encrypted = second


def _get_source_or_404(db: Session, source_id: uuid.UUID) -> ArpSource:
    source = db.query(ArpSource).filter(ArpSource.id == source_id).first()
    if not source:
        raise HTTPException(status_code=404, detail="ARP source not found")
    return source


# --- sources ----------------------------------------------------------------

@router.get("/arp-sources")
def list_sources(response: Response,
                 skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                 db: Session = Depends(get_db),
                 user=Depends(require_permission("arpsync.view"))):
    q = db.query(ArpSource)
    total = q.count()
    rows = q.order_by(ArpSource.created_at.desc(), ArpSource.id.desc()).offset(skip).limit(limit).all()
    response.headers["X-Total-Count"] = str(total)
    return [_source_out(s) for s in rows]


@router.post("/arp-sources", status_code=201)
def create_source(payload: dict, request: Request,
                  db: Session = Depends(get_db),
                  user=Depends(require_permission("arpsync.manage"))):
    name = str(payload.get("name") or "").strip()
    host = str(payload.get("host") or "").strip()
    kind = str(payload.get("kind") or "").strip()
    method = str(payload.get("method") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="name is required")
    if not host:
        raise HTTPException(status_code=400, detail="host is required")
    if not kind:
        raise HTTPException(status_code=400, detail="kind is required")
    if not method:
        raise HTTPException(status_code=400, detail="method is required")
    _validate_kind_method(kind, method)
    if db.query(ArpSource).filter(ArpSource.name == name).first():
        raise HTTPException(status_code=400, detail=f"an ARP source named '{name}' already exists")
    interval = _validate_interval(payload.get("interval_minutes"))
    snmp_fields = _validate_snmp_fields(payload)
    source = ArpSource(
        name=name, kind=kind, method=method, host=host,
        port=payload.get("port") if payload.get("port") is not None else DEFAULT_PORTS[method],
        username=(str(payload.get("username")).strip()
                  if payload.get("username") is not None else None),
        enabled=bool(payload.get("enabled", True)),
        priority=int(payload.get("priority", 0) or 0),
        interval_minutes=interval,
        tls_fingerprint=(str(payload.get("tls_fingerprint")).strip()
                         if payload.get("tls_fingerprint") else None),
        context=(str(payload.get("context")).strip()
                 if payload.get("context") else None),
        engine_id=(str(payload.get("engine_id")).strip()
                   if payload.get("engine_id") else None),
        created_by=user.username,
        **snmp_fields,
    )
    _apply_credentials_to(source, payload)
    db.add(source)
    db.commit()
    db.refresh(source)
    audit_svc.write_audit(db, action="arp_source_created", component="arp_sync",
                          description=f"ARP source '{name}' created ({kind} via {method}, {host})",
                          user=user, ip_address=_ip(request))
    return _source_out(source)


# Static sub-routes BEFORE /{id}: FastAPI matches in definition order,
# so "runs" / "conflicts" / "sync-all" must not be swallowed as an id.

@router.post("/arp-sources/sync-all")
def sync_all_sources(request: Request,
                     db: Session = Depends(get_db),
                     user=Depends(require_permission("arpsync.sync"))):
    svc = _require_service()
    runs = svc.sync_all_sources(db, triggered_by=user.username)
    return {"runs": [_run_out(r) for r in (runs or [])]}


@router.get("/arp-sources/runs")
def list_runs(response: Response,
              source_id: str | None = Query(None),
              status: str | None = Query(None),
              started_from: str | None = Query(None),
              started_to: str | None = Query(None),
              skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
              db: Session = Depends(get_db),
              user=Depends(require_permission("arpsync.view"))):
    q = db.query(ArpSyncRun)
    if source_id is not None:
        sid = _parse_uuid(source_id, "source_id")
        if db.query(ArpSource).filter(ArpSource.id == sid).first() is None:
            raise HTTPException(status_code=404, detail="ARP source not found")
        q = q.filter(ArpSyncRun.source_id == sid)
    if status is not None:
        if status not in ("running", "completed", "failed"):
            raise HTTPException(
                status_code=400,
                detail="status must be one of: running, completed, failed")
        q = q.filter(ArpSyncRun.status == status)
    from_dt = _parse_dt(started_from, "started_from") if started_from else None
    to_dt = _parse_dt(started_to, "started_to") if started_to else None
    if from_dt is not None and to_dt is not None and from_dt > to_dt:
        raise HTTPException(status_code=400, detail="The start date must be before the end date.")
    if from_dt is not None:
        q = q.filter(ArpSyncRun.started_at >= from_dt)
    if to_dt is not None:
        q = q.filter(ArpSyncRun.started_at <= to_dt)
    total = q.count()
    rows = q.order_by(ArpSyncRun.started_at.desc(), ArpSyncRun.id.desc()).offset(skip).limit(limit).all()
    response.headers["X-Total-Count"] = str(total)
    return [_run_out(r) for r in rows]


@router.get("/arp-sources/entries")
def list_entries(response: Response,
                 source_id: str | None = Query(None),
                 q: str | None = Query(None),
                 mac: str | None = Query(None),
                 ip: str | None = Query(None),
                 device_id: str | None = Query(None),
                 interface: str | None = Query(None),
                 conflict_status: str | None = Query(None),
                 date_from: str | None = Query(None),
                 date_to: str | None = Query(None),
                 skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                 db: Session = Depends(get_db),
                 user=Depends(require_permission("arpsync.view"))):
    """The entries list (1.17.11, brief §5.1): server-side filters,
    newest last_seen_at first, paginated like the runs list. Each row
    carries the device join (vendor + device id) from §5.1."""
    sid = None
    if source_id is not None:
        sid = _parse_uuid(source_id, "source_id")
        if db.query(ArpSource).filter(ArpSource.id == sid).first() is None:
            raise HTTPException(status_code=404, detail="ARP source not found")
    did = None
    if device_id is not None:
        did = _parse_uuid(device_id, "device_id")
    from_dt = _parse_dt(date_from, "date_from") if date_from else None
    to_dt = _parse_dt(date_to, "date_to") if date_to else None
    if from_dt is not None and to_dt is not None and from_dt > to_dt:
        raise HTTPException(status_code=400, detail="The start date must be before the end date.")
    query = _apply_entry_filters(
        db.query(ArpEntry), source_id=sid, q_text=q, mac=mac, ip=ip,
        device_id=did, interface=interface, conflict_status=conflict_status,
        date_from=from_dt, date_to=to_dt, db=db)
    total = query.count()
    rows = (query.order_by(ArpEntry.last_seen_at.desc(), ArpEntry.id.desc())
            .offset(skip).limit(limit).all())
    devices = {d.ip: d for d in db.query(Device).filter(
        Device.ip.in_([r.ip for r in rows])).all()} if rows else {}
    response.headers["X-Total-Count"] = str(total)
    return [_entry_out(r, devices.get(r.ip)) for r in rows]


@router.get("/arp-sources/retention")
def get_retention(db: Session = Depends(get_db),
                  user=Depends(require_permission("arpsync.view"))):
    """The live retention value for the runs-table note (brief §3.5)
    and the purge card (§4.5). Junior holds arpsync.view but not
    settings.view, so the value is exposed here rather than forcing
    the page to read /settings."""
    svc = _require_service()
    return {"arp_runs_keep_last": svc.get_keep_last(db)}


@router.post("/arp-sources/entries/purge")
def purge_entries(payload: ArpPurgeIn, request: Request,
                  db: Session = Depends(get_db),
                  user=Depends(require_permission("purge.run"))):
    """Delete arp_entries rows in scope (1.17.11, brief §4). An
    unscoped purge is a 400 — there is no delete-everything path for
    ARP, even with typed confirmation. Pending conflicts are skipped
    and counted, never deleted. Devices, sources, audit rows and
    reports are never touched."""
    _validate_purge_scope(payload, entries=True)
    q = db.query(ArpEntry)
    scope_parts = []
    if payload.source_id is not None:
        sid = _parse_uuid(payload.source_id, "source_id")
        source = db.query(ArpSource).filter(ArpSource.id == sid).first()
        if source is None:
            raise HTTPException(status_code=404, detail="ARP source not found")
        q = q.filter(ArpEntry.source_id == sid)
        scope_parts.append(f"source={source.name}")
    if payload.older_than_days is not None:
        cutoff = datetime.utcnow() - timedelta(days=payload.older_than_days)
        q = q.filter(ArpEntry.last_seen_at < cutoff)
        scope_parts.append(f"older_than_days={payload.older_than_days}")
    if payload.stale_only:
        scope_parts.append("stale_only=True")
    if payload.filter:
        f = payload.filter
        q = _apply_entry_filters(
            q, source_id=_parse_uuid(f["source_id"], "source_id") if f.get("source_id") else None,
            q_text=f.get("q"), mac=f.get("mac"),
            ip=f.get("ip"), device_id=_parse_uuid(f["device_id"], "device_id") if f.get("device_id") else None,
            interface=f.get("interface"), conflict_status=f.get("conflict_status"),
            date_from=_parse_dt(f["date_from"], "date_from") if f.get("date_from") else None,
            date_to=_parse_dt(f["date_to"], "date_to") if f.get("date_to") else None, db=db)
        scope_parts.append(f"filter={f}")
    if payload.entry_ids:
        ids = [_parse_uuid(i, "entry_id") for i in payload.entry_ids]
        q = q.filter(ArpEntry.id.in_(ids))
        scope_parts.append(f"entry_ids={len(ids)}")
    rows = q.all()
    skipped_conflicts = sum(1 for r in rows if r.conflict_status == "pending")
    deleted = 0
    skipped = 0
    found_ids = {r.id for r in rows}
    if payload.entry_ids:
        wanted = {_parse_uuid(i, "entry_id") for i in payload.entry_ids}
        skipped += len(wanted - found_ids)
    for row in rows:
        if row.conflict_status == "pending":
            continue
        db.delete(row)
        deleted += 1
    db.commit()
    if deleted:
        audit_svc.write_audit(
            db, action="arp_entries_purged", component="arp_sync",
            description=(f"Purged {deleted} ARP entr{'y' if deleted == 1 else 'ies'}"
                         f" ({', '.join(scope_parts) if scope_parts else 'no scope'})"
                         f", skipped {skipped_conflicts} pending conflict(s)"),
            user=user, ip_address=_ip(request))
    return {"deleted": deleted, "skipped": skipped, "skipped_conflicts": skipped_conflicts}


@router.post("/arp-sources/runs/purge")
def purge_runs(payload: ArpPurgeIn, request: Request,
               db: Session = Depends(get_db),
               user=Depends(require_permission("purge.run"))):
    """Delete arp_sync_runs rows in scope (1.17.11, brief §4). An
    unscoped purge is a 400. Running runs are skipped and counted,
    never deleted."""
    _validate_purge_scope(payload, entries=False)
    q = db.query(ArpSyncRun)
    scope_parts = []
    if payload.source_id is not None:
        sid = _parse_uuid(payload.source_id, "source_id")
        source = db.query(ArpSource).filter(ArpSource.id == sid).first()
        if source is None:
            raise HTTPException(status_code=404, detail="ARP source not found")
        q = q.filter(ArpSyncRun.source_id == sid)
        scope_parts.append(f"source={source.name}")
    if payload.older_than_days is not None:
        cutoff = datetime.utcnow() - timedelta(days=payload.older_than_days)
        q = q.filter(ArpSyncRun.started_at < cutoff)
        scope_parts.append(f"older_than_days={payload.older_than_days}")
    if payload.run_ids:
        ids = [_parse_uuid(i, "run_id") for i in payload.run_ids]
        q = q.filter(ArpSyncRun.id.in_(ids))
        scope_parts.append(f"run_ids={len(ids)}")
    rows = q.all()
    deleted = 0
    skipped = 0
    found_ids = {r.id for r in rows}
    if payload.run_ids:
        wanted = {_parse_uuid(i, "run_id") for i in payload.run_ids}
        skipped += len(wanted - found_ids)
    for row in rows:
        if row.status == "running":
            skipped += 1
            continue
        db.delete(row)
        deleted += 1
    db.commit()
    if deleted:
        audit_svc.write_audit(
            db, action="arp_runs_purged", component="arp_sync",
            description=(f"Purged {deleted} sync run(s)"
                         f" ({', '.join(scope_parts) if scope_parts else 'no scope'})"
                         + (f", skipped {skipped} running" if skipped else "")),
            user=user, ip_address=_ip(request))
    return {"deleted": deleted, "skipped": skipped}


def _validate_purge_scope(payload: ArpPurgeIn, *, entries: bool) -> None:
    """The §4.2 scope rules, enforced by the API: every purge needs
    at least one scope; stale_only needs an age; there is no typed-
    confirmation escape hatch for an unscoped purge."""
    if payload.stale_only and payload.older_than_days is None:
        raise HTTPException(
            status_code=400, detail="stale_only needs older_than_days")
    has_scope = bool(
        payload.source_id is not None
        or payload.older_than_days is not None
        or (payload.filter if entries else None)
        or (payload.entry_ids if entries else payload.run_ids))
    if not has_scope:
        raise HTTPException(
            status_code=400,
            detail="A purge needs a scope — pick a source, an age, a filter, or specific runs.")


@router.get("/arp-sources/conflicts")
def list_conflicts(source_id: str | None = Query(None),
                   db: Session = Depends(get_db),
                   user=Depends(require_permission("arpsync.view"))):
    svc = _require_service()
    conflicts = svc.list_conflicts(db)
    if source_id is not None:
        sid = _parse_uuid(source_id, "source_id")
        if db.query(ArpSource).filter(ArpSource.id == sid).first() is None:
            raise HTTPException(status_code=404, detail="ARP source not found")
        conflicts = [c for c in conflicts if str(c.get("source_id")) == str(sid)]
    return conflicts


@router.get("/arp-sources/interfaces")
def list_interfaces(source_id: str | None = Query(None),
                    db: Session = Depends(get_db),
                    user=Depends(require_permission("arpsync.view"))):
    """Distinct interface/VLAN labels present in arp_entries, for the
    ARP report form's dropdown (1.16.0, arp-reports-brief.md §4.2).
    Read-only; an unknown source_id is a 404, like /runs."""
    q = db.query(ArpEntry.interface).distinct()
    if source_id is not None:
        try:
            sid = uuid.UUID(str(source_id))
        except ValueError:
            raise HTTPException(status_code=400, detail="source_id must be a UUID")
        if db.query(ArpSource).filter(ArpSource.id == sid).first() is None:
            raise HTTPException(status_code=404, detail="ARP source not found")
        q = q.filter(ArpEntry.source_id == sid)
    labels = sorted({row[0] for row in q.all() if row[0]})
    return {"interfaces": labels}


@router.post("/arp-sources/conflicts/{entry_id}/resolve")
def resolve_conflict_endpoint(entry_id: uuid.UUID, payload: dict, request: Request,
                              db: Session = Depends(get_db),
                              user=Depends(require_permission("arpsync.sync"))):
    action = str(payload.get("action") or "").strip()
    if action not in ("accept", "keep"):
        raise HTTPException(status_code=400, detail="action must be 'accept' or 'keep'")
    svc = _require_service()
    try:
        result = svc.resolve_conflict(db, str(entry_id), action, user)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return result


@router.get("/arp-sources/{source_id}")
def get_source(source_id: uuid.UUID,
               db: Session = Depends(get_db),
               user=Depends(require_permission("arpsync.view"))):
    return _source_out(_get_source_or_404(db, source_id))


@router.put("/arp-sources/{source_id}")
def update_source(source_id: uuid.UUID, payload: dict, request: Request,
                  db: Session = Depends(get_db),
                  user=Depends(require_permission("arpsync.manage"))):
    source = _get_source_or_404(db, source_id)
    kind = str(payload.get("kind", source.kind) or "").strip()
    method = str(payload.get("method", source.method) or "").strip()
    _validate_kind_method(kind, method)
    if "name" in payload:
        name = str(payload.get("name") or "").strip()
        if not name:
            raise HTTPException(status_code=400, detail="name is required")
        clash = db.query(ArpSource).filter(ArpSource.name == name,
                                           ArpSource.id != source.id).first()
        if clash:
            raise HTTPException(status_code=400, detail=f"an ARP source named '{name}' already exists")
        source.name = name
    if "host" in payload:
        host = str(payload.get("host") or "").strip()
        if not host:
            raise HTTPException(status_code=400, detail="host is required")
        source.host = host
    source.kind, source.method = kind, method
    if "port" in payload:
        source.port = payload.get("port")
    if "username" in payload:
        source.username = (str(payload.get("username")).strip()
                           if payload.get("username") else None)
    if "enabled" in payload:
        source.enabled = bool(payload.get("enabled"))
    if "priority" in payload:
        try:
            source.priority = int(payload.get("priority") or 0)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="priority must be an integer")
    if "interval_minutes" in payload:
        source.interval_minutes = _validate_interval(payload.get("interval_minutes"))
    if "tls_fingerprint" in payload:
        source.tls_fingerprint = (str(payload.get("tls_fingerprint")).strip()
                                  if payload.get("tls_fingerprint") else None)
    if "context" in payload:
        source.context = (str(payload.get("context")).strip()
                          if payload.get("context") else None)
    if "engine_id" in payload:
        source.engine_id = (str(payload.get("engine_id")).strip()
                            if payload.get("engine_id") else None)
    for _key, _value in _validate_snmp_fields(payload).items():
        setattr(source, _key, _value)
    _apply_credentials_to(source, payload)
    db.commit()
    db.refresh(source)
    audit_svc.write_audit(db, action="arp_source_updated", component="arp_sync",
                          description=f"ARP source '{source.name}' updated",
                          user=user, ip_address=_ip(request))
    return _source_out(source)


@router.delete("/arp-sources/{source_id}")
def delete_source(source_id: uuid.UUID, request: Request,
                  db: Session = Depends(get_db),
                  user=Depends(require_permission("arpsync.manage"))):
    source = _get_source_or_404(db, source_id)
    name = source.name
    # The source row and its run rows go; device MAC addresses that
    # came from it STAY — they are inventory now, not the source's
    # property (brief §7.1 step 5, §10 layer 2). Synced arp_entries
    # rows are likewise left alone.
    db.query(ArpSyncRun).filter(ArpSyncRun.source_id == source.id).delete(
        synchronize_session=False)
    db.delete(source)
    db.commit()
    audit_svc.write_audit(db, action="arp_source_deleted", component="arp_sync",
                          description=f"ARP source '{name}' deleted",
                          user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(source_id),
            "message": f"ARP source '{name}' deleted. Device MAC addresses "
                       "learned from this source stay in the inventory."}


@router.post("/arp-sources/{source_id}/test")
def test_source(source_id: uuid.UUID, request: Request,
                db: Session = Depends(get_db),
                user=Depends(require_permission("arpsync.manage"))):
    source = _get_source_or_404(db, source_id)
    svc = _require_service()
    result = svc.test_source(db, source)
    ok = bool((result or {}).get("ok", (result or {}).get("success", False)))
    rows = ((result or {}).get("rows", (result or {}).get("rows_seen",
            (result or {}).get("rows_would_return"))))
    audit_svc.write_audit(
        db, action="arp_source_tested", component="arp_sync",
        description=f"Tested ARP source '{source.name}'"
                    + (" — ok" if ok else " — failed")
                    + (f", {rows} row(s)" if isinstance(rows, int) else ""),
        user=user, ip_address=_ip(request))
    return result


@router.post("/arp-sources/{source_id}/sync-now")
def sync_now(source_id: uuid.UUID, request: Request,
             db: Session = Depends(get_db),
             user=Depends(require_permission("arpsync.sync"))):
    source = _get_source_or_404(db, source_id)
    running = db.query(ArpSyncRun).filter(
        ArpSyncRun.source_id == source.id, ArpSyncRun.status == "running").first()
    if running:
        raise HTTPException(status_code=409, detail="a sync is already running for this source")
    svc = _require_service()
    run = svc.run_sync_for_source(db, source, triggered_by=user.username)
    return _run_out(run)
