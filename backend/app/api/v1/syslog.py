"""Syslog / SIEM streaming (1.12.0, Alembic 0032).

Destinations CRUD + test + delivery log + status. Manage needs the
``syslog.manage`` permission (senior+); viewing needs
``syslog.view`` (all roles incl. junior). The TLS CA bundle is
stored like other secrets: masked on read, only overwritten with a
non-empty, non-masked value. POST /{id}/test sends a real test
event (``syslog_test``) synchronously and reports the real outcome
— a failed test is a 502 with the real error, never a fake success.
Bulk delete is superadmin-only on top of syslog.manage (the
scans.py bulk_delete_scans pattern).

The global kill-switch (``syslog_enabled``, default false) gates
everything: with it off, no destination receives anything — the
test endpoint included (it returns 400 telling the user to turn
the feature on first). The test is a diagnostic, but "off means
nothing sent" is the safety rule (§7), and a test delivery IS a
destination receiving a message.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import SyslogDelivery, SyslogDestination, User
from ...permissions import require_permission
from ...schemas import (
    SyslogDeliveryOut, SyslogDestinationIn, SyslogDestinationOut,
    SyslogDestinationUpdate,
)
from ...services.audit import write_audit
from ...services.bulk import require_superadmin
from ...services.syslog import (
    destination_status, deliver_to_destination, load_syslog_settings,
)

router = APIRouter()

VIEW = require_permission("syslog.view")
MANAGE = require_permission("syslog.manage")

_MASKED = "********"
_HOSTNAME_RE = re.compile(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?")
BULK_MAX = 100


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _validate_host(host: str) -> str:
    """A destination host must be a valid hostname or IP AND
    resolvable at save time (brief §5.3) — a silent runtime failure
    is not acceptable. Returns the trimmed host. Raises 400 naming
    the problem."""
    host = str(host or "").strip()
    if not host or len(host) > 253:
        raise HTTPException(status_code=400, detail="host must be a hostname or IP")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    if not _HOSTNAME_RE.fullmatch(host):
        raise HTTPException(status_code=400, detail="host must be a valid hostname or IP")
    try:
        socket.getaddrinfo(host, None)
    except Exception:
        raise HTTPException(
            status_code=400, detail=f"host {host!r} does not resolve")
    return host


def _out(row: SyslogDestination, db: Session) -> dict:
    return {
        "id": row.id, "name": row.name, "host": row.host, "port": row.port,
        "protocol": row.protocol, "format": row.format,
        "facility": row.facility, "tls_verify": row.tls_verify,
        "has_ca_cert": bool(row.tls_ca_cert),
        "channels": list(row.channels or []),
        "categories": list(row.categories or []),
        "enabled": row.enabled, "created_at": row.created_at,
        "status": destination_status(db, row),
    }


def _get(dest_id: uuid.UUID, db: Session) -> SyslogDestination:
    row = db.query(SyslogDestination).filter(
        SyslogDestination.id == dest_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Syslog destination not found")
    return row


@router.get("/syslog/status")
def syslog_status(db: Session = Depends(get_db),
                  user: User = Depends(VIEW)):
    """Global state + per-destination status (brief §5.2)."""
    settings = load_syslog_settings(db)
    dests = db.query(SyslogDestination).order_by(
        SyslogDestination.created_at.desc()).all()
    return {
        "enabled": settings["enabled"],
        "hostname": settings["hostname"],
        "max_queued": settings["max_queued"],
        "destinations": [
            {"id": str(d.id), "name": d.name, "enabled": d.enabled,
             **destination_status(db, d)} for d in dests
        ],
    }


@router.get("/syslog/destinations", response_model=list[SyslogDestinationOut])
def list_destinations(db: Session = Depends(get_db),
                      user: User = Depends(VIEW)):
    return [_out(r, db) for r in db.query(SyslogDestination).order_by(
        SyslogDestination.created_at.desc()).all()]


@router.post("/syslog/destinations", response_model=SyslogDestinationOut,
             status_code=201)
def create_destination(payload: SyslogDestinationIn, request: Request,
                       db: Session = Depends(get_db),
                       user: User = Depends(MANAGE)):
    host = _validate_host(payload.host)
    if payload.tls_verify == "verify_custom_ca" and not (payload.tls_ca_cert or "").strip():
        raise HTTPException(
            status_code=400,
            detail="tls_ca_cert is required when tls_verify is verify_custom_ca")
    if payload.tls_verify != "verify_custom_ca" and payload.tls_ca_cert:
        raise HTTPException(
            status_code=400,
            detail="tls_ca_cert is only used with tls_verify=verify_custom_ca")
    row = SyslogDestination(
        name=payload.name, host=host, port=payload.port,
        protocol=payload.protocol, format=payload.format,
        facility=payload.facility, tls_verify=payload.tls_verify,
        tls_ca_cert=(payload.tls_ca_cert or None),
        channels=list(payload.channels), categories=list(payload.categories),
        enabled=payload.enabled, created_by=user.id)
    db.add(row)
    db.commit()
    db.refresh(row)
    write_audit(db, action="syslog_created", component="syslog",
                description=f"Syslog destination {row.name} -> "
                            f"{row.host}:{row.port} ({row.protocol}/{row.format}) created",
                user=user, ip_address=_ip(request))
    return _out(row, db)


@router.post("/syslog/destinations/bulk-delete")
def bulk_delete_destinations(payload: dict, request: Request,
                             db: Session = Depends(get_db),
                             user: User = Depends(MANAGE)):
    """Bulk delete is superadmin-only, on top of syslog.manage."""
    require_superadmin(db, user)
    ids = payload.get("ids") or []
    if not isinstance(ids, list) or not ids:
        raise HTTPException(status_code=400, detail="ids must be a non-empty list")
    if len(ids) > BULK_MAX:
        raise HTTPException(
            status_code=400,
            detail=f"Bulk delete is capped at {BULK_MAX} destinations per call")
    parsed = []
    for raw in ids:
        try:
            parsed.append(uuid.UUID(str(raw)))
        except (ValueError, TypeError, AttributeError):
            raise HTTPException(status_code=400, detail=f"invalid destination id: {raw}")
    rows = db.query(SyslogDestination).filter(
        SyslogDestination.id.in_(parsed)).all()
    names = [r.name for r in rows]
    for row in rows:
        db.query(SyslogDelivery).filter(
            SyslogDelivery.destination_id == row.id).delete(
                synchronize_session=False)
        db.delete(row)
    db.commit()
    write_audit(db, action="syslog_destinations_bulk_deleted",
                component="syslog",
                description=f"Syslog destinations bulk-deleted: {', '.join(names) or 'none'}",
                user=user, ip_address=_ip(request))
    return {"deleted": len(rows), "ids": [str(r.id) for r in rows]}


@router.get("/syslog/destinations/{dest_id}", response_model=SyslogDestinationOut)
def get_destination(dest_id: uuid.UUID, db: Session = Depends(get_db),
                    user: User = Depends(VIEW)):
    return _out(_get(dest_id, db), db)


@router.put("/syslog/destinations/{dest_id}", response_model=SyslogDestinationOut)
def update_destination(dest_id: uuid.UUID, payload: SyslogDestinationUpdate,
                       request: Request, db: Session = Depends(get_db),
                       user: User = Depends(MANAGE)):
    row = _get(dest_id, db)
    changes = payload.model_dump(exclude_unset=True)
    if "host" in changes:
        changes["host"] = _validate_host(changes["host"])
    if "tls_verify" in changes or "tls_ca_cert" in changes:
        tls_verify = changes.get("tls_verify", row.tls_verify)
        ca_cert = changes.get("tls_ca_cert", row.tls_ca_cert)
        if tls_verify == "verify_custom_ca" and not (ca_cert or "").strip():
            raise HTTPException(
                status_code=400,
                detail="tls_ca_cert is required when tls_verify is verify_custom_ca")
        if tls_verify != "verify_custom_ca" and changes.get("tls_ca_cert"):
            raise HTTPException(
                status_code=400,
                detail="tls_ca_cert is only used with tls_verify=verify_custom_ca")
    if "tls_ca_cert" in changes:
        # Only overwrite with a non-empty, non-masked value (the
        # stored-secret convention); an empty/masked value keeps the
        # stored bundle.
        value = changes.pop("tls_ca_cert")
        if value and value != _MASKED:
            row.tls_ca_cert = value
    for key, value in changes.items():
        setattr(row, key, value)
    db.commit()
    db.refresh(row)
    write_audit(db, action="syslog_updated", component="syslog",
                description=f"Syslog destination {row.name} updated",
                user=user, ip_address=_ip(request))
    return _out(row, db)


@router.delete("/syslog/destinations/{dest_id}")
def delete_destination(dest_id: uuid.UUID, request: Request,
                       db: Session = Depends(get_db),
                       user: User = Depends(MANAGE)):
    row = _get(dest_id, db)
    db.query(SyslogDelivery).filter(
        SyslogDelivery.destination_id == row.id).delete(
            synchronize_session=False)
    db.delete(row)
    db.commit()
    write_audit(db, action="syslog_deleted", component="syslog",
                description=f"Syslog destination {row.name} deleted",
                user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(dest_id)}


@router.post("/syslog/destinations/{dest_id}/test")
def test_destination(dest_id: uuid.UUID, request: Request,
                     db: Session = Depends(get_db),
                     user: User = Depends(MANAGE)):
    """Send one synthetic syslog_test event synchronously (5 s
    timeout) and report the real outcome. The attempt is logged in
    the delivery log like any other delivery."""
    row = _get(dest_id, db)
    settings = load_syslog_settings(db)
    if not settings["enabled"]:
        raise HTTPException(
            status_code=400,
            detail="Syslog streaming is off — turn it on in Settings first")
    delivery = SyslogDelivery(destination_id=row.id, event="syslog_test",
                              format=row.format, transport=row.protocol,
                              status="queued", attempts=0)
    db.add(delivery)
    db.commit()
    db.refresh(delivery)
    result = deliver_to_destination(
        db, row, "syslog_test",
        {"message": "MosNIC syslog test event"}, channel="events",
        category="system", delivery=delivery, timeout=5)
    write_audit(db, action="syslog_tested", component="syslog",
                description=f"Syslog destination {row.name} test: {result['status']}"
                            + (f" ({result['error']})" if result.get("error") else ""),
                user=user, ip_address=_ip(request))
    if result["status"] != "sent":
        raise HTTPException(status_code=502,
                            detail=f"Syslog test failed: {result.get('error') or 'send failed'}")
    return {"status": "sent", "event": "syslog_test",
            "bytes": result.get("bytes")}


@router.get("/syslog/destinations/{dest_id}/deliveries",
            response_model=list[SyslogDeliveryOut])
def list_deliveries(dest_id: uuid.UUID, skip: int = Query(0, ge=0),
                    limit: int = Query(50, ge=1, le=500),
                    db: Session = Depends(get_db),
                    user: User = Depends(VIEW)):
    _get(dest_id, db)
    rows = (db.query(SyslogDelivery)
            .filter(SyslogDelivery.destination_id == dest_id)
            .order_by(SyslogDelivery.created_at.desc())
            .offset(skip).limit(limit).all())
    return rows
