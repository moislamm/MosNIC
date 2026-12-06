"""Neighbour capture endpoint (Deep Discovery 1.27.0, brief §2.2).

POST /api/v1/neighbours/capture — the host-side capture helper
(Agent B's scripts/capture_helper.py, a daemon on server-01
outside Docker) POSTs parsed CDP/LLDP advertisements here.

Auth: API key ONLY (Bearer mosnic_... key, like the existing
webhook/API-key mechanism). A JWT is refused: the helper is a
machine, not a user, and its key is scoped to the helper. The key
must carry the ``neighbours.capture`` scope when the key has
explicit scopes; a key with no scopes carries its owner's full
role permissions (the ApiKey model rule) and is accepted when the
owner can run neighbours.

NEVER accept a faked raw-capture claim: rows written by this
endpoint are recorded with source capture-cdp / capture-lldp and
nothing else. SNMP-sourced neighbours keep source snmp. The UI
says "raw capture not installed — neighbours come from SNMP only"
until this endpoint has received its first advertisement.

Payload:
  {"device_ip": "192.168.1.1", "protocol": "cdp"|"lldp",
   "neighbours": [{"name": ..., "address": "192.168.1.2",
     "local_port": "Gi0/1", "remote_port": "Gi0/2",
     "platform": ..., "capabilities": [...], "native_vlan": 10,
     "software_version": ..., "management_address": ...}, ...]}
``device_id`` (UUID) may replace ``device_ip``. At least one of
name/address is required per neighbour. Unknown device_ip values
are NOT invented as devices: the neighbour row is stored against
the reporting device, and the neighbour IP is linked to inventory
only when it matches a known device (the topology rule).
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import Device, DeviceNeighbour, Setting, User
from ...services import audit as audit_svc

router = APIRouter()

CAPTURE_SOURCES = {"cdp": "capture-cdp", "lldp": "capture-lldp"}


def _require_enabled(db: Session) -> None:
    row = db.query(Setting).filter(Setting.key == "neighbours_enabled").first()
    if row is None or (row.value or "").lower() != "true":
        raise HTTPException(
            status_code=403,
            detail="Neighbours is disabled — enable it in Settings first")


def _require_api_key(user: User) -> None:
    """The capture helper authenticates with an API key, never a
    JWT. get_current_user attaches _api_key_id only for key auth."""
    if not getattr(user, "_api_key_id", None):
        raise HTTPException(
            status_code=403,
            detail="Neighbour capture requires an API key "
                   "(Bearer mosnic_...), not a user login")
    scopes = getattr(user, "_api_key_scopes", None)
    if scopes is not None and "neighbours.capture" not in scopes \
            and "neighbours.run" not in scopes:
        # A key with no explicit scopes carries the owner's full
        # role permissions (ApiKey rule) — _api_key_scopes is then
        # the owner's permission list, which must hold neighbours.run
        # or neighbours.view for the helper to be useful. Keys with
        # explicit scopes must name the capture scope.
        raise HTTPException(
            status_code=403,
            detail="API key lacks required scope: neighbours.capture")


@router.get("/neighbours/capture/status")
def capture_status(db: Session = Depends(get_db),
                   user: User = Depends(get_current_user)):
    """Whether raw capture is installed. The UI shows 'raw capture
    not installed — neighbours come from SNMP only' until the first
    capture advertisement arrives."""
    enabled_row = db.query(Setting).filter(
        Setting.key == "neighbours_enabled").first()
    helper_row = db.query(Setting).filter(
        Setting.key == "neighbours_capture_helper").first()
    captured = (db.query(DeviceNeighbour)
                .filter(DeviceNeighbour.source.in_(("capture-cdp",
                                                   "capture-lldp")))
                .count())
    return {
        "neighbours_enabled": bool(
            enabled_row is not None
            and (enabled_row.value or "").lower() == "true"),
        "capture_helper_configured": bool(
            helper_row is not None
            and (helper_row.value or "").lower() == "true"),
        "capture_installed": captured > 0,
        "captured_neighbours": captured,
        "note": ("raw capture not installed — neighbours come from "
                 "SNMP only" if captured == 0 else
                 "raw capture is posting advertisements"),
    }


@router.post("/neighbours/capture", status_code=201)
def capture_neighbours(payload: dict, request: Request,
                       db: Session = Depends(get_db),
                       user: User = Depends(get_current_user)):
    _require_api_key(user)
    _require_enabled(db)
    protocol = str(payload.get("protocol") or "").strip().lower()
    if protocol not in CAPTURE_SOURCES:
        raise HTTPException(
            status_code=400,
            detail="protocol must be 'cdp' or 'lldp'")
    neighbours = payload.get("neighbours")
    if not isinstance(neighbours, list) or not neighbours:
        raise HTTPException(
            status_code=400, detail="neighbours must be a non-empty list")
    device = None
    if payload.get("device_id"):
        try:
            device_id = uuid.UUID(str(payload["device_id"]))
        except ValueError:
            raise HTTPException(status_code=400, detail="bad device_id")
        device = db.query(Device).filter(Device.id == device_id).first()
    elif payload.get("device_ip"):
        device = db.query(Device).filter(
            Device.ip == str(payload["device_ip"]).strip()).first()
    if device is None:
        raise HTTPException(
            status_code=404,
            detail="reporting device not found in inventory "
                   "(device_id or device_ip must match a known device)")
    source = CAPTURE_SOURCES[protocol]
    stored: list[dict] = []
    for item in neighbours:
        if not isinstance(item, dict):
            raise HTTPException(
                status_code=400, detail="each neighbour must be an object")
        name = (str(item.get("name") or item.get("device_id") or "")
                .strip() or None)
        address = (str(item.get("address") or item.get("ip")
                       or item.get("management_address") or "")
                   .strip() or None)
        if not name and not address:
            raise HTTPException(
                status_code=400,
                detail="each neighbour needs at least a name or an address")
        row = DeviceNeighbour(
            device_id=device.id,
            neighbour_ip=address,
            neighbour_name=name,
            neighbour_port=(str(item.get("remote_port") or "")
                            .strip() or None),
            local_port=(str(item.get("local_port") or "")
                        .strip() or None),
            protocol=protocol,
            link_type="confirmed",  # an advertisement is a statement
            # by the device itself (§5.2) — confirmed, never inferred.
            source=source,
            run_id=None)
        db.add(row)
        db.flush()
        stored.append({"id": str(row.id), "neighbour_ip": address,
                       "neighbour_name": name,
                       "local_port": row.local_port,
                       "remote_port": row.neighbour_port,
                       "protocol": protocol, "source": source})
    db.commit()
    audit_svc.write_audit(
        db, action="neighbours_captured", component="neighbours",
        description=(f"Capture helper posted {len(stored)} {protocol.upper()} "
                     f"advertisement(s) from {device.ip}"),
        user=user,
        ip_address=request.client.host if request.client else None)
    return {"status": "stored", "device_id": str(device.id),
            "protocol": protocol, "source": source,
            "count": len(stored), "neighbours": stored}
