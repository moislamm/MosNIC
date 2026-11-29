"""Seed discovery reads (A9, Round 2, Alembic 0022).

GET /devices/{device_id}/neighbours — the CDP/LLDP neighbours the
seed-discovery stage recorded for one device, latest sighting per
(protocol, neighbour) so the device page shows the current picture,
not every historical row. neighbour_device_id is set when the
neighbour IP matches a known (non-archived) device, so the UI can
link through to it; a neighbour the inventory has never seen is
still listed, unlinked. Read-only for every authenticated role that
can view the inventory.
"""
import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import Device, DeviceNeighbour, User
from ...permissions import require_permission
from ...schemas import DeviceNeighbourOut

router = APIRouter()


@router.get("/devices/{device_id}/neighbours", response_model=list[DeviceNeighbourOut])
def list_neighbours(device_id: uuid.UUID, db: Session = Depends(get_db),
                    user: User = Depends(require_permission("inventory.view"))):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    rows = (db.query(DeviceNeighbour)
            .filter(DeviceNeighbour.device_id == device.id)
            .order_by(DeviceNeighbour.discovered_at.desc()).all())
    by_ip = {d.ip: d.id for d in db.query(Device).filter(
        Device.archived == False).all()}  # noqa: E712
    # Latest sighting per (protocol, neighbour identity): the same
    # neighbour re-advertised on a later scan supersedes the older row.
    seen: dict = {}
    for r in rows:
        key = (r.protocol, r.neighbour_ip, r.neighbour_name, r.neighbour_port)
        if key in seen:
            continue
        seen[key] = r
    out = []
    for r in seen.values():
        o = DeviceNeighbourOut.model_validate(r)
        o.neighbour_device_id = by_ip.get(r.neighbour_ip) if r.neighbour_ip else None
        out.append(o)
    return out
