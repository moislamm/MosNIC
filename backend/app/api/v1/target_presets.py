"""Target presets: named, reusable target lists.

A preset's targets are validated against the CURRENT scope at creation
time (and on update) — and re-validated at scan time when a scan is
created from the preset (see api/v1/scans.py). A preset that has gone
out of scope later therefore fails scan creation with a clear message,
never at run time.

Create / update / delete require profiles.manage (target presets
are reusable scan configuration, like scan profiles — senior,
manager and superadmin hold it). Any authenticated role may list
and read presets.
"""
from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...permissions import require_permission
from ...models import TargetPreset, User
from ...schemas import TargetPresetCreate, TargetPresetOut, TargetPresetUpdate
from ...services.audit import write_audit
from ...services.scope import enforce, http_status_for
from scanner.nmap_runner import TargetValidationError

router = APIRouter()


def _validate_targets(targets, *, user, public_confirmed, db):
    try:
        enforce(targets, user=user, public_confirmed=public_confirmed, db=db)
    except TargetValidationError as e:
        raise HTTPException(status_code=http_status_for(e), detail=str(e))


@router.get("/target-presets", response_model=list[TargetPresetOut])
def list_presets(db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):
    return (db.query(TargetPreset)
            .order_by(TargetPreset.created_at.desc()).all())


@router.post("/target-presets", response_model=TargetPresetOut, status_code=201)
def create_preset(payload: TargetPresetCreate, request: Request,
                  db: Session = Depends(get_db),
                  user: User = Depends(require_permission("profiles.manage"))):
    if db.query(TargetPreset).filter(TargetPreset.name == payload.name).first():
        raise HTTPException(status_code=400,
                            detail=f"Target preset {payload.name!r} already exists")
    _validate_targets(payload.targets, user=user,
                      public_confirmed=payload.public_confirmed, db=db)
    row = TargetPreset(name=payload.name, targets=list(payload.targets),
                       description=payload.description, created_by=user.id)
    db.add(row)
    db.commit()
    db.refresh(row)
    write_audit(db, action="target_preset_created", component="target-presets",
                description=f"Target preset {row.name!r} created "
                            f"targets={list(payload.targets)}",
                user=user, ip_address=request.client.host if request.client else None)
    return row


@router.get("/target-presets/{preset_id}", response_model=TargetPresetOut)
def get_preset(preset_id: uuid.UUID, db: Session = Depends(get_db),
               user: User = Depends(get_current_user)):
    row = db.query(TargetPreset).filter(TargetPreset.id == preset_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Target preset not found")
    return row


@router.put("/target-presets/{preset_id}", response_model=TargetPresetOut)
def update_preset(preset_id: uuid.UUID, payload: TargetPresetUpdate,
                  request: Request, db: Session = Depends(get_db),
                  user: User = Depends(require_permission("profiles.manage"))):
    row = db.query(TargetPreset).filter(TargetPreset.id == preset_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Target preset not found")
    if payload.name is not None and payload.name != row.name:
        if db.query(TargetPreset).filter(TargetPreset.name == payload.name).first():
            raise HTTPException(status_code=400,
                                detail=f"Target preset {payload.name!r} already exists")
        row.name = payload.name
    if payload.targets is not None:
        _validate_targets(payload.targets, user=user,
                          public_confirmed=payload.public_confirmed, db=db)
        row.targets = list(payload.targets)
    if payload.description is not None:
        row.description = payload.description
    db.commit()
    db.refresh(row)
    write_audit(db, action="target_preset_updated", component="target-presets",
                description=f"Target preset {row.name!r} updated",
                user=user, ip_address=request.client.host if request.client else None)
    return row


@router.delete("/target-presets/{preset_id}")
def delete_preset(preset_id: uuid.UUID, request: Request,
                  db: Session = Depends(get_db),
                  user: User = Depends(require_permission("profiles.manage"))):
    row = db.query(TargetPreset).filter(TargetPreset.id == preset_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Target preset not found")
    db.delete(row)
    db.commit()
    write_audit(db, action="target_preset_deleted", component="target-presets",
                description=f"Target preset {row.name!r} deleted",
                user=user, ip_address=request.client.host if request.client else None)
    return {"status": "deleted", "id": str(preset_id)}
