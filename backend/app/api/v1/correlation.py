"""Correlation review queue API (Deep Discovery 1.27.0, brief §5.4).

Gates (contract): correlation.view (all roles), correlation.review
(senior+), correlation.merge (manager/superadmin), correlation.export
(senior+). Toggle OFF greys out the nav (1.30.1 D1) AND 403s endpoints.

NOTE on the permission check: the 0038 RBAC keys live in
permissions.py, which the coordinator owns and has not landed yet
at the time this router was written — ``require_permission()``
raises ValueError at import for a key that is not in the catalogue,
which would break the whole app import. So this router checks the
key at REQUEST time: once the key exists in ALL_PERMISSIONS the
strict catalogue check applies; until then it falls back to the
contract's role floor (view: any role, review: senior+,
merge: manager/superadmin, export: senior+). The fallback is
removed by the coordinator's integration pass once the keys land
(it becomes dead code the moment the key is in the catalogue).
"""
from __future__ import annotations

import csv
import io
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import CorrelationConflict, CorrelationRun, Device, Setting, User
from ...permissions import ALL_PERMISSIONS, has_permission
from ...services import audit as audit_svc
from ...services.correlation import (
    RESOLUTION_ACTIONS, run_correlation, resolve_conflict,
    standalone_summary)

router = APIRouter()

_ROLE_RANK = {"junior": 0, "senior": 1, "manager": 2, "superadmin": 3}


def _require(key: str, min_role: str, user: User) -> None:
    if key in ALL_PERMISSIONS:
        if not has_permission(user, key):
            raise HTTPException(
                status_code=403, detail=f"Requires permission '{key}'")
        return
    role = getattr(getattr(user, "role", None), "name", "") or ""
    if _ROLE_RANK.get(role, -1) < _ROLE_RANK[min_role]:
        raise HTTPException(
            status_code=403, detail=f"Requires permission '{key}'")


def _require_enabled(db: Session) -> None:
    row = db.query(Setting).filter(Setting.key == "correlation_enabled").first()
    if row is None or (row.value or "").lower() != "true":
        raise HTTPException(
            status_code=403,
            detail="Correlation is disabled — enable it in Settings first")


def _out(conflict: CorrelationConflict) -> dict:
    device = None
    return {
        "id": str(conflict.id),
        "device_id": str(conflict.device_id) if conflict.device_id else None,
        "conflict_type": conflict.conflict_type,
        "field": conflict.field,
        "values": conflict.values or {},
        "sources": conflict.sources or [],
        "severity": conflict.severity,
        "status": conflict.status,
        "resolution": conflict.resolution or {},
        "resolved_by": str(conflict.resolved_by) if conflict.resolved_by else None,
        "resolved_at": conflict.resolved_at.isoformat() if conflict.resolved_at else None,
        "created_at": conflict.created_at.isoformat() if conflict.created_at else None,
        "correlation_run_id": (str(conflict.correlation_run_id)
                               if conflict.correlation_run_id else None),
    }


def _get_or_404(db: Session, conflict_id: uuid.UUID) -> CorrelationConflict:
    row = db.query(CorrelationConflict).filter(
        CorrelationConflict.id == conflict_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Conflict not found")
    return row


@router.get("/correlation/conflicts")
def list_conflicts(response: Response,
                   status: str | None = Query(None),
                   conflict_type: str | None = Query(None),
                   severity: str | None = Query(None),
                   device_id: uuid.UUID | None = Query(None),
                   skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                   db: Session = Depends(get_db),
                   user: User = Depends(get_current_user)):
    _require("correlation.view", "junior", user)
    _require_enabled(db)
    q = db.query(CorrelationConflict)
    if status:
        q = q.filter(CorrelationConflict.status == status)
    if conflict_type:
        q = q.filter(CorrelationConflict.conflict_type == conflict_type)
    if severity:
        q = q.filter(CorrelationConflict.severity == severity)
    if device_id:
        q = q.filter(CorrelationConflict.device_id == device_id)
    total = q.count()
    rows = (q.order_by(CorrelationConflict.created_at.desc())
            .offset(skip).limit(limit).all())
    response.headers["X-Total-Count"] = str(total)
    return [_out(r) for r in rows]


@router.get("/correlation/conflicts/{conflict_id}")
def get_conflict(conflict_id: uuid.UUID, db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):
    _require("correlation.view", "junior", user)
    _require_enabled(db)
    return _out(_get_or_404(db, conflict_id))


@router.post("/correlation/conflicts/{conflict_id}/resolve")
def resolve(conflict_id: uuid.UUID, payload: dict, request: Request,
            db: Session = Depends(get_db),
            user: User = Depends(get_current_user)):
    """Accept new / Keep old / Merge devices (duplicate_device only)
    / Dismiss (reason required, audit-logged). Auto-resolve is OFF
    in v1 — every row here waits for one of these human actions."""
    action = str(payload.get("action") or "").strip()
    if action not in RESOLUTION_ACTIONS:
        raise HTTPException(
            status_code=400,
            detail=f"unknown action: {action!r} "
                   f"(one of: {', '.join(RESOLUTION_ACTIONS)})")
    if action == "merge":
        _require("correlation.merge", "manager", user)
    else:
        _require("correlation.review", "senior", user)
    _require_enabled(db)
    conflict = _get_or_404(db, conflict_id)
    merge_into = payload.get("merge_into_id")
    try:
        merge_into_id = uuid.UUID(str(merge_into)) if merge_into else None
    except ValueError:
        raise HTTPException(status_code=400, detail="bad merge_into_id")
    try:
        resolved = resolve_conflict(
            db, conflict, action, user=user,
            reason=(payload.get("reason") or None),
            merge_into_id=merge_into_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return _out(resolved)


@router.post("/correlation/re-correlate", status_code=202)
def re_correlate(payload: dict, request: Request,
                 db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):
    """Re-correlate now: the whole inventory, or one device
    (device_id). Runs synchronously (it re-evaluates provenance
    rows, it does not scan) and returns the run summary."""
    _require("correlation.review", "senior", user)
    _require_enabled(db)
    device_id = payload.get("device_id")
    device_ids = None
    if device_id:
        try:
            device_ids = [uuid.UUID(str(device_id))]
        except ValueError:
            raise HTTPException(status_code=400, detail="bad device_id")
        if db.query(Device).filter(Device.id == device_ids[0]).first() is None:
            raise HTTPException(status_code=404, detail="Device not found")
    standalone = bool(payload.get("standalone"))
    summary = run_correlation(
        db, trigger="standalone" if standalone else "manual",
        device_ids=device_ids, standalone=standalone,
        username=user.username)
    return summary


@router.get("/correlation/standalone")
def standalone(db: Session = Depends(get_db),
               user: User = Depends(get_current_user)):
    """What standalone mode builds from its own evidence alone —
    which sources contributed, which were absent. Absent sources
    are reported, never treated as proof a device does not exist."""
    _require("correlation.view", "junior", user)
    _require_enabled(db)
    return standalone_summary(db)


@router.get("/correlation/runs")
def list_runs(response: Response,
              skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
              db: Session = Depends(get_db),
              user: User = Depends(get_current_user)):
    _require("correlation.view", "junior", user)
    _require_enabled(db)
    q = db.query(CorrelationRun)
    total = q.count()
    rows = (q.order_by(CorrelationRun.started_at.desc())
            .offset(skip).limit(limit).all())
    response.headers["X-Total-Count"] = str(total)
    return [{
        "id": str(r.id), "trigger": r.trigger,
        "devices_checked": r.devices_checked,
        "fields_merged": r.fields_merged,
        "devices_merged": r.devices_merged,
        "conflicts_opened": r.conflicts_opened,
        "conflicts_resolved_auto": r.conflicts_resolved_auto,
        "started_at": r.started_at.isoformat() if r.started_at else None,
        "ended_at": r.ended_at.isoformat() if r.ended_at else None,
        "status": r.status, "notes": r.notes,
    } for r in rows]


@router.get("/correlation/export")
def export_conflicts(request: Request,
                     status: str | None = Query(None),
                     db: Session = Depends(get_db),
                     user: User = Depends(get_current_user)):
    """CSV export of the conflict queue. No secrets: values are
    device fields only (IPs/hostnames/MACs), never credentials."""
    _require("correlation.export", "senior", user)
    _require_enabled(db)
    q = db.query(CorrelationConflict)
    if status:
        q = q.filter(CorrelationConflict.status == status)
    rows = q.order_by(CorrelationConflict.created_at.desc()).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "device_id", "conflict_type", "field",
                     "values", "sources", "severity", "status",
                     "created_at"])
    for r in rows:
        writer.writerow([str(r.id), str(r.device_id or ""),
                         r.conflict_type, r.field or "",
                         str(r.values or {}), ",".join(r.sources or []),
                         r.severity or "", r.status,
                         r.created_at.isoformat() if r.created_at else ""])
    audit_svc.write_audit(
        db, action="correlation_exported", component="correlation",
        description=f"Correlation conflicts exported ({len(rows)} rows)",
        user=user,
        ip_address=request.client.host if request.client else None)
    return Response(content=buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition":
                             "attachment; filename=correlation_conflicts.csv"})
