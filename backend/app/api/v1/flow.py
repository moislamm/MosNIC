"""Flow listener API (MosNIC 1.27.0 Deep Discovery, §2.7).

The flow listener is a LISTENER, not a run — it has sessions
(start/stop), not scans. Flows enrich topology as OBSERVED traffic;
they never replace SNMP/CDP/LLDP truth and never create a device.
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import FlowRecord, FlowSession, User
from ...permissions import require_permission
from ...services import audit as audit_svc
from ._engine_factory import _setting

logger = logging.getLogger("mosnic.flow")

router = APIRouter()


def _flow_enabled(db: Session) -> bool:
    """One toggle owns both the listener and the aggregation
    (1.30.5, netflow-brief.md §6.2): traffic_enabled. Migration
    0046 copies the live flow_enabled value onto it, so an upgrade
    never silently stops a running listener. The flow_enabled row
    is read only when no traffic_enabled row exists at all (a DB
    where 0046 has not run yet) — after the migration it is
    dormant history."""
    from ...models import Setting
    row = db.query(Setting).filter(
        Setting.key == "traffic_enabled").first()
    if row is not None:
        return str(row.value or "").strip().lower() == "true"
    return _setting(db, "flow_enabled", "false").strip().lower() == "true"


def _require_flow_enabled(db: Session) -> None:
    if not _flow_enabled(db):
        raise HTTPException(
            status_code=403,
            detail="traffic is disabled — enable it in Settings "
                   "(Traffic) first")


def _session_out(s: FlowSession) -> dict:
    return {"id": str(s.id), "status": s.status, "ports": s.ports or {},
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "stopped_at": s.stopped_at.isoformat() if s.stopped_at else None,
            "records_received": s.records_received,
            "created_at": s.created_at.isoformat() if s.created_at else None}


@router.get("/flow/status")
def flow_status(db: Session = Depends(get_db),
                user: User = Depends(require_permission("flow.view"))):
    """Current listener state + flows in the last hour + the collector
    address the user must point exporters at."""
    session = db.query(FlowSession).order_by(
        FlowSession.created_at.desc()).first()
    hour_ago = datetime.utcnow() - timedelta(hours=1)
    recent = db.query(FlowRecord).filter(
        FlowRecord.created_at >= hour_ago).count()
    ports = _setting(db, "flow_ports", "2055,6343,4739")
    session_out = _session_out(session) if session else None
    if session is not None and session.status == "listening":
        # 1.30.1 G19: staleness, derived from the flow_records table
        # (newest record in this session's window vs now) — the Flow
        # page warns when the listener has gone quiet. No schema
        # change: FlowSession has no last-received column.
        from scanner.flow_listener import flow_session_staleness
        session_out.update(flow_session_staleness(db, session))
    return {"enabled": _flow_enabled(db),
            "session": session_out,
            "flows_last_hour": recent,
            "ports": [p.strip() for p in ports.split(",") if p.strip()],
            "collector": "Point exporters at this MosNIC host — "
                         "NetFlow v5/v9 UDP 2055, sFlow UDP 6343, "
                         "IPFIX UDP 4739 (ports configurable in Settings).",
            "note": "Flows are OBSERVED traffic only. A flow never "
                    "creates a device and never upgrades an inferred "
                    "link to confirmed."}


@router.get("/flow/sessions")
def list_sessions(db: Session = Depends(get_db),
                  user: User = Depends(require_permission("flow.view"))):
    sessions = db.query(FlowSession).order_by(
        FlowSession.created_at.desc()).limit(50).all()
    return {"sessions": [_session_out(s) for s in sessions]}


@router.post("/flow/sessions", status_code=201)
def start_session(db: Session = Depends(get_db),
                  user: User = Depends(require_permission("flow.run"))):
    """Start the listener. The UDP listener itself runs in the scanner
    container (Celery task run_flow_listener); this endpoint only
    records the session and enqueues it.

    1.30.1 G19 — the 409 trap is gone. A "listening" row whose
    listener is dead (no records in FLOW_STALE_AFTER_MINUTES) used
    to 409 with a bare "already running" and no path forward, so the
    operator had to stop the dead session and start a new one. Now
    a stale row is RESUMED in place: the same session row is
    re-enqueued (records_received preserved, no duplicate session)
    and the endpoint returns 200 with resumed=true. A row that is
    genuinely live still 409s — but the error now says when the last
    record arrived and that stopping it first is the way to restart.
    """
    from fastapi.responses import JSONResponse
    _require_flow_enabled(db)
    live = db.query(FlowSession).filter(
        FlowSession.status == "listening").first()
    if live is not None:
        from scanner.flow_listener import flow_session_staleness
        stale_info = flow_session_staleness(db, live)
        if stale_info["stale"]:
            task_id = None
            resume_error = None
            try:
                from worker.celery_app import celery_app
                result = celery_app.send_task(
                    "worker.celery_app.run_flow_listener",
                    args=[str(live.id)], queue="scans")
                task_id = getattr(result, "id", None)
            except Exception:
                logger.exception("Failed to re-enqueue flow listener %s",
                                 live.id)
                resume_error = ("the listener task could not be queued — "
                                "stop the session and start it again, or "
                                "restart the worker")
            audit_svc.write_audit(
                db, action="flow_session_resumed", component="flow",
                description=f"Flow listener resumed on stale session "
                            f"{live.id} (no records for "
                            f"{stale_info['minutes_since_last_record']} min)",
                user=user)
            out = _session_out(live)
            out.update(stale_info)
            out["resumed"] = task_id is not None
            out["task_id"] = task_id
            if resume_error:
                out["resume_error"] = resume_error
            return JSONResponse(status_code=200, content=out)
        last = stale_info["last_record_at"] or "never"
        raise HTTPException(
            status_code=409,
            detail=f"the flow listener is already running "
                   f"(session {live.id}, last record received {last}) — "
                   f"stop it first if you want to restart it")
    ports = [p.strip() for p in
             _setting(db, "flow_ports", "2055,6343,4739").split(",")
             if p.strip()]
    session = FlowSession(status="listening", ports={"ports": ports},
                          started_at=datetime.utcnow(),
                          created_by=user.id)
    db.add(session)
    db.commit()
    db.refresh(session)
    task_id = None
    try:
        from worker.celery_app import celery_app
        result = celery_app.send_task(
            "worker.celery_app.run_flow_listener",
            args=[str(session.id)], queue="scans")
        task_id = getattr(result, "id", None)
    except Exception:
        logger.exception("Failed to enqueue flow listener %s", session.id)
    audit_svc.write_audit(db, action="flow_session_started",
                          component="flow",
                          description=f"Flow listener started (session {session.id})",
                          user=user)
    out = _session_out(session)
    out["task_id"] = task_id
    return out


@router.post("/flow/sessions/{session_id}/stop")
def stop_session(session_id: uuid.UUID, db: Session = Depends(get_db),
                 user: User = Depends(require_permission("flow.cancel"))):
    session = db.query(FlowSession).filter(
        FlowSession.id == session_id).first()
    if session is None:
        raise HTTPException(status_code=404, detail="session not found")
    if session.status != "listening":
        raise HTTPException(status_code=409,
                            detail="session is not listening")
    session.status = "stopped"
    session.stopped_at = datetime.utcnow()
    db.commit()
    audit_svc.write_audit(db, action="flow_session_stopped",
                          component="flow",
                          description=f"Flow listener stopped (session {session.id})",
                          user=user)
    return _session_out(session)


@router.delete("/flow/sessions/{session_id}")
def delete_session(session_id: uuid.UUID, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("flow.delete"))):
    session = db.query(FlowSession).filter(
        FlowSession.id == session_id).first()
    if session is None:
        raise HTTPException(status_code=404, detail="session not found")
    if session.status == "listening":
        raise HTTPException(status_code=409,
                            detail="stop the listener before deleting its session")
    db.delete(session)
    db.commit()
    audit_svc.write_audit(db, action="flow_session_deleted",
                          component="flow",
                          description=f"Flow session {session.id} deleted",
                          user=user)
    return {"deleted": str(session_id)}


@router.get("/flow/records")
def list_records(src_ip: str | None = Query(None),
                 dst_ip: str | None = Query(None),
                 exporter_ip: str | None = Query(None),
                 limit: int = Query(50, ge=1, le=500),
                 # 1.30.0 audit G4: pagination offset — the Flow page
                 # walks the records table page by page.
                 skip: int = Query(0, ge=0),
                 db: Session = Depends(get_db),
                 user: User = Depends(require_permission("flow.view"))):
    """Recent flow records, newest first. A flow from an unknown IP is
    listed as an unknown flow source — it does not create a device.
    Each record carries its §2.7 enrichment at read time (the 0038
    flow_records table has no device/verdict columns — the listener
    enriches in memory only): src/dst_device_id for the owning
    inventory device (None when unknown) and ioc_verdict
    (malicious/clean/not_checked) from the local IOC cache. An
    enrichment failure never fails the listing — the records come
    back raw with verdict not_checked."""
    q = db.query(FlowRecord).order_by(FlowRecord.created_at.desc())
    if src_ip:
        q = q.filter(FlowRecord.src_ip == src_ip)
    if dst_ip:
        q = q.filter(FlowRecord.dst_ip == dst_ip)
    if exporter_ip:
        q = q.filter(FlowRecord.exporter_ip == exporter_ip)
    rows = q.offset(skip).limit(limit).all()
    recs = [{
        "id": str(r.id), "src_ip": r.src_ip, "dst_ip": r.dst_ip,
        "src_port": r.src_port, "dst_port": r.dst_port,
        "protocol": r.protocol, "bytes": r.bytes, "packets": r.packets,
        "start_time": r.start_time.isoformat() if r.start_time else None,
        "end_time": r.end_time.isoformat() if r.end_time else None,
        "exporter_ip": r.exporter_ip, "flow_version": r.flow_version,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    } for r in rows]
    try:
        from scanner.flow_listener import enrich_flow_records, load_ioc_cache
        enrich_flow_records(db, recs, ioc_cache=load_ioc_cache())
    except Exception:
        for rec in recs:
            rec.setdefault("src_device_id", None)
            rec.setdefault("dst_device_id", None)
            rec.setdefault("ioc_verdict", "not_checked")
            rec.setdefault("ioc_severity", None)
    return {"records": recs}
