"""Config drift API (MosNIC 1.29.0, config-drift-brief.md §8.1).

  GET  /config-drift                    — findings list (filters:
                                         device, severity, status,
                                         date range via parse_range_params)
  GET  /config-drift/devices           — per-device status table
  GET  /config-drift/runs              — collection runs
  GET  /config-drift/families          — the Settings pick list
  GET  /config-drift/golden            — golden rule sets + baselines
  PUT  /config-drift/golden/{role}     — approve a golden baseline
  GET  /config-drift/credentials       — config credentials (masked)
  POST /config-drift/credentials       — create one
  PUT  /config-drift/credentials/{id}  — update one
  DELETE /config-drift/credentials/{id}— delete one
  GET  /config-drift/assignments       — per-device collector picks
  PUT  /config-drift/assignments/{device_id} — set a pick
  DELETE /config-drift/assignments/{device_id} — clear a pick
  GET  /config-drift/export            — findings CSV/JSON
  POST /config-drift/run               — manual collection
  POST /config-drift/runs/{id}/cancel  — cancel a running run
  POST /config-drift/import            — import a hand-captured config
  GET  /config-drift/{id}              — one finding (redacted diff)
  POST /config-drift/{id}/approve-baseline — §7.2 step 4
  POST /config-drift/{id}/dismiss      — §7.2 step 5 (reason required)
  GET  /devices/{id}/config            — config history + baselines
  GET  /devices/{id}/config/{config_id}— one stored config (masked;
                                         full reveal superadmin-only,
                                         audit-logged)
  GET  /devices/{id}/config/{config_id}/download — download a copy

Gated by the config.* keys (permissions.py — the per-engine pattern:
view junior, run/cancel/import/export/archive senior, delete
superadmin-only, approve manager+). Credential + assignment
management rides on config.approve (manager+) — there is no
separate config.manage key (total stays 201 -> 209); the decision
is recorded in the phase-1 report.

Owner-scoping (1.21.0): nightly findings carry created_by NULL and
are superadmin-only (Mo's Q11 answer); manual-run findings carry
the user who ran them. A detail view for another user's finding
returns 404 (not 403), so the response does not confirm it exists.

Kill-switch: config_drift_enabled=false → 403 on every endpoint
here with the disabled wording (the patch precedent). The page
hides and the beat task no-ops when off (§8.3).

Read-only only (Mo's Q15 answer, 2026-12-04): no restore in v1.
Approving a baseline / dismissing a finding are database-only
actions, not device writes.
"""
from __future__ import annotations

import csv
import io
import logging
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import (
    ConfigBaseline, ConfigCredential, ConfigDriftAssignment,
    ConfigDriftFinding, ConfigDriftRun, Device, DeviceConfig, User,
)
from ...permissions import require_permission
from ...services import config_drift as drift_svc
from ...services.audit import write_audit
from ...services.config_drift.collectors import (
    SUPPORTED_FAMILIES, list_families, suggest_collector_family,
)
from ...services.config_drift.normalise import mask_secrets
from ...services.dashboard_widgets import parse_range_params
from ...services.owner_scope import (
    apply_owner_scope, is_superadmin, require_visible,
)
from ...services.secrets import decrypt_secret, encrypt_secret, secret_fingerprint

router = APIRouter()

logger = logging.getLogger("mosnic.config_drift")

DRIFT_DISABLED_DETAIL = (
    "Config drift is off — enable it in Settings → Config drift "
    "(config_drift_enabled)")

MASKED_SECRET = "********"

_require_config_view = require_permission("config_drift.view")
_require_config_run = require_permission("config_drift.run")
_require_config_cancel = require_permission("config_drift.cancel")
_require_config_import = require_permission("config_drift.import")
_require_config_export = require_permission("config_drift.export")
_require_config_approve = require_permission("config.approve")


def _require_drift_enabled(db: Session = Depends(get_db),
                           user: User = Depends(_require_config_view)) -> User:
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    return user


def _ip(request: Request) -> str | None:
    try:
        return request.client.host if request.client else None
    except Exception:
        return None


def _device_label(db: Session, device_id) -> str:
    if device_id is None:
        return "device removed"
    d = db.query(Device).filter(Device.id == device_id).first()
    if d is None:
        return "device removed"
    return f"{d.hostname or d.ip} ({d.ip})"


def _finding_out(db: Session, f: ConfigDriftFinding) -> dict:
    return {
        "id": str(f.id), "device_id": str(f.device_id) if f.device_id else None,
        "device": _device_label(db, f.device_id),
        "device_config_id": str(f.device_config_id) if f.device_config_id else None,
        "severity": f.severity, "change_summary": f.change_summary,
        "status": f.status, "dismiss_reason": f.dismiss_reason,
        "first_seen": f.first_seen.isoformat() if f.first_seen else None,
        "last_seen": f.last_seen.isoformat() if f.last_seen else None,
        "created_at": f.created_at.isoformat() if f.created_at else None,
        "created_by": str(f.created_by) if f.created_by else None,
    }


def _credential_out(row: ConfigCredential) -> dict:
    # Secrets are masked on read — only the fingerprint is shown.
    return {
        "id": str(row.id), "name": row.name, "kind": row.kind,
        "family": row.family, "scope": row.scope,
        "username": row.username,
        "secret": MASKED_SECRET if row.secret_encrypted else "",
        "fingerprint": row.fingerprint,
        "last_used_at": row.last_used_at.isoformat() if row.last_used_at else None,
        "last_failed_at": row.last_failed_at.isoformat() if row.last_failed_at else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


# ---------------------------------------------------------------------------
# Findings list + per-device status + runs (static routes first —
# FastAPI matches /config-drift/{id} otherwise)
# ---------------------------------------------------------------------------

@router.get("/config-drift")
def list_findings(response: Response,
                  device_id: str | None = None,
                  severity: str | None = None,
                  status: str | None = None,
                  from_: str | None = Query(None, alias="from"),
                  to: str | None = None,
                  skip: int = 0, limit: int = 50,
                  db: Session = Depends(get_db),
                  user: User = Depends(_require_drift_enabled)):
    """List drift findings + per-device status (§8.1). Filters:
    device, severity, status, date range (parse_range_params, the
    1.22.0 shared pattern). Owner-scoped (1.21.0): nightly NULL-owner
    rows are superadmin-only."""
    try:
        start, end = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    q = db.query(ConfigDriftFinding)
    q = apply_owner_scope(q, ConfigDriftFinding, db, user)
    if device_id:
        try:
            did = uuid.UUID(device_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="device_id must be a UUID")
        q = q.filter(ConfigDriftFinding.device_id == did)
    if severity:
        if severity not in ("critical", "high", "medium", "low", "info"):
            raise HTTPException(status_code=400, detail="unknown severity")
        q = q.filter(ConfigDriftFinding.severity == severity)
    if status:
        if status not in ("open", "approved", "dismissed"):
            raise HTTPException(status_code=400, detail="unknown status")
        q = q.filter(ConfigDriftFinding.status == status)
    if start:
        q = q.filter(ConfigDriftFinding.created_at >= start)
    if end:
        q = q.filter(ConfigDriftFinding.created_at <= end)
    total = q.count()
    rows = (q.order_by(ConfigDriftFinding.created_at.desc())
            .offset(skip).limit(limit).all())
    response.headers["X-Total-Count"] = str(total)
    return [_finding_out(db, f) for f in rows]


@router.get("/config-drift/devices")
def list_devices(response: Response, skip: int = 0, limit: int = 50,
                 db: Session = Depends(get_db),
                 user: User = Depends(_require_drift_enabled)):
    """Per-device status (§10 table): device, family/method, last
    collected, hash (first 12), baseline, open drift count by
    severity, status. The pick + suggestion ride on every row so
    the page can show 'no collector picked' plainly."""
    devices = (db.query(Device).filter(Device.archived == False)  # noqa: E712
               .order_by(Device.ip).offset(skip).limit(limit).all())
    total = db.query(Device).filter(Device.archived == False).count()  # noqa: E712
    response.headers["X-Total-Count"] = str(total)
    out = []
    for d in devices:
        pick = (db.query(ConfigDriftAssignment)
                .filter(ConfigDriftAssignment.device_id == d.id).first())
        last = (db.query(DeviceConfig)
                .filter(DeviceConfig.device_id == d.id)
                .order_by(DeviceConfig.collected_at.desc()).first())
        baselines = (db.query(ConfigBaseline)
                     .filter(ConfigBaseline.device_id == d.id).all())
        baseline = None
        for b in baselines:
            if b.baseline_type == "last_known_good":
                baseline = "last_known_good"
        if any(b.baseline_type == "golden" and b.approved_by for b in baselines):
            baseline = (baseline + "+golden") if baseline else "golden"
        elif any(b.baseline_type == "golden" for b in baselines):
            baseline = (baseline + "+golden (proposed)") if baseline else "golden (proposed)"
        open_counts: dict[str, int] = {}
        # 1.29.0: owner-scoped like the findings list (Q11) — the
        # per-device counts must not leak nightly (superadmin-only)
        # findings to a viewer who cannot list them.
        _oq = db.query(ConfigDriftFinding).filter(
            ConfigDriftFinding.device_id == d.id,
            ConfigDriftFinding.status == "open")
        _oq = apply_owner_scope(_oq, ConfigDriftFinding, db, user)
        for f in _oq.all():
            open_counts[f.severity] = open_counts.get(f.severity, 0) + 1
        out.append({
            "device_id": str(d.id), "ip": d.ip, "hostname": d.hostname,
            "collector_family": pick.collector_family if pick else None,
            "method": pick.method if pick else None,
            "suggestion": suggest_collector_family(d),
            "last_collected_at": last.collected_at.isoformat() if last else None,
            "config_hash": (last.config_hash or "")[:12] if last else None,
            "collection_status": last.collection_status if last else None,
            "baseline": baseline,
            "open_counts": open_counts,
        })
    return out


@router.get("/config-drift/runs")
def list_runs(response: Response, skip: int = 0, limit: int = 50,
              db: Session = Depends(get_db),
              user: User = Depends(_require_drift_enabled)):
    """Collection runs (newest first). Owner-scoped: nightly runs
    (created_by NULL) are superadmin-only, like nightly findings."""
    q = db.query(ConfigDriftRun)
    q = apply_owner_scope(q, ConfigDriftRun, db, user)
    total = q.count()
    rows = (q.order_by(ConfigDriftRun.started_at.desc())
            .offset(skip).limit(limit).all())
    response.headers["X-Total-Count"] = str(total)
    return [{
        "id": str(r.id), "status": r.status, "triggered_by": r.triggered_by,
        "device_id": str(r.device_id) if r.device_id else None,
        "started_at": r.started_at.isoformat() if r.started_at else None,
        "ended_at": r.ended_at.isoformat() if r.ended_at else None,
        "devices_checked": r.devices_checked, "devices_drifted": r.devices_drifted,
        "devices_failed": r.devices_failed, "findings_created": r.findings_created,
        "note": r.note, "error": r.error,
        "created_by": str(r.created_by) if r.created_by else None,
    } for r in rows]


@router.get("/config-drift/families")
def list_collector_families(db: Session = Depends(get_db),
                            user: User = Depends(_require_drift_enabled)):
    """The Settings pick list (§3.7): every family, its label,
    transport and method, plus whether a collector is registered
    yet (phase 1: none are — the UI shows that plainly)."""
    return list_families()


# ---------------------------------------------------------------------------
# Golden baselines
# ---------------------------------------------------------------------------

@router.get("/config-drift/golden")
def list_golden(db: Session = Depends(get_db),
                user: User = Depends(_require_drift_enabled)):
    """Golden rule sets (§7.1) + every device's golden baseline
    (proposed vs approved — approved_by NULL means proposed)."""
    from ...services.config_drift.golden import list_rule_sets
    rows = db.query(ConfigBaseline).filter(
        ConfigBaseline.baseline_type == "golden").all()
    baselines = []
    for b in rows:
        baselines.append({
            "device_id": str(b.device_id), "device": _device_label(db, b.device_id),
            "golden_rule_set": b.golden_rule_set,
            "baseline_hash": (b.baseline_hash or "")[:12],
            "approved": b.approved_by is not None,
            "approved_at": b.approved_at.isoformat() if b.approved_at else None,
        })
    return {"rule_sets": list_rule_sets(), "baselines": baselines}


@router.put("/config-drift/golden/{role}")
def approve_golden(role: str, payload: dict, request: Request,
                   db: Session = Depends(get_db),
                   user: User = Depends(require_permission("config.approve"))):
    """Approve a golden baseline for one device (§7.1): the device's
    latest clean config becomes its golden template under this
    role's rule set, approved by the caller (manager+). The rules
    themselves are code (golden.py) — this endpoint approves the
    TEMPLATE, it does not edit rules."""
    from ...services.config_drift.golden import RULE_SETS
    if role not in RULE_SETS:
        raise HTTPException(status_code=400, detail=f"unknown golden role: {role!r}")
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    device_id = (payload or {}).get("device_id")
    if not device_id:
        raise HTTPException(status_code=400, detail="device_id is required")
    try:
        did = uuid.UUID(str(device_id))
    except ValueError:
        raise HTTPException(status_code=400, detail="device_id must be a UUID")
    device = db.query(Device).filter(Device.id == did).first()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    last = (db.query(DeviceConfig)
            .filter(DeviceConfig.device_id == device.id)
            .order_by(DeviceConfig.collected_at.desc()).first())
    if last is None or not last.config_hash:
        raise HTTPException(
            status_code=400,
            detail="No stored config for this device yet — collect one first")
    clean = decrypt_secret(last.clean_config)
    if clean is None:
        raise HTTPException(status_code=400,
                            detail="The stored config cannot be decrypted")
    baseline = drift_svc._set_baseline(
        db, device=device, baseline_type="golden",
        config_hash=last.config_hash, clean_config=clean,
        approved_by=user, golden_rule_set=role)
    write_audit(db, action="config_golden_approved", component="config_drift",
                description=f"Golden baseline approved for {_device_label(db, device.id)} "
                            f"(role {role})", user=user, ip_address=_ip(request))
    return {"device_id": str(device.id), "role": role,
            "baseline_hash": (baseline.baseline_hash or "")[:12],
            "approved_by": user.username}


# ---------------------------------------------------------------------------
# Credentials (config.approve — no separate config.manage key)
# ---------------------------------------------------------------------------

@router.get("/config-drift/credentials")
def list_credentials(db: Session = Depends(get_db),
                     user: User = Depends(require_permission("config.approve"))):
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    rows = db.query(ConfigCredential).order_by(ConfigCredential.name).all()
    return [_credential_out(r) for r in rows]


@router.post("/config-drift/credentials", status_code=201)
def create_credential(payload: dict, request: Request,
                      db: Session = Depends(get_db),
                      user: User = Depends(require_permission("config.approve"))):
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    payload = payload or {}
    name = str(payload.get("name") or "").strip()
    kind = str(payload.get("kind") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="name is required")
    if kind not in ("ssh", "api_key", "api_key_secret", "cloud"):
        raise HTTPException(
            status_code=400,
            detail="kind must be one of ssh, api_key, api_key_secret, cloud")
    family = payload.get("family")
    if family is not None and str(family) not in SUPPORTED_FAMILIES:
        raise HTTPException(status_code=400, detail=f"unknown family: {family!r}")
    if db.query(ConfigCredential).filter(ConfigCredential.name == name).first():
        raise HTTPException(status_code=400, detail=f"a credential named {name!r} already exists")
    secret = payload.get("secret") or ""
    row = ConfigCredential(
        name=name, kind=kind, family=family,
        scope=(str(payload.get("scope") or "").strip() or None),
        username=(str(payload.get("username") or "").strip() or None),
        secret_encrypted=encrypt_secret(str(secret)) if secret else None,
        fingerprint=secret_fingerprint(str(secret)) if secret else None,
        created_by=user.id, created_at=datetime.utcnow(),
    )
    db.add(row)
    db.commit()
    write_audit(db, action="config_credential_created", component="config_drift",
                description=f"Config credential {name!r} created (kind {kind})",
                user=user, ip_address=_ip(request))
    return _credential_out(row)


@router.put("/config-drift/credentials/{credential_id}")
def update_credential(credential_id: uuid.UUID, payload: dict, request: Request,
                      db: Session = Depends(get_db),
                      user: User = Depends(require_permission("config.approve"))):
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    row = db.query(ConfigCredential).filter(ConfigCredential.id == credential_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Credential not found")
    payload = payload or {}
    if "family" in payload:
        family = payload.get("family")
        if family is not None and str(family) not in SUPPORTED_FAMILIES:
            raise HTTPException(status_code=400, detail=f"unknown family: {family!r}")
        row.family = family
    if "scope" in payload:
        row.scope = str(payload.get("scope") or "").strip() or None
    if "username" in payload:
        row.username = str(payload.get("username") or "").strip() or None
    if "secret" in payload:
        secret = payload.get("secret") or ""
        # The masked value sent back unchanged keeps the stored
        # secret (the smtp_password / radius_secret convention).
        if secret and secret != MASKED_SECRET:
            row.secret_encrypted = encrypt_secret(str(secret))
            row.fingerprint = secret_fingerprint(str(secret))
    db.commit()
    write_audit(db, action="config_credential_updated", component="config_drift",
                description=f"Config credential {row.name!r} updated",
                user=user, ip_address=_ip(request))
    return _credential_out(row)


@router.delete("/config-drift/credentials/{credential_id}")
def delete_credential(credential_id: uuid.UUID, request: Request,
                      db: Session = Depends(get_db),
                      user: User = Depends(require_permission("config.approve"))):
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    row = db.query(ConfigCredential).filter(ConfigCredential.id == credential_id).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Credential not found")
    name = row.name
    db.delete(row)
    db.commit()
    write_audit(db, action="config_credential_deleted", component="config_drift",
                description=f"Config credential {name!r} deleted",
                user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(credential_id)}


# ---------------------------------------------------------------------------
# Per-device collector assignment (Q13 decided: the pick IS the path)
# ---------------------------------------------------------------------------

@router.get("/config-drift/assignments")
def list_assignments(db: Session = Depends(get_db),
                     user: User = Depends(_require_drift_enabled)):
    """Every non-archived device with its pick (or null) and the
    suggestion pre-fill. The suggestion is never stored here — the
    UI shows it as the pre-filled value, and only a saved pick
    creates a row."""
    devices = (db.query(Device).filter(Device.archived == False)  # noqa: E712
               .order_by(Device.ip).all())
    out = []
    for d in devices:
        pick = (db.query(ConfigDriftAssignment)
                .filter(ConfigDriftAssignment.device_id == d.id).first())
        out.append({
            "device_id": str(d.id), "ip": d.ip, "hostname": d.hostname,
            "device_type": d.device_type, "mac_vendor": d.mac_vendor,
            "collector_family": pick.collector_family if pick else None,
            "method": pick.method if pick else None,
            "suggestion": suggest_collector_family(d),
        })
    return out


@router.put("/config-drift/assignments/{device_id}")
def set_assignment(device_id: uuid.UUID, payload: dict, request: Request,
                   db: Session = Depends(get_db),
                   user: User = Depends(require_permission("config.approve"))):
    """Set (or clear) the collector pick for one device. The pick
    is a trust decision — which collector logs into which box — so
    it needs config.approve (manager+), like a baseline approval."""
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    payload = payload or {}
    family = payload.get("collector_family")
    if family is None or str(family) == "none":
        row = (db.query(ConfigDriftAssignment)
               .filter(ConfigDriftAssignment.device_id == device.id).first())
        if row is not None:
            db.delete(row)
            db.commit()
        write_audit(db, action="config_assignment_cleared", component="config_drift",
                    description=f"Collector pick cleared for {_device_label(db, device.id)}",
                    user=user, ip_address=_ip(request))
        return {"device_id": str(device.id), "collector_family": None}
    if str(family) not in SUPPORTED_FAMILIES:
        raise HTTPException(status_code=400, detail=f"unknown family: {family!r}")
    method = payload.get("method")
    if method is not None and str(method) not in ("ssh", "api", "cloud"):
        raise HTTPException(status_code=400, detail="method must be ssh, api or cloud")
    row = (db.query(ConfigDriftAssignment)
           .filter(ConfigDriftAssignment.device_id == device.id).first())
    if row is None:
        row = ConfigDriftAssignment(device_id=device.id, collector_family=str(family),
                                    method=method, updated_by=user.id,
                                    updated_at=datetime.utcnow())
        db.add(row)
    else:
        row.collector_family = str(family)
        row.method = method
        row.updated_by = user.id
        row.updated_at = datetime.utcnow()
    db.commit()
    write_audit(db, action="config_assignment_set", component="config_drift",
                description=f"Collector pick set for {_device_label(db, device.id)}: {family}",
                user=user, ip_address=_ip(request))
    return {"device_id": str(device.id), "collector_family": row.collector_family,
            "method": row.method}


# ---------------------------------------------------------------------------
# Export / run / cancel / import
# ---------------------------------------------------------------------------

@router.get("/config-drift/export")
def export_findings(format: str = "csv",
                    severity: str | None = None, status: str | None = None,
                    from_: str | None = Query(None, alias="from"),
                    to: str | None = None,
                    db: Session = Depends(get_db),
                    user: User = Depends(require_permission("config_drift.export"))):
    """Export drift findings as CSV or JSON (§8.1, config.export).
    Owner-scoped and date-range aware, like the list endpoint. No
    secret values, no raw configs — summaries and counts only."""
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    if format not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="format must be csv or json")
    try:
        start, end = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    q = db.query(ConfigDriftFinding)
    q = apply_owner_scope(q, ConfigDriftFinding, db, user)
    if severity:
        q = q.filter(ConfigDriftFinding.severity == severity)
    if status:
        q = q.filter(ConfigDriftFinding.status == status)
    if start:
        q = q.filter(ConfigDriftFinding.created_at >= start)
    if end:
        q = q.filter(ConfigDriftFinding.created_at <= end)
    rows = q.order_by(ConfigDriftFinding.created_at.desc()).all()
    items = [_finding_out(db, f) for f in rows]
    if format == "json":
        return {"findings": items}
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "device", "severity", "status", "summary",
                     "first_seen", "last_seen", "created_at"])
    for it in items:
        writer.writerow([it["id"], it["device"], it["severity"], it["status"],
                         it["change_summary"], it["first_seen"], it["last_seen"],
                         it["created_at"]])
    return PlainTextResponse(buf.getvalue(), media_type="text/csv",
                             headers={"Content-Disposition":
                                      "attachment; filename=config-drift.csv"})


@router.post("/config-drift/run")
def run_collection(payload: dict | None = None, request: Request = None,
                   db: Session = Depends(get_db),
                   user: User = Depends(require_permission("config_drift.run"))):
    """Enqueue a manual collection for one device, or all devices
    (superadmin only). Already-running → returns the running run
    (§4.2, ARP-sync pattern)."""
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    payload = payload or {}
    device_id = payload.get("device_id")
    did = None
    if device_id:
        try:
            did = uuid.UUID(str(device_id))
        except ValueError:
            raise HTTPException(status_code=400, detail="device_id must be a UUID")
        device = db.query(Device).filter(Device.id == did).first()
        if device is None:
            raise HTTPException(status_code=404, detail="Device not found")
    else:
        if not is_superadmin(db, user):
            raise HTTPException(
                status_code=403,
                detail="Only a superadmin can run a collection for all devices")
    run, created = drift_svc.start_run(db, device_id=did,
                                       triggered_by="manual", user=user)
    if not created:
        return {"status": "already_running", "run_id": str(run.id),
                "started_at": run.started_at.isoformat() if run.started_at else None}
    # Enqueue the worker task (lazy import — the worker package is
    # only importable where Celery is installed; the beat path calls
    # run_nightly_collection directly instead).
    try:
        from worker.tasks import collect_config_drift
        collect_config_drift.delay(run_id=str(run.id), triggered_by="manual")
    except Exception as e:  # pragma: no cover — no worker in tests
        logger.warning("Could not enqueue config drift run %s: %s", run.id, e)
        run.status = "failed"
        run.ended_at = datetime.utcnow()
        run.error = "Could not enqueue the collection task — the worker is unreachable"
        db.commit()
        raise HTTPException(status_code=500, detail="Could not enqueue the collection task")
    write_audit(db, action="config_drift_run", component="config_drift",
                description=(f"Manual config collection started for "
                             f"{_device_label(db, did) if did else 'all devices'}"),
                user=user, ip_address=_ip(request))
    return {"status": "queued", "run_id": str(run.id)}


@router.post("/config-drift/runs/{run_id}/cancel")
def cancel_run(run_id: uuid.UUID, request: Request,
               db: Session = Depends(get_db),
               user: User = Depends(require_permission("config_drift.cancel"))):
    """Cancel a running collection run (config.cancel). The loop
    checks between devices, so a run stops at the next device, not
    mid-device. A finished run is a 400, an invisible one a 404."""
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    run = db.query(ConfigDriftRun).filter(ConfigDriftRun.id == run_id).first()
    require_visible(db, run, user, detail="Run not found")
    if run.status != "running":
        raise HTTPException(status_code=400, detail=f"Run is {run.status}, not running")
    run.status = "cancelled"
    db.commit()
    write_audit(db, action="config_drift_run_cancelled", component="config_drift",
                description=f"Config drift run {run.id} cancelled",
                user=user, ip_address=_ip(request))
    return {"status": "cancelled", "run_id": str(run.id)}


@router.post("/config-drift/import")
def import_config_endpoint(payload: dict, request: Request,
                           db: Session = Depends(get_db),
                           user: User = Depends(require_permission("config_drift.import"))):
    """Import a hand-captured config (config.import): the text goes
    through the same normalise / compare / score pipeline as a
    collection, so an imported config can seed a baseline or open a
    drift finding exactly like a collected one."""
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    payload = payload or {}
    device_id = payload.get("device_id")
    family = payload.get("collector_family")
    raw_text = payload.get("raw_text") or ""
    if not device_id or not family or not raw_text:
        raise HTTPException(
            status_code=400,
            detail="device_id, collector_family and raw_text are required")
    try:
        did = uuid.UUID(str(device_id))
    except ValueError:
        raise HTTPException(status_code=400, detail="device_id must be a UUID")
    device = db.query(Device).filter(Device.id == did).first()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    try:
        result = drift_svc.import_config(db, device, str(family), str(raw_text), user=user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    write_audit(db, action="config_drift_imported", component="config_drift",
                description=f"Config imported for {_device_label(db, device.id)} ({family})",
                user=user, ip_address=_ip(request))
    return result


# ---------------------------------------------------------------------------
# One finding (detail / approve / dismiss) — after the static routes
# ---------------------------------------------------------------------------

@router.get("/config-drift/{finding_id}")
def get_finding(finding_id: uuid.UUID, db: Session = Depends(get_db),
                user: User = Depends(_require_drift_enabled)):
    """One finding with the full (redacted, §6.5) diff and the scored
    parts. Secret values are masked on read; the stored diff is
    never returned unmasked here (full reveal is the device-config
    endpoint, superadmin-only + audit-logged)."""
    f = db.query(ConfigDriftFinding).filter(ConfigDriftFinding.id == finding_id).first()
    require_visible(db, f, user, detail="Finding not found")
    out = _finding_out(db, f)
    diff = decrypt_secret(f.diff_text) if f.diff_text else None
    out["diff_text"] = mask_secrets(diff) if diff else None
    out["scored_parts"] = f.scored_parts
    return out


@router.post("/config-drift/{finding_id}/approve-baseline")
def approve_baseline(finding_id: uuid.UUID, payload: dict | None = None,
                     request: Request = None, db: Session = Depends(get_db),
                     user: User = Depends(require_permission("config.approve"))):
    """Approve the change in a finding as the new last_known_good
    (§7.2 step 4). Database-only — not a device write (Q15)."""
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    f = db.query(ConfigDriftFinding).filter(ConfigDriftFinding.id == finding_id).first()
    require_visible(db, f, user, detail="Finding not found")
    if f.status == "approved":
        raise HTTPException(status_code=400, detail="Finding is already approved")
    try:
        baseline = drift_svc.approve_finding_as_baseline(
            db, f, user, note=(payload or {}).get("note"))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    write_audit(db, action="config_baseline_approved", component="config_drift",
                description=f"Baseline approved for {_device_label(db, f.device_id)} "
                            f"(finding {f.id}, {(payload or {}).get('note') or ''})".strip(),
                user=user, ip_address=_ip(request))
    return {"status": "approved", "finding_id": str(f.id),
            "baseline_hash": (baseline.baseline_hash or "")[:12]}


@router.post("/config-drift/{finding_id}/dismiss")
def dismiss(finding_id: uuid.UUID, payload: dict | None = None,
            request: Request = None, db: Session = Depends(get_db),
            user: User = Depends(require_permission("config.approve"))):
    """Dismiss a finding (§7.2 step 5). Body: reason (required — a
    dismissal without a reason is not recorded). The baseline does
    NOT move."""
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    f = db.query(ConfigDriftFinding).filter(ConfigDriftFinding.id == finding_id).first()
    require_visible(db, f, user, detail="Finding not found")
    reason = str(((payload or {}).get("reason") or "")).strip()
    if not reason:
        raise HTTPException(status_code=400, detail="reason is required to dismiss a finding")
    if f.status == "dismissed":
        raise HTTPException(status_code=400, detail="Finding is already dismissed")
    if f.status == "approved":
        # The baseline already moved when it was approved — dismissing
        # afterwards would be meaningless (and would hide the approval).
        raise HTTPException(status_code=400, detail="Finding is already approved")
    drift_svc.dismiss_finding(db, f, reason, user)
    write_audit(db, action="config_drift_dismissed", component="config_drift",
                description=f"Drift finding dismissed for {_device_label(db, f.device_id)}: {reason}",
                user=user, ip_address=_ip(request))
    return {"status": "dismissed", "finding_id": str(f.id)}


@router.delete("/config-drift/{finding_id}")
def delete_finding(finding_id: uuid.UUID, request: Request = None,
                   db: Session = Depends(get_db),
                   user: User = Depends(require_permission("config_drift.delete"))):
    """Permanently delete a drift finding (config.delete —
    superadmin-only, the 0038 precedent). The stored configs and
    baselines are untouched; only the finding row goes. Audit-logged.
    NOTE: config.archive is granted by the role backfill (the
    per-engine pattern) but has no separate endpoint in v1 — the
    finding lifecycle is open/approved/dismissed, and `dismissed` is
    the terminal non-approved state (the archive role)."""
    if not drift_svc.drift_enabled(db):
        raise HTTPException(status_code=403, detail=DRIFT_DISABLED_DETAIL)
    f = db.query(ConfigDriftFinding).filter(ConfigDriftFinding.id == finding_id).first()
    require_visible(db, f, user, detail="Finding not found")
    label = _device_label(db, f.device_id)
    db.delete(f)
    db.commit()
    write_audit(db, action="config_drift_deleted", component="config_drift",
                description=f"Drift finding deleted for {label}",
                user=user, ip_address=_ip(request))
    return {"status": "deleted", "finding_id": str(finding_id)}


# ---------------------------------------------------------------------------
# Device config history + stored copies (download / reveal)
# ---------------------------------------------------------------------------

@router.get("/devices/{device_id}/config")
def device_config_history(device_id: uuid.UUID, skip: int = 0, limit: int = 50,
                          db: Session = Depends(get_db),
                          user: User = Depends(_require_drift_enabled)):
    """A device's config history (list of device_configs rows:
    collected_at, hash, status) + its current baselines. No raw text
    here — use the per-config endpoint below."""
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    total = db.query(DeviceConfig).filter(DeviceConfig.device_id == device.id).count()
    rows = (db.query(DeviceConfig)
            .filter(DeviceConfig.device_id == device.id)
            .order_by(DeviceConfig.collected_at.desc())
            .offset(skip).limit(limit).all())
    baselines = []
    for b in (db.query(ConfigBaseline)
              .filter(ConfigBaseline.device_id == device.id).all()):
        baselines.append({
            "baseline_type": b.baseline_type,
            "baseline_hash": (b.baseline_hash or "")[:12],
            "approved_at": b.approved_at.isoformat() if b.approved_at else None,
            "approved": b.approved_by is not None,
            "golden_rule_set": b.golden_rule_set,
        })
    return {
        "device_id": str(device.id), "ip": device.ip, "hostname": device.hostname,
        "total": total,
        "history": [{
            "id": str(r.id), "collector_family": r.collector_family,
            "collected_at": r.collected_at.isoformat() if r.collected_at else None,
            "config_hash": (r.config_hash or "")[:12],
            "normaliser_version": r.normaliser_version,
            "collection_status": r.collection_status,
            "collection_error": r.collection_error,
            "source_scope": r.source_scope,
        } for r in rows],
        "baselines": baselines,
    }


@router.get("/devices/{device_id}/config/{config_id}")
def get_stored_config(device_id: uuid.UUID, config_id: uuid.UUID,
                      reveal: bool = False, request: Request = None,
                      db: Session = Depends(get_db),
                      user: User = Depends(_require_drift_enabled)):
    """One stored config. The clean config is returned MASKED by
    default (§6.5). The full raw config is superadmin-only
    (?reveal=true) and audit-logged — the 'reveal' click."""
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    row = (db.query(DeviceConfig)
           .filter(DeviceConfig.id == config_id,
                   DeviceConfig.device_id == device.id).first())
    if row is None:
        raise HTTPException(status_code=404, detail="Config not found")
    if reveal:
        if not is_superadmin(db, user):
            raise HTTPException(
                status_code=403,
                detail="Only a superadmin can reveal a full stored config")
        raw = decrypt_secret(row.raw_config) or ""
        write_audit(db, action="config_drift_revealed", component="config_drift",
                    description=f"Full stored config revealed for {_device_label(db, device.id)} "
                                f"(config {row.id})",
                    user=user, ip_address=_ip(request) if request else None)
        return {"id": str(row.id), "config": raw, "masked": False,
                "config_hash": row.config_hash}
    clean = decrypt_secret(row.clean_config) or ""
    return {"id": str(row.id), "config": mask_secrets(clean), "masked": True,
            "config_hash": row.config_hash}


@router.get("/devices/{device_id}/config/{config_id}/download")
def download_stored_config(device_id: uuid.UUID, config_id: uuid.UUID,
                           reveal: bool = False, request: Request = None,
                           db: Session = Depends(get_db),
                           user: User = Depends(_require_drift_enabled)):
    """Download any stored copy as a file (§11 / Rev. 2 point 2 —
    the stored config IS a backup). Masked by default; the full raw
    copy is superadmin-only (?reveal=true) and audit-logged. Mo can
    push a downloaded config himself by hand if he ever wants to
    (Q15: no restore in v1)."""
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise HTTPException(status_code=404, detail="Device not found")
    row = (db.query(DeviceConfig)
           .filter(DeviceConfig.id == config_id,
                   DeviceConfig.device_id == device.id).first())
    if row is None:
        raise HTTPException(status_code=404, detail="Config not found")
    if reveal:
        if not is_superadmin(db, user):
            raise HTTPException(
                status_code=403,
                detail="Only a superadmin can download a full stored config")
        text = decrypt_secret(row.raw_config) or ""
        write_audit(db, action="config_drift_revealed", component="config_drift",
                    description=f"Full stored config downloaded for {_device_label(db, device.id)} "
                                f"(config {row.id})",
                    user=user, ip_address=_ip(request) if request else None)
    else:
        text = mask_secrets(decrypt_secret(row.clean_config) or "")
    stamp = (row.collected_at.strftime("%Y%m%d-%H%M%S")
             if row.collected_at else "unknown")
    filename = f"config-{device.ip}-{stamp}{'-full' if reveal else '-masked'}.txt"
    return PlainTextResponse(text, media_type="text/plain",
                             headers={"Content-Disposition":
                                      f"attachment; filename={filename}"})
