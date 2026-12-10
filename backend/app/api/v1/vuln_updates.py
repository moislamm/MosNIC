"""Vulnerability-data updater status + manual trigger.

  GET  /vuln-updates/status   — last nightly/manual run, per-source
         timestamps + versions, nightly schedule, whether an NVD API
         key is configured. Any role with ``system.view`` may read.
  POST /vuln-updates/refresh  — enqueue the same job on demand.
         ``settings.edit`` (superadmin-only in practice). Returns
         409 when a run is already in flight; the job itself also
         defers when a scan is RUNNING (never interrupts a scan).
  POST /vuln-updates/msf-check — check Docker Hub for a newer
         Metasploit image and update to it via the upgrader when
         one exists (UPGRADER_CONTRACT.md §12). ``settings.edit``
         (superadmin-only). Returns 409 when a run is already in
         flight; defers (audit-logged) when a scan is RUNNING. The
         caller's JWT is passed to the Celery task so the upgrader
         call is authenticated as the caller — it is never logged.
  GET  /vuln-updates/geo         — DB-IP Lite location-data status
         (1.30.14). ``system.view``.
  POST /vuln-updates/geo/refresh — enqueue the keyless DB-IP Lite
         download on demand. ``settings.edit``; 409 while a download
         is already in flight.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import User
from ...permissions import require_permission
from ...services import geo as geo_svc
from ...services.audit import write_audit
from ...services.vuln_updates import is_running, read_status

router = APIRouter()

_require_system_view = require_permission("system.view")
_require_settings_edit = require_permission("settings.edit")


@router.get("/vuln-updates/status")
def vuln_updates_status(db: Session = Depends(get_db),
                        user: User = Depends(_require_system_view)):
    return read_status(db)


@router.post("/vuln-updates/refresh")
def trigger_vuln_update(request: Request, db: Session = Depends(get_db),
                        user: User = Depends(_require_settings_edit)):
    if is_running(db):
        raise HTTPException(
            status_code=409,
            detail="A vulnerability-data update is already in progress")
    # Lazy import: worker.tasks imports the Celery app; importing it
    # at module load would couple router import order to the worker.
    from worker.tasks import refresh_vuln_data
    refresh_vuln_data.delay(trigger="manual", username=user.username)
    write_audit(db, action="vuln_data_update_triggered",
                component="vuln_updates",
                description="Manual vulnerability-data update triggered "
                            f"by {user.username}",
                user=user,
                ip_address=request.client.host if request.client else None)
    return {"status": "queued",
            "detail": "Vulnerability-data update queued — refresh the "
                      "status to follow it. It defers if a scan is "
                      "RUNNING rather than interrupting it."}


@router.post("/vuln-updates/msf-check")
def trigger_msf_check(request: Request, db: Session = Depends(get_db),
                      user: User = Depends(_require_settings_edit)):
    """Manual Metasploit image check (superadmin-only): enqueue the
    same maybe_update_msf_image path the nightly run uses. Returns
    409 when a vulnerability-data run is already in flight. The
    caller's JWT is forwarded to the task as a parameter (never
    logged) so the upgrader call authenticates as the caller."""
    if is_running(db):
        raise HTTPException(
            status_code=409,
            detail="A vulnerability-data update is already in progress")
    auth = request.headers.get("Authorization") or ""
    token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
    if not token:
        raise HTTPException(
            status_code=401, detail="No bearer token to forward to the updater")
    from worker.tasks import check_msf_image_update
    check_msf_image_update.delay(token=token, trigger="manual-msf-check",
                                 username=user.username)
    write_audit(db, action="msf_image_check_triggered",
                component="vuln_updates",
                description="Manual Metasploit image check triggered "
                            f"by {user.username}",
                user=user,
                ip_address=request.client.host if request.client else None)
    return {"status": "queued",
            "detail": "Metasploit image check queued — refresh the "
                      "status to follow it. It updates to a newer "
                      "published tag automatically, and defers if a "
                      "scan is RUNNING rather than interrupting it."}


# ---------------------------------------------------------------------------
# Geo location data (1.30.14, topology-map-brief.md Rev. 2 amended):
# DB-IP Lite City/ASN/Country, keyless. Read-only status for
# system.view; the on-demand download is an updates action gated
# like the NVD updater (settings.edit). The monthly Beat job and the
# auto-download-if-missing startup hook run the same task.
# ---------------------------------------------------------------------------

@router.get("/vuln-updates/geo")
def geo_updates_status(db: Session = Depends(get_db),
                       user: User = Depends(_require_system_view)):
    return geo_svc.geo_status()


@router.post("/vuln-updates/geo/refresh")
def trigger_geo_update(request: Request, db: Session = Depends(get_db),
                       user: User = Depends(_require_settings_edit)):
    if geo_svc.is_downloading():
        raise HTTPException(
            status_code=409,
            detail="A location-data download is already in progress")
    from worker.tasks import refresh_geo_data
    refresh_geo_data.delay(trigger="manual", username=user.username)
    write_audit(db, action="geo_data_update_triggered",
                component="vuln_updates",
                description="Manual location-data (DB-IP Lite) download "
                            f"triggered by {user.username}",
                user=user,
                ip_address=request.client.host if request.client else None)
    return {"status": "queued",
            "detail": "Location-data download queued — refresh the "
                      "status to follow it.",
            "geo_status": geo_svc.geo_status()}
