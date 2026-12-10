"""Scan CRUD + lifecycle. Targets are validated against the scanning
scope (backend/app/services/scope.py) before any scan is created.
Dispatch is best-effort Celery; if the broker is down the scan stays
pending and the scheduler/worker can pick it up — it is never silently lost.

NOTE: no `from __future__ import annotations` here — slowapi's @limiter.limit
wrapper breaks FastAPI's resolution of stringified body annotations.
"""
import logging
import os
import sys
import uuid
from datetime import datetime, timedelta
from pathlib import Path

logger = logging.getLogger("mosnic.scans")

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import String, cast, or_
from sqlalchemy.orm import Session

# scanner/ lives at the project root, next to backend/ — import it when
# present (Docker images copy both); fall back to a local stub validator.
sys.path.insert(0, str(Path(__file__).resolve().parents[4]))
try:
    from scanner.nmap_runner import TargetValidationError, validate_targets  # type: ignore
except Exception:  # pragma: no cover - exercised only when scanner/ absent
    from scanner.nmap_runner import TargetValidationError, validate_targets  # type: ignore

from ...auth import get_current_user
from ...config import get_settings
from ...database import get_db
from ...permissions import has_permission, require_permission
from ...models import (MetasploitSession, Report, Scan, ScanProfile,
                       ScanStatus, TargetPreset, User, VulnerabilityFinding)
from ...ratelimit import limiter
from ...schemas import (BulkActionIn, ScanCreate, ScanOut, ScanPurgeIn,
                        ScanValidateIn, ScanValidateOut)
from ...services.audit import write_audit
from ...services.bulk import (BULK_MAX, describe_filter, describe_ids,
                              require_superadmin, resolve_bulk_action)
from ...services.owner_scope import (apply_owner_param, apply_owner_scope,
                                     attach_owner_usernames, is_superadmin,
                                     require_visible)
from ...services.scope import (enforce_private_lan_targets, expand_targets,
                              http_status_for, parse_targets,
                              validate_preview)

router = APIRouter()
settings = get_settings()


def _enqueue_scan(scan_id: uuid.UUID, db: Session | None = None) -> str | None:
    """Enqueue run_scan for a scan; returns the Celery task id (None
    when the broker is down). When `db` is given the task id is stored
    on the scan row so POST /scans/{id}/cancel can revoke a
    still-queued task. A scan stuck \"pending\" with no worker error is
    otherwise undebuggable (seen live 2026-11-27: backend image lacked
    /app/backend, so this import failed and the scan sat pending
    forever with no log line) — so a failure is logged, never silent.
    """
    try:
        from worker.celery_app import celery_app  # lazy: avoids Redis connect at import
        result = celery_app.send_task("worker.celery_app.run_scan", args=[str(scan_id)], queue="scans")
        task_id = getattr(result, "id", None)
        if task_id and db is not None:
            scan = db.query(Scan).filter(Scan.id == scan_id).first()
            if scan is not None:
                scan.celery_task_id = task_id
                db.commit()
        return task_id
    except Exception:
        logger.exception("Failed to enqueue scan %s", scan_id)
        return None


@router.post("/scans", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
@limiter.limit("20/minute")
def create_scan(payload: ScanCreate, request: Request,
                db: Session = Depends(get_db), user: User = Depends(require_permission("scans.create"))):
    # RBAC: scans.create (the dependency above) covers a plain scan.
    # Each extra stage needs its own permission, checked here before
    # any row is created: vulnerability stages need vuln.run, ZAP needs
    # pentest.zap, Metasploit needs the tier permission for its mode
    # (check / prove / full). The 403 names the missing permission.
    if payload.vulnerability_scan or payload.scan_type in ("vuln", "vulnerability") \
            or getattr(payload, "default_creds_check", False):
        if not has_permission(user, "vuln.run"):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail="Requires permission 'vuln.run'")
    if getattr(payload, "nuclei_full_mode", False) and not has_permission(
            user, "vuln.nuclei.full"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Requires permission 'vuln.nuclei.full'")
    if payload.zap_scan and not has_permission(user, "pentest.zap"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Requires permission 'pentest.zap'")
    if payload.metasploit_checks:
        msf_perm = f"pentest.metasploit.{payload.metasploit_mode or 'check'}"
        if not has_permission(user, msf_perm):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail=f"Requires permission '{msf_perm}'")
    # 1.10.0: masscan/zmap scans are only created through their own
    # validated paths (POST /masscan-runs, POST /zmap-runs) — the
    # generic scan endpoint rejects them so a masscan run can never
    # be created without its rate/ports validation.
    if str(payload.scan_type or "").lower() in ("masscan", "zmap"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail=f"scan_type {payload.scan_type!r} must be created via "
                                   f"POST /{payload.scan_type}-runs, not POST /scans")
    # Resolve targets: an explicit list, a target preset, or a tag /
    # asset-class selector (A10 — the schema guarantees exactly one is
    # given). A preset is re-validated against the CURRENT scope here —
    # a preset that has gone out of scope fails scan creation with a
    # clear message, never at run time. A tag/class selector resolves
    # to the matching devices' IPs and then goes through the SAME
    # scope validation as typed targets (blocked ranges +
    # 1024 host cap — the allowlist / public checks were removed
    # 2026-11-29).
    targets = list(payload.targets or [])
    preset = None
    if payload.preset_id is not None:
        preset = db.query(TargetPreset).filter(
            TargetPreset.id == payload.preset_id).first()
        if not preset:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                                detail="Target preset not found")
        targets = list(preset.targets or [])
    if payload.tag or payload.asset_class:
        from ...services.classification import resolve_scan_targets
        try:
            targets, _ids = resolve_scan_targets(
                db, tag=payload.tag, asset_class=payload.asset_class)
        except ValueError as e:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(e))
        if not targets:
            selector = (f"tag {payload.tag!r}" if payload.tag else "") + \
                (f" and asset class {payload.asset_class!r}" if payload.asset_class else "")
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                detail=f"No devices match {selector.strip()} — nothing to scan")
    try:
        validate_targets(targets, payload.exclude or [], user=user,
                         public_confirmed=payload.public_confirmed, db=db)
        if getattr(payload, "nuclei_full_mode", False):
            enforce_private_lan_targets(targets, db=db)
    except TargetValidationError as e:
        if preset is not None:
            raise HTTPException(status_code=http_status_for(e),
                                detail=f"Preset {preset.name!r} is out of "
                                       f"scope: {e}")
        # Scope failures are 400 (the old public-confirmation 422
        # is gone with the public checks, 2026-11-29).
        raise HTTPException(status_code=http_status_for(e), detail=str(e))
    # Public targets (if any) are noted in the audit trail (no gate
    # any more — 2026-11-29). Parsing again is cheap (DNS is cached)
    # and best-effort: a transient resolution failure here must not
    # block the scan.
    has_public = False
    try:
        has_public = any(e.classification in ("public", "cgnat")
                         for e in parse_targets(targets))
    except TargetValidationError:
        has_public = False
    # Scan by name (Alembic 0026): store the EXPANDED, nmap-ready
    # target list on the row (CIDR/range verbatim, name entries
    # replaced by their resolved IPs) so the runner scans exactly
    # what was validated at creation time. Best-effort: a transient
    # resolution failure here stores None and run_scan expands from
    # the NAME form at run time (and re-validates it).
    expanded_targets = None
    try:
        expanded_targets, _parsed = expand_targets(targets, db=db)
    except TargetValidationError:
        logger.warning("Could not expand targets for storage (scan "
                       "will expand at run time): %s", targets)
    # Watchlist use (SCAN-INPUT 2026-11-28): targets that match the last
    # fetched watchlist are audit-logged (count only, never contents).
    # Best-effort — a cache read failure must not block the scan.
    try:
        from ...services.watchlist import watchlist_targets_in
        wl_used = watchlist_targets_in(targets, db)
    except Exception:
        wl_used = []
    running = db.query(Scan).filter(Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING])).count()
    if running >= settings.MAX_CONCURRENT_SCANS:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail=f"Max concurrent scans ({settings.MAX_CONCURRENT_SCANS}) reached")
    profile = None
    if payload.profile_id:
        profile = db.query(ScanProfile).filter(ScanProfile.id == payload.profile_id).first()
        if not profile:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Profile not found")
    # Seed discovery toggles (Alembic 0022): an explicit value on the
    # scan wins; otherwise the profile's value is inherited; otherwise
    # False. None = "not set" (schemas.ScanCreate) — never stored as
    # NULL on the row.
    seed = {}
    for _flag in ("snmp_discovery", "cdp_discovery", "lldp_discovery", "wmi_discovery"):
        _explicit = getattr(payload, _flag, None)
        seed[_flag] = bool(_explicit) if _explicit is not None else bool(
            getattr(profile, _flag, False) or False)
    scan = Scan(
        scan_type=payload.scan_type, targets=targets, exclude=payload.exclude or [],
        expanded_targets=expanded_targets,
        ports=payload.ports or (profile.ports if profile else None),
        profile_id=payload.profile_id, status=ScanStatus.PENDING, stage="queued",
        vulnerability_scan=payload.vulnerability_scan,
        nuclei_full_mode=bool(payload.nuclei_full_mode),
        nuclei_full_confirmed=bool(payload.nuclei_full_confirmed),
        default_creds_check=bool(payload.default_creds_check),
        snmp_discovery=seed["snmp_discovery"],
        cdp_discovery=seed["cdp_discovery"],
        lldp_discovery=seed["lldp_discovery"],
        wmi_discovery=seed["wmi_discovery"],
        zap_scan=payload.zap_scan,
        metasploit_checks=payload.metasploit_checks,
        metasploit_mode=payload.metasploit_mode,
        metasploit_confirmed=payload.metasploit_confirmed,
        metasploit_confirm_target=payload.metasploit_confirm_target,
        public_confirmed=payload.public_confirmed,
        created_by=user.id,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    write_audit(db, action="scan_created", component="scans",
                description=f"Scan {scan.id} created ({scan.scan_type}) targets={targets}",
                user=user, ip_address=request.client.host if request.client else None)
    if payload.nuclei_full_mode:
        write_audit(db, action="nuclei.full_mode", component="scans",
                    description=(f"Full Nuclei scan {scan.id} created by "
                                 f"{user.username} targets={targets}"),
                    user=user,
                    ip_address=request.client.host if request.client else None)
    if has_public:
        # The public scan is audit-logged, with the targets.
        write_audit(db, action="scan_created_public", component="scans",
                    description=f"Public scan {scan.id} created "
                                f"targets={targets} "
                                f"confirmed={payload.public_confirmed}",
                    user=user, ip_address=request.client.host if request.client else None)
    if wl_used:
        write_audit(db, action="scan_created_watchlist", component="scans",
                    description=f"Scan {scan.id} uses {len(wl_used)} "
                                f"target(s) from the external watchlist",
                    user=user, ip_address=request.client.host if request.client else None)
    if payload.tag or payload.asset_class:
        # Scan by tag / by class (A10): audit the selector, not just
        # the resolved IPs (which are in the scan_created row above).
        selector = (f"tag={payload.tag!r}" if payload.tag else "") + \
            (f" asset_class={payload.asset_class!r}" if payload.asset_class else "")
        write_audit(db, action="scan_created_by_selector", component="scans",
                    description=f"Scan {scan.id} created by selector "
                                f"{selector.strip()} ({len(targets)} target(s))",
                    user=user, ip_address=request.client.host if request.client else None)
    if payload.metasploit_checks:
        # Audit every Metasploit run: who, targets, tier, confirmation.
        # The Metasploit runner adds per-module/session audit entries at
        # run time; this is the creation-time record.
        write_audit(db, action="metasploit_scan_requested", component="scans",
                    description=(f"Metasploit {payload.metasploit_mode} scan {scan.id} "
                                 f"targets={targets} "
                                 f"confirmed={payload.metasploit_confirmed} "
                                 f"confirm_target={payload.metasploit_confirm_target}"),
                    user=user, ip_address=request.client.host if request.client else None)
    _enqueue_scan(scan.id, db)
    # 1.21.0: the created scan carries its owner name in the response.
    attach_owner_usernames(db, [scan])
    return scan


@router.post("/scans/validate", response_model=ScanValidateOut)
def validate_scan_targets(payload: ScanValidateIn, db: Session = Depends(get_db),
                          user: User = Depends(get_current_user)):
    """Dry-run scope validation (POST /api/v1/scans/validate).

    Sends no packets — it only parses, classifies and checks the scope —
    so any authenticated role may call it. The response contract is
    fixed (the frontend builds its scope UI against it):
    {entries: [{input, kind, classification, resolved, hosts}],
    total_hosts, allowed, errors, requires_public_confirmation,
    out_of_scope}. `allowed` is True when there are no errors.
    `requires_public_confirmation` is always False (public checks
    removed 2026-11-29) and kept for contract compatibility.
    """
    return validate_preview(payload.targets, user=user,
                            public_confirmed=payload.public_confirmed,
                            db=db, exclude=payload.exclude or [])


@router.get("/scans", response_model=list[ScanOut])
def list_scans(response: Response,
               status_: str | None = Query(None, alias="status"),
               scan_type: str | None = None,
               search: str | None = Query(None, description="Case-insensitive match against target IP/hostname (in targets), status, or scan_type"),
               asset_class: str | None = Query(None, description="Filter to scans that targeted devices in this asset class (name or id)"),
               tag: str | None = Query(None, description="Filter to scans that targeted devices carrying this tag"),
               archived: bool = Query(False, description="True lists only archived scans; default lists only non-archived"),
               from_: str | None = Query(None, alias="from", description="Only scans created at or after this ISO 8601 UTC time"),
               to: str | None = Query(None, description="Only scans created before this ISO 8601 UTC time"),
               owner: str | None = Query(None, description="Superadmin only: a user id, or 'mine' for the caller's own scans. Ignored for anyone else (their scope is already only-theirs)"),
               skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
               db: Session = Depends(get_db), user: User = Depends(require_permission("scans.view"))):
    """List scans, newest first. Response is still a bare JSON list (no
    envelope) so existing callers keep working; the total matching count
    (ignoring skip/limit) is returned in the X-Total-Count header for
    pagination. `search` matches targets (IP/hostname/CIDR text), status
    or scan_type, case-insensitive. Per-user visibility (1.21.0): a
    non-superadmin sees only their own scans; a superadmin sees all
    and may narrow with `owner`."""
    try:
        from ...services.dashboard_widgets import parse_range_params
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    q = apply_owner_scope(
        db.query(Scan).filter(Scan.archived == archived), Scan, db, user)
    q = apply_owner_param(q, Scan, db, user, owner)
    if range_from is not None:
        q = q.filter(Scan.created_at >= range_from)
    if range_to is not None:
        q = q.filter(Scan.created_at < range_to)
    if status_:
        q = q.filter(Scan.status == status_)
    if scan_type:
        q = q.filter(Scan.scan_type == scan_type)
    if asset_class or tag:
        # A10: scans that targeted devices of this class / carrying
        # this tag. A scan has no device link, so the filter resolves
        # the selector to IPs and matches them against the scan's
        # stored targets text. No matching devices => no scans.
        from ...services.classification import resolve_scan_targets
        try:
            ips, _ids = resolve_scan_targets(db, tag=tag, asset_class=asset_class)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if not ips:
            response.headers["X-Total-Count"] = "0"
            return []
        q = q.filter(or_(*[cast(Scan.targets, String).ilike(f"%{ip}%") for ip in ips]))
    if search:
        like = f"%{search}%"
        q = q.filter(or_(
            cast(Scan.targets, String).ilike(like),
            cast(Scan.status, String).ilike(like),
            Scan.scan_type.ilike(like),
        ))
    total = q.count()
    rows = q.order_by(Scan.created_at.desc()).offset(skip).limit(limit).all()
    attach_owner_usernames(db, rows)
    response.headers["X-Total-Count"] = str(total)
    return rows


def _unlink_scan_rows(db: Session, scan_id: uuid.UUID) -> None:
    """Clear nullable FKs that point at a scan being deleted, so the
    dependent rows survive (findings/reports are kept even when their
    scan is removed — see models.VulnerabilityFinding docstring).
    Without this, Postgres rejects the delete on the FK constraint."""
    db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.scan_id == scan_id).update(
        {VulnerabilityFinding.scan_id: None}, synchronize_session=False)
    db.query(Report).filter(Report.scan_id == scan_id).update(
        {Report.scan_id: None}, synchronize_session=False)
    db.query(MetasploitSession).filter(
        MetasploitSession.scan_id == scan_id).update(
        {MetasploitSession.scan_id: None}, synchronize_session=False)


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


# --- Lifecycle: bulk + purge (registered BEFORE the /{scan_id} routes —
# FastAPI matches in order, and a UUID-typed /{scan_id} would 422 on
# the literal "bulk-archive" / "purge" segments if it came first). ---

# Bulk archive/delete by filter (Round 2, workstream A1): the filter
# keys are exactly the GET /scans list params (minus skip/limit).
_SCAN_FILTER_KEYS = {"status", "scan_type", "search", "archived"}


def _filter_scans_query(db: Session, filt: dict, user: User):
    """Apply a bulk filter dict to the scans query, with the same
    validation as GET /scans (unknown status -> 400). Archived
    defaults to False, matching the list endpoint. Owner-scoped
    (1.21.0): a bulk action on a filtered list acts only on the
    rows the user can see."""
    archived = filt.get("archived", False)
    if not isinstance(archived, bool):
        raise HTTPException(status_code=400, detail="filter.archived must be true or false")
    q = apply_owner_scope(
        db.query(Scan).filter(Scan.archived == archived), Scan, db, user)
    if filt.get("status"):
        try:
            st = ScanStatus(filt["status"])
        except ValueError:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                detail=f"filter.status must be one of {[s.value for s in ScanStatus]}")
        q = q.filter(Scan.status == st)
    if filt.get("scan_type"):
        q = q.filter(Scan.scan_type == filt["scan_type"])
    if filt.get("search"):
        like = f"%{filt['search']}%"
        q = q.filter(or_(
            cast(Scan.targets, String).ilike(like),
            cast(Scan.status, String).ilike(like),
            Scan.scan_type.ilike(like),
        ))
    return q


@router.post("/scans/bulk-archive")
def bulk_archive_scans(payload: BulkActionIn, request: Request, db: Session = Depends(get_db),
                       user: User = Depends(require_permission("scans.archive"))):
    mode, ids, filt = resolve_bulk_action(payload, delete=False, allowed_filter_keys=_SCAN_FILTER_KEYS)
    if mode == "noop":
        return {"archived": 0, "ids": [], "skipped": []}
    if mode == "filter":
        q = _filter_scans_query(db, filt, user)
        total = q.count()
        if total > BULK_MAX:
            raise HTTPException(status_code=400,
                                detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                                       f"({total} scans match this filter) — refine the filter")
        done = []
        for scan in q.limit(BULK_MAX).all():
            scan.archived = True
            scan.archived_at = datetime.utcnow()
            done.append(str(scan.id))
        db.commit()
        write_audit(db, action="scans_bulk_archived", component="scans",
                    description=f"Bulk-archived {len(done)} scan(s) matching filter "
                                f"{describe_filter(filt)}",
                    user=user, ip_address=_ip(request))
        return {"archived": len(done), "ids": done, "skipped": [],
                "scope": "filter", "matched": total, "filter": filt}
    done, skipped = [], []
    for sid in ids:
        scan = db.query(Scan).filter(Scan.id == sid).first()
        if not scan:
            skipped.append({"id": str(sid), "reason": "not found"})
            continue
        # 1.21.0: a bulk action acts only on rows the user can see —
        # another user's scan is "not found", never an error (an
        # error would confirm the scan exists).
        try:
            require_visible(db, scan, user, detail="Scan not found")
        except HTTPException:
            skipped.append({"id": str(sid), "reason": "not found"})
            continue
        scan.archived = True
        scan.archived_at = datetime.utcnow()
        done.append(str(sid))
    db.commit()
    write_audit(db, action="scans_bulk_archived", component="scans",
                description=f"Bulk-archived {len(done)} scan(s): {describe_ids(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"archived": len(done), "ids": done, "skipped": skipped, "scope": "ids"}


@router.post("/scans/bulk-delete")
def bulk_delete_scans(payload: BulkActionIn, request: Request, db: Session = Depends(get_db),
                      user: User = Depends(require_permission("scans.delete"))):
    # Bulk delete is superadmin-only, on top of scans.delete.
    require_superadmin(db, user)
    mode, ids, filt = resolve_bulk_action(payload, delete=True, allowed_filter_keys=_SCAN_FILTER_KEYS)
    if mode == "noop":
        return {"deleted": 0, "ids": [], "skipped": []}
    if mode == "filter":
        q = _filter_scans_query(db, filt, user)
        total = q.count()
        if total > BULK_MAX:
            raise HTTPException(status_code=400,
                                detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                                       f"({total} scans match this filter) — refine the filter")
        done, skipped = [], []
        for scan in q.limit(BULK_MAX).all():
            if scan.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
                skipped.append({"id": str(scan.id),
                                "reason": f"scan is {scan.status.value} — cancel the scan first"})
                continue
            _unlink_scan_rows(db, scan.id)
            db.delete(scan)
            done.append(str(scan.id))
        db.commit()
        write_audit(db, action="scans_bulk_deleted", component="scans",
                    description=f"Bulk-deleted {len(done)} scan(s) matching filter "
                                f"{describe_filter(filt)}"
                                + (f" (skipped {len(skipped)} running/pending)" if skipped else ""),
                    user=user, ip_address=_ip(request))
        return {"deleted": len(done), "ids": done, "skipped": skipped,
                "scope": "filter", "matched": total, "filter": filt}
    done, skipped = [], []
    for sid in ids:
        scan = db.query(Scan).filter(Scan.id == sid).first()
        if not scan:
            skipped.append({"id": str(sid), "reason": "not found"})
            continue
        # 1.21.0: another user's scan is "not found" (see bulk-archive).
        try:
            require_visible(db, scan, user, detail="Scan not found")
        except HTTPException:
            skipped.append({"id": str(sid), "reason": "not found"})
            continue
        if scan.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
            skipped.append({"id": str(sid),
                            "reason": f"scan is {scan.status.value} — cancel the scan first"})
            continue
        _unlink_scan_rows(db, scan.id)
        db.delete(scan)
        done.append(str(sid))
    db.commit()
    write_audit(db, action="scans_bulk_deleted", component="scans",
                description=f"Bulk-deleted {len(done)} scan(s): {describe_ids(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"deleted": len(done), "ids": done, "skipped": skipped, "scope": "ids"}


@router.post("/scans/purge")
def purge_scans(payload: ScanPurgeIn, request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_permission("scans.purge"))):
    """Permanently delete scans matching the filters. No filters deletes
    everything (the UI gates this with typed confirmation). Running /
    pending scans are never deleted — they are counted in `skipped`.
    Owner-scoped (1.21.0): a purge acts only on the caller's own
    scans (a superadmin's purge is unaffected)."""
    q = apply_owner_scope(db.query(Scan), Scan, db, user)
    if payload.archived_only:
        q = q.filter(Scan.archived == True)  # noqa: E712
    if payload.older_than_days is not None:
        cutoff = datetime.utcnow() - timedelta(days=payload.older_than_days)
        q = q.filter(Scan.created_at < cutoff)
    if payload.status:
        try:
            st = ScanStatus(payload.status)
        except ValueError:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                detail=f"status must be one of {[s.value for s in ScanStatus]}")
        q = q.filter(Scan.status == st)
    deleted, skipped = 0, 0
    for scan in q.all():
        if scan.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
            skipped += 1
            continue
        _unlink_scan_rows(db, scan.id)
        db.delete(scan)
        deleted += 1
    db.commit()
    write_audit(db, action="scans_purged", component="scans",
                description=(f"Purged {deleted} scan(s)"
                             f" (older_than_days={payload.older_than_days}, "
                             f"status={payload.status}, archived_only={payload.archived_only})"
                             + (f", skipped {skipped} running/pending" if skipped else "")),
                user=user, ip_address=_ip(request))
    return {"deleted": deleted, "skipped": skipped}


@router.post("/scans/{scan_id}/archive", response_model=ScanOut)
def archive_scan(scan_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                 user: User = Depends(require_permission("scans.archive"))):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    require_visible(db, scan, user, detail="Scan not found")
    scan.archived = True
    scan.archived_at = datetime.utcnow()
    db.commit()
    db.refresh(scan)
    attach_owner_usernames(db, [scan])
    write_audit(db, action="scan_archived", component="scans",
                description=f"Scan {scan.id} archived", user=user, ip_address=_ip(request))
    return scan


@router.post("/scans/{scan_id}/restore", response_model=ScanOut)
def restore_scan(scan_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                 user: User = Depends(require_permission("scans.archive"))):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    require_visible(db, scan, user, detail="Scan not found")
    scan.archived = False
    scan.archived_at = None
    db.commit()
    db.refresh(scan)
    attach_owner_usernames(db, [scan])
    write_audit(db, action="scan_restored", component="scans",
                description=f"Scan {scan.id} restored", user=user, ip_address=_ip(request))
    return scan


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_permission("scans.delete"))):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    require_visible(db, scan, user, detail="Scan not found")
    if scan.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Cancel the scan first — running/pending scans cannot be deleted")
    _unlink_scan_rows(db, scan.id)
    db.delete(scan)
    db.commit()
    write_audit(db, action="scan_deleted", component="scans",
                description=f"Scan {scan.id} deleted", user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(scan_id)}


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: uuid.UUID, db: Session = Depends(get_db),
             user: User = Depends(require_permission("scans.view"))):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    require_visible(db, scan, user, detail="Scan not found")
    attach_owner_usernames(db, [scan])
    return scan


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_permission("scans.cancel"))):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    require_visible(db, scan, user, detail="Scan not found")
    if scan.status in (ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Scan already {scan.status.value}")
    # Cancel is a DB flag + (best-effort) Celery revoke — NEVER os.kill.
    # scan.worker_pid is the nmap PID inside the SCANNER container's
    # private PID namespace; killing it from the backend container
    # cannot reach nmap and can hit an unrelated backend-container
    # process instead. That is exactly what happened live 2026-11-28
    # (scan 96484f96): the backend SIGTERMed itself and exited 0
    # right after the cancel while nmap kept running to COMPLETED.
    # The two mechanisms that DO stop a run:
    #   (a) revoke the queued Celery task (only helps while it has
    #       not started — terminate=False, so a running task's worker
    #       process is never killed);
    #   (b) the status flag below, which the runner re-reads from the
    #       DB mid-run (scanner/nmap_runner._require_not_cancelled)
    #       and acts on by terminating nmap in ITS OWN namespace,
    #       marking the scan cancelled and writing no results.
    if scan.celery_task_id:
        try:
            from worker.celery_app import celery_app  # lazy: avoids Redis connect at import
            celery_app.control.revoke(scan.celery_task_id, terminate=False)
        except Exception:
            # Revoke is best-effort: the status flag is the mechanism
            # that stops an already-running scan, so a broker failure
            # here must not fail the cancel.
            logger.warning("Could not revoke Celery task %s for scan %s",
                           scan.celery_task_id, scan.id, exc_info=True)
    scan.status = ScanStatus.CANCELLED
    scan.stage = "cancelled"
    # A scan cancelled before it ever started has no runner to set
    # these; a running scan's runner sets them again when it notices
    # the flag (idempotent).
    scan.end_time = datetime.utcnow()
    if scan.start_time:
        scan.elapsed_seconds = (scan.end_time - scan.start_time).total_seconds()
    db.commit()
    write_audit(db, action="scan_cancelled", component="scans",
                description=f"Scan {scan.id} cancelled", user=user,
                ip_address=request.client.host if request.client else None)
    return {"status": "cancelled", "id": str(scan.id)}


@router.post("/scans/{scan_id}/restart", response_model=ScanOut)
def restart_scan(scan_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                 user: User = Depends(require_permission("scans.restart"))):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    require_visible(db, scan, user, detail="Scan not found")
    if scan.status == ScanStatus.RUNNING:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Scan is running")
    scan.status = ScanStatus.PENDING
    scan.stage = "queued"
    scan.error = None
    scan.live_output = ""
    scan.start_time = None
    scan.end_time = None
    scan.elapsed_seconds = None
    db.commit()
    db.refresh(scan)
    write_audit(db, action="scan_restarted", component="scans",
                description=f"Scan {scan.id} restarted", user=user,
                ip_address=request.client.host if request.client else None)
    # 1.10.0: restart dispatches on scan_type — a masscan/zmap row
    # re-enqueues run_masscan/run_zmap, everything else run_scan.
    # (Otherwise a restarted masscan run would silently become an
    # nmap run.) The send is best-effort like _enqueue_scan: a broker
    # outage must leave the row PENDING (the worker picks it up on
    # restart), never 500 the restart itself.
    try:
        if scan.scan_type == "masscan":
            from worker.celery_app import celery_app
            celery_app.send_task("worker.celery_app.run_masscan",
                                 args=[str(scan.id)], queue="scans")
        elif scan.scan_type == "zmap":
            from worker.celery_app import celery_app
            celery_app.send_task("worker.celery_app.run_zmap",
                                 args=[str(scan.id)], queue="scans")
        else:
            _enqueue_scan(scan.id, db)
    except Exception:
        logger.exception("Failed to enqueue restarted scan %s", scan.id)
    attach_owner_usernames(db, [scan])
    return scan


@router.get("/scans/{scan_id}/output")
def scan_output(scan_id: uuid.UUID, db: Session = Depends(get_db),
                user: User = Depends(require_permission("scans.view"))):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    require_visible(db, scan, user, detail="Scan not found")
    raw = ""
    if scan.raw_output_path and os.path.exists(scan.raw_output_path):
        try:
            with open(scan.raw_output_path) as f:
                raw = f.read()
        except OSError:
            raw = ""
    return {"scan_id": str(scan.id), "status": scan.status.value,
            "live_output": scan.live_output or "", "xml_output": scan.xml_output or "",
            "raw_output": raw, "error": scan.error}
