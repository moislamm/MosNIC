"""Vulnerability findings API (Nuclei results).

Read-only for every authenticated role (readonly included) — findings
are created only by the scan pipeline (scanner/nuclei_runner.py),
never through the API. Severity is a plain string, not an enum.
Lifecycle (archive/delete/purge, Alembic 0005) is the exception: it is
ADMIN + NETWORK_ADMIN, purge ADMIN only.
"""
import csv
import io
import re
import uuid
from datetime import date, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, or_
from sqlalchemy.orm import Session

from ...database import get_db
from ...permissions import require_permission
from ...models import (FINDING_SOURCES, SEVERITIES, Device, DeviceTag, Scan, Tag,
                       User, VulnerabilityFinding)
from ...schemas import BulkActionIn, FindingOut, FindingPurgeIn
from ...services.audit import write_audit
from ...services.bulk import (BULK_MAX, describe_filter, describe_ids,
                              require_superadmin, resolve_bulk_action)
from ...services.classification import devices_matching
from ...services.cvss import enrich_finding
from ...services.dashboard_widgets import parse_range_params
from ...services.owner_scope import (apply_findings_scope,
                                     is_superadmin,
                                     require_finding_visible,
                                     require_visible)

router = APIRouter()


def _enrich_out(db: Session, row: VulnerabilityFinding) -> FindingOut:
    """FindingOut + CVE/CVSS enrichment (cache-only: the findings API
    never fetches from NVD in the request path — report generation is
    what populates the cache; see services/cvss.py)."""
    out = FindingOut.model_validate(row)
    d = enrich_finding({
        "template_id": row.template_id, "name": row.name, "severity": row.severity,
        "host": row.host, "port": row.port, "protocol": row.protocol,
        "reference": row.reference, "description": row.description,
        "remediation": row.remediation,
    }, db, allow_fetch=False)
    out.cvss_score = d["cvss_score"]
    out.cvss_severity = d["cvss_severity"]
    out.cve_ids = d["cve_ids"]
    out.kev_exploited = d["kev_exploited"]
    out.affected_software = d["affected_software"]
    out.remediation_links = d["remediation_links"]
    out.remediation = d["remediation"]
    out.remediation_source = d["remediation_source"]
    return out


# A finding "has a CVE" when its reference or description contains a
# CVE id in exactly the shape services/cvss.py extracts
# (CVE-YYYY-NNNN…). The SQL LIKE pattern below is the portable
# equivalent: CVE- + 4 chars + '-' + 4+ chars. It is evaluated with
# ILIKE (case-insensitive) on coalesced text so NULL fields behave as
# "no CVE" instead of NULL-propagating the predicate away.
_HAS_CVE_LIKE = "%CVE-____-____%"
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


def _has_cve_condition():
    return or_(
        func.coalesce(VulnerabilityFinding.reference, "").ilike(_HAS_CVE_LIKE),
        func.coalesce(VulnerabilityFinding.description, "").ilike(_HAS_CVE_LIKE),
    )


def _apply_filters(q, scan_id=None, device_id=None, severity=None, search=None,
                   source=None, host=None, has_cve=None, cve=None,
                   asset_class=None, tag=None, db=None, user=None,
                   full_mode=None):
    """The list/export/summary filter set, plus the per-user scope
    (1.21.0, D3): when `user` is given, findings follow their owning
    scan — a non-superadmin sees only findings from their own scans
    plus unattributed ones (scan_id NULL)."""
    if scan_id:
        q = q.filter(VulnerabilityFinding.scan_id == scan_id)
    if device_id:
        q = q.filter(VulnerabilityFinding.device_id == device_id)
    if asset_class or tag:
        # A10: findings on devices of this class / carrying this tag.
        # Findings keep their host IP even when unlinked, so the
        # filter is by device_id — unlinked findings never match.
        try:
            ids = devices_matching(db, asset_class=asset_class, tag=tag)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        q = q.filter(VulnerabilityFinding.device_id.in_(ids)) if ids \
            else q.filter(VulnerabilityFinding.device_id.in_([]))
    if severity:
        if severity not in SEVERITIES:
            raise HTTPException(status_code=400,
                                detail=f"severity must be one of {sorted(SEVERITIES)}")
        q = q.filter(VulnerabilityFinding.severity == severity)
    if source:
        # Unknown source is a client error — 422 (validated enum-like
        # value), unlike the legacy severity filter which uses 400.
        if source not in FINDING_SOURCES:
            raise HTTPException(status_code=422,
                                detail=f"source must be one of {sorted(FINDING_SOURCES)}")
        q = q.filter(VulnerabilityFinding.source == source)
    if full_mode is not None:
        q = q.filter(VulnerabilityFinding.full_mode == bool(full_mode))
    if host:
        q = q.filter(VulnerabilityFinding.host == host)
    if has_cve is True:
        q = q.filter(_has_cve_condition())
    elif has_cve is False:
        q = q.filter(~_has_cve_condition())
    if cve:
        if not _CVE_RE.match(cve.strip()):
            raise HTTPException(status_code=400,
                                detail="cve must look like CVE-YYYY-NNNN")
        like = f"%{cve.strip().upper()}%"
        q = q.filter(or_(
            func.coalesce(VulnerabilityFinding.reference, "").ilike(like),
            func.coalesce(VulnerabilityFinding.description, "").ilike(like),
        ))
    if search:
        like = f"%{search}%"
        q = q.filter(or_(
            VulnerabilityFinding.template_id.ilike(like),
            VulnerabilityFinding.name.ilike(like),
            VulnerabilityFinding.host.ilike(like),
            VulnerabilityFinding.matched_at.ilike(like),
        ))
    if user is not None:
        q = apply_findings_scope(q, db, user)
    return q


def _list(response: Response, q, skip: int, limit: int, db: Session):
    total = q.count()
    rows = (q.order_by(VulnerabilityFinding.created_at.desc())
            .offset(skip).limit(limit).all())
    response.headers["X-Total-Count"] = str(total)
    return [_enrich_out(db, r) for r in rows]


@router.get("/findings", response_model=list[FindingOut])
def list_findings(response: Response,
                  scan_id: uuid.UUID | None = None,
                  device_id: uuid.UUID | None = None,
                  severity: str | None = None,
                  source: str | None = Query(None, description="Filter by tool: nuclei | zap | metasploit | nse | default-creds"),
                  search: str | None = Query(None, description="Match template id, name, host or matched URL"),
                  host: str | None = Query(None, description="Filter to one host (exact IP/hostname)"),
                  has_cve: bool | None = Query(None, description="True lists only findings carrying a CVE id; false lists only findings without one"),
                  full_mode: bool | None = Query(None, description="True only Full-mode findings; false only Safe/other"),
                  cve: str | None = Query(None, description="Filter to findings carrying one CVE id, e.g. CVE-2021-44228"),
                  asset_class: str | None = Query(None, description="Filter to findings on devices in this asset class (name or id)"),
                  tag: str | None = Query(None, description="Filter to findings on devices carrying this tag"),
                  archived: bool = Query(False, description="True lists only archived findings; default lists only non-archived"),
                  from_: str | None = Query(None, alias="from", description="Only findings created at or after this ISO 8601 UTC time"),
                  to: str | None = Query(None, description="Only findings created before this ISO 8601 UTC time"),
                  owner: str | None = Query(None, description="Superadmin only: a user id, or 'mine' for the caller's own scans' findings plus unattributed ones. Ignored for anyone else"),
                  skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                  db: Session = Depends(get_db), user: User = Depends(require_permission("findings.view"))):
    """List findings, newest first. Total matching count (ignoring
    skip/limit) is in the X-Total-Count header, like /scans.
    Per-user visibility (1.21.0, D3): a non-superadmin sees only
    findings from their own scans plus unattributed ones."""
    try:
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    q = _apply_filters(db.query(VulnerabilityFinding).filter(VulnerabilityFinding.archived == archived),
                       scan_id, device_id, severity, search, source=source,
                       host=host, has_cve=has_cve, cve=cve, full_mode=full_mode,
                       asset_class=asset_class, tag=tag, db=db, user=user)
    if owner and is_superadmin(db, user):
        # Owner filter (D4, findings flavour): narrow to findings
        # whose OWNING scan was created by that user. "mine" is the
        # caller's own scans' findings plus unattributed ones (which
        # are visible to everyone anyway).
        from sqlalchemy import select
        if owner == "mine":
            q = q.filter(or_(
                VulnerabilityFinding.scan_id.is_(None),
                VulnerabilityFinding.scan_id.in_(
                    select(Scan.id).where(Scan.created_by == user.id))))
        else:
            try:
                oid = uuid.UUID(owner)
            except ValueError:
                raise HTTPException(status_code=400,
                                    detail="owner must be a user id or 'mine'")
            q = q.filter(VulnerabilityFinding.scan_id.in_(
                select(Scan.id).where(Scan.created_by == oid)))
    if range_from is not None:
        q = q.filter(VulnerabilityFinding.created_at >= range_from)
    if range_to is not None:
        q = q.filter(VulnerabilityFinding.created_at < range_to)
    return _list(response, q, skip, limit, db)


@router.get("/findings/export")
def export_findings(scan_id: uuid.UUID | None = None,
                    device_id: uuid.UUID | None = None,
                    severity: str | None = None,
                    source: str | None = Query(None, description="Filter by tool: nuclei | zap | metasploit | nse | default-creds"),
                    search: str | None = Query(None, description="Match template id, name, host or matched URL"),
                    host: str | None = Query(None, description="Filter to one host (exact IP/hostname)"),
                    has_cve: bool | None = Query(None, description="True lists only findings carrying a CVE id; false lists only findings without one"),
                  full_mode: bool | None = Query(None, description="True only Full-mode findings; false only Safe/other"),
                    cve: str | None = Query(None, description="Filter to findings carrying one CVE id, e.g. CVE-2021-44228"),
                    asset_class: str | None = Query(None, description="Filter to findings on devices in this asset class (name or id)"),
                    tag: str | None = Query(None, description="Filter to findings on devices carrying this tag"),
                    archived: bool = Query(False, description="True exports only archived findings; default exports only non-archived"),
                    from_: str | None = Query(None, alias="from", description="Only findings created at or after this ISO 8601 UTC time"),
                    to: str | None = Query(None, description="Only findings created before this ISO 8601 UTC time"),
                    db: Session = Depends(get_db), user: User = Depends(require_permission("findings.view"))):
    """Export the Vulnerabilities list as CSV — exactly the rows the
    caller's current filters match (1.10.6). Same filter params and
    validation as GET /findings, but NO pagination: every matching row
    is in the file, newest first. The Vulnerabilities page's Export
    button sends the same query it lists with, minus skip/limit."""
    try:
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    q = _apply_filters(db.query(VulnerabilityFinding).filter(VulnerabilityFinding.archived == archived),
                       scan_id, device_id, severity, search, source=source,
                       host=host, has_cve=has_cve, cve=cve, full_mode=full_mode,
                       asset_class=asset_class, tag=tag, db=db, user=user)
    if range_from is not None:
        q = q.filter(VulnerabilityFinding.created_at >= range_from)
    if range_to is not None:
        q = q.filter(VulnerabilityFinding.created_at < range_to)
    rows = q.order_by(VulnerabilityFinding.created_at.desc()).all()
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["host", "port", "protocol", "severity",
                                             "source", "full_mode", "template_id", "name",
                                             "cve_ids", "cvss_score", "created_at"])
    writer.writeheader()
    for r in rows:
        # cve_ids / cvss_score are enrichment, not columns — same
        # cache-only _enrich_out the list endpoint uses (no NVD fetch
        # in the request path).
        o = _enrich_out(db, r)
        writer.writerow({
            "host": o.host, "port": o.port if o.port is not None else "",
            "protocol": o.protocol, "severity": o.severity, "source": o.source,
            "full_mode": str(bool(o.full_mode)).lower(),
            "template_id": o.template_id, "name": o.name,
            "cve_ids": ";".join(o.cve_ids or []),
            "cvss_score": o.cvss_score if o.cvss_score is not None else "",
            "created_at": o.created_at.isoformat() if o.created_at else "",
        })
    return Response(content=buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition":
                             f"attachment; filename=mosnic-findings-{date.today().isoformat()}.csv"})


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


# --- Lifecycle: bulk + purge BEFORE the /{finding_id} routes (see scans.py). ---

# Bulk archive/delete by filter (Round 2, workstream A1): the filter
# keys are exactly the GET /findings list params (minus skip/limit).
_FINDING_FILTER_KEYS = {"scan_id", "device_id", "severity", "source",
                        "search", "archived", "full_mode"}


def _filter_findings_query(db: Session, filt: dict, user: User):
    """Apply a bulk filter dict to the findings query, with the same
    validation as GET /findings (bad severity -> 400, bad source ->
    422, bad UUID -> 400). Archived defaults to False, matching the
    list endpoint. Owner-scoped (1.21.0, D3)."""
    archived = filt.get("archived", False)
    if not isinstance(archived, bool):
        raise HTTPException(status_code=400, detail="filter.archived must be true or false")
    scan_id = filt.get("scan_id")
    device_id = filt.get("device_id")
    for name, val in (("scan_id", scan_id), ("device_id", device_id)):
        if val is not None:
            try:
                uuid.UUID(str(val))
            except ValueError:
                raise HTTPException(status_code=400, detail=f"filter.{name} must be a UUID")
    return _apply_filters(
        db.query(VulnerabilityFinding).filter(VulnerabilityFinding.archived == archived),
        scan_id=scan_id, device_id=device_id, severity=filt.get("severity"),
        search=filt.get("search"), source=filt.get("source"), db=db, user=user,
        full_mode=filt.get("full_mode"))


@router.post("/findings/bulk-archive")
def bulk_archive_findings(payload: BulkActionIn, request: Request, db: Session = Depends(get_db),
                          user: User = Depends(require_permission("vuln.run"))):
    mode, ids, filt = resolve_bulk_action(payload, delete=False, allowed_filter_keys=_FINDING_FILTER_KEYS)
    if mode == "noop":
        return {"archived": 0, "ids": [], "skipped": []}
    if mode == "filter":
        q = _filter_findings_query(db, filt, user)
        total = q.count()
        if total > BULK_MAX:
            raise HTTPException(status_code=400,
                                detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                                       f"({total} findings match this filter) — refine the filter")
        done = []
        for f in q.limit(BULK_MAX).all():
            f.archived = True
            f.archived_at = datetime.utcnow()
            done.append(str(f.id))
        db.commit()
        write_audit(db, action="findings_bulk_archived", component="findings",
                    description=f"Bulk-archived {len(done)} finding(s) matching filter "
                                f"{describe_filter(filt)}",
                    user=user, ip_address=_ip(request))
        return {"archived": len(done), "ids": done, "skipped": [],
                "scope": "filter", "matched": total, "filter": filt}
    done, skipped = [], []
    for fid in ids:
        f = db.query(VulnerabilityFinding).filter(VulnerabilityFinding.id == fid).first()
        if not f:
            skipped.append({"id": str(fid), "reason": "not found"})
            continue
        # 1.21.0: a finding from another user's scan is "not found".
        try:
            require_finding_visible(db, f, user, detail="Finding not found")
        except HTTPException:
            skipped.append({"id": str(fid), "reason": "not found"})
            continue
        f.archived = True
        f.archived_at = datetime.utcnow()
        done.append(str(fid))
    db.commit()
    write_audit(db, action="findings_bulk_archived", component="findings",
                description=f"Bulk-archived {len(done)} finding(s): {describe_ids(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"archived": len(done), "ids": done, "skipped": skipped, "scope": "ids"}


@router.post("/findings/bulk-delete")
def bulk_delete_findings(payload: BulkActionIn, request: Request, db: Session = Depends(get_db),
                         user: User = Depends(require_permission("vuln.run"))):
    # Bulk delete is superadmin-only, on top of vuln.run.
    require_superadmin(db, user)
    mode, ids, filt = resolve_bulk_action(payload, delete=True, allowed_filter_keys=_FINDING_FILTER_KEYS)
    if mode == "noop":
        return {"deleted": 0, "ids": [], "skipped": []}
    if mode == "filter":
        q = _filter_findings_query(db, filt, user)
        total = q.count()
        if total > BULK_MAX:
            raise HTTPException(status_code=400,
                                detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                                       f"({total} findings match this filter) — refine the filter")
        done = []
        for f in q.limit(BULK_MAX).all():
            db.delete(f)
            done.append(str(f.id))
        db.commit()
        write_audit(db, action="findings_bulk_deleted", component="findings",
                    description=f"Bulk-deleted {len(done)} finding(s) matching filter "
                                f"{describe_filter(filt)}",
                    user=user, ip_address=_ip(request))
        return {"deleted": len(done), "ids": done, "skipped": [],
                "scope": "filter", "matched": total, "filter": filt}
    done, skipped = [], []
    for fid in ids:
        f = db.query(VulnerabilityFinding).filter(VulnerabilityFinding.id == fid).first()
        if not f:
            skipped.append({"id": str(fid), "reason": "not found"})
            continue
        db.delete(f)
        done.append(str(fid))
    db.commit()
    write_audit(db, action="findings_bulk_deleted", component="findings",
                description=f"Bulk-deleted {len(done)} finding(s): {describe_ids(done)}"
                            + (f" (skipped {len(skipped)})" if skipped else ""),
                user=user, ip_address=_ip(request))
    return {"deleted": len(done), "ids": done, "skipped": skipped, "scope": "ids"}


@router.post("/findings/purge")
def purge_findings(payload: FindingPurgeIn, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("purge.run"))):
    """Permanently delete findings matching the filters. No filters
    deletes everything — the UI gates this with typed confirmation.
    Owner-scoped (1.21.0, D3): a purge acts only on findings from
    the caller's own scans plus unattributed ones (a superadmin's
    purge is unaffected)."""
    q = apply_findings_scope(db.query(VulnerabilityFinding), db, user)
    if payload.archived_only:
        q = q.filter(VulnerabilityFinding.archived == True)  # noqa: E712
    if payload.older_than_days is not None:
        cutoff = datetime.utcnow() - timedelta(days=payload.older_than_days)
        q = q.filter(VulnerabilityFinding.created_at < cutoff)
    if payload.severity:
        if payload.severity not in SEVERITIES:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                detail=f"severity must be one of {sorted(SEVERITIES)}")
        q = q.filter(VulnerabilityFinding.severity == payload.severity)
    deleted = q.delete(synchronize_session=False)
    db.commit()
    write_audit(db, action="findings_purged", component="findings",
                description=(f"Purged {deleted} finding(s)"
                             f" (older_than_days={payload.older_than_days}, "
                             f"severity={payload.severity}, "
                             f"archived_only={payload.archived_only})"),
                user=user, ip_address=_ip(request))
    return {"deleted": deleted}


@router.post("/findings/{finding_id}/archive", response_model=FindingOut)
def archive_finding(finding_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(require_permission("vuln.run"))):
    f = db.query(VulnerabilityFinding).filter(VulnerabilityFinding.id == finding_id).first()
    require_finding_visible(db, f, user, detail="Finding not found")
    f.archived = True
    f.archived_at = datetime.utcnow()
    db.commit()
    db.refresh(f)
    write_audit(db, action="finding_archived", component="findings",
                description=f"Finding {f.id} archived", user=user, ip_address=_ip(request))
    return f


@router.post("/findings/{finding_id}/restore", response_model=FindingOut)
def restore_finding(finding_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(require_permission("vuln.run"))):
    f = db.query(VulnerabilityFinding).filter(VulnerabilityFinding.id == finding_id).first()
    require_finding_visible(db, f, user, detail="Finding not found")
    f.archived = False
    f.archived_at = None
    db.commit()
    db.refresh(f)
    write_audit(db, action="finding_restored", component="findings",
                description=f"Finding {f.id} restored", user=user, ip_address=_ip(request))
    return f


@router.delete("/findings/{finding_id}")
def delete_finding(finding_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("vuln.run"))):
    f = db.query(VulnerabilityFinding).filter(VulnerabilityFinding.id == finding_id).first()
    require_finding_visible(db, f, user, detail="Finding not found")
    db.delete(f)
    db.commit()
    write_audit(db, action="finding_deleted", component="findings",
                description=f"Finding {f.id} deleted", user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(finding_id)}


def _by_host_query(scope_q):
    """Grouped (host, device_id) counts for the summary's by_host facet.
    Deliberately NO max() on the UUID device_id: Postgres has no
    max(uuid) — the first A8 summary 500'd live with "function
    max(uuid) does not exist". SQLite allows max() on anything, so only
    a PostgreSQL-dialect compile check catches this (see
    test_by_host_query_compiles_for_postgres_without_max_uuid). The
    per-host total and representative device_id are aggregated in
    Python by _by_host instead."""
    return (scope_q.with_entities(
        VulnerabilityFinding.host,
        VulnerabilityFinding.device_id,
        func.count(VulnerabilityFinding.id))
        .group_by(VulnerabilityFinding.host, VulnerabilityFinding.device_id)
        .order_by(func.count(VulnerabilityFinding.id).desc(),
                  VulnerabilityFinding.host))


def _by_host(scope_q):
    """Top 10 hosts by finding count: [{"host", "device_id", "count"}].
    The per-host total sums the (host, device_id) groups (a host's
    findings may span a device and unlinked rows); device_id is the
    device holding that host's most findings (None when unlinked).
    Ordered by count desc, host asc — the same order the old SQL
    LIMIT gave, now computed portably."""
    totals: dict[str, int] = {}
    device: dict[str, object] = {}
    for h, d, c in _by_host_query(scope_q).all():
        totals[h] = totals.get(h, 0) + int(c)
        if d is not None and h not in device:
            device[h] = d
    ranked = sorted(totals.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    return [{"host": h, "device_id": str(device[h]) if h in device else None,
             "count": c} for h, c in ranked]


def _summary_scope(db, scan_id=None, device_id=None, archived=False,
                   severity=None, source=None, search=None,
                   has_cve=None, cve=None, host=None, exclude=frozenset(),
                   asset_class=None, tag=None, range_from=None, range_to=None,
                   user=None, full_mode=None):
    """Base query for one summary facet: every active filter applies
    EXCEPT the facet's own dimension, so each count shown reconciles
    with the list under the other filters (e.g. the Critical card still
    shows the in-scope critical count while severity=critical is
    active, and sums to `total`). `has_cve` and `cve` are one dimension
    (CVE-ness) and are excluded together. `archived` defaults to False
    so the summary matches the list's default (active findings only) —
    previously it counted archived rows too and the totals disagreed
    with the list. Owner-scoped (1.21.0, D3) when `user` is given."""
    q = db.query(VulnerabilityFinding).filter(VulnerabilityFinding.archived == archived)
    if range_from is not None:
        q = q.filter(VulnerabilityFinding.created_at >= range_from)
    if range_to is not None:
        q = q.filter(VulnerabilityFinding.created_at < range_to)
    return _apply_filters(
        q,
        scan_id=scan_id if "scan_id" not in exclude else None,
        device_id=device_id if "device_id" not in exclude else None,
        severity=severity if "severity" not in exclude else None,
        search=search if "search" not in exclude else None,
        source=source if "source" not in exclude else None,
        host=host if "host" not in exclude else None,
        has_cve=has_cve if not ({"has_cve", "cve"} & set(exclude)) else None,
        cve=cve if not ({"has_cve", "cve"} & set(exclude)) else None,
        full_mode=full_mode if "full_mode" not in exclude else None,
        # A10: class/tag scope every facet (not a facet dimension).
        asset_class=asset_class, tag=tag, db=db, user=user,
    )


@router.get("/findings/summary")
def findings_summary(scan_id: uuid.UUID | None = None,
                     device_id: uuid.UUID | None = None,
                     severity: str | None = None,
                     source: str | None = None,
                     search: str | None = None,
                     host: str | None = None,
                     has_cve: bool | None = Query(None, description="Scope the summary to findings with (true) or without (false) a CVE"),
                     full_mode: bool | None = Query(None, description="Scope summary to Full-mode (true) or Safe/other (false) findings"),
                     cve: str | None = Query(None, description="Scope the summary to findings carrying one CVE id"),
                     asset_class: str | None = Query(None, description="Scope the summary to findings on devices in this asset class"),
                     tag: str | None = Query(None, description="Scope the summary to findings on devices carrying this tag"),
                     archived: bool = Query(False, description="True counts only archived findings; default counts only non-archived (same as the list)"),
                     from_: str | None = Query(None, alias="from", description="Only findings created at or after this ISO 8601 UTC time"),
                     to: str | None = Query(None, description="Only findings created before this ISO 8601 UTC time"),
                     db: Session = Depends(get_db), user: User = Depends(require_permission("findings.view"))):
    """{"critical": n, "high": n, "medium": n, "low": n, "info": n,
    "total": n, "by_source": {"nuclei": n, "zap": n, "metasploit": n,
    "nse": n, "default-creds": n}, "with_cve": n,
    "by_host": [{"host": ip, "device_id": uuid|null, "count": n}, …]}
    — optionally scoped to one scan or one device. by_source lists
    every value of FINDING_SOURCES (models.py), including zero counts,
    so callers can rely on the keys. Each facet excludes its own
    filter dimension (see _summary_scope) so the numbers shown always
    reconcile with the filtered list totals. by_host is the top 10
    hosts by finding count. `from`/`to` scope every facet by
    created_at (§6.2)."""
    try:
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    common = dict(scan_id=scan_id, device_id=device_id, archived=archived,
                  severity=severity, source=source, search=search,
                  has_cve=has_cve, cve=cve, full_mode=full_mode, host=host,
                  asset_class=asset_class, tag=tag,
                  range_from=range_from, range_to=range_to, user=user)
    sev_q = _summary_scope(db, **common, exclude={"severity"})
    counts = dict(sev_q.with_entities(
        VulnerabilityFinding.severity,
        func.count(VulnerabilityFinding.id)).group_by(VulnerabilityFinding.severity).all())
    out = {sev: int(counts.get(sev, 0)) for sev in SEVERITIES}
    out["total"] = sum(out.values())
    src_q = _summary_scope(db, **common, exclude={"source"})
    source_counts = dict(src_q.with_entities(
        VulnerabilityFinding.source,
        func.count(VulnerabilityFinding.id)).group_by(VulnerabilityFinding.source).all())
    out["by_source"] = {src: int(source_counts.get(src, 0)) for src in FINDING_SOURCES}
    cve_q = _summary_scope(db, **common, exclude={"has_cve", "cve"})
    out["with_cve"] = int(cve_q.filter(_has_cve_condition()).count())
    full_q = _summary_scope(db, **common, exclude={"full_mode"})
    out["full_mode"] = int(full_q.filter(
        VulnerabilityFinding.full_mode == True).count())  # noqa: E712
    host_q = _summary_scope(db, **common, exclude={"host"})
    out["by_host"] = _by_host(host_q)
    return out


@router.get("/findings/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: uuid.UUID, db: Session = Depends(get_db),
                user: User = Depends(require_permission("findings.view"))):
    row = db.query(VulnerabilityFinding).filter(VulnerabilityFinding.id == finding_id).first()
    require_finding_visible(db, row, user, detail="Finding not found")
    return _enrich_out(db, row)


@router.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
def scan_findings(scan_id: uuid.UUID, response: Response,
                  severity: str | None = None,
                  source: str | None = None,
                  search: str | None = None,
                  host: str | None = None,
                  has_cve: bool | None = None,
                  full_mode: bool | None = None,
                  cve: str | None = None,
                  skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                  db: Session = Depends(get_db), user: User = Depends(require_permission("findings.view"))):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    # 1.21.0: another user's scan 404s here, so its findings are
    # never reachable through this route either.
    require_visible(db, scan, user, detail="Scan not found")
    q = _apply_filters(db.query(VulnerabilityFinding), scan_id=scan_id,
                       severity=severity, search=search, source=source,
                       host=host, has_cve=has_cve, cve=cve, full_mode=full_mode, db=db, user=user)
    return _list(response, q, skip, limit, db)


@router.get("/devices/{device_id}/findings", response_model=list[FindingOut])
def device_findings(device_id: uuid.UUID, response: Response,
                    severity: str | None = None,
                    source: str | None = None,
                    search: str | None = None,
                    host: str | None = None,
                    has_cve: bool | None = None,
                  full_mode: bool | None = None,
                    cve: str | None = None,
                    skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                    db: Session = Depends(get_db), user: User = Depends(require_permission("findings.view"))):
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    # Devices are shared state — the FINDINGS on the device page are
    # still scoped by their owning scan (1.21.0, D3).
    q = _apply_filters(db.query(VulnerabilityFinding), device_id=device_id,
                       severity=severity, search=search, source=source,
                       host=host, has_cve=has_cve, cve=cve, full_mode=full_mode, db=db, user=user)
    return _list(response, q, skip, limit, db)
