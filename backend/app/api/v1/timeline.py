"""Change timeline (WS-A): one chronological feed of everything that
changed on the network — device-history events, scans created /
completed / failed, and vulnerability findings created.

GET /timeline returns:
  {"entries": [...], "summary": {"counts": {type: n, ...}, "total": n,
                                 "from": ..., "to": ...}, "total": n}
with X-Total-Count set to the total matching entries (ignoring
skip/limit), like /findings and /scans.

One entry: {id, timestamp, type, title, detail, device_id?, scan_id?,
severity?}. `type` is one of: new_device, port_opened, port_closed,
host_lost, service_changed, os_changed, new_finding, scan_created,
scan_completed, scan_failed.

Notes, stated honestly:
- Legacy DeviceHistory rows recorded before Alembic 0011 use
  event_type "new_host"; the timeline reads them as "new_device"
  (same event, renamed) so old history still appears.
- "View the state at a past date" is served by the date-range filter
  (?from= / ?to=) plus the period summary (counts by type in the
  range) — this endpoint does NOT reconstruct a point-in-time
  inventory snapshot (no per-port state history is stored), and the
  UI labels it as a filtered period view, not a time machine.
- ?to= given as a bare date (midnight) is read as the END of that
  day, so ?from=2026-11-27&to=2026-11-27 covers the whole day.
- ?device_id= filters history + findings; scans have no device, so
  they are excluded when a device filter is set.
"""
import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from ...database import get_db
from ...permissions import require_permission
from ...models import DeviceHistory, Scan, ScanStatus, User, VulnerabilityFinding
from ...services.owner_scope import (apply_findings_scope,
                                     apply_owner_scope)

router = APIRouter()

TIMELINE_TYPES = (
    "new_device", "port_opened", "port_closed", "host_lost",
    "service_changed", "os_changed", "new_finding",
    "scan_created", "scan_completed", "scan_failed",
)

# History event_type -> timeline type. Pre-0011 rows say "new_host".
_HISTORY_TYPE_MAP = {
    "new_host": "new_device",
    "new_device": "new_device",
    "port_opened": "port_opened",
    "port_closed": "port_closed",
    "host_lost": "host_lost",
    "service_changed": "service_changed",
    "os_changed": "os_changed",
}

# Severity is only a real value for findings; the rest are honest
# labels (an unknown device / a lost host is worth a look, a closed
# port is routine, a failed scan is a problem).
_HISTORY_SEVERITY = {
    "new_device": "medium",
    "host_lost": "medium",
    "port_closed": "low",
}


def _entry(entry_id, timestamp, type_, title, detail, *, device_id=None,
           scan_id=None, severity=None) -> dict:
    return {
        "id": str(entry_id),
        "timestamp": timestamp.isoformat() if timestamp else None,
        "type": type_,
        "title": title,
        "detail": detail,
        "device_id": str(device_id) if device_id else None,
        "scan_id": str(scan_id) if scan_id else None,
        "severity": severity,
    }


def _in_range(ts, start, end) -> bool:
    if ts is None:
        return False
    if start and ts < start:
        return False
    if end and ts >= end:
        return False
    return True


@router.get("/timeline")
def list_timeline(response: Response,
                  type: str | None = Query(None, description="Filter by event type, e.g. new_device, port_opened, new_finding, scan_completed"),
                  device_id: uuid.UUID | None = Query(None, description="Only entries for this device (history + findings; scans have no device and are excluded)"),
                  from_: datetime | None = Query(None, alias="from", description="Start of period (inclusive); a bare date means midnight at its start"),
                  to: datetime | None = Query(None, alias="to", description="End of period (exclusive); a bare date means the end of that day"),
                  skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                  db: Session = Depends(get_db), user: User = Depends(require_permission("inventory.view"))):
    if type is not None and type not in TIMELINE_TYPES:
        raise HTTPException(status_code=400,
                            detail=f"type must be one of {sorted(TIMELINE_TYPES)}")
    if from_ and to and from_ > to:
        raise HTTPException(status_code=400, detail="from must not be after to")
    # A bare-date `to` (midnight) means "through the end of that day".
    end = to
    if to is not None and to.hour == 0 and to.minute == 0 and to.second == 0 and to.microsecond == 0:
        end = to + timedelta(days=1)

    entries: list[dict] = []

    # --- Device history -------------------------------------------------
    q = db.query(DeviceHistory)
    if device_id:
        q = q.filter(DeviceHistory.device_id == device_id)
    for h in q.order_by(DeviceHistory.created_at.desc()).all():
        t = _HISTORY_TYPE_MAP.get(h.event_type)
        if t is None:
            continue
        if type and t != type:
            continue
        if not _in_range(h.created_at, from_, end):
            continue
        entries.append(_entry(
            h.id, h.created_at, t,
            h.description or t.replace("_", " ").title(),
            h.description or "",
            device_id=h.device_id,
            severity=_HISTORY_SEVERITY.get(t)))

    # --- Scans: created + completed/failed -------------------------------
    # Scans have no device_id, so they drop out when a device filter is set.
    # 1.21.0: only the caller's own scans (a superadmin sees all) —
    # another user's scan must not surface here either.
    if not device_id:
        for s in apply_owner_scope(db.query(Scan), Scan, db, user).order_by(Scan.created_at.desc()).all():
            targets = ", ".join(s.targets or [])
            if type in (None, "scan_created") and _in_range(s.created_at, from_, end):
                entries.append(_entry(
                    f"scan-{s.id}-created", s.created_at, "scan_created",
                    f"Scan started: {targets or s.scan_type}",
                    f"Type: {s.scan_type}; targets: {targets or '—'}",
                    scan_id=s.id))
            if s.status == ScanStatus.COMPLETED and type in (None, "scan_completed"):
                ts = s.end_time or s.created_at
                if _in_range(ts, from_, end):
                    entries.append(_entry(
                        f"scan-{s.id}-completed", ts, "scan_completed",
                        f"Scan completed: {targets or s.scan_type}",
                        f"{s.hosts_discovered or 0} host(s), {s.ports_found or 0} open port(s)",
                        scan_id=s.id))
            elif s.status == ScanStatus.FAILED and type in (None, "scan_failed"):
                ts = s.end_time or s.created_at
                if _in_range(ts, from_, end):
                    entries.append(_entry(
                        f"scan-{s.id}-failed", ts, "scan_failed",
                        f"Scan failed: {targets or s.scan_type}",
                        s.error or "Scan failed",
                        scan_id=s.id, severity="high"))

    # --- Vulnerability findings ------------------------------------------
    # 1.21.0, D3: findings follow their owning scan (unattributed
    # findings stay visible to all).
    fq = apply_findings_scope(db.query(VulnerabilityFinding), db, user)
    if device_id:
        fq = fq.filter(VulnerabilityFinding.device_id == device_id)
    if type is None or type == "new_finding":
        for f in fq.order_by(VulnerabilityFinding.created_at.desc()).all():
            if not _in_range(f.created_at, from_, end):
                continue
            entries.append(_entry(
                f"finding-{f.id}", f.created_at, "new_finding",
                f.name,
                f"{f.host}:{f.port}" if f.port else f.host,
                device_id=f.device_id, scan_id=f.scan_id,
                severity=f.severity))

    entries.sort(key=lambda e: e["timestamp"] or "", reverse=True)
    total = len(entries)
    counts: dict[str, int] = {}
    for e in entries:
        counts[e["type"]] = counts.get(e["type"], 0) + 1
    response.headers["X-Total-Count"] = str(total)
    page = entries[skip:skip + limit]
    return {
        "entries": page,
        "summary": {
            "counts": counts,
            "total": total,
            "from": from_.isoformat() if from_ else None,
            "to": to.isoformat() if to else None,
        },
        "total": total,
    }
