"""ARP sync service + merge engine (MosNIC 1.10.7, brief §4–§5).

Public interface (called by B1's ``api/v1/arp_sources.py`` — exact
signatures, do not rename):

- ``normalise_mac(mac)`` — canonical uppercase colon form (re-exported
  from ``arp_clients`` so there is exactly one implementation).
- ``test_source(db, source)`` — tries the configured method, writes
  no run row and no entries. (One deliberate exception, required by
  brief §2.1: on first successful Test the OPNsense TLS fingerprint
  is pinned onto the source row — that pin is the point of the Test.)
- ``run_sync_for_source(db, source, triggered_by)`` — one run row,
  fetch, merge, run row + one audit row. A down source, a bad
  credential or a parse error fails THAT run row only — never raises
  into the beat loop, never touches previously synced data.
- ``sync_all_sources(db, triggered_by)`` — enabled sources in
  priority order, each isolated.
- ``list_conflicts(db)`` / ``resolve_conflict(db, entry_id, action, user)``
- ``due_sources(db)`` — the beat task's per-source interval filter
  (default 15 min, per-source ``interval_minutes`` override, min 5).

Merge rules (brief §4.2, exact):
1. No MAC on the device → fill MAC + vendor via the OUI lookup
   (unknown OUI → vendor stays NULL, never guessed).
2. Same MAC → touch last_seen / last_seen_at, fill vendor if missing.
3. Different MAC → conflict: keep the stored MAC, entry
   ``conflict_status='pending'``, ``rows_conflicted`` + 1.
4. Scan-MAC rule — NOTE: there is NO provenance column on
   ``devices`` and this service must not add one. The rule as
   implemented: the sync NEVER overwrites a device MAC that differs
   from the ARP MAC — any differing MAC is a conflict (rule 3),
   never a silent rewrite. The scan direction already overwrites
   at ingest (``scanner/nmap_runner.py`` — the scan is ground truth
   at scan time). So rule 4 is satisfied by rule 3 + the Accept
   action in ``resolve_conflict``: a scan-derived MAC can only be
   replaced by an ARP MAC when the user accepts it by hand.
5. Same IP on two sources/interfaces with different MACs → conflict;
   ``devices`` stays one row per IP.
6. Stale rows never delete devices or clear MACs.

Also (brief §7.3): NO device is created or deleted by any sync —
ARP rows for unknown IPs are stored as ``arp_entries`` only;
devices come from scans.

Scope: rows whose IP is not RFC1918 are skipped (brief §9 — the
WAN gateway / ISP side must never enter the inventory).

Secrets never appear in a run row, audit description, error message
or log line from this module (clients are written the same way, and
errors are scrubbed against the source's known credential values
before storage).
"""
from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from ..models import ArpEntry, ArpSource, ArpSyncRun, Device, Setting, User
from .arp_clients import (
    ArpClientError,
    fetch_rows_for_source,
    is_rfc1918_ip,
    normalise_mac,  # noqa: F401  (re-exported public interface)
)
from .arp_clients import _scrub  # noqa: F401  (shared scrub helper)
from .audit import write_audit
from .oui import lookup_vendor

logger = logging.getLogger("mosnic.arp_sync")

__all__ = [
    "normalise_mac",
    "test_source",
    "run_sync_for_source",
    "sync_all_sources",
    "list_conflicts",
    "resolve_conflict",
    "due_sources",
    "prune_old_runs",
    "get_keep_last",
    "DEFAULT_SYNC_INTERVAL_MINUTES",
    "ARP_RUNS_KEEP_LAST_DEFAULT",
]

DEFAULT_SYNC_INTERVAL_MINUTES = 15
MIN_SYNC_INTERVAL_MINUTES = 5
# 1.17.11 (arp-sync-controls-brief.md §3): sync runs kept per source,
# newest first. 0 = keep all runs (retention off).
ARP_RUNS_KEEP_LAST_DEFAULT = 5
ARP_RUNS_KEEP_LAST_MAX = 100


def _utcnow() -> datetime:
    return datetime.utcnow()


def _source_secret_values(source) -> list[str | None]:
    """Credential values to scrub out of any error text (api_key,
    decrypted secret, decrypted SSH key). Values are held only long
    enough to scrub, never logged or stored."""
    from .secrets import decrypt_secret
    values: list[str | None] = [getattr(source, "api_key", None)]
    try:
        values.append(decrypt_secret(getattr(source, "secret_encrypted", None)))
    except Exception:
        pass
    try:
        values.append(decrypt_secret(getattr(source, "ssh_key_encrypted", None)))
    except Exception:
        pass
    return values


def _plain_error(source, error: Exception) -> str:
    """A plain-language error string with every known secret value
    scrubbed out of it (defence in depth — clients already avoid
    putting secrets in errors)."""
    return _scrub(str(error), *_source_secret_values(source))[:1000]


def get_keep_last(db: Session) -> int:
    """The retention setting (1.17.11, brief §3.1): sync runs kept
    per source. A missing row is the default (5); a hand-edited
    garbage value is clamped to the validated range (0–100) so a bad
    row can never widen or disable the prune by accident."""
    try:
        row = db.query(Setting).filter(Setting.key == "arp_runs_keep_last").first()
        if row is None or row.value is None:
            return ARP_RUNS_KEEP_LAST_DEFAULT
        return max(0, min(ARP_RUNS_KEEP_LAST_MAX, int(str(row.value).strip())))
    except (TypeError, ValueError):
        return ARP_RUNS_KEEP_LAST_DEFAULT


def prune_old_runs(db: Session, source: ArpSource, keep: int,
                   triggered_by: str) -> int:
    """Retention prune (1.17.11, brief §3.2–§3.4) — the SINGLE
    bounded automatic deletion in the ARP feature, and the only
    caller is the end of a completed sync in ``run_sync_for_source``
    (the §10.10 grep test enforces that). It deletes RUN rows only
    for this source, keeping the newest ``keep`` completed/failed
    rows (started_at desc, id desc — the same order the runs list
    uses). A ``running`` row is never deleted, even if older than
    the Nth row. Entries, devices, sources and audit rows are never
    touched. ``keep <= 0`` disables the prune entirely. Returns the
    number of rows deleted; writes one audit row (``arp_runs_pruned``)
    only when rows were actually deleted."""
    if keep <= 0:
        return 0
    runs = (db.query(ArpSyncRun)
            .filter(ArpSyncRun.source_id == source.id)
            .order_by(ArpSyncRun.started_at.desc(), ArpSyncRun.id.desc())
            .all())
    keep_ids = set()
    kept = 0
    for run in runs:
        if run.status == "running":
            continue
        if kept < keep:
            keep_ids.add(run.id)
            kept += 1
    doomed = [r for r in runs if r.id not in keep_ids and r.status != "running"]
    if not doomed:
        return 0
    deleted = len(doomed)
    for run in doomed:
        db.delete(run)
    db.commit()
    write_audit(db, action="arp_runs_pruned", component="arp_sync",
                description=(f"Retention removed {deleted} sync run(s) "
                             f"for source '{source.name}', keeping the "
                             f"last {keep}"),
                username=triggered_by)
    return deleted


# ---------------------------------------------------------------------------
# Test (writes nothing except the TLS pin — see module docstring)
# ---------------------------------------------------------------------------

def test_source(db: Session, source: ArpSource) -> dict:
    """Try the source's configured method and report what it would
    return. Writes no run row and no arp_entries. Returns::

        {ok, rows_would_return, endpoint_form, message, note}

    A Test returning 0 rows on a box that should have ARP entries
    explains why (view excludes the ARP OIDs / L2-only switch /
    empty table), never just '0 rows'. On first successful Test the
    OPNsense TLS fingerprint is pinned onto the source row
    (``tls_fingerprint``) — the pin is the point of the Test, and
    the only write this function makes.
    """
    try:
        result = fetch_rows_for_source(source)
    except ArpClientError as e:
        return {"ok": False, "rows_would_return": 0, "endpoint_form": None,
                "message": _plain_error(source, e), "note": None}
    except Exception as e:  # pragma: no cover — defensive
        logger.exception("ARP test for source %s raised unexpectedly", getattr(source, "name", "?"))
        return {"ok": False, "rows_would_return": 0, "endpoint_form": None,
                "message": _plain_error(source, e), "note": None}
    if result.tls_fingerprint and not getattr(source, "tls_fingerprint", None):
        source.tls_fingerprint = result.tls_fingerprint
        db.commit()
    rows = len(result.rows)
    if rows == 0:
        return {"ok": True, "rows_would_return": 0,
                "endpoint_form": result.endpoint_form,
                "message": ("Connected, but the ARP table returned no rows — "
                            "see the note for why this may be expected."),
                "note": result.note or (
                    "the ARP table is empty right now — hosts age out of "
                    "it when they have not spoken recently, so an empty "
                    "table is a snapshot, not proof the network is empty")}
    return {"ok": True, "rows_would_return": rows,
            "endpoint_form": result.endpoint_form,
            "message": f"Connected: the ARP table would return {rows} row(s).",
            "note": result.note}


# ---------------------------------------------------------------------------
# Merge (brief §4.2)
# ---------------------------------------------------------------------------

def _merge_rows(db: Session, source: ArpSource, result, run: ArpSyncRun) -> dict:
    """Merge one fetch into ``devices`` + ``arp_entries`` per §4.2.
    Returns the run counts. Commits once at the end; raises on a DB
    error (the caller turns that into a failed run row)."""
    now = _utcnow()
    counts = {"seen": 0, "new_mac": 0, "updated": 0, "conflicted": 0,
              "skipped": int(result.rows_skipped or 0)}
    for row in result.rows:
        counts["seen"] += 1
        if not is_rfc1918_ip(row.ip):
            # Brief §9: WAN-side rows never enter the inventory.
            counts["skipped"] += 1
            continue
        # Normalise defensively: parsers already return canonical
        # MACs, but the merge must never compare a raw row MAC
        # against a normalised stored MAC (a lowercase row MAC
        # would otherwise look like a conflict).
        mac = normalise_mac(row.mac)
        if mac is None:
            counts["skipped"] += 1
            continue
        entry = db.query(ArpEntry).filter(
            ArpEntry.ip == row.ip, ArpEntry.source_id == source.id).first()
        prev_mac = entry.mac if entry is not None else None
        prev_conflict = entry.conflict_status if entry is not None else None
        if entry is None:
            entry = ArpEntry(ip=row.ip, mac=mac, source_id=source.id,
                             interface=row.interface, hostname=row.hostname,
                             first_seen_at=now, last_seen_at=now)
            db.add(entry)
        else:
            entry.mac = mac
            entry.interface = row.interface
            if row.hostname:
                entry.hostname = row.hostname
            entry.last_seen_at = now
        device = db.query(Device).filter(Device.ip == row.ip).first()
        if device is None:
            # Brief §7.3: no device is created by a sync — the row
            # lives in arp_entries only; devices come from scans.
            continue
        if row.hostname and not device.hostname:
            # DHCP enrichment fills hostnames ONLY where empty —
            # never overwrite a hostname a scan found (brief §2.1).
            device.hostname = row.hostname
        stored = normalise_mac(device.mac_address) if device.mac_address else None
        if not stored:
            # Rule 1: fill.
            device.mac_address = mac
            vendor = lookup_vendor(mac)
            if vendor:
                device.mac_vendor = vendor
            device.last_seen = now
            if entry.conflict_status == "pending":
                entry.conflict_status = None
            counts["new_mac"] += 1
        elif stored == mac:
            # Rule 2: touch (+ vendor fill if missing). A pending
            # conflict is moot once the MACs agree — clear it.
            device.last_seen = now
            if not device.mac_vendor:
                vendor = lookup_vendor(mac)
                if vendor:
                    device.mac_vendor = vendor
            if entry.conflict_status == "pending":
                entry.conflict_status = None
            counts["updated"] += 1
        else:
            # Rules 3 + 4: different MAC → conflict, NEVER a silent
            # overwrite. (Scan-MAC rule, see module docstring: with
            # no provenance column, every differing MAC conflicts,
            # so a scan-derived MAC can only be replaced by an
            # explicit Accept in resolve_conflict.)
            # A 'kept' entry must NOT re-raise on the next sync:
            # the user already judged this exact MAC pair.
            if prev_conflict == "kept" and prev_mac == mac:
                continue
            entry.conflict_status = "pending"
            counts["conflicted"] += 1
    db.commit()
    return counts


# ---------------------------------------------------------------------------
# Sync
# ---------------------------------------------------------------------------

def _fail_run(db: Session, source: ArpSource, run: ArpSyncRun,
              error: str, triggered_by: str) -> ArpSyncRun:
    """Mark a run failed (plain-language error, no secret), update
    the source status, write one audit row. A failed source keeps
    its last good rows and its last good last_sync_at (brief §5.2)."""
    run = db.query(ArpSyncRun).filter(ArpSyncRun.id == run.id).first() or run
    run.status = "failed"
    run.ended_at = _utcnow()
    run.error = error[:1000] if error else "sync failed"
    source.last_sync_status = "failed"
    source.last_error = run.error
    db.commit()
    write_audit(db, action="arp_sync_failed", component="arp_sync",
                description=(f"ARP sync for source '{source.name}' failed: "
                             f"{run.error} (triggered by {triggered_by})"),
                username=triggered_by, severity="error")
    return run


def run_sync_for_source(db: Session, source: ArpSource, triggered_by: str) -> ArpSyncRun:
    """Run one sync for one source. Creates the run row (status
    running), fetches, merges, completes the run row and writes one
    audit row. Safe to call twice: an already-running run for the
    source is returned instead of creating a second running row
    (the 409 'already running' refusal lives in the API layer).
    Never raises for a source failure — that failure is recorded on
    the run row only."""
    existing = (db.query(ArpSyncRun)
                .filter(ArpSyncRun.source_id == source.id,
                        ArpSyncRun.status == "running")
                .order_by(ArpSyncRun.started_at.desc()).first())
    if existing is not None:
        return existing
    run = ArpSyncRun(source_id=source.id, status="running",
                     started_at=_utcnow())
    db.add(run)
    db.commit()
    try:
        result = fetch_rows_for_source(source)
    except Exception as e:
        return _fail_run(db, source, run, _plain_error(source, e), triggered_by)
    try:
        counts = _merge_rows(db, source, result, run)
    except Exception as e:
        db.rollback()
        return _fail_run(db, source, run,
                         f"merge failed: {_plain_error(source, e)}", triggered_by)
    run = db.query(ArpSyncRun).filter(ArpSyncRun.id == run.id).first() or run
    run.status = "completed"
    run.ended_at = _utcnow()
    run.rows_seen = counts["seen"]
    run.rows_new_mac = counts["new_mac"]
    run.rows_updated = counts["updated"]
    run.rows_conflicted = counts["conflicted"]
    run.rows_skipped = counts["skipped"]
    run.error = None
    if result.note and not result.rows:
        # A 0-row completed sync keeps its explanation on the run.
        run.error = result.note[:1000]
    source.last_sync_at = _utcnow()
    source.last_sync_status = "ok"
    source.last_sync_rows = counts["seen"]
    source.last_error = None
    db.commit()
    write_audit(db, action="arp_sync_completed", component="arp_sync",
                description=(f"ARP sync for source '{source.name}': "
                             f"{counts['seen']} rows seen, "
                             f"{counts['new_mac']} new MAC(s), "
                             f"{counts['updated']} updated, "
                             f"{counts['conflicted']} conflict(s), "
                             f"{counts['skipped']} skipped "
                             f"(triggered by {triggered_by})"),
                username=triggered_by)
    # 1.17.11 retention (brief §3): after a completed sync, prune
    # this source's run rows beyond the newest N. This is the only
    # caller of prune_old_runs (brief §10.10).
    prune_old_runs(db, source, get_keep_last(db), triggered_by)
    return run


def sync_all_sources(db: Session, triggered_by: str) -> list[ArpSyncRun]:
    """Sync every enabled source in priority order. Each source is
    isolated: one source failing never stops the others (and
    ``run_sync_for_source`` never raises for a source failure)."""
    sources = (db.query(ArpSource).filter(ArpSource.enabled.is_(True))
               .order_by(ArpSource.priority.asc(), ArpSource.name.asc()).all())
    runs: list[ArpSyncRun] = []
    for source in sources:
        try:
            runs.append(run_sync_for_source(db, source, triggered_by))
        except Exception as e:  # pragma: no cover — belt and braces
            logger.exception("ARP sync for source %s raised unexpectedly",
                             getattr(source, "name", "?"))
            continue
    return runs


def due_sources(db: Session, *, now: datetime | None = None) -> list[ArpSource]:
    """Enabled sources due for a sync under their interval: the
    global default (15 min) unless ``interval_minutes`` overrides
    it (minimum 5 min, brief §5.2). Used by the beat task so a
    short-interval source is not held back by the 15-minute beat
    and a long-interval source is not hammered every beat."""
    now = now or _utcnow()
    sources = (db.query(ArpSource).filter(ArpSource.enabled.is_(True))
               .order_by(ArpSource.priority.asc(), ArpSource.name.asc()).all())
    due = []
    for source in sources:
        interval = max(MIN_SYNC_INTERVAL_MINUTES,
                       int(getattr(source, "interval_minutes", None)
                           or DEFAULT_SYNC_INTERVAL_MINUTES))
        last = getattr(source, "last_sync_at", None)
        if last is None or (now - last) >= timedelta(minutes=interval):
            due.append(source)
    return due


# ---------------------------------------------------------------------------
# Conflicts
# ---------------------------------------------------------------------------

def _stored_mac_origin(db: Session, device: Device) -> str:
    """Where the device's stored MAC came from. There is no
    provenance column on ``devices`` (by design — this service must
    not add one), so the origin is derived: a stored MAC that
    matches a synced ARP entry for this IP came from ARP; a MAC
    that matches no ARP entry for the IP can only have come from a
    scan (ARP fills only ever write ARP MACs, and the scanner
    writes MACs at ingest)."""
    if not device.mac_address:
        return "arp"
    match = (db.query(ArpEntry)
             .filter(ArpEntry.ip == device.ip,
                     ArpEntry.mac == normalise_mac(device.mac_address),
                     ArpEntry.conflict_status != "pending").first())
    return "arp" if match is not None else "scan"


def list_conflicts(db: Session) -> list[dict]:
    """One item per ArpEntry with ``conflict_status='pending'``,
    joined to its device. A device that has since been deleted
    drops out of the list (its entry is not a reviewable conflict
    any more)."""
    entries = (db.query(ArpEntry)
               .filter(ArpEntry.conflict_status == "pending")
               .order_by(ArpEntry.first_seen_at.asc()).all())
    out = []
    for entry in entries:
        device = db.query(Device).filter(Device.ip == entry.ip).first()
        if device is None:
            continue
        source = db.query(ArpSource).filter(ArpSource.id == entry.source_id).first()
        out.append({
            "entry_id": str(entry.id),
            "device_id": str(device.id),
            "source_id": str(entry.source_id),
            "ip": entry.ip,
            "stored_mac": device.mac_address,
            "stored_mac_origin": _stored_mac_origin(db, device),
            "new_mac": entry.mac,
            "source_name": source.name if source else None,
            "first_seen": (entry.first_seen_at.isoformat()
                           if entry.first_seen_at else None),
        })
    return out


def resolve_conflict(db: Session, entry_id: str, action: str, user) -> dict:
    """Resolve one pending conflict. ``action='accept'``: the
    device takes the entry MAC (vendor filled via OUI) and the
    entry is marked ``accepted``. ``action='keep'``: the stored MAC
    stands and the entry is marked ``kept`` — a kept entry never
    re-raises as a conflict on the next sync (see ``_merge_rows``).
    ``user`` is a User row or a username string, for the audit row.
    """
    if action not in ("accept", "keep"):
        raise ValueError(f"unknown conflict action: {action!r} (expected 'accept' or 'keep')")
    try:
        entry_uuid = uuid.UUID(str(entry_id))
    except (ValueError, TypeError, AttributeError):
        raise ValueError(f"invalid ARP entry id: {entry_id!r}")
    entry = db.query(ArpEntry).filter(ArpEntry.id == entry_uuid).first()
    if entry is None:
        raise ValueError(f"ARP entry not found: {entry_id}")
    device = db.query(Device).filter(Device.ip == entry.ip).first()
    user_obj = user if isinstance(user, User) else None
    username = (user.username if user_obj is not None
                else (str(user) if user is not None else None))
    old_mac = device.mac_address if device is not None else None
    if action == "accept":
        if device is not None:
            device.mac_address = entry.mac
            vendor = lookup_vendor(entry.mac)
            if vendor:
                device.mac_vendor = vendor
            device.last_seen = _utcnow()
        entry.conflict_status = "accepted"
        description = (f"Accepted ARP MAC {entry.mac} for {entry.ip} "
                       f"(stored MAC was {old_mac})")
    else:
        entry.conflict_status = "kept"
        description = (f"Kept stored MAC {old_mac} for {entry.ip}; "
                       f"ignored ARP MAC {entry.mac}")
    db.commit()
    write_audit(db, action="arp_conflict_resolved", component="arp_sync",
                description=description, user=user_obj, username=username)
    return {"entry_id": str(entry.id), "action": action, "ip": entry.ip,
            "device_mac": device.mac_address if device is not None else None,
            "conflict_status": entry.conflict_status}
