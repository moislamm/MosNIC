from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import (
    Device, Port, Scan, ScanStatus, User, VulnerabilityFinding,
    engine_result_model, engine_run_model,
)
from ...permissions import require_permission, user_permissions
from ...services.dashboard_widgets import (
    DEEP_DISCOVERY_ENGINES, DEEP_DISCOVERY_PERMISSIONS, TAB_LABELS,
    TAB_ORDER, parse_dashboard_tabs, parse_range_params, tab_permission,
)
from ...services.user_settings import get_user_setting
from ._engine_factory import _engine_enabled, _require_enabled

router = APIRouter()


@router.get("/dashboard/stats")
def stats(from_: str | None = Query(None, alias="from"),
          to: str | None = Query(None),
          db: Session = Depends(get_db), user: User = Depends(require_permission("dashboard.view"))):
    # Date/time range (§6.2): `from`/`to` are ISO 8601 UTC. Absent =
    # today's behaviour (all-time counts, fixed 7-day trend). When a
    # range is given, the range-aware counts are computed over
    # [from, to) and the response names them in `range_applied_to`;
    # current-state counts ignore the params.
    try:
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    ranged = range_from is not None or range_to is not None
    # Lifecycle (Alembic 0005): archived devices/scans are excluded from
    # EVERY count below. Port-based counts join back to Device so ports
    # belonging to archived devices are excluded too.
    live_devices = db.query(Device).filter(Device.archived == False)  # noqa: E712
    live_scans = db.query(Scan).filter(Scan.archived == False)  # noqa: E712
    total_devices = live_devices.count()
    active_hosts = live_devices.filter(Device.status == "active").count()
    total_open_ports = (db.query(Port).join(Device, Port.device_id == Device.id)
                        .filter(Port.state == "open", Device.archived == False).count())  # noqa: E712
    total_services = (db.query(Port.service_name).join(Device, Port.device_id == Device.id)
                      .filter(Port.service_name.isnot(None), Device.archived == False)  # noqa: E712
                      .distinct().count())
    ranged_scans = live_scans
    if range_from is not None:
        ranged_scans = ranged_scans.filter(Scan.created_at >= range_from)
    if range_to is not None:
        ranged_scans = ranged_scans.filter(Scan.created_at < range_to)
    completed = ranged_scans.filter(Scan.status == ScanStatus.COMPLETED).count()
    running = ranged_scans.filter(Scan.status == ScanStatus.RUNNING).count()
    failed = ranged_scans.filter(Scan.status == ScanStatus.FAILED).count()
    recent = ranged_scans.order_by(Scan.created_at.desc()).limit(10).all()
    top_ports = (db.query(Port.port, func.count(Port.id).label("count"))
                 .join(Device, Port.device_id == Device.id)
                 .filter(Port.state == "open", Device.archived == False)  # noqa: E712
                 .group_by(Port.port)
                 .order_by(func.count(Port.id).desc()).limit(10).all())
    os_rows = (db.query(Device.os_name, func.count(Device.id).label("count"))
               .filter(Device.os_name.isnot(None), Device.archived == False)  # noqa: E712
               .group_by(Device.os_name)
               .order_by(func.count(Device.id).desc()).limit(10).all())
    trend = []
    if ranged:
        # Hosts discovered per day (§3: the chart-hosts-discovered
        # widget is "First seen per day over the range") — devices by
        # first_seen, NOT scans per day. Per-day buckets over the
        # range; a range longer than 62 days buckets weekly so the
        # trend stays a chart, not a 365-point list. A `to` with no
        # `from` trends the 7 days ending at `to`.
        eff_from = range_from or (range_to - timedelta(days=7))
        eff_to = range_to or datetime.utcnow()
        span_days = max(1, (eff_to - eff_from).days + 1)
        bucket = timedelta(days=7) if span_days > 62 else timedelta(days=1)
        start = datetime(eff_from.year, eff_from.month, eff_from.day)
        while start < eff_to:
            end = min(start + bucket, eff_to)
            c = live_devices.filter(Device.first_seen >= start,
                                    Device.first_seen < end).count()
            trend.append({"date": start.date().isoformat(), "count": c})
            start = end
    else:
        for i in range(6, -1, -1):
            day = (datetime.utcnow() - timedelta(days=i)).date()
            start = datetime(day.year, day.month, day.day)
            end = start + timedelta(days=1)
            c = live_devices.filter(Device.first_seen >= start,
                                    Device.first_seen < end).count()
            trend.append({"date": day.isoformat(), "count": c})
    latest = live_devices.order_by(Device.last_seen.desc()).limit(10).all()
    return {
        "total_devices": total_devices, "active_hosts": active_hosts,
        "total_open_ports": total_open_ports, "total_services": total_services,
        "completed_scans": completed, "running_scans": running, "failed_scans": failed,
        "recent_scans": [{"id": str(s.id), "scan_type": s.scan_type, "status": s.status.value,
                          "targets": s.targets, "hosts_discovered": s.hosts_discovered,
                          "ports_found": s.ports_found,
                          "created_at": s.created_at.isoformat() if s.created_at else None} for s in recent],
        "top_ports": [{"port": p, "count": c} for p, c in top_ports],
        "os_distribution": [{"os": o or "Unknown", "count": c} for o, c in os_rows],
        "discovery_trend": trend,
        "latest_devices": [{"id": str(d.id), "ip": d.ip, "hostname": d.hostname,
                            "os_name": d.os_name, "status": d.status,
                            "last_seen": d.last_seen.isoformat() if d.last_seen else None} for d in latest],
        # Which keys are range-scoped, so the frontend never guesses
        # (§6.2). Empty when no range was passed.
        "range_applied_to": (["completed_scans", "failed_scans", "running_scans",
                              "recent_scans", "discovery_trend"] if ranged else []),
        "range_from": range_from.isoformat() + "Z" if range_from else None,
        "range_to": range_to.isoformat() + "Z" if range_to else None,
    }


# --- Multi-dashboard tabs (1.17.7, multi-dashboard-tabs-brief.md) --------
# One summary card per engine tab, plus the tab strip's badge rows.
# No migration, no new RBAC key: each tab is gated by the permission
# its engine page already uses (Nmap: scans.create, the rest
# <slug>.view) and by the engine being on.

# The Nmap tab covers every Nmap scan type (ScanType) plus the plain
# "nmap" value the search tests seed with. Masscan/ZMap are their own
# scan_type values.
NMAP_SCAN_TYPES = ("quick", "standard", "full", "udp", "service", "os",
                   "comprehensive", "vuln", "nmap")
# The five tabbed engines that write findings (FINDING_SOURCES has no
# prowler — Prowler's live proof is still outstanding, so its card
# has no findings section and its badge is always null).
FINDING_SLUGS = ("whatweb", "nikto", "gobuster", "ffuf", "snmp", "netexec",
                 "bloodhound")
# The three engines whose runs denormalise counts worth totalling.
FOUND_SLUGS = ("harvester", "amass", "subfinder")
# The two engines whose result rows carry a `kind` worth grouping by.
KIND_SLUGS = ("massdns", "snmp", "netexec", "bloodhound", "traceroute")


def _tab_gate(db: Session, user: User, slug: str) -> None:
    """The tab gate (§2.6): the caller's permission for the tab plus
    the engine being on. Raises the same 403s the engine's own pages
    raise — a tab the caller may not open has no summary either."""
    perm = tab_permission(slug)
    if perm not in user_permissions(user):
        raise HTTPException(status_code=403,
                            detail=f"Requires permission '{perm}'")
    if slug != "nmap":
        _require_enabled(db, slug)


def _range_filter(query, model, range_from, range_to):
    """Restrict a runs/findings query to [from, to) on created_at."""
    if range_from is not None:
        query = query.filter(model.created_at >= range_from)
    if range_to is not None:
        query = query.filter(model.created_at < range_to)
    return query


def _iso(value) -> str | None:
    return value.isoformat() if value else None


def _scan_engine_summary(db: Session, slug: str, range_from, range_to) -> dict:
    """Nmap / Masscan / ZMap: the Scan table, filtered by scan_type."""
    types = NMAP_SCAN_TYPES if slug == "nmap" else (slug,)
    q = _range_filter(
        db.query(Scan).filter(Scan.scan_type.in_(types),
                              Scan.archived == False),  # noqa: E712
        Scan, range_from, range_to)
    completed_q = q.filter(Scan.status == ScanStatus.COMPLETED)
    return {
        "runs": {
            "completed": completed_q.count(),
            "running": q.filter(Scan.status == ScanStatus.RUNNING).count(),
            "failed": q.filter(Scan.status == ScanStatus.FAILED).count(),
            "total": q.count(),
        },
        "latest": [{
            "id": str(s.id), "scan_type": s.scan_type,
            "status": s.status.value, "targets": s.targets,
            "hosts_discovered": s.hosts_discovered,
            "ports_found": s.ports_found,
            "created_at": _iso(s.created_at),
        } for s in q.order_by(Scan.created_at.desc()).limit(5).all()],
        "findings": None,
        "scan_totals": {
            "hosts_discovered": int(completed_q.with_entities(
                func.coalesce(func.sum(Scan.hosts_discovered), 0)).scalar() or 0),
            "ports_found": int(completed_q.with_entities(
                func.coalesce(func.sum(Scan.ports_found), 0)).scalar() or 0),
        },
        "found": None,
        "results_by_kind": None,
        "provider_checks": None,
        "latest_results": None,
    }


def _table_engine_summary(db: Session, slug: str, range_from, range_to) -> dict:
    """The ten table engines: their run table, plus the sections each
    engine's data supports (findings / found / results_by_kind /
    provider_checks / latest_results — null where the engine has no
    such data)."""
    model = engine_run_model(slug)
    q = _range_filter(
        db.query(model).filter(model.archived == False),  # noqa: E712
        model, range_from, range_to)
    completed_q = q.filter(model.status == "completed")
    out = {
        "runs": {
            "completed": completed_q.count(),
            "running": q.filter(model.status == "running").count(),
            "failed": q.filter(model.status == "failed").count(),
            "total": q.count(),
        },
        "latest": [{
            "id": str(r.id), "target": r.target, "status": r.status,
            "stage": r.stage, "results_count": r.results_count,
            "started_at": _iso(r.started_at), "ended_at": _iso(r.ended_at),
            "created_at": _iso(r.created_at),
        } for r in q.order_by(model.created_at.desc()).limit(5).all()],
        "findings": None,
        "scan_totals": None,
        "found": None,
        "results_by_kind": None,
        "provider_checks": None,
        "latest_results": None,
    }
    if slug in FINDING_SLUGS:
        fq = _range_filter(
            db.query(VulnerabilityFinding).filter(
                VulnerabilityFinding.source == slug,
                VulnerabilityFinding.archived == False),  # noqa: E712
            VulnerabilityFinding, range_from, range_to)
        counts = {sev: fq.filter(
            VulnerabilityFinding.severity == sev).count()
            for sev in ("critical", "high", "medium", "low")}
        counts["total"] = fq.count()
        out["findings"] = counts
    if slug in FOUND_SLUGS:
        out["found"] = {
            "emails": int(completed_q.with_entities(
                func.coalesce(func.sum(model.emails_found), 0)).scalar() or 0),
            "hosts": int(completed_q.with_entities(
                func.coalesce(func.sum(model.hosts_found), 0)).scalar() or 0),
            "ips": int(completed_q.with_entities(
                func.coalesce(func.sum(model.ips_found), 0)).scalar() or 0),
        }
    if slug in KIND_SLUGS:
        result_model = engine_result_model(slug)
        rows_q = (db.query(result_model.kind, func.count(result_model.id))
                  .join(model, result_model.run_id == model.id)
                  .filter(model.archived == False))  # noqa: E712
        if range_from is not None:
            rows_q = rows_q.filter(model.created_at >= range_from)
        if range_to is not None:
            rows_q = rows_q.filter(model.created_at < range_to)
        out["results_by_kind"] = {k: c for k, c in
                                  rows_q.group_by(result_model.kind).all()}
    if slug == "prowler":
        # Prowler stores NO pass counts anywhere queryable (the
        # pass/fail/manual summary goes only into a version-note
        # text), so the card shows failed checks per provider only:
        # FAIL/MANUAL result rows, grouped by provider (from the
        # row's extra, else the run target "provider:account").
        result_model = engine_result_model("prowler")
        runs_in_range = q.all()
        targets = {r.id: (r.target or "") for r in runs_in_range}
        rows = (db.query(result_model)
                .filter(result_model.run_id.in_([r.id for r in runs_in_range]))
                .filter(result_model.kind == "finding").all()) if runs_in_range else []
        providers: dict[str, dict] = {}
        for row in rows:
            extra = row.extra or {}
            if extra.get("status") not in ("FAIL", "MANUAL"):
                continue
            target = targets.get(row.run_id, "")
            provider = str(extra.get("provider") or "").lower()
            if not provider and ":" in target:
                provider = target.split(":", 1)[0].lower()
            provider = provider or "unknown"
            entry = providers.setdefault(provider, {"failed": 0, "accounts": []})
            entry["failed"] += 1
            account = extra.get("account_id") or (
                target.split(":", 1)[1] if ":" in target else "")
            if account and account not in entry["accounts"]:
                entry["accounts"].append(account)
        for entry in providers.values():
            entry["accounts"].sort()
        out["provider_checks"] = providers
    if slug == "snmp":
        result_model = engine_result_model("snmp")
        rows_q = (db.query(result_model)
                  .join(model, result_model.run_id == model.id)
                  .filter(model.archived == False))  # noqa: E712
        if range_from is not None:
            rows_q = rows_q.filter(model.created_at >= range_from)
        if range_to is not None:
            rows_q = rows_q.filter(model.created_at < range_to)
        out["latest_results"] = [{
            "kind": r.kind, "value": r.value, "source": r.source,
            "created_at": _iso(r.created_at),
        } for r in rows_q.order_by(result_model.created_at.desc()).limit(5).all()]
    return out


@router.get("/dashboard/engine/{slug}/summary")
def engine_summary(slug: str,
                   from_: str | None = Query(None, alias="from"),
                   to: str | None = Query(None),
                   db: Session = Depends(get_db),
                   user: User = Depends(get_current_user)):
    """One engine's summary card (§3.3): run counts by status and the
    five latest runs over the range, plus the sections that engine's
    data supports — findings by severity (the five finding engines),
    scan totals (Nmap/Masscan/ZMap), found counts (harvester/amass/
    subfinder), results by kind (massdns/SNMP), failed checks by
    provider (Prowler), latest result rows (SNMP). Sections an engine
    has no data for are null, never invented."""
    if slug not in TAB_ORDER:
        raise HTTPException(status_code=400, detail=f"Unknown dashboard tab: {slug!r}")
    if slug == "deep-discovery":
        # 1.30.1 D2: a group tab, not an engine — it has no engine
        # summary. Its content is the three scoped widgets
        # (config-drift-summary, syslog-ingest, flow-summary).
        raise HTTPException(
            status_code=400,
            detail="Deep Discovery has no engine summary — its tab holds "
                   "the config-drift, syslog-ingest and flow widgets")
    _tab_gate(db, user, slug)
    try:
        range_from, range_to = parse_range_params(from_, to)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if slug in ("nmap", "masscan", "zmap"):
        body = _scan_engine_summary(db, slug, range_from, range_to)
    else:
        body = _table_engine_summary(db, slug, range_from, range_to)
    return {
        "slug": slug, "label": TAB_LABELS[slug],
        "range": {"from": _iso(range_from) + "Z" if range_from else None,
                  "to": _iso(range_to) + "Z" if range_to else None},
        **body,
    }


def _critical_since(db: Session, slug: str | None, seen_raw: str | None) -> int:
    """Critical findings since `seen` (an ISO timestamp, or None for
    all time). `created_at` is the timestamp — `matched_at` is a
    String holding the matched URL/line, not a time."""
    q = db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.severity == "critical",
        VulnerabilityFinding.archived == False)  # noqa: E712
    if slug is not None:
        q = q.filter(VulnerabilityFinding.source == slug)
    if seen_raw:
        try:
            seen = datetime.fromisoformat(seen_raw.replace("Z", "+00:00"))
        except ValueError:
            seen = None
        if seen is not None:
            if seen.tzinfo is not None:
                seen = seen.astimezone(timezone.utc).replace(tzinfo=None)
            q = q.filter(VulnerabilityFinding.created_at > seen)
    return q.count()


def _tab_running(db: Session, slug: str) -> bool:
    """Any run of this engine in flight right now (status running)."""
    if slug in ("nmap", "masscan", "zmap"):
        types = NMAP_SCAN_TYPES if slug == "nmap" else (slug,)
        return db.query(Scan).filter(
            Scan.scan_type.in_(types),
            Scan.status == ScanStatus.RUNNING).count() > 0
    model = engine_run_model(slug)
    return db.query(model).filter(model.status == "running").count() > 0


@router.get("/dashboard/tabs")
def dashboard_tabs(db: Session = Depends(get_db),
                   user: User = Depends(require_permission("dashboard.view"))):
    """One row per visible tab (§2.6): Global first, then the engine
    tabs in TAB_ORDER. A tab is visible only when the caller holds
    its permission and the engine is on (Nmap is always on). The
    Deep Discovery group tab (1.30.1 D2) is visible when the caller
    holds any of its ten widgets' permissions and any of the ten
    engines is on; it carries no running dot or critical badge."""
    perms = user_permissions(user)
    tabs_state = parse_dashboard_tabs(
        get_user_setting(db, user.id, "dashboard_tabs", user=user))
    seen = tabs_state.get("seen", {})
    any_running = (
        db.query(Scan).filter(Scan.status == ScanStatus.RUNNING).count() > 0
        or any(_tab_running(db, s) for s in TAB_ORDER
               if s not in ("nmap", "masscan", "zmap", "deep-discovery")))
    rows = [{"slug": "global", "label": "Global", "running": any_running,
             "critical_since_seen": _critical_since(db, None, seen.get("global"))}]
    for slug in TAB_ORDER:
        if slug == "deep-discovery":
            # 1.30.1 D2: a group tab — visible when the caller holds
            # at least one of the ten widgets' permissions and at
            # least one of the ten engines is on. No run/finding
            # badge: the tab has no runs of its own.
            if not any(p in perms for p in DEEP_DISCOVERY_PERMISSIONS):
                continue
            if not any(_engine_enabled(db, s) for s in DEEP_DISCOVERY_ENGINES):
                continue
            rows.append({"slug": slug, "label": TAB_LABELS[slug],
                         "running": False, "critical_since_seen": None})
            continue
        if tab_permission(slug) not in perms:
            continue
        if slug != "nmap" and not _engine_enabled(db, slug):
            continue
        rows.append({
            "slug": slug, "label": TAB_LABELS[slug],
            "running": _tab_running(db, slug),
            "critical_since_seen": (
                _critical_since(db, slug, seen.get(slug))
                if slug in FINDING_SLUGS else None),
        })
    return {"tabs": rows}
