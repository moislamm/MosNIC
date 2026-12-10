"""NetBox write-back API (1.35.0; scan IP scope 1.35.8;
per-run site selection, slug overrides + scheduled run 1.35.9).

Status/config/preflight/dry-run/runs/items/unresolved/resolve/apply/
mapping-rules. RBAC: netbox.view (junior), netbox.sync (senior),
netbox.resolve (manager), netbox.configure (superadmin).
Write-back is OFF by default; dry-run/preflight only GET from NetBox,
apply requires enabled + the approved diff hash (review/strict) and
never deletes. The write token is never returned.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import (
    NetBoxMappingRule, NetBoxObjectLink, NetBoxSyncItem, NetBoxSyncRun,
    Setting, User,
)
from ...permissions import require_permission
from ...services.audit import write_audit
from ...services.netbox import MASKED_SECRET, NetBoxError, NetBoxNotConfigured
from ...services.netbox_writeback import (
    WRITEBACK_DEFAULTS, NetBoxWriteClient, WritebackBusy, apply_plan,
    claim_writeback_lock, delete_scope_preset, diff_hash, item_out,
    list_netbox_sites, load_scope_presets, load_writeback_config,
    load_writeback_schedule, make_plan, parse_scope, persist_dry_run,
    preflight, preview_scope, release_writeback_lock, report_summary,
    run_out, run_scheduled_writeback, save_scope_preset,
    save_writeback_schedule, schedule_out, scope_options,
    scoped_config, slugify, status_summary, validate_slug,
    validate_writeback_value,
)

router = APIRouter()


def _client(db):
    config = load_writeback_config(db)
    try:
        return config, NetBoxWriteClient(config)
    except NetBoxNotConfigured as e:
        raise HTTPException(status_code=400, detail=str(e))


def _netbox_http(e: NetBoxError):
    return HTTPException(status_code=502, detail=e.detail)


@router.get("/netbox/writeback/status")
def writeback_status(db: Session = Depends(get_db),
                     user: User = Depends(require_permission(
                         "netbox.view", "inventory.view", any_of=True))):
    return status_summary(db, load_writeback_config(db))


@router.get("/netbox/writeback/config")
def writeback_config(db: Session = Depends(get_db),
                     user: User = Depends(require_permission("netbox.view"))):
    config = load_writeback_config(db)
    rules = db.query(NetBoxMappingRule).order_by(
        NetBoxMappingRule.priority, NetBoxMappingRule.id).all()
    return {"config": config.public(),
            "mapping_rules": [_rule_out(r) for r in rules]}


@router.put("/netbox/writeback/config")
def update_writeback_config(payload: dict, db: Session = Depends(get_db),
                            user: User = Depends(require_permission(
                                "netbox.configure"))):
    unknown = sorted(set(payload) - set(WRITEBACK_DEFAULTS))
    if unknown:
        raise HTTPException(status_code=400,
                            detail=f"Unknown write-back setting(s): {unknown}")
    stored = {}
    for key, value in payload.items():
        try:
            stored[key] = validate_writeback_value(key, value)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    for key, value in stored.items():
        if key == "netbox_write_token" and (
                not payload[key] or payload[key] == MASKED_SECRET):
            continue
        row = db.query(Setting).filter(Setting.key == key).first()
        if row:
            row.value = value
        else:
            db.add(Setting(key=key, value=value))
    db.commit()
    write_audit(db, action="netbox_writeback_config", component="netbox",
                description=f"NetBox write-back config updated: "
                            f"{', '.join(sorted(payload))}", user=user)
    return {"config": load_writeback_config(db).public()}


@router.get("/netbox/writeback/sites")
def writeback_sites(db: Session = Depends(get_db),
                    user: User = Depends(require_permission(
                        "netbox.view"))):
    """Existing NetBox sites for the Write-back page dropdown.

    Read-only (one GET); never creates a site. Unconfigured or
    unreachable NetBox returns an empty list plus the reason, so
    Auto / new-site choices on the page keep working.
    """
    config = load_writeback_config(db)
    out = {"configured": config.configured, "sites": [], "error": None,
           "default_site": {
               "name": config.default_site_name or None,
               "slug": config.default_site_slug or None,
               "use_default_site": config.use_default_site}}
    if not config.configured:
        out["error"] = ("NetBox write-back is not configured — set a "
                        "URL and write token to list existing sites")
        return out
    try:
        out["sites"] = list_netbox_sites(NetBoxWriteClient(config))
    except NetBoxNotConfigured as e:
        out["error"] = str(e)
    except NetBoxError as e:
        out["error"] = e.detail
    return out


@router.post("/netbox/writeback/preflight")
def writeback_preflight(db: Session = Depends(get_db),
                        user: User = Depends(require_permission("netbox.sync"))):
    config = load_writeback_config(db)
    if not config.configured:
        return preflight(config)
    try:
        return preflight(config, NetBoxWriteClient(config))
    except NetBoxNotConfigured as e:
        raise HTTPException(status_code=400, detail=str(e))


class ScopeIn(BaseModel):
    scope: dict | None = None
    limit: int = 25
    offset: int = 0


def _parse_scope_or_400(raw):
    try:
        return parse_scope(raw)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post("/netbox/writeback/scope/preview")
def writeback_scope_preview(payload: ScopeIn,
                            db: Session = Depends(get_db),
                            user: User = Depends(require_permission(
                                "netbox.view"))):
    """Preview counts/sample for a scope. Never contacts NetBox."""
    scope = _parse_scope_or_400(payload.scope)
    if scope is None:
        raise HTTPException(status_code=400,
                            detail="scope must not be empty")
    return preview_scope(db, scope, limit=payload.limit,
                         offset=payload.offset)


@router.get("/netbox/writeback/scope/options")
def writeback_scope_options(db: Session = Depends(get_db),
                            user: User = Depends(require_permission(
                                "netbox.view"))):
    return scope_options(db)


@router.get("/netbox/writeback/scope/presets")
def writeback_scope_presets(db: Session = Depends(get_db),
                            user: User = Depends(require_permission(
                                "netbox.view"))):
    return {"presets": load_scope_presets(db)}


class PresetIn(BaseModel):
    name: str
    scope: dict


@router.post("/netbox/writeback/scope/presets")
def writeback_scope_preset_save(payload: PresetIn,
                                db: Session = Depends(get_db),
                                user: User = Depends(require_permission(
                                    "netbox.sync"))):
    scope = _parse_scope_or_400(payload.scope)
    if scope is None:
        raise HTTPException(status_code=400,
                            detail="scope must not be empty")
    try:
        presets = save_scope_preset(db, payload.name, scope)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    write_audit(db, action="netbox_writeback_scope_preset",
                component="netbox",
                description=f"NetBox scope preset saved: "
                            f"{payload.name.strip()[:80]}", user=user)
    return {"presets": presets}


@router.delete("/netbox/writeback/scope/presets/{name}")
def writeback_scope_preset_delete(name: str,
                                  db: Session = Depends(get_db),
                                  user: User = Depends(require_permission(
                                      "netbox.sync"))):
    try:
        presets = delete_scope_preset(db, name)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    write_audit(db, action="netbox_writeback_scope_preset",
                component="netbox",
                description=f"NetBox scope preset deleted: {name[:80]}",
                user=user)
    return {"presets": presets}


class DryRunIn(BaseModel):
    device_ids: list[str] = Field(default_factory=list)
    scope: dict | None = None


@router.post("/netbox/writeback/dry-run")
def writeback_dry_run(payload: DryRunIn | None = None,
                      db: Session = Depends(get_db),
                      user: User = Depends(require_permission("netbox.sync"))):
    config, client = _client(db)
    device_ids = (payload.device_ids if payload else []) or None
    scope = _parse_scope_or_400(payload.scope if payload else None)
    try:
        lock = claim_writeback_lock(db, "manual_dry_run")
    except WritebackBusy as e:
        raise HTTPException(status_code=409, detail=str(e))
    try:
        items, _candidates, _snap = make_plan(
            db, config, client, device_ids, scope=scope)
        run = persist_dry_run(db, config, items, actor=user,
                              full=device_ids is None and scope is None,
                              device_ids=device_ids, scope=scope)
    except NetBoxError as e:
        raise _netbox_http(e)
    finally:
        release_writeback_lock(db, lock)
    rows = db.query(NetBoxSyncItem).filter(
        NetBoxSyncItem.run_id == run.id).all()
    write_audit(db, action="netbox_writeback_dry_run", component="netbox",
                description=f"NetBox write-back dry-run {run.id}: "
                            f"{run.counts}", user=user)
    return run_out(run, rows)


@router.get("/netbox/writeback/runs")
def writeback_runs(limit: int = Query(50, ge=1, le=200),
                   offset: int = Query(0, ge=0),
                   db: Session = Depends(get_db),
                   user: User = Depends(require_permission("netbox.view"))):
    rows = db.query(NetBoxSyncRun).order_by(
        NetBoxSyncRun.created_at.desc()).offset(offset).limit(limit).all()
    return {"runs": [run_out(r) for r in rows],
            "total": db.query(NetBoxSyncRun).count()}


@router.get("/netbox/writeback/runs/{run_id}")
def writeback_run(run_id: str, db: Session = Depends(get_db),
                  user: User = Depends(require_permission("netbox.view"))):
    run = _get_run(db, run_id)
    rows = db.query(NetBoxSyncItem).filter(
        NetBoxSyncItem.run_id == run.id).all()
    return run_out(run, rows)


@router.get("/netbox/writeback/runs/{run_id}/items")
def writeback_run_items(run_id: str, db: Session = Depends(get_db),
                        user: User = Depends(require_permission("netbox.view"))):
    run = _get_run(db, run_id)
    rows = db.query(NetBoxSyncItem).filter(
        NetBoxSyncItem.run_id == run.id).all()
    return {"items": [item_out(r) for r in rows]}


def _get_run(db, run_id):
    try:
        rid = uuid.UUID(str(run_id))
    except ValueError:
        raise HTTPException(status_code=404, detail="Sync run not found")
    run = db.query(NetBoxSyncRun).filter(NetBoxSyncRun.id == rid).first()
    if run is None:
        raise HTTPException(status_code=404, detail="Sync run not found")
    return run


@router.get("/netbox/writeback/unresolved")
def writeback_unresolved(db: Session = Depends(get_db),
                         user: User = Depends(require_permission("netbox.view"))):
    rows = db.query(NetBoxSyncItem).filter(
        NetBoxSyncItem.status.in_(("open", "ignored"))).order_by(
        NetBoxSyncItem.updated_at.desc()).all()
    return {"items": [item_out(r) for r in rows], "total": len(rows)}


class ResolveIn(BaseModel):
    action: str
    netbox_id: int | None = None
    name: str | None = None
    slug: str | None = None
    kind: str | None = None
    match_type: str | None = None
    pattern: str | None = None


@router.post("/netbox/writeback/unresolved/{item_id}/resolve")
def writeback_resolve(item_id: str, payload: ResolveIn,
                      db: Session = Depends(get_db),
                      user: User = Depends(require_permission("netbox.resolve"))):
    try:
        iid = uuid.UUID(str(item_id))
    except ValueError:
        raise HTTPException(status_code=404, detail="Unresolved item not found")
    item = db.query(NetBoxSyncItem).filter(NetBoxSyncItem.id == iid).first()
    if item is None:
        raise HTTPException(status_code=404, detail="Unresolved item not found")
    action = payload.action.strip().lower()
    config = load_writeback_config(db)
    if action == "ignore":
        item.status = "ignored"
        item.resolution = {"action": "ignore"}
    elif action == "retry":
        item.status = "open"
        item.resolution = {"action": "retry"}
    elif action == "map_to_existing":
        if not payload.netbox_id:
            raise HTTPException(status_code=400,
                                detail="map_to_existing needs netbox_id")
        # Store the operator's identity decision as an object link so
        # the next dry-run matches by stored ID.
        mosnic_key = item.mosnic_key
        if item.object_type == "device" and ":conflict:" in mosnic_key:
            mosnic_key = mosnic_key.split(":conflict:", 1)[1]
        link = db.query(NetBoxObjectLink).filter(
            NetBoxObjectLink.profile_key == config.url,
            NetBoxObjectLink.object_type == item.object_type,
            NetBoxObjectLink.mosnic_key == mosnic_key).first()
        if link is None:
            link = NetBoxObjectLink(
                profile_key=config.url, object_type=item.object_type,
                mosnic_key=mosnic_key, device_id=item.device_id,
                netbox_id=payload.netbox_id)
            db.add(link)
        link.netbox_id = payload.netbox_id
        item.status = "resolved"
        item.resolution = {"action": "map_to_existing",
                           "netbox_id": payload.netbox_id}
    elif action == "set_default_site":
        if not payload.name:
            raise HTTPException(status_code=400,
                                detail="set_default_site needs a site name")
        slug = validate_slug(payload.slug or slugify(payload.name))
        for key, value in (
                ("netbox_writeback_default_site_name", payload.name),
                ("netbox_writeback_default_site_slug", slug),
                ("netbox_writeback_use_default_site", "true")):
            row = db.query(Setting).filter(Setting.key == key).first()
            if row:
                row.value = value
            else:
                db.add(Setting(key=key, value=value))
        item.status = "resolved"
        item.resolution = {"action": "set_default_site",
                           "name": payload.name, "slug": slug}
    elif action == "add_mapping_rule":
        rule = _create_rule(db, payload, user)
        item.status = "resolved"
        item.resolution = {"action": "add_mapping_rule",
                           "rule_id": str(rule.id)}
    else:
        raise HTTPException(
            status_code=400,
            detail="action must be ignore, retry, map_to_existing, "
                   "set_default_site or add_mapping_rule")
    item.resolved_by = user.id
    item.resolved_at = datetime.utcnow()
    item.updated_at = datetime.utcnow()
    db.commit()
    write_audit(db, action="netbox_writeback_resolve", component="netbox",
                description=f"Resolved write-back item {item.id} via {action}",
                user=user)
    return item_out(item)


class ApplyIn(BaseModel):
    run_id: str
    diff_hash: str | None = None
    confirm: bool = False


@router.get("/netbox/writeback/schedule")
def writeback_schedule(db: Session = Depends(get_db),
                       user: User = Depends(require_permission(
                           "netbox.view"))):
    """Saved schedule + recent run history (manual and scheduled)."""
    config = load_writeback_config(db)
    rows = db.query(NetBoxSyncRun).order_by(
        NetBoxSyncRun.created_at.desc()).limit(10).all()
    return {
        "schedule": schedule_out(load_writeback_schedule(db)),
        "gates": {
            "writeback_enabled": config.enabled,
            "mode": config.mode,
            "global_auto_apply": config.auto_apply,
            "auto_apply_possible": bool(
                config.enabled and config.mode == "assisted"
                and config.auto_apply),
        },
        "history": [{
            "id": str(r.id), "status": r.status, "mode": r.mode,
            "counts": r.counts or {}, "error": r.error,
            "trigger": (r.config_snapshot or {}).get("trigger")
            or "manual",
            "created_at": r.created_at.isoformat()
            if r.created_at else None,
            "applied_at": r.applied_at.isoformat()
            if r.applied_at else None,
        } for r in rows],
    }


@router.put("/netbox/writeback/schedule")
def update_writeback_schedule(payload: dict,
                              db: Session = Depends(get_db),
                              user: User = Depends(require_permission(
                                  "netbox.configure"))):
    """Save the schedule, capturing the page selections snapshot
    sent with it. Later page edits do not change the saved
    schedule until it is saved again. Default OFF/dry-run-only."""
    try:
        schedule = save_writeback_schedule(db, payload, user=user)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"schedule": schedule_out(schedule)}


class ScheduleRunNowIn(BaseModel):
    confirm_auto: bool = False


@router.post("/netbox/writeback/schedule/run-now")
def writeback_schedule_run_now(payload: ScheduleRunNowIn | None = None,
                               db: Session = Depends(get_db),
                               user: User = Depends(require_permission(
                                   "netbox.sync"))):
    """Run the saved schedule snapshot now. Dry-run unless the
    schedule auto-apply is on, every global gate allows it, and
    confirm_auto=true is sent."""
    try:
        result = run_scheduled_writeback(
            db, trigger="schedule_run_now", user=user,
            confirm_auto=bool(payload and payload.confirm_auto))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if result.get("status") == "skipped_overlap":
        raise HTTPException(status_code=409,
                            detail=result.get("error"))
    return result


@router.post("/netbox/writeback/apply")
def writeback_apply(payload: ApplyIn, db: Session = Depends(get_db),
                    user: User = Depends(require_permission("netbox.sync"))):
    if not payload.confirm:
        raise HTTPException(status_code=400,
                            detail="Apply needs confirm=true")
    run = _get_run(db, payload.run_id)
    if run.status == "applied":
        return {"run": run_out(run), "results": [], "failures": [],
                "already_applied": True}
    config, client = _client(db)
    if not config.enabled:
        raise HTTPException(
            status_code=403,
            detail="NetBox write-back is disabled — enable it in System "
                   "settings before applying")
    auto = config.mode == "assisted" and config.auto_apply
    if not auto and payload.diff_hash != run.diff_hash:
        raise HTTPException(
            status_code=409,
            detail="Diff hash does not match the approved dry-run — "
                   "re-run the dry-run and approve the new diff")
    scope = (run.config_snapshot or {}).get("scope")
    try:
        lock = claim_writeback_lock(db, "manual_apply")
    except WritebackBusy as e:
        raise HTTPException(status_code=409, detail=str(e))
    try:
        try:
            items, _c, _s = make_plan(
                db, config, client,
                (run.config_snapshot or {}).get("device_ids") or None,
                scope=scope)
        except NetBoxError as e:
            raise _netbox_http(e)
        if diff_hash(items, scoped_config(config, scope),
                     scope=scope) != run.diff_hash:
            raise HTTPException(
                status_code=409,
                detail="Discovery or NetBox data changed since the dry-run — "
                       "re-run the dry-run and approve the new diff")
        try:
            result = apply_plan(db, config, client, run, items,
                                actor=user)
        except ValueError as e:
            raise HTTPException(status_code=403, detail=str(e))
    finally:
        release_writeback_lock(db, lock)
    write_audit(db, action="netbox_writeback_apply", component="netbox",
                description=f"NetBox write-back apply {run.id}: "
                            f"{run.status} {run.counts}", user=user)
    return result


@router.post("/netbox/writeback/runs/{run_id}/undo")
def writeback_undo(run_id: str, db: Session = Depends(get_db),
                   user: User = Depends(require_permission("netbox.sync"))):
    _get_run(db, run_id)
    raise HTTPException(
        status_code=409,
        detail="Undo is audit-only in this slice: the run history shows "
               "exactly what was created/changed, and MosNIC never "
               "deletes NetBox objects automatically")


def _rule_out(rule: NetBoxMappingRule) -> dict:
    return {"id": str(rule.id), "kind": rule.kind,
            "match_type": rule.match_type, "pattern": rule.pattern,
            "target_name": rule.target_name, "target_slug": rule.target_slug,
            "priority": rule.priority, "enabled": rule.enabled}


class RuleIn(BaseModel):
    kind: str
    match_type: str
    pattern: str
    target_name: str
    target_slug: str | None = None
    priority: int = 100
    enabled: bool = True


def _create_rule(db, payload, user) -> NetBoxMappingRule:
    kind = str(getattr(payload, "kind", "") or "").strip().lower()
    match_type = str(getattr(payload, "match_type", "") or "").strip().lower()
    pattern = str(getattr(payload, "pattern", "") or "").strip()
    target_name = str(getattr(payload, "target_name", None)
                      or getattr(payload, "name", "") or "").strip()
    if kind not in ("site", "tenant", "role"):
        raise HTTPException(status_code=400,
                            detail="kind must be site, tenant or role")
    if match_type not in ("cidr", "hostname_suffix", "hostname_contains",
                          "syslocation_contains"):
        raise HTTPException(status_code=400, detail="unknown match_type")
    if not pattern or not target_name:
        raise HTTPException(status_code=400,
                            detail="pattern and target_name are required")
    if match_type == "cidr":
        import ipaddress
        try:
            ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            raise HTTPException(status_code=400,
                                detail="pattern must be a CIDR for cidr rules")
    slug = validate_slug(getattr(payload, "target_slug", None)
                         or getattr(payload, "slug", None)
                         or slugify(target_name))
    rule = NetBoxMappingRule(
        kind=kind, match_type=match_type, pattern=pattern,
        target_name=target_name, target_slug=slug,
        priority=int(getattr(payload, "priority", 100) or 100),
        enabled=bool(getattr(payload, "enabled", True)),
        created_by=user.id)
    db.add(rule)
    db.flush()
    return rule


@router.get("/netbox/writeback/mapping-rules")
def list_rules(db: Session = Depends(get_db),
               user: User = Depends(require_permission("netbox.view"))):
    rules = db.query(NetBoxMappingRule).order_by(
        NetBoxMappingRule.priority, NetBoxMappingRule.id).all()
    return {"rules": [_rule_out(r) for r in rules]}


@router.post("/netbox/writeback/mapping-rules")
def create_rule(payload: RuleIn, db: Session = Depends(get_db),
                user: User = Depends(require_permission("netbox.configure"))):
    rule = _create_rule(db, payload, user)
    db.commit()
    write_audit(db, action="netbox_writeback_rule", component="netbox",
                description=f"NetBox mapping rule created: {rule.kind} "
                            f"{rule.match_type} {rule.pattern} -> "
                            f"{rule.target_slug}", user=user)
    return _rule_out(rule)


@router.delete("/netbox/writeback/mapping-rules/{rule_id}")
def delete_rule(rule_id: str, db: Session = Depends(get_db),
                user: User = Depends(require_permission("netbox.configure"))):
    try:
        rid = uuid.UUID(str(rule_id))
    except ValueError:
        raise HTTPException(status_code=404, detail="Mapping rule not found")
    rule = db.query(NetBoxMappingRule).filter(
        NetBoxMappingRule.id == rid).first()
    if rule is None:
        raise HTTPException(status_code=404, detail="Mapping rule not found")
    db.delete(rule)  # MosNIC-local rule only; never a NetBox object
    db.commit()
    return {"deleted": True}


@router.get("/netbox/writeback/report")
def writeback_report(db: Session = Depends(get_db),
                     user: User = Depends(require_permission("netbox.view"))):
    return report_summary(db)
