"""Firewall Discovery detail API (Deep Discovery 1.27.0, brief §2.8;
multi-vendor 1.31.0).

Read-only always — MosNIC NEVER pushes, edits,
deletes or reorders a rule.

This module is the DETAIL router (per-firewall rules/NAT/VPN/
objects/analysis/export). It is separate from api/v1/firewall.py,
which is the coordinator-owned thin factory router for firewall
RUNS (GET /firewall/runs, /runs/{run_id}, /import). The two share
the /firewall prefix without colliding: the factory owns
/firewall/runs* and /firewall/import; this module owns
/firewall/{device_id}* — so the factory router MUST be registered
before this one in main.py (Starlette matches in order, and the
literal /firewall/runs must win over the {device_id} parameter).

RBAC is stricter here than for switches (§8.1): firewall.view
(all roles — existence, interfaces and up/down only for junior),
firewall.rules (senior/manager/superadmin only — rule/NAT/VPN
detail; junior is denied even when they hold firewall.view).
Every firewall rule view/export is audit-logged
(firewall_rule_viewed / firewall_rule_exported).

Permission keys are checked at REQUEST time (see correlation.py):
once a key exists in ALL_PERMISSIONS the strict catalogue check
applies; until then the contract's role floor is the fallback.
"""
from __future__ import annotations

import csv
import io
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import (Device, FirewallNat, FirewallObject, FirewallRule,
                       FirewallVpn, Setting, User)
from ...permissions import ALL_PERMISSIONS, has_permission
from ...services import audit as audit_svc
from ...services.firewall import (analyse_rules, firewall_topology,
                                  nat_to_dict, nat_without_matching_rule,
                                  object_to_dict, rule_to_dict,
                                  vpn_down_findings, vpn_to_dict)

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
    row = db.query(Setting).filter(Setting.key == "firewall_enabled").first()
    if row is None or (row.value or "").lower() != "true":
        raise HTTPException(
            status_code=403,
            detail="Firewall Discovery is disabled — enable it in Settings first")


def _get_device(db: Session, device_id: uuid.UUID) -> Device:
    device = db.query(Device).filter(Device.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return device


def _audit_view(db: Session, user: User, request: Request, what: str,
                device_id: uuid.UUID, count: int) -> None:
    audit_svc.write_audit(
        db, action="firewall_rule_viewed", component="firewall",
        description=f"Firewall {what} viewed for device {device_id} "
                    f"({count} row(s))",
        user=user,
        ip_address=request.client.host if request.client else None)


@router.get("/firewall")
def list_firewalls(request: Request, vendor: str | None = Query(default=None),
                   db: Session = Depends(get_db),
                   user: User = Depends(get_current_user)):
    """Discovered firewalls (1.31.0): devices with stored firewall
    rows, vendor from the stored rules. Existence/status only —
    rule contents stay behind firewall.rules."""
    _require("firewall.view", "junior", user)
    _require_enabled(db)
    rows = (db.query(FirewallRule.device_id, FirewallRule.vendor)
            .distinct().all())
    vendor_by_device = {str(d): (v or "opnsense") for d, v in rows}
    out = []
    for device_id, fw_vendor in sorted(vendor_by_device.items()):
        if vendor and fw_vendor != vendor.strip().lower():
            continue
        device = db.query(Device).filter(
            Device.id == uuid.UUID(device_id)).first()
        if device is None:
            continue
        out.append({
            "id": str(device.id), "device_id": str(device.id),
            "ip": device.ip, "hostname": device.hostname,
            "vendor": fw_vendor, "model": None, "firmware": None,
            "status": "up" if device.status == "active" else device.status,
            "ha_state": None,
            "last_seen_at": device.last_seen.isoformat() if device.last_seen else None,
        })
    return out


@router.get("/firewall/{device_id}")
def firewall_detail(device_id: uuid.UUID, request: Request,
                    db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    """Firewall existence, interfaces and up/down status — every
    role with firewall.view. Rule contents are NOT in this response;
    they need firewall.rules (see /rules, /nat, /vpn below)."""
    _require("firewall.view", "junior", user)
    _require_enabled(db)
    device = _get_device(db, device_id)
    topo = firewall_topology(db, device.id)
    vpns = topo["vpn_tunnels"]
    return {
        "device_id": str(device.id),
        "ip": device.ip,
        "hostname": device.hostname,
        "vendor": topo["vendor"],
        "zones": topo["zones"],
        "interfaces": topo["interfaces"],
        "vpn_tunnels_up": sum(1 for v in vpns if v["status"] == "up"),
        "vpn_tunnels_down": sum(1 for v in vpns if v["status"] == "down"),
        "rule_count": topo["rule_count"],
        "note": ("Rule, NAT and VPN detail needs the firewall.rules "
                 "permission (senior+)."),
    }


@router.get("/firewall/{device_id}/rules")
def firewall_rules(device_id: uuid.UUID, request: Request,
                   response: Response,
                   skip: int = Query(0, ge=0),
                   limit: int = Query(50, ge=1, le=500),
                   db: Session = Depends(get_db),
                   user: User = Depends(get_current_user)):
    """Rule contents — firewall.rules only. Every view is
    audit-logged."""
    _require("firewall.rules", "senior", user)
    _require_enabled(db)
    device = _get_device(db, device_id)
    q = (db.query(FirewallRule)
         .filter(FirewallRule.device_id == device.id)
         .order_by(FirewallRule.order_index.asc()))
    total = q.count()
    rows = q.offset(skip).limit(limit).all()
    _audit_view(db, user, request, "rules", device.id, len(rows))
    response.headers["X-Total-Count"] = str(total)
    return [rule_to_dict(r) for r in rows]


@router.get("/firewall/{device_id}/nat")
def firewall_nat(device_id: uuid.UUID, request: Request,
                 response: Response,
                 skip: int = Query(0, ge=0),
                 limit: int = Query(50, ge=1, le=500),
                 db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):
    _require("firewall.rules", "senior", user)
    _require_enabled(db)
    device = _get_device(db, device_id)
    q = db.query(FirewallNat).filter(FirewallNat.device_id == device.id)
    total = q.count()
    rows = q.offset(skip).limit(limit).all()
    _audit_view(db, user, request, "nat", device.id, len(rows))
    response.headers["X-Total-Count"] = str(total)
    return [nat_to_dict(r) for r in rows]


@router.get("/firewall/{device_id}/vpn")
def firewall_vpn(device_id: uuid.UUID, request: Request,
                 db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):
    _require("firewall.rules", "senior", user)
    _require_enabled(db)
    device = _get_device(db, device_id)
    rows = (db.query(FirewallVpn)
            .filter(FirewallVpn.device_id == device.id).all())
    _audit_view(db, user, request, "vpn", device.id, len(rows))
    return [vpn_to_dict(r) for r in rows]


@router.get("/firewall/{device_id}/objects")
def firewall_objects(device_id: uuid.UUID, request: Request,
                     db: Session = Depends(get_db),
                     user: User = Depends(get_current_user)):
    _require("firewall.rules", "senior", user)
    _require_enabled(db)
    device = _get_device(db, device_id)
    rows = (db.query(FirewallObject)
            .filter(FirewallObject.device_id == device.id).all())
    _audit_view(db, user, request, "objects", device.id, len(rows))
    return [object_to_dict(r) for r in rows]


@router.get("/firewall/{device_id}/analysis")
def firewall_analysis(device_id: uuid.UUID, request: Request,
                      unused_days: int = Query(30, ge=1, le=365),
                      db: Session = Depends(get_db),
                      user: User = Depends(get_current_user)):
    """Analysis, not just a dump: permissive / shadowed / duplicate /
    unused / logging-off rules, NAT with no matching rule, VPNs down.
    Firewall.rules only; the analysis names rules, so it is rule
    content. Every view is audit-logged."""
    _require("firewall.rules", "senior", user)
    _require_enabled(db)
    device = _get_device(db, device_id)
    rules = (db.query(FirewallRule)
             .filter(FirewallRule.device_id == device.id)
             .order_by(FirewallRule.order_index.asc()).all())
    nats = (db.query(FirewallNat)
            .filter(FirewallNat.device_id == device.id).all())
    vpns = (db.query(FirewallVpn)
            .filter(FirewallVpn.device_id == device.id).all())
    rule_dicts = [{
        "rule_uuid": r.rule_uuid, "source": r.source,
        "destination": r.destination, "port": r.port,
        "protocol": r.protocol, "action": r.action,
        "enabled": r.enabled, "log": r.log,
        "hit_count": r.hit_count, "last_hit_at": r.last_hit_at,
    } for r in rules]
    nat_dicts = [{
        "nat_id": n.nat_id, "destination": n.destination,
        "translated": n.translated, "port": n.port,
    } for n in nats]
    findings = analyse_rules(rule_dicts, unused_days=unused_days)
    findings += nat_without_matching_rule(nat_dicts, rule_dicts)
    findings += vpn_down_findings(
        [{"tunnel_id": v.tunnel_id, "peer": v.peer, "status": v.status}
         for v in vpns])
    _audit_view(db, user, request, "analysis", device.id, len(findings))
    return {"device_id": str(device.id), "unused_days": unused_days,
            "findings": findings}


@router.get("/firewall/{device_id}/export")
def firewall_export(device_id: uuid.UUID, request: Request,
                    db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    """CSV export of the rule set, in order. Firewall.rules only;
    every export is audit-logged."""
    _require("firewall.rules", "senior", user)
    _require_enabled(db)
    device = _get_device(db, device_id)
    rows = (db.query(FirewallRule)
            .filter(FirewallRule.device_id == device.id)
            .order_by(FirewallRule.order_index.asc()).all())
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["rule_uuid", "order_index", "source", "destination",
                     "service", "port", "protocol", "action", "enabled",
                     "log", "hit_count", "description"])
    for r in rows:
        writer.writerow([r.rule_uuid or "", r.order_index,
                         r.source or "", r.destination or "",
                         r.service or "", r.port or "", r.protocol or "",
                         r.action or "", r.enabled, r.log,
                         r.hit_count, r.description or ""])
    audit_svc.write_audit(
        db, action="firewall_rule_exported", component="firewall",
        description=f"Firewall rules exported for device {device_id} "
                    f"({len(rows)} rule(s))",
        user=user,
        ip_address=request.client.host if request.client else None)
    return Response(content=buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition":
                             "attachment; filename=firewall_rules.csv"})
