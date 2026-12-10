"""BloodHound CE router (MosNIC 1.33.0) — generic engine factory
plus the domains table CRUD appended at /bloodhound/domains.

Scope/sensitivity gating, the policy check, the deep confirmation
gate and transient-credential handling live in the factory's
bloodhound branches. Domain rules (brief §3.3): the domain name
must match the domain regex (an Azure tenant GUID is refused
by name), and the DC must be / resolve to a private LAN address.
Deleting a domain deletes only its table row — it does NOT purge
the Neo4j/CE graph and does not delete run history (brief §11:
graph purge is a separate confirmed action).
"""
from __future__ import annotations

import uuid

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import BloodhoundDomain, EngineCredential
from ...permissions import require_permission
from ...services import audit as audit_svc
from ._engine_factory import _bloodhound_policy, _require_enabled, \
    make_engine_router

router = make_engine_router("bloodhound")

_SCOPES = ("dc_only", "standard", "deep")
_SCHEDULES = ("off", "nightly", "weekly")


def _domain_out(row: BloodhoundDomain) -> dict:
    return {
        "id": str(row.id), "domain": row.domain,
        "dc_host": row.dc_host, "dc_ip": row.dc_ip,
        "scope_default": row.scope_default, "schedule": row.schedule,
        "credential_set_id": (str(row.credential_set_id)
                              if row.credential_set_id else None),
        "last_collect_at": (row.last_collect_at.isoformat()
                            if row.last_collect_at else None),
        "last_object_count": row.last_object_count,
        "created_by": str(row.created_by) if row.created_by else None,
        "created_at": (row.created_at.isoformat()
                       if row.created_at else None),
    }


def _validate_domain_payload(db: Session, payload: dict,
                             existing: BloodhoundDomain | None = None
                             ) -> dict:
    """Validate a create/patch payload into column values. Raises
    HTTPException 400 naming the problem."""
    policy = _bloodhound_policy()
    values: dict = {}
    raw_domain = payload.get("domain")
    if raw_domain is not None or existing is None:
        try:
            values["domain"] = policy.validate_domain_name(raw_domain)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        clash = (db.query(BloodhoundDomain)
                 .filter(BloodhoundDomain.domain == values["domain"])
                 .first())
        if clash is not None and (existing is None
                                  or clash.id != existing.id):
            raise HTTPException(
                status_code=400,
                detail=f"domain {values['domain']!r} is already in "
                       "the BloodHound domains table")
    # DC: dc_host / dc_ip / dc (either). Must be/resolve private LAN.
    dc_host = payload.get("dc_host")
    dc_ip = payload.get("dc_ip")
    dc_any = payload.get("dc")
    if dc_any and not dc_host and not dc_ip:
        # An IP literal goes to dc_ip, a name to dc_host.
        if policy.ip_is_private(dc_any) or _looks_like_ip(dc_any):
            dc_ip = dc_any
        else:
            dc_host = dc_any
    if dc_host is not None or dc_ip is not None or existing is None:
        host = str(dc_host).strip() if dc_host else None
        ip = str(dc_ip).strip() if dc_ip else None
        if existing is not None:
            host = host if dc_host is not None else existing.dc_host
            ip = ip if dc_ip is not None else existing.dc_ip
        if not host and not ip:
            raise HTTPException(
                status_code=400,
                detail="a domain controller is required — supply "
                       "dc_host or dc_ip (private LAN only)")
        try:
            if ip:
                if not policy.ip_is_private(ip):
                    raise ValueError(
                        f"BloodHound only collects your own domain "
                        f"on your LAN — DC {ip!r} is not a private "
                        "address")
            if host:
                resolved = policy.validate_dc_private(host)
                if not ip:
                    ip = resolved
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        values["dc_host"] = host
        values["dc_ip"] = ip
    if payload.get("scope_default") is not None:
        scope = str(payload["scope_default"]).strip().lower()
        if scope not in _SCOPES:
            raise HTTPException(
                status_code=400,
                detail=f"scope_default must be one of "
                       f"{', '.join(_SCOPES)}")
        values["scope_default"] = scope
    if payload.get("schedule") is not None:
        schedule = str(payload["schedule"]).strip().lower()
        if schedule not in _SCHEDULES:
            raise HTTPException(
                status_code=400,
                detail=f"schedule must be one of "
                       f"{', '.join(_SCHEDULES)}")
        values["schedule"] = schedule
    if "credential_set_id" in payload:
        cred_id = str(payload.get("credential_set_id") or "").strip()
        if not cred_id:
            values["credential_set_id"] = None
        else:
            try:
                cred_uuid = uuid.UUID(cred_id)
            except (ValueError, TypeError):
                raise HTTPException(
                    status_code=400,
                    detail=f"bloodhound credential {cred_id!r} does "
                           "not exist")
            row = (db.query(EngineCredential)
                   .filter(EngineCredential.id == cred_uuid).first())
            if row is None:
                raise HTTPException(
                    status_code=400,
                    detail=f"bloodhound credential {cred_id!r} does "
                           "not exist")
            if row.kind != "bloodhound":
                raise HTTPException(
                    status_code=400,
                    detail=f"credential '{row.name}' is kind "
                           f"'{row.kind}', not 'bloodhound' — pick "
                           "a BloodHound credential set")
            values["credential_set_id"] = cred_uuid
    return values


def _looks_like_ip(value) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _get_domain(db: Session, domain_id: uuid.UUID) -> BloodhoundDomain:
    row = (db.query(BloodhoundDomain)
           .filter(BloodhoundDomain.id == domain_id).first())
    if row is None:
        raise HTTPException(status_code=404,
                            detail="BloodHound domain not found")
    return row


@router.get("/bloodhound/domains")
def list_domains(db: Session = Depends(get_db),
                 user=Depends(require_permission("bloodhound.view"))):
    _require_enabled(db, "bloodhound")
    rows = (db.query(BloodhoundDomain)
            .order_by(BloodhoundDomain.domain).all())
    return [_domain_out(r) for r in rows]


@router.post("/bloodhound/domains", status_code=201)
def create_domain(payload: dict, request: Request,
                  db: Session = Depends(get_db),
                  user=Depends(require_permission("bloodhound.run"))):
    _require_enabled(db, "bloodhound")
    values = _validate_domain_payload(db, payload or {})
    row = BloodhoundDomain(created_by=getattr(user, "id", None),
                           **values)
    db.add(row)
    db.commit()
    db.refresh(row)
    audit_svc.write_audit(
        db, action="bloodhound_domain_created", component="bloodhound",
        description=f"BloodHound domain {row.domain} added "
                    f"(DC {row.dc_ip or row.dc_host})",
        user=user,
        ip_address=request.client.host if request.client else None)
    return _domain_out(row)


@router.patch("/bloodhound/domains/{domain_id}")
def update_domain(domain_id: uuid.UUID, payload: dict, request: Request,
                  db: Session = Depends(get_db),
                  user=Depends(require_permission("bloodhound.run"))):
    _require_enabled(db, "bloodhound")
    row = _get_domain(db, domain_id)
    values = _validate_domain_payload(db, payload or {}, existing=row)
    for key, value in values.items():
        setattr(row, key, value)
    db.commit()
    db.refresh(row)
    audit_svc.write_audit(
        db, action="bloodhound_domain_updated", component="bloodhound",
        description=f"BloodHound domain {row.domain} updated",
        user=user,
        ip_address=request.client.host if request.client else None)
    return _domain_out(row)


@router.delete("/bloodhound/domains/{domain_id}")
def delete_domain(domain_id: uuid.UUID, request: Request,
                  db: Session = Depends(get_db),
                  user=Depends(require_permission("bloodhound.delete"))):
    _require_enabled(db, "bloodhound")
    row = _get_domain(db, domain_id)
    domain = row.domain
    db.delete(row)
    db.commit()
    audit_svc.write_audit(
        db, action="bloodhound_domain_deleted", component="bloodhound",
        description=f"BloodHound domain {domain} removed from the "
                    "domains table (graph data NOT purged)",
        user=user,
        ip_address=request.client.host if request.client else None)
    return {"status": "deleted", "domain": domain,
            "note": "Domain removed from the table only — the "
                    "BloodHound graph data was not purged and run "
                    "history was kept."}
