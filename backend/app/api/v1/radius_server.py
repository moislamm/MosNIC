"""RADIUS server API (/api/v1/radius-server/...).

1.37.0. Default OFF.
RBAC: radius_server.view (junior), .test (senior), .manage
(manager), .secrets (superadmin). Secrets are masked on read and
shown once at creation/rotation only. Test-auth is local-harness
only; it never contacts a live daemon.
"""
from __future__ import annotations

import secrets as _secrets
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import (
    RadiusAccountingSession, RadiusCertificate, RadiusClient,
    RadiusConfigVersion, RadiusGroup, RadiusGroupMember, RadiusPolicy,
    RadiusUser, User,
)
from ...permissions import refresh_role_permissions, require_permission
from ...services import radius_server as svc
from ...services.audit import write_audit
from ...services.secrets import encrypt_secret

router = APIRouter()
VIEW = require_permission("radius_server.view")
MANAGE = require_permission("radius_server.manage")
TEST = require_permission("radius_server.test")


def _err(exc: Exception):
    return HTTPException(status_code=400, detail=str(exc))


def _require_secrets(db, user):
    if "radius_server.secrets" not in set(
            refresh_role_permissions(db, user)):
        raise HTTPException(
            status_code=403,
            detail="Requires permission 'radius_server.secrets'")


def _get(db, model, row_id, label):
    try:
        uid = uuid.UUID(str(row_id))
    except ValueError:
        raise HTTPException(status_code=404, detail=f"{label} not found")
    row = db.query(model).filter_by(id=uid).first()
    if row is None:
        raise HTTPException(status_code=404, detail=f"{label} not found")
    return row


def _audit(db, user, action, description):
    write_audit(db, action=action, component="radius_server",
                description=description, user=user)


def _iso(v):
    return v.isoformat() if v else None


# --- serializers (masked) ---

def client_out(c: RadiusClient, secret_once: str | None = None) -> dict:
    out = {"id": str(c.id), "name": c.name, "ip_or_cidr": c.ip_or_cidr,
           "client_type": c.client_type, "enabled": c.enabled,
           "radsec_enabled": c.radsec_enabled,
           "description": c.description,
           "break_glass_confirmed": c.break_glass_confirmed,
           "secret_set": bool(c.secret_encrypted),
           "secret_masked": svc.MASK if c.secret_encrypted else None,
           "last_seen_at": _iso(c.last_seen_at),
           "last_auth_result": c.last_auth_result,
           "nas_setup": {
               "auth_port": 1812, "accounting_port": 1813,
               "radsec_port": 2083 if c.radsec_enabled else None,
               "shared_secret": "the secret shown once at creation/"
                                "rotation in MosNIC",
               "recommended_eap": "EAP-TLS for managed devices, "
                                  "PEAP/MS-CHAPv2 for user Wi-Fi, "
                                  "PAP only for trusted NAS/VPN",
               "warning": "Keep a local break-glass admin on this "
                          "device independent of RADIUS."}}
    if secret_once is not None:
        out["shared_secret_once"] = secret_once
    return out


def user_out(db, u: RadiusUser) -> dict:
    return {"id": str(u.id), "username": u.username,
            "display_name": u.display_name, "enabled": u.enabled,
            "expires_at": _iso(u.expires_at),
            "credential_type": u.credential_type,
            "password_set": bool(u.password_encrypted),
            "password_masked": svc.MASK if u.password_encrypted else None,
            "certificate_id": (str(u.certificate_id)
                               if u.certificate_id else None),
            "groups": [g.name for g in svc._user_groups(db, u)],
            "last_auth_at": _iso(u.last_auth_at),
            "last_auth_result": u.last_auth_result,
            "failure_count": u.failure_count,
            "credential_warning": (
                "PAP/CHAP need reversible material and MS-CHAPv2/PEAP "
                "need NT hashes; both are stored Fernet-encrypted "
                "and masked.")}


def group_out(db, g: RadiusGroup) -> dict:
    members = (db.query(RadiusUser)
               .join(RadiusGroupMember,
                     RadiusGroupMember.user_id == RadiusUser.id)
               .filter(RadiusGroupMember.group_id == g.id)
               .order_by(RadiusUser.username).all())
    return {"id": str(g.id), "name": g.name,
            "description": g.description,
            "reply_attributes": g.reply_attributes or {},
            "members": [m.username for m in members]}


def policy_out(p: RadiusPolicy) -> dict:
    return {"id": str(p.id), "name": p.name, "priority": p.priority,
            "enabled": p.enabled, "match_username": p.match_username,
            "match_group_id": str(p.match_group_id) if p.match_group_id else None,
            "match_client_id": str(p.match_client_id) if p.match_client_id else None,
            "match_client_type": p.match_client_type,
            "match_ssid": p.match_ssid, "match_mac": p.match_mac,
            "match_auth_type": p.match_auth_type,
            "time_start": p.time_start, "time_end": p.time_end,
            "outcome": p.outcome, "vlan_id": p.vlan_id,
            "vlan_name": p.vlan_name, "filter_id": p.filter_id,
            "session_timeout": p.session_timeout,
            "idle_timeout": p.idle_timeout,
            "reply_attributes": p.reply_attributes or {}}


def cert_out(c: RadiusCertificate) -> dict:
    now = datetime.utcnow()
    days = ((c.not_after - now).days if c.not_after else None)
    return {"id": str(c.id), "name": c.name, "cert_type": c.cert_type,
            "subject": c.subject, "issuer": c.issuer, "san": c.san or [],
            "serial_number": c.serial_number,
            "fingerprint_sha256": c.fingerprint_sha256,
            "not_before": _iso(c.not_before), "not_after": _iso(c.not_after),
            "days_remaining": days,
            "status": ("expired" if c.not_after and c.not_after < now
                       and c.status == "active" else c.status),
            "has_private_key": bool(c.private_key_encrypted),
            "revoked_at": _iso(c.revoked_at),
            "revocation_reason": c.revocation_reason}


# --- status / enable ---

class StatusIn(BaseModel):
    enabled: bool | None = None
    auth_methods: dict | None = None
    accounting_retention_days: int | None = None


@router.get("/radius-server/status")
def get_status(db: Session = Depends(get_db), user: User = Depends(VIEW)):
    return svc.status_summary(db)


@router.put("/radius-server/status")
def put_status(body: StatusIn, db: Session = Depends(get_db),
               user: User = Depends(MANAGE)):
    state = svc.get_or_create_state(db)
    if body.auth_methods is not None:
        unknown = set(body.auth_methods) - set(svc.AUTH_METHODS)
        if unknown:
            raise HTTPException(status_code=400,
                                detail=f"unknown auth methods: {sorted(unknown)}")
        state.auth_methods = {**svc.DEFAULT_METHODS,
                              **(state.auth_methods or {}),
                              **{k: bool(v) for k, v in
                                 body.auth_methods.items()}}
    if body.accounting_retention_days is not None:
        if not 1 <= body.accounting_retention_days <= 3650:
            raise HTTPException(status_code=400,
                                detail="retention must be 1-3650 days")
        state.accounting_retention_days = body.accounting_retention_days
    if body.enabled is not None and body.enabled != state.enabled:
        state.enabled = body.enabled
        state.running_state = ("desired_enabled_not_started"
                               if body.enabled else "not_started")
        _audit(db, user,
               "radius_server.enable" if body.enabled
               else "radius_server.disable",
               "RADIUS server desired state set to "
               + ("enabled (ports publish only via compose profile "
                  "+ recreate)" if body.enabled else "disabled"))
    db.commit()
    out = svc.status_summary(db)
    if state.enabled:
        out["enable_instructions"] = (
            "Desired state is enabled, but no ports are published "
            "yet. Start the profile service on the host: "
            "docker compose --profile radius up -d mosnic-radius "
            "(publishes UDP 1812/1813 on HOST_LAN_IP only). Confirm "
            "local break-glass admin on every NAS first, and never "
            "WAN-forward RADIUS.")
    return out


# --- clients ---

class ClientIn(BaseModel):
    name: str
    ip_or_cidr: str
    client_type: str = "generic"
    shared_secret: str | None = None
    generate_secret: bool = False
    enabled: bool = True
    radsec_enabled: bool = False
    description: str | None = None
    break_glass_confirmed: bool = False


@router.get("/radius-server/clients")
def list_clients(q: str | None = Query(None),
                 db: Session = Depends(get_db), user: User = Depends(VIEW)):
    rows = db.query(RadiusClient).order_by(RadiusClient.name).all()
    if q:
        rows = [r for r in rows if q.lower() in r.name.lower()
                or q in r.ip_or_cidr]
    return {"clients": [client_out(r) for r in rows]}


@router.post("/radius-server/clients", status_code=201)
def create_client(body: ClientIn, db: Session = Depends(get_db),
                  user: User = Depends(MANAGE)):
    _require_secrets(db, user)
    try:
        name = svc.validate_safe_name(body.name)
        ip = svc.validate_ip_or_cidr(body.ip_or_cidr)
        if body.client_type not in svc.CLIENT_TYPES:
            raise svc.RadiusValidationError(
                f"client_type must be one of {sorted(svc.CLIENT_TYPES)}")
        secret = body.shared_secret or (
            _secrets.token_urlsafe(24) if body.generate_secret else None)
        if not secret:
            raise svc.RadiusValidationError(
                "provide shared_secret or generate_secret=true")
        svc.validate_secret(secret)
    except svc.RadiusValidationError as e:
        raise _err(e)
    if db.query(RadiusClient).filter_by(name=name).first():
        raise HTTPException(status_code=409, detail="client name exists")
    row = RadiusClient(name=name, ip_or_cidr=ip,
                       client_type=body.client_type,
                       secret_encrypted=encrypt_secret(secret),
                       enabled=body.enabled,
                       radsec_enabled=body.radsec_enabled,
                       description=body.description,
                       break_glass_confirmed=body.break_glass_confirmed)
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit(db, user, "radius_server.client.create",
           f"RADIUS NAS client {name} created ({ip})")
    return client_out(row, secret_once=secret)


@router.put("/radius-server/clients/{client_id}")
def update_client(client_id: str, body: ClientIn,
                  db: Session = Depends(get_db),
                  user: User = Depends(MANAGE)):
    row = _get(db, RadiusClient, client_id, "client")
    try:
        row.name = svc.validate_safe_name(body.name)
        row.ip_or_cidr = svc.validate_ip_or_cidr(body.ip_or_cidr)
        if body.client_type not in svc.CLIENT_TYPES:
            raise svc.RadiusValidationError("unknown client_type")
    except svc.RadiusValidationError as e:
        raise _err(e)
    row.client_type = body.client_type
    row.enabled = body.enabled
    row.radsec_enabled = body.radsec_enabled
    row.description = body.description
    row.break_glass_confirmed = body.break_glass_confirmed
    secret_once = None
    if body.shared_secret or body.generate_secret:
        _require_secrets(db, user)
        secret_once = body.shared_secret or _secrets.token_urlsafe(24)
        try:
            svc.validate_secret(secret_once)
        except svc.RadiusValidationError as e:
            raise _err(e)
        row.secret_encrypted = encrypt_secret(secret_once)
        _audit(db, user, "radius_server.client.rotate_secret",
               f"RADIUS NAS client {row.name} secret rotated")
    db.commit()
    _audit(db, user, "radius_server.client.update",
           f"RADIUS NAS client {row.name} updated")
    return client_out(row, secret_once=secret_once)


@router.delete("/radius-server/clients/{client_id}")
def delete_client(client_id: str, db: Session = Depends(get_db),
                  user: User = Depends(MANAGE)):
    row = _get(db, RadiusClient, client_id, "client")
    name = row.name
    db.delete(row)
    db.commit()
    _audit(db, user, "radius_server.client.delete",
           f"RADIUS NAS client {name} deleted")
    return {"ok": True}


# --- users ---

class RadiusUserIn(BaseModel):
    username: str
    display_name: str | None = None
    enabled: bool = True
    expires_at: datetime | None = None
    password: str | None = None
    groups: list[str] = []


def _sync_memberships(db, user_row, group_names):
    db.query(RadiusGroupMember).filter_by(user_id=user_row.id).delete()
    for name in group_names or []:
        g = db.query(RadiusGroup).filter_by(name=name).first()
        if g is None:
            raise HTTPException(status_code=400,
                                detail=f"unknown group: {name}")
        db.add(RadiusGroupMember(group_id=g.id, user_id=user_row.id))


@router.get("/radius-server/users")
def list_users(q: str | None = Query(None),
               db: Session = Depends(get_db), user: User = Depends(VIEW)):
    rows = db.query(RadiusUser).order_by(RadiusUser.username).all()
    if q:
        rows = [r for r in rows if q.lower() in r.username.lower()]
    return {"users": [user_out(db, r) for r in rows]}


@router.post("/radius-server/users", status_code=201)
def create_user(body: RadiusUserIn, db: Session = Depends(get_db),
                user: User = Depends(MANAGE)):
    try:
        username = svc.validate_username(body.username)
    except svc.RadiusValidationError as e:
        raise _err(e)
    if db.query(RadiusUser).filter_by(username=username).first():
        raise HTTPException(status_code=409, detail="username exists")
    row = RadiusUser(username=username, display_name=body.display_name,
                     enabled=body.enabled, expires_at=body.expires_at)
    if body.password:
        _require_secrets(db, user)
        try:
            svc.set_user_password(row, body.password)
        except svc.RadiusValidationError as e:
            raise _err(e)
    db.add(row)
    db.flush()
    _sync_memberships(db, row, body.groups)
    db.commit()
    db.refresh(row)
    _audit(db, user, "radius_server.user.create",
           f"RADIUS user {username} created")
    return user_out(db, row)


@router.put("/radius-server/users/{user_id}")
def update_user(user_id: str, body: RadiusUserIn,
                db: Session = Depends(get_db),
                user: User = Depends(MANAGE)):
    row = _get(db, RadiusUser, user_id, "user")
    try:
        row.username = svc.validate_username(body.username)
    except svc.RadiusValidationError as e:
        raise _err(e)
    row.display_name = body.display_name
    row.enabled = body.enabled
    row.expires_at = body.expires_at
    if body.password:
        _require_secrets(db, user)
        try:
            svc.set_user_password(row, body.password)
        except svc.RadiusValidationError as e:
            raise _err(e)
        _audit(db, user, "radius_server.user.password",
               f"RADIUS user {row.username} password set/rotated")
    _sync_memberships(db, row, body.groups)
    db.commit()
    _audit(db, user, "radius_server.user.update",
           f"RADIUS user {row.username} updated")
    return user_out(db, row)


@router.delete("/radius-server/users/{user_id}")
def delete_user(user_id: str, db: Session = Depends(get_db),
                user: User = Depends(MANAGE)):
    row = _get(db, RadiusUser, user_id, "user")
    name = row.username
    db.delete(row)
    db.commit()
    _audit(db, user, "radius_server.user.delete",
           f"RADIUS user {name} deleted")
    return {"ok": True}


# --- groups ---

class GroupIn(BaseModel):
    name: str
    description: str | None = None
    reply_attributes: dict = {}


@router.get("/radius-server/groups")
def list_groups(db: Session = Depends(get_db), user: User = Depends(VIEW)):
    rows = db.query(RadiusGroup).order_by(RadiusGroup.name).all()
    return {"groups": [group_out(db, r) for r in rows]}


@router.post("/radius-server/groups", status_code=201)
def create_group(body: GroupIn, db: Session = Depends(get_db),
                 user: User = Depends(MANAGE)):
    try:
        name = svc.validate_safe_name(body.name)
        attrs = svc.validate_reply_attributes(body.reply_attributes)
    except svc.RadiusValidationError as e:
        raise _err(e)
    if db.query(RadiusGroup).filter_by(name=name).first():
        raise HTTPException(status_code=409, detail="group name exists")
    row = RadiusGroup(name=name, description=body.description,
                      reply_attributes=attrs)
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit(db, user, "radius_server.group.create",
           f"RADIUS group {name} created")
    return group_out(db, row)


@router.put("/radius-server/groups/{group_id}")
def update_group(group_id: str, body: GroupIn,
                 db: Session = Depends(get_db),
                 user: User = Depends(MANAGE)):
    row = _get(db, RadiusGroup, group_id, "group")
    try:
        row.name = svc.validate_safe_name(body.name)
        row.reply_attributes = svc.validate_reply_attributes(
            body.reply_attributes)
    except svc.RadiusValidationError as e:
        raise _err(e)
    row.description = body.description
    db.commit()
    _audit(db, user, "radius_server.group.update",
           f"RADIUS group {row.name} updated")
    return group_out(db, row)


@router.delete("/radius-server/groups/{group_id}")
def delete_group(group_id: str, db: Session = Depends(get_db),
                 user: User = Depends(MANAGE)):
    row = _get(db, RadiusGroup, group_id, "group")
    name = row.name
    db.delete(row)
    db.commit()
    _audit(db, user, "radius_server.group.delete",
           f"RADIUS group {name} deleted")
    return {"ok": True}


# --- policies ---

class PolicyIn(BaseModel):
    name: str
    priority: int = 100
    enabled: bool = True
    match_username: str | None = None
    match_group_id: str | None = None
    match_client_id: str | None = None
    match_client_type: str | None = None
    match_ssid: str | None = None
    match_mac: str | None = None
    match_auth_type: str | None = None
    time_start: str | None = None
    time_end: str | None = None
    outcome: str = "reject"
    vlan_id: int | None = None
    vlan_name: str | None = None
    filter_id: str | None = None
    session_timeout: int | None = None
    idle_timeout: int | None = None
    reply_attributes: dict = {}


def _apply_policy(row, body: PolicyIn):
    row.name = svc.validate_safe_name(body.name)
    if body.outcome not in ("accept", "reject"):
        raise svc.RadiusValidationError("outcome must be accept or reject")
    if body.vlan_id is not None and not 1 <= body.vlan_id <= 4094:
        raise svc.RadiusValidationError("vlan_id must be 1-4094")
    for t in (body.time_start, body.time_end):
        if t and not svc._TIME_RE.match(t):
            raise svc.RadiusValidationError("times must be HH:MM")
    if body.match_mac and not svc._MAC_RE.match(body.match_mac):
        raise svc.RadiusValidationError("match_mac must be a MAC address")
    if body.match_ssid:
        svc.validate_safe_name(body.match_ssid, "match_ssid")
    if body.filter_id:
        svc.validate_safe_name(body.filter_id, "filter_id")
    row.priority = body.priority
    row.enabled = body.enabled
    row.match_username = body.match_username
    row.match_group_id = (uuid.UUID(body.match_group_id)
                          if body.match_group_id else None)
    row.match_client_id = (uuid.UUID(body.match_client_id)
                           if body.match_client_id else None)
    row.match_client_type = body.match_client_type
    row.match_ssid = body.match_ssid
    row.match_mac = body.match_mac
    row.match_auth_type = body.match_auth_type
    row.time_start, row.time_end = body.time_start, body.time_end
    row.outcome = body.outcome
    row.vlan_id, row.vlan_name = body.vlan_id, body.vlan_name
    row.filter_id = body.filter_id
    row.session_timeout = body.session_timeout
    row.idle_timeout = body.idle_timeout
    row.reply_attributes = svc.validate_reply_attributes(
        body.reply_attributes)


@router.get("/radius-server/policies")
def list_policies(db: Session = Depends(get_db),
                  user: User = Depends(VIEW)):
    rows = (db.query(RadiusPolicy)
            .order_by(RadiusPolicy.priority, RadiusPolicy.name).all())
    return {"policies": [policy_out(r) for r in rows],
            "default_outcome": "reject"}


@router.post("/radius-server/policies", status_code=201)
def create_policy(body: PolicyIn, db: Session = Depends(get_db),
                  user: User = Depends(MANAGE)):
    row = RadiusPolicy(name="pending")
    try:
        _apply_policy(row, body)
    except (svc.RadiusValidationError, ValueError) as e:
        raise _err(e)
    if db.query(RadiusPolicy).filter_by(name=row.name).first():
        raise HTTPException(status_code=409, detail="policy name exists")
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit(db, user, "radius_server.policy.create",
           f"RADIUS policy {row.name} created")
    return policy_out(row)


@router.put("/radius-server/policies/{policy_id}")
def update_policy(policy_id: str, body: PolicyIn,
                  db: Session = Depends(get_db),
                  user: User = Depends(MANAGE)):
    row = _get(db, RadiusPolicy, policy_id, "policy")
    try:
        _apply_policy(row, body)
    except (svc.RadiusValidationError, ValueError) as e:
        raise _err(e)
    db.commit()
    _audit(db, user, "radius_server.policy.update",
           f"RADIUS policy {row.name} updated")
    return policy_out(row)


@router.delete("/radius-server/policies/{policy_id}")
def delete_policy(policy_id: str, db: Session = Depends(get_db),
                  user: User = Depends(MANAGE)):
    row = _get(db, RadiusPolicy, policy_id, "policy")
    name = row.name
    db.delete(row)
    db.commit()
    _audit(db, user, "radius_server.policy.delete",
           f"RADIUS policy {name} deleted")
    return {"ok": True}


# --- certificates ---

class CertCreateIn(BaseModel):
    name: str
    cert_type: str
    common_name: str
    days: int = 365
    san_dns: list[str] = []


class CertImportIn(BaseModel):
    name: str
    cert_type: str
    certificate_pem: str
    private_key_pem: str | None = None


@router.get("/radius-server/certificates")
def list_certs(db: Session = Depends(get_db), user: User = Depends(VIEW)):
    rows = (db.query(RadiusCertificate)
            .order_by(RadiusCertificate.name).all())
    return {"certificates": [cert_out(r) for r in rows]}


@router.post("/radius-server/certificates", status_code=201)
def create_cert(body: CertCreateIn, db: Session = Depends(get_db),
                user: User = Depends(MANAGE)):
    _require_secrets(db, user)
    if db.query(RadiusCertificate).filter_by(name=body.name).first():
        raise HTTPException(status_code=409, detail="certificate name exists")
    try:
        row = svc.create_certificate(
            db, name=body.name, cert_type=body.cert_type,
            common_name=body.common_name, days=body.days,
            san_dns=body.san_dns)
    except svc.RadiusValidationError as e:
        raise _err(e)
    _audit(db, user, "radius_server.certificate.create",
           f"RADIUS {body.cert_type} certificate {body.name} created")
    return cert_out(row)


@router.post("/radius-server/certificates/import", status_code=201)
def import_cert(body: CertImportIn, db: Session = Depends(get_db),
                user: User = Depends(MANAGE)):
    _require_secrets(db, user)
    if db.query(RadiusCertificate).filter_by(name=body.name).first():
        raise HTTPException(status_code=409, detail="certificate name exists")
    try:
        row = svc.import_certificate(
            db, name=body.name, cert_type=body.cert_type,
            certificate_pem=body.certificate_pem,
            private_key_pem=body.private_key_pem)
    except svc.RadiusValidationError as e:
        raise _err(e)
    _audit(db, user, "radius_server.certificate.import",
           f"RADIUS {body.cert_type} certificate {body.name} imported")
    return cert_out(row)


@router.post("/radius-server/certificates/{cert_id}/revoke")
def revoke_cert(cert_id: str, db: Session = Depends(get_db),
                user: User = Depends(MANAGE)):
    row = _get(db, RadiusCertificate, cert_id, "certificate")
    row.status = "revoked"
    row.revoked_at = datetime.utcnow()
    db.commit()
    _audit(db, user, "radius_server.certificate.revoke",
           f"RADIUS certificate {row.name} revoked")
    return cert_out(row)


@router.delete("/radius-server/certificates/{cert_id}")
def delete_cert(cert_id: str, db: Session = Depends(get_db),
                user: User = Depends(MANAGE)):
    row = _get(db, RadiusCertificate, cert_id, "certificate")
    name = row.name
    db.delete(row)
    db.commit()
    _audit(db, user, "radius_server.certificate.delete",
           f"RADIUS certificate {name} deleted")
    return {"ok": True}


# --- test / simulate / accounting / sessions / config ---

class TestAuthIn(BaseModel):
    username: str
    password: str
    client_name: str | None = None
    client_ip: str | None = None
    ssid: str | None = None
    mac: str | None = None
    auth_type: str = "pap"


@router.post("/radius-server/test-auth")
def test_auth(body: TestAuthIn, db: Session = Depends(get_db),
              user: User = Depends(TEST)):
    result = svc.test_auth(db, username=body.username,
                           password=body.password,
                           client_name=body.client_name,
                           client_ip=body.client_ip, ssid=body.ssid,
                           mac=body.mac, auth_type=body.auth_type)
    _audit(db, user, "radius_server.test_auth",
           f"RADIUS local test-auth for {body.username}: "
           f"{result['result']}")
    return result


class SimulateIn(BaseModel):
    username: str | None = None
    client_name: str | None = None
    client_type: str | None = None
    ssid: str | None = None
    mac: str | None = None
    auth_type: str | None = None


@router.post("/radius-server/simulate")
def simulate(body: SimulateIn, db: Session = Depends(get_db),
             user: User = Depends(TEST)):
    client = (db.query(RadiusClient).filter_by(name=body.client_name)
              .first() if body.client_name else None)
    return svc.evaluate_policy(
        db, username=body.username, client=client,
        client_type=body.client_type, ssid=body.ssid, mac=body.mac,
        auth_type=body.auth_type)


@router.post("/radius-server/accounting/ingest")
def accounting_ingest(body: dict, db: Session = Depends(get_db),
                      user: User = Depends(MANAGE)):
    try:
        return svc.ingest_accounting(db, body)
    except (svc.RadiusValidationError, ValueError) as e:
        raise _err(e)


@router.get("/radius-server/sessions")
def list_sessions(q: str | None = Query(None),
                  db: Session = Depends(get_db),
                  user: User = Depends(VIEW)):
    rows = (db.query(RadiusAccountingSession)
            .order_by(RadiusAccountingSession.last_event_at.desc())
            .limit(500).all())
    if q:
        rows = [r for r in rows if q.lower() in (r.username or "").lower()
                or q.lower() in r.nas_identifier.lower()]
    return {"sessions": [{
        "id": str(r.id), "nas_identifier": r.nas_identifier,
        "session_id": r.session_id, "username": r.username,
        "calling_station_id": r.calling_station_id,
        "called_station_id": r.called_station_id,
        "framed_ip": r.framed_ip, "status": r.status,
        "started_at": _iso(r.started_at),
        "last_event_at": _iso(r.last_event_at),
        "stopped_at": _iso(r.stopped_at),
        "input_octets": r.input_octets,
        "output_octets": r.output_octets,
        "terminate_cause": r.terminate_cause,
        "source": r.source} for r in rows]}


@router.get("/radius-server/config/preview")
def config_preview(db: Session = Depends(get_db),
                   user: User = Depends(VIEW)):
    bundle = svc.generate_bundle(db)
    return {"bundle_hash": svc.bundle_hash(bundle),
            "files": svc.redact_bundle(bundle),
            "note": "Secrets are redacted in this preview; the real "
                    "bundle is written mode 0600 and never returned."}


@router.post("/radius-server/config/promote")
def config_promote(db: Session = Depends(get_db),
                   user: User = Depends(MANAGE)):
    version = svc.stage_and_promote(db, actor_id=user.id)
    _audit(db, user, "radius_server.config.promote",
           f"RADIUS config {version.status} "
           f"({version.validation_status}, hash "
           f"{version.bundle_hash[:12]})")
    return {"id": str(version.id), "status": version.status,
            "bundle_hash": version.bundle_hash,
            "validation_status": version.validation_status,
            "validation_detail": version.validation_detail}


@router.post("/radius-server/config/rollback")
def config_rollback(db: Session = Depends(get_db),
                    user: User = Depends(MANAGE)):
    result = svc.rollback(db)
    _audit(db, user, "radius_server.config.rollback",
           f"RADIUS config rollback: {result['detail']}")
    return result


@router.get("/radius-server/config/versions")
def config_versions(db: Session = Depends(get_db),
                    user: User = Depends(VIEW)):
    rows = (db.query(RadiusConfigVersion)
            .order_by(RadiusConfigVersion.created_at.desc())
            .limit(50).all())
    return {"versions": [{
        "id": str(r.id), "bundle_hash": r.bundle_hash,
        "status": r.status, "validation_status": r.validation_status,
        "validation_detail": r.validation_detail,
        "created_at": _iso(r.created_at),
        "promoted_at": _iso(r.promoted_at)} for r in rows]}
