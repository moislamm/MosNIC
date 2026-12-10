"""TACACS+ server API (/api/v1/tacacs-server/...). 1.38.0.

RBAC: tacacs.view / manage_users / manage_clients / manage_policies /
manage_service / view_accounting / export_accounting. Secrets are
write-only/masked; client secrets shown once at create/rotate.
Default OFF; enabling publishes no listener by itself.
"""
from __future__ import annotations

import csv
import io
import secrets as _secrets
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import (
    TacacsAvProfile, TacacsClient, TacacsClientGroup, TacacsCommandPolicy,
    TacacsConfigVersion, TacacsEvent, TacacsGroup, TacacsUser,
    TacacsUserGroup, User,
)
from ...permissions import require_permission
from ...services import tacacs_server as svc
from ...services.audit import write_audit
from ...services.secrets import encrypt_secret, secret_fingerprint
from ...services.secrets import decrypt_secret

router = APIRouter()
VIEW = require_permission("tacacs.view")
USERS = require_permission("tacacs.manage_users")
CLIENTS = require_permission("tacacs.manage_clients")
POLICIES = require_permission("tacacs.manage_policies")
SERVICE = require_permission("tacacs.manage_service")
ACCT = require_permission("tacacs.view_accounting")
EXPORT = require_permission("tacacs.export_accounting")


def _err(e):
    return HTTPException(status_code=400, detail=str(e))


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
    write_audit(db, action=action, component="tacacs_server",
                description=description, user=user)


def _iso(v):
    return v.isoformat() if v else None


def _uuid_or_none(v):
    return uuid.UUID(v) if v else None


# --- serializers (masked) ---

def user_out(db, u):
    eff = svc.effective_policy(db, u)
    return {"id": str(u.id), "username": u.username,
            "display_name": u.display_name, "description": u.description,
            "enabled": u.enabled, "password_set": bool(u.password_hash),
            "password_masked": svc.MASK if u.password_hash else None,
            "enable_password_set": bool(u.enable_password_hash),
            "groups": [g.name for g in svc._user_groups(db, u)],
            "primary_group": eff["primary_group"],
            "privilege_level": u.privilege_level,
            "effective_privilege_level": eff["privilege_level"],
            "effective_av_pairs": eff["av_pairs"],
            "command_policy": eff["command_policy"],
            "av_profile": eff["av_profile"],
            "valid_from": _iso(u.valid_from),
            "valid_until": _iso(u.valid_until),
            "last_auth_at": _iso(u.last_auth_at),
            "last_auth_result": u.last_auth_result,
            "failure_count": u.failure_count}


def group_out(g):
    return {"id": str(g.id), "name": g.name,
            "description": g.description, "enabled": g.enabled,
            "privilege_level": g.privilege_level,
            "av_profile_id": str(g.av_profile_id) if g.av_profile_id else None,
            "command_policy_id": (str(g.command_policy_id)
                                  if g.command_policy_id else None),
            "allowed_client_group_ids": g.allowed_client_group_ids or [],
            "session_timeout": g.session_timeout,
            "idle_timeout": g.idle_timeout}


def client_out(c, secret_once=None):
    plain = decrypt_secret(c.secret_encrypted)
    out = {"id": str(c.id), "name": c.name, "ip_or_cidr": c.ip_or_cidr,
           "description": c.description, "enabled": c.enabled,
           "client_group_id": (str(c.client_group_id)
                               if c.client_group_id else None),
           "inventory_device_id": (str(c.inventory_device_id)
                                   if c.inventory_device_id else None),
           "allowed_group_ids": c.allowed_group_ids or [],
           "break_glass_confirmed": c.break_glass_confirmed,
           "secret_set": bool(c.secret_encrypted),
           "secret_masked": svc.MASK if c.secret_encrypted else None,
           "secret_fingerprint": (secret_fingerprint(plain)
                                  if plain else None),
           "secret_rotated_at": _iso(c.secret_rotated_at),
           "last_seen_at": _iso(c.last_seen_at),
           "last_auth_result": c.last_auth_result,
           "device_setup_example": (
               "Example only — adapt/test in a maintenance window, "
               "keep local break-glass: tacacs server MOSNIC / "
               "address ipv4 <mosnic-host> / key <secret shown once> / "
               "aaa authentication login default group tacacs+ local / "
               "aaa authorization exec default group tacacs+ local / "
               "aaa authorization commands 15 default group tacacs+ local / "
               "aaa accounting exec default start-stop group tacacs+ / "
               "aaa accounting commands 15 default start-stop group tacacs+")}
    if secret_once is not None:
        out["shared_secret_once"] = secret_once
    return out


def policy_out(p):
    return {"id": str(p.id), "name": p.name,
            "description": p.description, "enabled": p.enabled,
            "default_action": p.default_action, "rules": p.rules or []}


def av_out(a):
    return {"id": str(a.id), "name": a.name,
            "description": a.description,
            "privilege_level": a.privilege_level,
            "av_pairs": a.av_pairs or []}


def event_out(e):
    return {"id": str(e.id), "event_type": e.event_type,
            "event_time": _iso(e.event_time), "username": e.username,
            "client_name": e.client_name,
            "source_address": e.source_address,
            "session_id": e.session_id, "command": e.command,
            "result": e.result, "reason": e.reason,
            "av_pairs": e.av_pairs or {}, "source": e.source}


# --- status ---

class StatusIn(BaseModel):
    enabled: bool | None = None
    bind_address: str | None = None
    port: int | None = None
    accounting_retention_days: int | None = None
    break_glass_checklist: dict | None = None


@router.get("/tacacs-server/status")
def get_status(db: Session = Depends(get_db), user: User = Depends(VIEW)):
    return svc.status_summary(db)


@router.put("/tacacs-server/status")
def put_status(body: StatusIn, db: Session = Depends(get_db),
               user: User = Depends(SERVICE)):
    state = svc.get_or_create_state(db)
    if body.port is not None:
        if not 1 <= body.port <= 65535:
            raise HTTPException(status_code=400, detail="port 1-65535")
        state.port = body.port
    if body.bind_address is not None:
        state.bind_address = body.bind_address or None
    if body.accounting_retention_days is not None:
        if not 1 <= body.accounting_retention_days <= 3650:
            raise HTTPException(status_code=400,
                                detail="retention must be 1-3650 days")
        state.accounting_retention_days = body.accounting_retention_days
    if body.break_glass_checklist is not None:
        state.break_glass_checklist = {
            k: bool(body.break_glass_checklist.get(k))
            for k in svc.BREAK_GLASS_ITEMS}
    if body.enabled is not None and body.enabled != state.enabled:
        if body.enabled:
            checklist = state.break_glass_checklist or {}
            if not all(checklist.get(k) for k in svc.BREAK_GLASS_ITEMS):
                raise HTTPException(
                    status_code=400,
                    detail="complete the break-glass checklist before "
                           "enabling TACACS+")
        state.enabled = body.enabled
        state.running_state = ("desired_enabled_not_started"
                               if body.enabled else "not_started")
        _audit(db, user,
               "tacacs_server.enable" if body.enabled
               else "tacacs_server.disable",
               "TACACS+ server desired state set to "
               + ("enabled (listener only via compose tacacs profile)"
                  if body.enabled else "disabled"))
    db.commit()
    out = svc.status_summary(db)
    if state.enabled:
        out["enable_instructions"] = (
            "Desired state enabled, no listener yet. On the host: "
            "docker compose --profile tacacs up -d mosnic-tacacs "
            "(TCP/49 on HOST_LAN_IP only). Never WAN-forward it.")
    return out


# --- users / groups ---

class TacacsUserIn(BaseModel):
    username: str
    display_name: str | None = None
    description: str | None = None
    enabled: bool = True
    password: str | None = None
    enable_password: str | None = None
    groups: list[str] = []
    primary_group: str | None = None
    privilege_level: int | None = None
    av_profile_id: str | None = None
    command_policy_id: str | None = None
    valid_from: datetime | None = None
    valid_until: datetime | None = None


def _apply_user(db, row, body: TacacsUserIn):
    row.username = svc.validate_username(body.username)
    row.display_name = body.display_name
    row.description = body.description
    row.enabled = body.enabled
    row.privilege_level = svc.validate_privilege(body.privilege_level)
    row.av_profile_id = _uuid_or_none(body.av_profile_id)
    row.command_policy_id = _uuid_or_none(body.command_policy_id)
    row.valid_from, row.valid_until = body.valid_from, body.valid_until
    if body.password:
        row.password_hash = svc.hash_password(body.password)
    if body.enable_password:
        row.enable_password_hash = svc.hash_password(body.enable_password)


def _sync_user_groups(db, row, body: TacacsUserIn):
    db.query(TacacsUserGroup).filter_by(user_id=row.id).delete()
    primary = None
    for name in body.groups or []:
        g = db.query(TacacsGroup).filter_by(name=name).first()
        if g is None:
            raise HTTPException(status_code=400,
                                detail=f"unknown group: {name}")
        db.add(TacacsUserGroup(group_id=g.id, user_id=row.id))
        if body.primary_group == name:
            primary = g
    if body.primary_group and primary is None:
        primary = (db.query(TacacsGroup)
                   .filter_by(name=body.primary_group).first())
        if primary is None:
            raise HTTPException(status_code=400,
                                detail="unknown primary group")
        db.add(TacacsUserGroup(group_id=primary.id, user_id=row.id))
    row.primary_group_id = primary.id if primary else None


@router.get("/tacacs-server/users")
def list_users(q: str | None = Query(None),
               db: Session = Depends(get_db), user: User = Depends(VIEW)):
    rows = db.query(TacacsUser).order_by(TacacsUser.username).all()
    if q:
        rows = [r for r in rows if q.lower() in r.username.lower()]
    return {"users": [user_out(db, r) for r in rows]}


@router.post("/tacacs-server/users", status_code=201)
def create_user(body: TacacsUserIn, db: Session = Depends(get_db),
                user: User = Depends(USERS)):
    row = TacacsUser(username="pending")
    try:
        _apply_user(db, row, body)
    except (svc.TacacsValidationError, ValueError) as e:
        raise _err(e)
    if db.query(TacacsUser).filter_by(username=row.username).first():
        raise HTTPException(status_code=409, detail="username exists")
    db.add(row)
    db.flush()
    _sync_user_groups(db, row, body)
    db.commit()
    db.refresh(row)
    _audit(db, user, "tacacs_server.user.create",
           f"TACACS+ user {row.username} created")
    return user_out(db, row)


@router.put("/tacacs-server/users/{user_id}")
def update_user(user_id: str, body: TacacsUserIn,
                db: Session = Depends(get_db), user: User = Depends(USERS)):
    row = _get(db, TacacsUser, user_id, "user")
    try:
        _apply_user(db, row, body)
    except (svc.TacacsValidationError, ValueError) as e:
        raise _err(e)
    _sync_user_groups(db, row, body)
    db.commit()
    _audit(db, user, "tacacs_server.user.update",
           f"TACACS+ user {row.username} updated")
    return user_out(db, row)


@router.delete("/tacacs-server/users/{user_id}")
def delete_user(user_id: str, db: Session = Depends(get_db),
                user: User = Depends(USERS)):
    row = _get(db, TacacsUser, user_id, "user")
    name = row.username
    db.delete(row)
    db.commit()
    _audit(db, user, "tacacs_server.user.delete",
           f"TACACS+ user {name} deleted")
    return {"ok": True}


class GroupIn(BaseModel):
    name: str
    description: str | None = None
    enabled: bool = True
    privilege_level: int | None = None
    av_profile_id: str | None = None
    command_policy_id: str | None = None
    allowed_client_group_ids: list[str] = []
    session_timeout: int | None = None
    idle_timeout: int | None = None


@router.get("/tacacs-server/groups")
def list_groups(db: Session = Depends(get_db), user: User = Depends(VIEW)):
    return {"groups": [group_out(g) for g in
                       db.query(TacacsGroup).order_by(TacacsGroup.name)]}


@router.post("/tacacs-server/groups", status_code=201)
def create_group(body: GroupIn, db: Session = Depends(get_db),
                 user: User = Depends(USERS)):
    try:
        name = svc.validate_safe_name(body.name)
        priv = svc.validate_privilege(body.privilege_level)
    except svc.TacacsValidationError as e:
        raise _err(e)
    if db.query(TacacsGroup).filter_by(name=name).first():
        raise HTTPException(status_code=409, detail="group exists")
    row = TacacsGroup(
        name=name, description=body.description, enabled=body.enabled,
        privilege_level=priv,
        av_profile_id=_uuid_or_none(body.av_profile_id),
        command_policy_id=_uuid_or_none(body.command_policy_id),
        allowed_client_group_ids=body.allowed_client_group_ids,
        session_timeout=body.session_timeout,
        idle_timeout=body.idle_timeout)
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit(db, user, "tacacs_server.group.create",
           f"TACACS+ group {name} created")
    return group_out(row)


@router.put("/tacacs-server/groups/{group_id}")
def update_group(group_id: str, body: GroupIn,
                 db: Session = Depends(get_db), user: User = Depends(USERS)):
    row = _get(db, TacacsGroup, group_id, "group")
    try:
        row.name = svc.validate_safe_name(body.name)
        row.privilege_level = svc.validate_privilege(body.privilege_level)
    except svc.TacacsValidationError as e:
        raise _err(e)
    row.description, row.enabled = body.description, body.enabled
    row.av_profile_id = _uuid_or_none(body.av_profile_id)
    row.command_policy_id = _uuid_or_none(body.command_policy_id)
    row.allowed_client_group_ids = body.allowed_client_group_ids
    row.session_timeout, row.idle_timeout = (body.session_timeout,
                                             body.idle_timeout)
    db.commit()
    _audit(db, user, "tacacs_server.group.update",
           f"TACACS+ group {row.name} updated")
    return group_out(row)


@router.delete("/tacacs-server/groups/{group_id}")
def delete_group(group_id: str, db: Session = Depends(get_db),
                 user: User = Depends(USERS)):
    row = _get(db, TacacsGroup, group_id, "group")
    name = row.name
    db.delete(row)
    db.commit()
    _audit(db, user, "tacacs_server.group.delete",
           f"TACACS+ group {name} deleted")
    return {"ok": True}


# --- clients / client groups ---

class ClientGroupIn(BaseModel):
    name: str
    description: str | None = None


@router.get("/tacacs-server/client-groups")
def list_client_groups(db: Session = Depends(get_db),
                       user: User = Depends(VIEW)):
    return {"client_groups": [
        {"id": str(g.id), "name": g.name, "description": g.description}
        for g in db.query(TacacsClientGroup)
        .order_by(TacacsClientGroup.name)]}


@router.post("/tacacs-server/client-groups", status_code=201)
def create_client_group(body: ClientGroupIn,
                        db: Session = Depends(get_db),
                        user: User = Depends(CLIENTS)):
    try:
        name = svc.validate_safe_name(body.name)
    except svc.TacacsValidationError as e:
        raise _err(e)
    if db.query(TacacsClientGroup).filter_by(name=name).first():
        raise HTTPException(status_code=409, detail="client group exists")
    row = TacacsClientGroup(name=name, description=body.description)
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit(db, user, "tacacs_server.client_group.create",
           f"TACACS+ client group {name} created")
    return {"id": str(row.id), "name": row.name,
            "description": row.description}


@router.delete("/tacacs-server/client-groups/{group_id}")
def delete_client_group(group_id: str, db: Session = Depends(get_db),
                        user: User = Depends(CLIENTS)):
    row = _get(db, TacacsClientGroup, group_id, "client group")
    name = row.name
    db.delete(row)
    db.commit()
    _audit(db, user, "tacacs_server.client_group.delete",
           f"TACACS+ client group {name} deleted")
    return {"ok": True}


class ClientIn(BaseModel):
    name: str
    ip_or_cidr: str
    description: str | None = None
    shared_secret: str | None = None
    generate_secret: bool = False
    enabled: bool = True
    client_group_id: str | None = None
    inventory_device_id: str | None = None
    allowed_group_ids: list[str] = []
    break_glass_confirmed: bool = False


@router.get("/tacacs-server/clients")
def list_clients(q: str | None = Query(None),
                 db: Session = Depends(get_db), user: User = Depends(VIEW)):
    rows = db.query(TacacsClient).order_by(TacacsClient.name).all()
    if q:
        rows = [r for r in rows if q.lower() in r.name.lower()
                or q in r.ip_or_cidr]
    return {"clients": [client_out(r) for r in rows]}


@router.post("/tacacs-server/clients", status_code=201)
def create_client(body: ClientIn, db: Session = Depends(get_db),
                  user: User = Depends(CLIENTS)):
    try:
        name = svc.validate_safe_name(body.name)
        ip = svc.validate_ip_or_cidr(body.ip_or_cidr)
        secret = body.shared_secret or (
            _secrets.token_urlsafe(24) if body.generate_secret else None)
        if body.enabled and not secret:
            raise svc.TacacsValidationError(
                "an enabled client needs an explicit shared secret "
                "(provide or generate)")
        if secret:
            svc.validate_secret(secret)
    except svc.TacacsValidationError as e:
        raise _err(e)
    if db.query(TacacsClient).filter_by(name=name).first():
        raise HTTPException(status_code=409, detail="client exists")
    row = TacacsClient(
        name=name, ip_or_cidr=ip, description=body.description,
        secret_encrypted=encrypt_secret(secret) if secret else None,
        secret_rotated_at=datetime.utcnow() if secret else None,
        enabled=body.enabled,
        client_group_id=_uuid_or_none(body.client_group_id),
        inventory_device_id=_uuid_or_none(body.inventory_device_id),
        allowed_group_ids=body.allowed_group_ids,
        break_glass_confirmed=body.break_glass_confirmed)
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit(db, user, "tacacs_server.client.create",
           f"TACACS+ client {name} created ({ip})")
    return client_out(row, secret_once=secret)


@router.put("/tacacs-server/clients/{client_id}")
def update_client(client_id: str, body: ClientIn,
                  db: Session = Depends(get_db),
                  user: User = Depends(CLIENTS)):
    row = _get(db, TacacsClient, client_id, "client")
    try:
        row.name = svc.validate_safe_name(body.name)
        row.ip_or_cidr = svc.validate_ip_or_cidr(body.ip_or_cidr)
    except svc.TacacsValidationError as e:
        raise _err(e)
    row.description, row.enabled = body.description, body.enabled
    row.client_group_id = _uuid_or_none(body.client_group_id)
    row.inventory_device_id = _uuid_or_none(body.inventory_device_id)
    row.allowed_group_ids = body.allowed_group_ids
    row.break_glass_confirmed = body.break_glass_confirmed
    secret_once = None
    if body.shared_secret or body.generate_secret:
        secret_once = body.shared_secret or _secrets.token_urlsafe(24)
        try:
            svc.validate_secret(secret_once)
        except svc.TacacsValidationError as e:
            raise _err(e)
        row.secret_encrypted = encrypt_secret(secret_once)
        row.secret_rotated_at = datetime.utcnow()
        _audit(db, user, "tacacs_server.client.rotate_secret",
               f"TACACS+ client {row.name} secret rotated")
    if row.enabled and not row.secret_encrypted:
        raise HTTPException(status_code=400,
                            detail="enabled client needs a shared secret")
    db.commit()
    _audit(db, user, "tacacs_server.client.update",
           f"TACACS+ client {row.name} updated")
    return client_out(row, secret_once=secret_once)


@router.delete("/tacacs-server/clients/{client_id}")
def delete_client(client_id: str, db: Session = Depends(get_db),
                  user: User = Depends(CLIENTS)):
    row = _get(db, TacacsClient, client_id, "client")
    name = row.name
    db.delete(row)
    db.commit()
    _audit(db, user, "tacacs_server.client.delete",
           f"TACACS+ client {name} deleted")
    return {"ok": True}


# --- AV profiles / command policies ---

class AvIn(BaseModel):
    name: str
    description: str | None = None
    privilege_level: int = 1
    av_pairs: list[dict] = []


@router.get("/tacacs-server/av-profiles")
def list_av(db: Session = Depends(get_db), user: User = Depends(VIEW)):
    return {"av_profiles": [av_out(a) for a in db.query(TacacsAvProfile)
                            .order_by(TacacsAvProfile.name)],
            "catalogue": sorted(svc.AV_CATALOGUE)}


@router.post("/tacacs-server/av-profiles", status_code=201)
def create_av(body: AvIn, db: Session = Depends(get_db),
              user: User = Depends(POLICIES)):
    try:
        row = TacacsAvProfile(
            name=svc.validate_safe_name(body.name),
            description=body.description,
            privilege_level=svc.validate_privilege(body.privilege_level),
            av_pairs=svc.validate_av_pairs(body.av_pairs))
    except svc.TacacsValidationError as e:
        raise _err(e)
    if db.query(TacacsAvProfile).filter_by(name=row.name).first():
        raise HTTPException(status_code=409, detail="AV profile exists")
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit(db, user, "tacacs_server.av_profile.create",
           f"TACACS+ AV profile {row.name} created")
    return av_out(row)


@router.put("/tacacs-server/av-profiles/{profile_id}")
def update_av(profile_id: str, body: AvIn, db: Session = Depends(get_db),
              user: User = Depends(POLICIES)):
    row = _get(db, TacacsAvProfile, profile_id, "AV profile")
    try:
        row.name = svc.validate_safe_name(body.name)
        row.privilege_level = svc.validate_privilege(body.privilege_level)
        row.av_pairs = svc.validate_av_pairs(body.av_pairs)
    except svc.TacacsValidationError as e:
        raise _err(e)
    row.description = body.description
    db.commit()
    _audit(db, user, "tacacs_server.av_profile.update",
           f"TACACS+ AV profile {row.name} updated")
    return av_out(row)


@router.delete("/tacacs-server/av-profiles/{profile_id}")
def delete_av(profile_id: str, db: Session = Depends(get_db),
              user: User = Depends(POLICIES)):
    row = _get(db, TacacsAvProfile, profile_id, "AV profile")
    name = row.name
    db.delete(row)
    db.commit()
    _audit(db, user, "tacacs_server.av_profile.delete",
           f"TACACS+ AV profile {name} deleted")
    return {"ok": True}


class PolicyIn(BaseModel):
    name: str
    description: str | None = None
    enabled: bool = True
    default_action: str = "deny"
    rules: list[dict] = []


@router.get("/tacacs-server/command-policies")
def list_policies(db: Session = Depends(get_db),
                  user: User = Depends(VIEW)):
    return {"command_policies": [
                policy_out(p) for p in db.query(TacacsCommandPolicy)
                .order_by(TacacsCommandPolicy.name)],
            "templates": svc.COMMAND_TEMPLATES}


@router.post("/tacacs-server/command-policies", status_code=201)
def create_policy(body: PolicyIn, db: Session = Depends(get_db),
                  user: User = Depends(POLICIES)):
    if body.default_action not in ("allow", "deny"):
        raise HTTPException(status_code=400,
                            detail="default_action allow|deny")
    try:
        row = TacacsCommandPolicy(
            name=svc.validate_safe_name(body.name),
            description=body.description, enabled=body.enabled,
            default_action=body.default_action,
            rules=svc.validate_rules(body.rules))
    except svc.TacacsValidationError as e:
        raise _err(e)
    if db.query(TacacsCommandPolicy).filter_by(name=row.name).first():
        raise HTTPException(status_code=409, detail="policy exists")
    db.add(row)
    db.commit()
    db.refresh(row)
    _audit(db, user, "tacacs_server.policy.create",
           f"TACACS+ command policy {row.name} created")
    return policy_out(row)


@router.put("/tacacs-server/command-policies/{policy_id}")
def update_policy(policy_id: str, body: PolicyIn,
                  db: Session = Depends(get_db),
                  user: User = Depends(POLICIES)):
    row = _get(db, TacacsCommandPolicy, policy_id, "policy")
    if body.default_action not in ("allow", "deny"):
        raise HTTPException(status_code=400,
                            detail="default_action allow|deny")
    try:
        row.name = svc.validate_safe_name(body.name)
        row.rules = svc.validate_rules(body.rules)
    except svc.TacacsValidationError as e:
        raise _err(e)
    row.description, row.enabled = body.description, body.enabled
    row.default_action = body.default_action
    db.commit()
    _audit(db, user, "tacacs_server.policy.update",
           f"TACACS+ command policy {row.name} updated")
    return policy_out(row)


@router.delete("/tacacs-server/command-policies/{policy_id}")
def delete_policy(policy_id: str, db: Session = Depends(get_db),
                  user: User = Depends(POLICIES)):
    row = _get(db, TacacsCommandPolicy, policy_id, "policy")
    name = row.name
    db.delete(row)
    db.commit()
    _audit(db, user, "tacacs_server.policy.delete",
           f"TACACS+ command policy {name} deleted")
    return {"ok": True}


# --- simulate / harness / config / events ---

class SimulateIn(BaseModel):
    username: str | None = None
    client_name: str | None = None
    command: str | None = None


@router.post("/tacacs-server/simulate")
def simulate(body: SimulateIn, db: Session = Depends(get_db),
             user: User = Depends(VIEW)):
    return svc.simulate(db, username=body.username,
                        client_name=body.client_name,
                        command=body.command)


class HarnessIn(BaseModel):
    username: str
    password: str
    source_ip: str | None = None
    command: str | None = None


@router.post("/tacacs-server/test-auth")
def test_auth(body: HarnessIn, db: Session = Depends(get_db),
              user: User = Depends(SERVICE)):
    result = svc.harness_auth(db, username=body.username,
                              password=body.password,
                              source_ip=body.source_ip,
                              command=body.command)
    _audit(db, user, "tacacs_server.test_auth",
           f"TACACS+ local harness auth for {body.username}: "
           f"{result['result']}")
    return result


@router.get("/tacacs-server/config/preview")
def config_preview(db: Session = Depends(get_db),
                   user: User = Depends(VIEW)):
    try:
        text = svc.generate_config(db)
    except svc.TacacsValidationError as e:
        raise _err(e)
    return {"summary": svc.redacted_summary(db, text),
            "note": "Raw config contains secrets and is never returned."}


@router.post("/tacacs-server/config/promote")
def config_promote(db: Session = Depends(get_db),
                   user: User = Depends(SERVICE)):
    version = svc.stage_and_promote(db, actor_id=user.id)
    _audit(db, user, "tacacs_server.config.promote",
           f"TACACS+ config {version.status} "
           f"({version.validation_status}, hash "
           f"{version.config_hash[:12]})")
    return {"id": str(version.id), "status": version.status,
            "config_hash": version.config_hash,
            "validation_status": version.validation_status,
            "validation_detail": version.validation_detail}


@router.post("/tacacs-server/config/rollback")
def config_rollback(db: Session = Depends(get_db),
                    user: User = Depends(SERVICE)):
    result = svc.rollback(db)
    _audit(db, user, "tacacs_server.config.rollback",
           f"TACACS+ config rollback: {result['detail']}")
    return result


@router.get("/tacacs-server/config/versions")
def config_versions(db: Session = Depends(get_db),
                    user: User = Depends(VIEW)):
    rows = (db.query(TacacsConfigVersion)
            .order_by(TacacsConfigVersion.created_at.desc())
            .limit(50).all())
    return {"versions": [{
        "id": str(r.id), "config_hash": r.config_hash,
        "status": r.status, "validation_status": r.validation_status,
        "validation_detail": r.validation_detail,
        "summary": r.redacted_summary or {},
        "created_at": _iso(r.created_at),
        "promoted_at": _iso(r.promoted_at)} for r in rows]}


def _event_query(db, q, event_type, username, client_name, result):
    query = db.query(TacacsEvent)
    if event_type:
        query = query.filter(TacacsEvent.event_type == event_type)
    if username:
        query = query.filter(TacacsEvent.username == username)
    if client_name:
        query = query.filter(TacacsEvent.client_name == client_name)
    if result:
        query = query.filter(TacacsEvent.result == result)
    rows = query.order_by(TacacsEvent.event_time.desc()).limit(1000).all()
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in (r.command or "").lower()
                or ql in (r.username or "").lower()
                or ql in (r.client_name or "").lower()]
    return rows


@router.get("/tacacs-server/events")
def list_events(q: str | None = Query(None),
                event_type: str | None = Query(None),
                username: str | None = Query(None),
                client_name: str | None = Query(None),
                result: str | None = Query(None),
                limit: int = Query(200, le=1000),
                db: Session = Depends(get_db), user: User = Depends(ACCT)):
    rows = _event_query(db, q, event_type, username, client_name,
                        result)[:limit]
    return {"events": [event_out(r) for r in rows]}


@router.get("/tacacs-server/events/export")
def export_events(q: str | None = Query(None),
                  event_type: str | None = Query(None),
                  username: str | None = Query(None),
                  client_name: str | None = Query(None),
                  result: str | None = Query(None),
                  db: Session = Depends(get_db),
                  user: User = Depends(EXPORT)):
    rows = _event_query(db, q, event_type, username, client_name, result)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["event_time", "event_type", "username",
                     "client_name", "source_address", "session_id",
                     "command", "result", "reason"])
    for r in rows:
        writer.writerow([_iso(r.event_time), r.event_type, r.username,
                         r.client_name, r.source_address, r.session_id,
                         r.command, r.result, r.reason])
    _audit(db, user, "tacacs_server.accounting.export",
           f"TACACS+ accounting export ({len(rows)} rows)")
    return PlainTextResponse(buf.getvalue(), media_type="text/csv")


@router.post("/tacacs-server/events/ingest")
def ingest(body: dict, db: Session = Depends(get_db),
           user: User = Depends(SERVICE)):
    try:
        return svc.ingest_event(db, body)
    except (svc.TacacsValidationError, ValueError) as e:
        raise _err(e)


@router.post("/tacacs-server/events/purge-old")
def purge_old(db: Session = Depends(get_db),
              user: User = Depends(SERVICE)):
    state = svc.get_or_create_state(db)
    deleted = svc.purge_old_events(db, state.accounting_retention_days)
    _audit(db, user, "tacacs_server.accounting.purge",
           f"TACACS+ events older than "
           f"{state.accounting_retention_days}d purged ({deleted})")
    return {"deleted": deleted,
            "retention_days": state.accounting_retention_days}
