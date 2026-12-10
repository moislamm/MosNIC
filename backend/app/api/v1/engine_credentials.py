"""Engine credentials vault (MosNIC 1.14.0) — Prowler cloud identities
(AWS / Azure / GCP) and subfinder provider API keys.

One row = one credential set. Secrets live ONLY in
secret_encrypted, Fernet-encrypted via services/secrets.py (the
single app-wide key derivation); they are NEVER returned by any GET
(responses carry the masked placeholder "********" instead, the
UserSetting pattern) and never appear in audit descriptions (the
description names the credential-set name and provider only).

- Prowler AWS: identifiers {access_key_id} (+ optional session
  token); the secret blob is JSON {"secret_access_key": ...,
  "session_token": ...} encrypted as one blob.
- Prowler Azure: identifiers {tenant_id, client_id, subscription_id};
  the secret is the client secret.
- Prowler GCP: identifiers {} (the project lives inside the JSON);
  the secret is the whole service-account JSON, encrypted as one blob.
- subfinder: one row per provider key; identifiers {} and provider is
  the source name (e.g. virustotal); the secret is the API key.
- ssh_password (1.28.0): the SSH collector login. identifiers
  {username}; the secret is the account password, encrypted as one
  blob. Scope is global (the default login for every Linux host) or
  device (scope_ref = the inventory device id — auto-applied to that
  host, so a different login per machine needs no per-run mapping).
  Since 1.30.1 D4 every kind also takes group (scope_ref = Tag id)
  and engine (scope_ref_text = engine slug) scopes.
  The global settings table holds NO SSH password (settings.py
  update_settings 400s on unknown keys, and ssh_username /
  ssh_password are not settings keys) — the vault is the only store.
- firewall_api (1.28.1): the OPNsense API credential for the
  firewall engine. identifiers {username (= API key id), base_url};
  the secret is the API secret, encrypted as one blob. Scope is
  global — one firewall, one credential. The runner reads it from
  the Celery secrets the factory resolves at run creation
  ({"firewall_api": {"api_key", "api_secret", "base_url"}}); the
  firewall does NOT reuse the `fw` ARP source's API key.
- snmp_v1v2c / snmp_v3 / wmi (1.30.1 D4): the discovery
  credentials that used to live in Settings (seed-discovery
  snmp_community + engine-snmp snmp_communities, WMI
  username/password/domain). One row per community / login;
  the secret is the community string (v1v2c) or the password
  (v3/wmi — identifiers {username}, wmi optionally {domain}).
  Scope is global, device (scope_ref = Device id), group
  (scope_ref = Tag id — tags are the only device grouping),
  or engine (scope_ref_text = engine slug). Resolution is
  most-specific-wins (services/credentials).

Runs reference a credential by id only (options.credential_set_id);
the runner decrypts inside the scanner container from the DB row.
Deleting a credential never cascades into runs — a run that
references a deleted credential fails loudly at creation (400
naming the missing credential).

Permissions: listing is open to anyone who can view Prowler or
subfinder (the run forms need the names); create/update/delete/test
are settings.edit (superadmin-only, like the other secrets in
Settings). The "Test" button enqueues a scanner-queue task that
runs the tool's own authentication probe (Prowler --list-checks;
subfinder one source call) and records last_used_at/last_used_ok
on the row — the UI polls the row for the result.
"""
from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import Device, EngineCredential
from ...permissions import has_permission, require_permission
from ...ratelimit import limiter
from ...services import audit as audit_svc
from ...services.secrets import decrypt_secret, encrypt_secret, secret_fingerprint

router = APIRouter()

MASKED = "********"

# kind -> provider. subfinder rows carry the source name as provider.
KIND_PROVIDER = {
    "prowler_aws": "aws",
    "prowler_azure": "azure",
    "prowler_gcp": "gcp",
    # 1.28.0 SSH collector login (password-only in v1).
    "ssh_password": "ssh",
    # 1.28.1 OPNsense API credential for the firewall engine — the
    # provider is the engine slug, the value the firewall runner
    # expects under secrets["firewall_api"].
    "firewall_api": "firewall",
    # 1.31.0 multi-vendor firewall kinds (provider = engine slug).
    "firewall_paloalto": "firewall", "firewall_fortios": "firewall",
    "firewall_asa": "firewall", "firewall_ftd": "firewall",
    "firewall_srx": "firewall", "firewall_checkpoint": "firewall",
    "firewall_sophos": "firewall", "firewall_sonicwall": "firewall",
    "firewall_watchguard": "firewall", "firewall_meraki": "firewall",
    "firewall_pfsense": "firewall",
    # 1.30.1 D4: the discovery kinds, migrated out of Settings.
    "snmp_v1v2c": "snmp",
    "snmp_v3": "snmp",
    "wmi": "wmi",
    # 1.32.0 NetExec saved credential set (provider = engine slug).
    "netexec": "netexec",
    # 1.33.0 BloodHound saved credential set (provider = engine slug).
    "bloodhound": "bloodhound",
}


def _can_list(user) -> bool:
    return (has_permission(user, "prowler.view")
            or has_permission(user, "subfinder.view")
            or has_permission(user, "ssh.view")
            or has_permission(user, "firewall.view")
            or has_permission(user, "netexec.view")
            or has_permission(user, "bloodhound.view")
            or has_permission(user, "settings.view"))


def _cred_out(cred: EngineCredential) -> dict:
    return {
        "id": str(cred.id),
        "name": cred.name,
        "kind": cred.kind,
        "provider": cred.provider,
        "identifiers": dict(cred.identifiers or {}),
        "secret": MASKED if cred.secret_encrypted else None,
        "fingerprint": cred.fingerprint,
        "scope": getattr(cred, "scope", None) or "global",
        "scope_ref": (str(getattr(cred, "scope_ref", None))
                      if getattr(cred, "scope_ref", None) else None),
        "scope_ref_text": getattr(cred, "scope_ref_text", None) or None,
        "last_used_at": cred.last_used_at.isoformat() if cred.last_used_at else None,
        "last_used_ok": cred.last_used_ok,
        "created_by": str(cred.created_by) if cred.created_by else None,
        "created_at": cred.created_at.isoformat() if cred.created_at else None,
    }


def _get_or_404(db: Session, cred_id: uuid.UUID) -> EngineCredential:
    cred = db.query(EngineCredential).filter(EngineCredential.id == cred_id).first()
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found")
    return cred


def _validate_kind_provider(kind: str, provider: str) -> str:
    kind = (kind or "").strip()
    provider = (provider or "").strip().lower()
    if kind in KIND_PROVIDER:
        if provider and provider != KIND_PROVIDER[kind]:
            raise HTTPException(
                status_code=400,
                detail=f"kind {kind!r} is for provider {KIND_PROVIDER[kind]!r}, not {provider!r}")
        return KIND_PROVIDER[kind]
    if kind == "subfinder":
        if not provider:
            raise HTTPException(status_code=400, detail="subfinder credential needs a provider (source name)")
        from scanner.subfinder_runner import KNOWN_SOURCES
        if provider not in KNOWN_SOURCES:
            raise HTTPException(status_code=400, detail=f"unknown subfinder source: {provider!r}")
        return provider
    raise HTTPException(
        status_code=400,
        detail=f"unknown credential kind: {kind!r} (prowler_aws, prowler_azure, prowler_gcp, subfinder, ssh_password, firewall_api, firewall_<vendor>, snmp_v1v2c, snmp_v3, wmi, netexec, bloodhound)")


def _validate_scope(db: Session, scope, scope_ref,
                    scope_ref_text=None) -> tuple[str, uuid.UUID | None, str | None]:
    """(scope, scope_ref UUID, scope_ref_text) for a vault row.
    1.30.1 D4 scopes — global (no ref), device (scope_ref must be
    an existing inventory device id), group (scope_ref must be an
    existing tag id — tags are the only device grouping; there is
    no device-group entity), engine (scope_ref_text must be a
    known engine slug). A bad ref is a 400, not a silent miss —
    otherwise the row would never apply to any host."""
    from ...models import Tag
    scope = (scope or "global").strip().lower() if isinstance(scope, str) else "global"
    if scope not in ("global", "device", "group", "engine"):
        raise HTTPException(
            status_code=400,
            detail=f"unknown credential scope: {scope!r} (global, device, group, engine)")
    if scope == "global":
        if scope_ref or scope_ref_text:
            raise HTTPException(
                status_code=400,
                detail="a global credential has no scope_ref — pick a scope first")
        return "global", None, None
    if scope == "engine":
        slug = str(scope_ref_text or "").strip()
        if not slug:
            raise HTTPException(
                status_code=400,
                detail="engine-scoped credential needs scope_ref_text (the engine slug)")
        if scope_ref:
            raise HTTPException(
                status_code=400,
                detail="engine scope uses scope_ref_text, not scope_ref")
        from ...engines import ENGINE_SPECS
        if slug not in ENGINE_SPECS:
            raise HTTPException(
                status_code=400,
                detail=f"unknown engine slug: {slug!r}")
        return "engine", None, slug
    if not scope_ref:
        raise HTTPException(
            status_code=400,
            detail=f"{scope}-scoped credential needs scope_ref "
                   f"({'the device id' if scope == 'device' else 'the tag id'})")
    try:
        ref = uuid.UUID(str(scope_ref))
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail=f"scope_ref is not a {'device' if scope == 'device' else 'tag'} id: {scope_ref!r}")
    if scope == "device":
        if db.query(Device).filter(Device.id == ref).first() is None:
            raise HTTPException(
                status_code=400,
                detail=f"scope_ref device {ref} does not exist")
    else:
        if db.query(Tag).filter(Tag.id == ref).first() is None:
            raise HTTPException(
                status_code=400,
                detail=f"scope_ref tag {ref} does not exist")
    return scope, ref, None


def _validate_identifiers(kind: str, identifiers: dict) -> dict:
    identifiers = dict(identifiers or {})
    required = {
        "prowler_aws": ("access_key_id",),
        "prowler_azure": ("tenant_id", "client_id", "subscription_id"),
        "prowler_gcp": (),
        "subfinder": (),
        # 1.28.0: the SSH username lives in identifiers (the same
        # contract as wmi / snmp_v3 in services/credentials.py
        # KIND_IDENTIFIERS) — the password is the encrypted secret.
        "ssh_password": ("username",),
        # 1.28.1: the OPNsense API key id is the username and the
        # base URL is required — the runner needs a target to call
        # (it falls back to https://<host> only when no credential
        # is supplied at all).
        "firewall_api": ("username", "base_url"),
        # 1.31.0 multi-vendor firewall kinds.
        "firewall_paloalto": ("username", "base_url"),
        "firewall_fortios": ("base_url",),
        "firewall_asa": ("username",),
        "firewall_ftd": ("username", "base_url"),
        "firewall_srx": ("username",),
        "firewall_checkpoint": ("username", "base_url"),
        "firewall_sophos": ("username", "base_url"),
        "firewall_sonicwall": ("username", "base_url"),
        "firewall_watchguard": ("username", "account_id", "api_key", "base_url"),
        "firewall_meraki": ("organization_id",),
        "firewall_pfsense": ("username",),
        # 1.30.1 D4: discovery kinds. snmp_v1v2c carries no
        # identifiers (the secret IS the community); snmp_v3 and
        # wmi carry the username (wmi may also carry "domain" as an
        # extra identifier — _validate_identifiers keeps extras).
        "snmp_v1v2c": (),
        "snmp_v3": ("username",),
        "wmi": ("username",),
        # 1.32.0 NetExec: username required; domain + local_auth
        # are optional identifiers (normalised below).
        "netexec": ("username",),
        # 1.33.0 BloodHound: username required; domain is an
        # optional identifier (the saved set's domain).
        "bloodhound": ("username",),
    }[kind]
    missing = [k for k in required if not str(identifiers.get(k) or "").strip()]
    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"missing identifier(s) for {kind}: {', '.join(missing)}")
    cleaned = {k: str(v).strip() for k, v in identifiers.items() if str(v).strip()}
    if kind == "netexec":
        # Identifiers are username/domain/local_auth; local_auth is
        # stored as the string "true"/"false" (identifiers are
        # plaintext strings), domain may be empty (workgroup).
        _la = identifiers.get("local_auth")
        cleaned["local_auth"] = "true" if (
            _la is True or str(_la).strip().lower() in ("true", "1", "yes")
        ) else "false"
        cleaned.setdefault("domain", str(identifiers.get("domain") or "").strip())
    if kind == "bloodhound" and cleaned.get("domain"):
        # Optional domain identifier: normalised, Azure GUID refused.
        try:
            from scanner.bloodhound_policy import validate_domain_name
            cleaned["domain"] = validate_domain_name(cleaned["domain"])
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    if kind.startswith("firewall_") and cleaned.get("base_url"):
        from urllib.parse import urlparse
        parts = urlparse(cleaned["base_url"])
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise HTTPException(
                status_code=400,
                detail="base_url must be a URL starting with http:// or https:// "
                       f"(got {cleaned['base_url']!r})")
    return cleaned


def _secret_blob(kind: str, secret: str, payload: dict) -> str:
    """The plaintext that gets encrypted for this kind."""
    if kind == "prowler_aws":
        blob = {"secret_access_key": secret}
        token = str(payload.get("session_token") or "").strip()
        if token:
            blob["session_token"] = token
        return json.dumps(blob)
    return secret


@router.get("/engine-credentials")
def list_credentials(response: Response,
                     skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                     db: Session = Depends(get_db),
                     user=Depends(get_current_user)):
    if not _can_list(user):
        raise HTTPException(status_code=403, detail="Requires permission 'prowler.view', 'subfinder.view', 'ssh.view', 'firewall.view', 'netexec.view', 'bloodhound.view' or 'settings.view'")
    q = db.query(EngineCredential)
    total = q.count()
    rows = q.order_by(EngineCredential.created_at.desc()).offset(skip).limit(limit).all()
    response.headers["X-Total-Count"] = str(total)
    return [_cred_out(c) for c in rows]


@router.post("/engine-credentials", status_code=201)
@limiter.limit("20/minute")
def create_credential(payload: dict, request: Request,
                      db: Session = Depends(get_db),
                      user=Depends(require_permission("settings.edit"))):
    name = str(payload.get("name") or "").strip()
    kind = str(payload.get("kind") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="name is required")
    if not kind:
        raise HTTPException(status_code=400, detail="kind is required")
    provider = _validate_kind_provider(kind, str(payload.get("provider") or ""))
    identifiers = _validate_identifiers(kind, payload.get("identifiers") or {})
    scope, scope_ref, scope_ref_text = _validate_scope(
        db, payload.get("scope"), payload.get("scope_ref"),
        payload.get("scope_ref_text"))
    secret = str(payload.get("secret") or "").strip()
    if not secret or secret == MASKED:
        raise HTTPException(status_code=400, detail="secret is required")
    if kind == "prowler_gcp":
        try:
            json.loads(secret)
        except ValueError:
            raise HTTPException(status_code=400, detail="GCP credential secret must be the service-account JSON")
    if db.query(EngineCredential).filter(EngineCredential.name == name).first():
        raise HTTPException(status_code=400, detail=f"a credential named '{name}' already exists")
    blob = _secret_blob(kind, secret, payload)
    cred = EngineCredential(
        name=name, kind=kind, provider=provider, identifiers=identifiers,
        secret_encrypted=encrypt_secret(blob),
        fingerprint=secret_fingerprint(blob),
        scope=scope, scope_ref=scope_ref, scope_ref_text=scope_ref_text,
        created_by=user.id)
    db.add(cred)
    db.commit()
    db.refresh(cred)
    audit_svc.write_audit(db, action="engine_credential_created", component="engines",
                          description=f"Engine credential '{name}' created ({kind} / {provider})",
                          user=user,
                          ip_address=request.client.host if request.client else None)
    return _cred_out(cred)


@router.get("/engine-credentials/{cred_id}")
def get_credential(cred_id: uuid.UUID, db: Session = Depends(get_db),
                   user=Depends(get_current_user)):
    if not _can_list(user):
        raise HTTPException(status_code=403, detail="Requires permission 'prowler.view', 'subfinder.view', 'ssh.view', 'firewall.view' or 'settings.view'")
    return _cred_out(_get_or_404(db, cred_id))


@router.put("/engine-credentials/{cred_id}")
def update_credential(cred_id: uuid.UUID, payload: dict, request: Request,
                      db: Session = Depends(get_db),
                      user=Depends(require_permission("settings.edit"))):
    cred = _get_or_404(db, cred_id)
    if payload.get("name") is not None:
        name = str(payload.get("name") or "").strip()
        if not name:
            raise HTTPException(status_code=400, detail="name is required")
        if name != cred.name and db.query(EngineCredential).filter(
                EngineCredential.name == name).first():
            raise HTTPException(status_code=400, detail=f"a credential named '{name}' already exists")
        cred.name = name
    if payload.get("identifiers") is not None:
        cred.identifiers = _validate_identifiers(cred.kind, payload.get("identifiers") or {})
    if "scope" in payload or "scope_ref" in payload or "scope_ref_text" in payload:
        # A scope change without a scope_ref keeps the row's device
        # / tag only when the scope is unchanged; moving to global
        # drops both refs, moving to device/group without one is a
        # 400 (see _validate_scope). An engine scope keeps its slug
        # the same way.
        new_scope = payload.get("scope", cred.scope)
        new_scope_norm = str(new_scope or "global").strip().lower()
        cur_scope = cred.scope or "global"
        if "scope_ref" in payload:
            new_ref = payload.get("scope_ref")
        elif new_scope_norm == cur_scope:
            new_ref = cred.scope_ref
        else:
            new_ref = None
        if "scope_ref_text" in payload:
            new_ref_text = payload.get("scope_ref_text")
        elif new_scope_norm == cur_scope:
            new_ref_text = getattr(cred, "scope_ref_text", None)
        else:
            new_ref_text = None
        cred.scope, cred.scope_ref, cred.scope_ref_text = _validate_scope(
            db, new_scope, new_ref, new_ref_text)
    secret = payload.get("secret")
    if secret is not None and str(secret).strip() and str(secret) != MASKED:
        secret = str(secret).strip()
        if cred.kind == "prowler_gcp":
            try:
                json.loads(secret)
            except ValueError:
                raise HTTPException(status_code=400, detail="GCP credential secret must be the service-account JSON")
        blob = _secret_blob(cred.kind, secret, payload)
        cred.secret_encrypted = encrypt_secret(blob)
        cred.fingerprint = secret_fingerprint(blob)
    db.commit()
    db.refresh(cred)
    audit_svc.write_audit(db, action="engine_credential_updated", component="engines",
                          description=f"Engine credential '{cred.name}' updated ({cred.kind} / {cred.provider})",
                          user=user,
                          ip_address=request.client.host if request.client else None)
    return _cred_out(cred)


@router.delete("/engine-credentials/{cred_id}")
def delete_credential(cred_id: uuid.UUID, request: Request,
                      db: Session = Depends(get_db),
                      user=Depends(require_permission("settings.edit"))):
    cred = _get_or_404(db, cred_id)
    db.delete(cred)
    db.commit()
    audit_svc.write_audit(db, action="engine_credential_deleted", component="engines",
                          description=f"Engine credential '{cred.name}' deleted ({cred.kind} / {cred.provider})",
                          user=user,
                          ip_address=request.client.host if request.client else None)
    return {"status": "deleted", "id": str(cred_id)}


@router.post("/engine-credentials/{cred_id}/test", status_code=202)
def test_credential(cred_id: uuid.UUID, request: Request,
                    db: Session = Depends(get_db),
                    user=Depends(require_permission("settings.edit"))):
    """Enqueue the scanner-queue probe for this credential (Prowler
    --list-checks, or one subfinder source call). The task records
    last_used_at/last_used_ok on the row; the UI polls the row."""
    cred = _get_or_404(db, cred_id)
    if not cred.secret_encrypted:
        raise HTTPException(status_code=400, detail="credential has no secret stored")
    try:
        from worker.celery_app import celery_app
        result = celery_app.send_task(
            "worker.celery_app.test_engine_credential",
            args=[str(cred.id)], queue="scans")
        task_id = getattr(result, "id", None)
    except Exception:
        raise HTTPException(status_code=502, detail="could not enqueue the credential test")
    audit_svc.write_audit(db, action="engine_credential_tested", component="engines",
                          description=f"Engine credential '{cred.name}' test started ({cred.kind} / {cred.provider})",
                          user=user,
                          ip_address=request.client.host if request.client else None)
    return {"status": "testing", "credential_id": str(cred.id), "task_id": task_id}
