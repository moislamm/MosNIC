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
from ...models import EngineCredential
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
}


def _can_list(user) -> bool:
    return (has_permission(user, "prowler.view")
            or has_permission(user, "subfinder.view")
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
        detail=f"unknown credential kind: {kind!r} (prowler_aws, prowler_azure, prowler_gcp, subfinder)")


def _validate_identifiers(kind: str, identifiers: dict) -> dict:
    identifiers = dict(identifiers or {})
    required = {
        "prowler_aws": ("access_key_id",),
        "prowler_azure": ("tenant_id", "client_id", "subscription_id"),
        "prowler_gcp": (),
        "subfinder": (),
    }[kind]
    missing = [k for k in required if not str(identifiers.get(k) or "").strip()]
    if missing:
        raise HTTPException(
            status_code=400,
            detail=f"missing identifier(s) for {kind}: {', '.join(missing)}")
    return {k: str(v).strip() for k, v in identifiers.items() if str(v).strip()}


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
        raise HTTPException(status_code=403, detail="Requires permission 'prowler.view' or 'subfinder.view'")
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
        raise HTTPException(status_code=403, detail="Requires permission 'prowler.view' or 'subfinder.view'")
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
