"""Webhooks (WS-C, Alembic 0013).

CRUD + test + delivery log. Manage needs the ``integrations.manage``
permission (adopted into the roles catalogue); an API-key caller must
also carry that scope on the key itself. The HMAC secret
is returned in full exactly once (at creation); afterwards only its
masked prefix (first 4 chars + '…') is ever shown. POST /{id}/test
sends a real test event to the URL and reports the real HTTP status —
a failed test is a 502 with the real error, never a fake success.
"""
from __future__ import annotations

import secrets
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...models import User, Webhook, WebhookDelivery
from ...permissions import require_permission
from ...schemas import (
    WEBHOOK_EVENTS, WebhookCreatedOut, WebhookIn, WebhookOut, WebhookUpdate,
)
from ...services.audit import write_audit
from ...services.webhooks import post_webhook

router = APIRouter()

# Manage (create/update/delete/test) needs integrations.manage — the
# adopted catalogue key for webhooks (senior, manager and superadmin
# hold it). It preserves the old ADMIN + NETWORK_ADMIN access level
# exactly: notifications.manage would lock out seniors, who managed
# webhooks before. An API-key caller must ALSO carry the
# integrations.manage scope on the key.
MANAGE = require_permission("integrations.manage", scope="integrations.manage")


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _out(row: Webhook, *, secret: str | None = None) -> dict:
    return {
        "id": row.id, "name": row.name, "url": row.url,
        "events": list(row.events or []),
        "secret_prefix": (row.secret[:4] + "…") if row.secret else "",
        "enabled": row.enabled, "created_at": row.created_at,
        **({"secret": secret} if secret is not None else {}),
    }


def _get(hook_id: uuid.UUID, db: Session) -> Webhook:
    row = db.query(Webhook).filter(Webhook.id == hook_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Webhook not found")
    return row


@router.get("/webhooks", response_model=list[WebhookOut])
def list_webhooks(db: Session = Depends(get_db),
                  user: User = Depends(get_current_user)):
    return [_out(r) for r in db.query(Webhook).order_by(Webhook.created_at.desc()).all()]


@router.post("/webhooks", response_model=WebhookCreatedOut, status_code=201)
def create_webhook(payload: WebhookIn, request: Request,
                   db: Session = Depends(get_db),
                   user: User = Depends(MANAGE)):
    if not payload.url.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="url must start with http:// or https://")
    secret = secrets.token_hex(32)
    row = Webhook(name=payload.name, url=payload.url, events=list(payload.events),
                  secret=secret, enabled=payload.enabled, created_by=user.id)
    db.add(row)
    db.commit()
    db.refresh(row)
    write_audit(db, action="webhook_created", component="webhooks",
                description=f"Webhook {row.name} -> {row.url} created",
                user=user, ip_address=_ip(request))
    return _out(row, secret=secret)


@router.get("/webhooks/{hook_id}", response_model=WebhookOut)
def get_webhook(hook_id: uuid.UUID, db: Session = Depends(get_db),
                user: User = Depends(get_current_user)):
    return _out(_get(hook_id, db))


@router.put("/webhooks/{hook_id}", response_model=WebhookOut)
def update_webhook(hook_id: uuid.UUID, payload: WebhookUpdate, request: Request,
                   db: Session = Depends(get_db),
                   user: User = Depends(MANAGE)):
    row = _get(hook_id, db)
    changes = payload.model_dump(exclude_unset=True)
    if "events" in changes:
        bad = sorted(set(changes["events"]) - set(WEBHOOK_EVENTS))
        if bad:
            raise HTTPException(status_code=400, detail=f"unknown webhook events: {bad}")
    if "url" in changes and not str(changes["url"]).startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="url must start with http:// or https://")
    for k, v in changes.items():
        setattr(row, k, v)
    db.commit()
    db.refresh(row)
    write_audit(db, action="webhook_updated", component="webhooks",
                description=f"Webhook {row.name} updated",
                user=user, ip_address=_ip(request))
    return _out(row)


@router.delete("/webhooks/{hook_id}")
def delete_webhook(hook_id: uuid.UUID, request: Request,
                   db: Session = Depends(get_db),
                   user: User = Depends(MANAGE)):
    row = _get(hook_id, db)
    db.query(WebhookDelivery).filter(WebhookDelivery.webhook_id == row.id).delete(
        synchronize_session=False)
    db.delete(row)
    db.commit()
    write_audit(db, action="webhook_deleted", component="webhooks",
                description=f"Webhook {row.name} deleted",
                user=user, ip_address=_ip(request))
    return {"status": "deleted", "id": str(hook_id)}


@router.post("/webhooks/{hook_id}/test")
def test_webhook(hook_id: uuid.UUID, request: Request,
                 db: Session = Depends(get_db),
                 user: User = Depends(MANAGE)):
    """Send a real test event ({"event": "test"}) to the webhook URL and
    report the real outcome: {"status": "sent", "status_code": ...} on
    success (2xx/3xx), or a 502 with the real error on failure. The
    attempt is logged in the delivery log like any other delivery."""
    row = _get(hook_id, db)
    result = post_webhook(db, row, "test", {"message": "MosNIC webhook test"}, attempt=1)
    write_audit(db, action="webhook_tested", component="webhooks",
                description=f"Webhook {row.name} test: {result['status']}"
                            + (f" (HTTP {result['status_code']})"
                               if result.get("status_code") else ""),
                user=user, ip_address=_ip(request))
    if result["status"] != "sent":
        raise HTTPException(status_code=502,
                            detail=f"Webhook test failed: HTTP {result['status_code']}"
                            if result.get("status_code") is not None
                            else "Webhook test failed: endpoint unreachable")
    return {"status": "sent", "status_code": result["status_code"], "event": "test"}


@router.get("/webhooks/{hook_id}/deliveries")
def list_deliveries(hook_id: uuid.UUID, skip: int = Query(0, ge=0),
                    limit: int = Query(50, ge=1, le=500),
                    db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    _get(hook_id, db)
    rows = (db.query(WebhookDelivery)
            .filter(WebhookDelivery.webhook_id == hook_id)
            .order_by(WebhookDelivery.created_at.desc()).offset(skip).limit(limit).all())
    return [{
        "id": str(r.id), "webhook_id": str(r.webhook_id), "event": r.event,
        "status_code": r.status_code, "response": r.response,
        "attempts": r.attempts,
        "created_at": r.created_at.isoformat() if r.created_at else None,
    } for r in rows]
