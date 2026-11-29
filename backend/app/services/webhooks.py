"""Outbound webhooks (WS-C, Alembic 0013).

Events: scan_completed, rogue_device, critical_finding, pentest_finding
(see models.WEBHOOK_EVENTS). A webhook fires when
:func:`dispatch_webhooks` is called with a matching event — the
notification service calls it from ``deliver_event_notifications``,
so webhooks fire on exactly the same events as notification rows.
``vulnerability_found`` notifications with severity ``critical`` also
fan out to ``critical_finding`` subscribers.

Delivery: each enabled, subscribed webhook gets one Celery task
(``worker.celery_app.deliver_webhook``) per event; the task POSTs the
JSON body with ``X-NNIC-Event`` and ``X-NNIC-Signature`` =
``HMAC-SHA256(secret, raw body)`` (hex) and retries up to 3 times with
backoff on failure. Every attempt is logged in ``webhook_deliveries``
(status code, first 500 chars of the response body) — a failed
delivery is logged, never claimed as delivered. The secret is never
logged or returned except once at creation.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging

logger = logging.getLogger("mosnic.webhooks")

MAX_ATTEMPTS = 3
RESPONSE_SNIPPET_LEN = 500


def sign_payload(secret: str, body: bytes) -> str:
    """Hex HMAC-SHA256 of the raw request body under ``secret``."""
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def verify_signature(secret: str, body: bytes, signature: str) -> bool:
    """Constant-time check of an ``X-NNIC-Signature`` value."""
    try:
        return hmac.compare_digest(sign_payload(secret, body), signature)
    except Exception:
        return False


def build_webhook_request(secret: str, event: str, payload: dict) -> tuple[bytes, dict]:
    """(raw JSON body, headers) for one delivery. The body is the event
    name merged with the payload, keys sorted so the signature is
    stable and verifiable by the receiver."""
    body = json.dumps({"event": event, **(payload or {})}, sort_keys=True,
                      default=str).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-NNIC-Event": event,
        "X-NNIC-Signature": sign_payload(secret, body),
    }
    return body, headers


def webhook_subscribed_to(webhook, event: str) -> bool:
    """True when an enabled webhook's events list contains ``event``."""
    if not getattr(webhook, "enabled", False):
        return False
    events = getattr(webhook, "events", None) or []
    return event in events


def effective_events(event: str, payload: dict) -> list[str]:
    """Events a notification event fans out to. A critical
    ``vulnerability_found`` also fires ``critical_finding``; every
    other event fires only itself (rogue_device / pentest_finding have
    no producer yet — they fire the moment one sends the event through
    ``send_notification``)."""
    events = [event]
    if event == "vulnerability_found" and (payload or {}).get("severity") == "critical":
        events.append("critical_finding")
    return events


def dispatch_webhooks(db, event: str, payload: dict) -> dict:
    """Enqueue one ``deliver_webhook`` Celery task per enabled webhook
    subscribed to ``event`` (or its fan-out events). Best-effort: a
    broker failure is logged and never raises into the caller (a
    webhook failure must never fail the scan/notification that raised
    the event). Returns ``{"dispatched": [webhook ids], "event": ...}``.
    """
    from ..models import Webhook

    payload = dict(payload or {})
    dispatched: list[str] = []
    try:
        webhooks = db.query(Webhook).filter(Webhook.enabled == True).all()  # noqa: E712
    except Exception as e:
        logger.warning("Webhook dispatch failed (cannot list webhooks): %s", e)
        return {"dispatched": [], "event": event}
    for eff_event in effective_events(event, payload):
        for hook in webhooks:
            if not webhook_subscribed_to(hook, eff_event):
                continue
            try:
                from worker.celery_app import celery_app
                celery_app.send_task(
                    "worker.celery_app.deliver_webhook",
                    args=[str(hook.id), eff_event, payload], queue="notifications")
                dispatched.append(str(hook.id))
            except Exception as e:
                logger.warning("Could not enqueue webhook delivery %s (%s): %s",
                               hook.id, eff_event, e)
    return {"dispatched": dispatched, "event": event}


def post_webhook(db, webhook, event: str, payload: dict, attempt: int = 1) -> dict:
    """One delivery attempt: POST the signed body, log a
    ``WebhookDelivery`` row, return ``{"status": "sent"|"failed",
    "status_code": ..., "attempts": attempt}``. Never raises for an
    HTTP/transport failure — the caller (Celery task) decides whether
    to retry. The secret is never written to the log or the row.
    """
    from ..models import WebhookDelivery

    body, headers = build_webhook_request(webhook.secret, event, payload)
    status_code: int | None = None
    snippet = ""
    try:
        import httpx
        resp = httpx.post(webhook.url, content=body, headers=headers, timeout=10)
        status_code = resp.status_code
        snippet = (resp.text or "")[:RESPONSE_SNIPPET_LEN]
        ok = status_code < 400
    except Exception as e:
        snippet = str(e)[:RESPONSE_SNIPPET_LEN]
        ok = False
    try:
        db.add(WebhookDelivery(webhook_id=webhook.id, event=event,
                               status_code=status_code, response=snippet,
                               attempts=attempt))
        db.commit()
    except Exception:
        db.rollback()
        logger.warning("Could not log webhook delivery for %s", webhook.id)
    if ok:
        logger.info("Webhook %s delivered %s (HTTP %s)", webhook.id, event, status_code)
        return {"status": "sent", "status_code": status_code, "attempts": attempt}
    logger.warning("Webhook %s failed %s (HTTP %s, attempt %d)",
                   webhook.id, event, status_code, attempt)
    return {"status": "failed", "status_code": status_code, "attempts": attempt}
