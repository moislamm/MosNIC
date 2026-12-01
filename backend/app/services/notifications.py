"""Deliver notification events to enabled NotificationSetting rows.

One function, :func:`deliver_event_notifications`, is the single
delivery path used by the Celery ``send_notification`` task: webhook
(real httpx POST), Telegram (real Bot API POST) and email (via
services.mail, settings-backed SMTP). A mail failure is logged and
skipped — it never fails the scan or the schedule that raised the
event, and it is never reported as delivered.

Email recipients come only from the row's config (``to`` / ``email`` /
``recipients`` — the Notifications page stores ``recipients``). A row
with no recipient is skipped with a log line; an address is never
guessed. Every email has a plain-text part (HTML optional).

Events with dedicated email copy: ``scan_completed``,
``vulnerability_found`` (critical/high findings only — callers filter),
``scheduled_scan_failed``, ``scan_failed`` and ``rogue_device`` (an
untrusted device discovered by a scan). Any other event_type gets a
generic but readable email so rows for e.g. ``new_host`` also work
over email.
"""
from __future__ import annotations

import logging

from ..models import NotificationSetting, Setting
from .mail import SmtpNotConfigured, recipients_from_config, send_mail
from .user_settings import get_user_setting, resolve_telegram

logger = logging.getLogger("mosnic.notifications")


def _fmt_list(items) -> str:
    return ", ".join(str(i) for i in items) if items else "—"


def build_event_email(event: str, payload: dict) -> tuple[str, str]:
    """(subject, plain-text body) for an event. No HTML is generated
    here — plain text is the required part; callers may add HTML."""
    p = dict(payload or {})
    if event == "scan_completed":
        targets = _fmt_list(p.get("targets"))
        subject = f"MosNIC scan completed: {targets}"
        body = (
            "MosNIC scan completed.\n\n"
            f"Targets: {targets}\n"
            f"Result: {p.get('status', 'completed')}\n"
            f"Hosts found: {p.get('hosts', p.get('hosts_discovered', '—'))}\n"
            f"Open ports found: {p.get('ports', p.get('ports_found', '—'))}\n"
            f"New hosts: {p.get('new_hosts', '—')}\n"
            f"Scan: {p.get('scan_url', p.get('scan_id', ''))}\n"
        )
        return subject, body
    if event == "vulnerability_found":
        host = p.get("host", "—")
        subject = f"MosNIC {p.get('severity', '')} vulnerability: {p.get('name', 'finding')} on {host}".strip()
        body = (
            "MosNIC found a vulnerability.\n\n"
            f"Finding: {p.get('name', '—')}\n"
            f"Severity: {p.get('severity', '—')}\n"
            f"Host: {host}\n"
            f"Port: {p.get('port', '—')}\n"
            f"Template: {p.get('template_id', p.get('template', '—'))}\n"
            f"Reference: {p.get('reference', p.get('cve', '—'))}\n"
            f"Scan: {p.get('scan_url', p.get('scan_id', ''))}\n\n"
            f"{p.get('description', '')}\n"
        )
        return subject, body
    if event == "scheduled_scan_failed":
        subject = f"MosNIC scheduled scan failed: {p.get('schedule_name', p.get('name', 'schedule'))}"
        body = (
            "MosNIC scheduled scan failed.\n\n"
            f"Schedule: {p.get('schedule_name', p.get('name', '—'))}\n"
            f"Targets: {_fmt_list(p.get('targets'))}\n"
            f"Error: {p.get('error', '—')}\n"
        )
        return subject, body
    if event == "scan_failed":
        subject = f"MosNIC scan failed: {_fmt_list(p.get('targets'))}"
        body = (
            "MosNIC scan failed.\n\n"
            f"Targets: {_fmt_list(p.get('targets'))}\n"
            f"Error: {p.get('error', '—')}\n"
            f"Scan: {p.get('scan_url', p.get('scan_id', ''))}\n"
        )
        return subject, body
    if event == "rogue_device":
        # WS-A (Alembic 0011): an untrusted device was discovered.
        ip = p.get("ip", p.get("host", "—"))
        subject = f"MosNIC unknown device discovered: {ip}"
        body = (
            "MosNIC discovered a device that is not trusted yet.\n\n"
            f"IP: {ip}\n"
            f"Hostname: {p.get('hostname', '—')}\n"
            f"MAC: {p.get('mac_address', '—')}\n"
            f"First seen: {p.get('first_seen', '—')}\n"
            f"Scan: {p.get('scan_url', p.get('scan_id', ''))}\n\n"
            "If this device belongs on the network, mark it trusted in "
            "Inventory; if it does not, investigate it.\n"
        )
        return subject, body
    subject = f"MosNIC {event}"
    lines = [f"MosNIC event: {event}.", ""]
    for key, value in p.items():
        lines.append(f"{key}: {value}")
    return subject, "\n".join(lines) + "\n"


def notifications_enabled(db) -> bool:
    """Global kill-switch (settings.notifications_enabled, default true)."""
    if db is None:
        return True
    try:
        row = db.query(Setting).filter(Setting.key == "notifications_enabled").first()
    except Exception:
        return True
    return row is None or str(row.value).lower() != "false"


def rogue_alerts_enabled(db) -> bool:
    """Rogue-device kill-switch (settings.rogue_alerts_enabled, default
    true). Missing row = enabled, matching notifications_enabled."""
    if db is None:
        return True
    try:
        row = db.query(Setting).filter(Setting.key == "rogue_alerts_enabled").first()
    except Exception:
        return True
    return row is None or str(row.value).lower() != "false"


def maybe_notify_rogue_device(db, device, scan_id=None) -> dict:
    """Fire a ``rogue_device`` notification for a newly discovered
    device — but only when the device is untrusted AND
    rogue_alerts_enabled is true. Never raises: a notification failure
    must never fail the scan that discovered the device. Returns the
    deliver_event_notifications result, or {"delivered": 0, ...} with
    a "skipped" reason when the alert is gated off."""
    try:
        if getattr(device, "trusted", False):
            return {"delivered": 0, "event": "rogue_device", "skipped": "device is trusted"}
        if not rogue_alerts_enabled(db):
            logger.info("Rogue alerts disabled (rogue_alerts_enabled=false); skipping rogue_device for %s",
                        getattr(device, "ip", "?"))
            return {"delivered": 0, "event": "rogue_device", "skipped": "rogue_alerts_enabled=false"}
        payload = {
            "ip": getattr(device, "ip", None),
            "host": getattr(device, "ip", None),
            "hostname": getattr(device, "hostname", None),
            "mac_address": getattr(device, "mac_address", None),
            "device_id": str(getattr(device, "id", "")),
            "first_seen": (getattr(device, "first_seen", None).isoformat()
                           if getattr(device, "first_seen", None) else None),
            "scan_id": str(scan_id) if scan_id else None,
        }
        return deliver_event_notifications(db, "rogue_device", payload)
    except Exception as e:
        logger.warning("Rogue device notification failed for %s: %s",
                       getattr(device, "ip", "?"), e)
        return {"delivered": 0, "event": "rogue_device", "skipped": f"error: {e}"}


def deliver_event_notifications(db, event: str, payload: dict,
                                *, mail_sender=send_mail) -> dict:
    """Deliver ``event`` to every enabled NotificationSetting row for it.

    Returns ``{"delivered": n, "event": event}``. Per-row failures are
    logged and skipped; this function never raises for a delivery
    failure (a mail failure must never fail the scan itself).
    """
    payload = dict(payload or {})
    if not notifications_enabled(db):
        logger.info("Notifications disabled (notifications_enabled=false); skipping %s", event)
        return {"delivered": 0, "event": event}
    rows = db.query(NotificationSetting).filter(
        NotificationSetting.event_type == event,
        NotificationSetting.enabled == True).all()  # noqa: E712
    delivered = 0
    for row in rows:
        cfg = row.config or {}
        # Per-user gates (Alembic 0025): a user who switched their own
        # notifications off receives nothing, and a user who switched
        # Telegram off receives no Telegram — without touching any
        # other user's rows. The global kill-switch above still gates
        # everything first.
        if row.user_id is not None:
            if get_user_setting(db, row.user_id, "notifications_enabled") == "false":
                continue
            if row.channel == "telegram" and get_user_setting(
                    db, row.user_id, "telegram_enabled") == "false":
                continue
        try:
            if row.channel == "webhook" and cfg.get("url"):
                import httpx
                httpx.post(cfg["url"], json={"event": event, **payload}, timeout=10)
                delivered += 1
            elif row.channel == "telegram":
                # Token: the row's legacy bot_token, else the SYSTEM
                # telegram_bot_token setting. Chat: the row's chat_id,
                # else the row owner's own telegram_chat_id — so one
                # user's chat change can never redirect another
                # user's messages.
                token, chat_id = resolve_telegram(db, cfg, row.user_id)
                if not token or not chat_id:
                    logger.warning(
                        "Skipping telegram notification %s: row %s has no "
                        "bot token / chat id configured", event, row.id)
                    continue
                import httpx
                httpx.post(f"https://api.telegram.org/bot{token}/sendMessage",
                           json={"chat_id": chat_id,
                                 "text": f"MosNIC {event}: {payload}"}, timeout=10)
                delivered += 1
            elif row.channel == "email":
                recipients = recipients_from_config(cfg)
                if not recipients:
                    logger.warning(
                        "Skipping email notification %s: row %s has no recipient "
                        "(set config.to / recipients)", event, row.id)
                    continue
                subject, body = build_event_email(event, payload)
                mail_sender(to=recipients, subject=subject, body_text=body, db=db)
                delivered += 1
            else:
                logger.warning("Skipping notification row %s: channel %r has no "
                               "destination configured", row.id, row.channel)
        except SmtpNotConfigured as e:
            logger.warning("Email notification %s not sent (SMTP not configured): %s", event, e)
        except Exception as e:
            logger.warning("Notification delivery failed (%s, %s): %s", row.channel, event, e)
    # WS-C: outbound webhooks fire on the same events as notification
    # rows (services.webhooks.dispatch_webhooks). Best-effort: a webhook
    # failure is logged there and never fails the notification delivery.
    try:
        from .webhooks import dispatch_webhooks
        dispatch_webhooks(db, event, payload)
    except Exception as e:
        logger.warning("Webhook dispatch failed for %s: %s", event, e)
    # 1.12.0 syslog / SIEM: the same fan-out point, the same
    # best-effort contract — the event channel (brief §1.1). A
    # syslog failure is logged in services/syslog and never fails
    # the notification delivery (or the scan that raised it).
    try:
        from .syslog import dispatch_syslog
        dispatch_syslog(db, event, payload, channel="events")
    except Exception as e:
        logger.warning("Syslog dispatch failed for %s: %s", event, e)
    return {"delivered": delivered, "event": event}
