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
    if event == "syslog_rate_alert":
        # 1.18.0 syslog ingest: one external IP over the rate threshold.
        src_ip = p.get("src_ip", "—")
        subject = f"MosNIC syslog rate alert: {src_ip} over the threshold"
        body = (
            "MosNIC syslog ingest: one external IP sent logs above the "
            "rate threshold.\n\n"
            f"Source IP: {src_ip}\n"
            f"Observed: {p.get('observed', '—')} messages\n"
            f"Threshold: {p.get('threshold', '—')} per "
            f"{p.get('window_minutes', '—')} minutes\n\n"
            "Check the Syslog ingest page (Alerts tab) for the rollups "
            "behind this IP.\n"
        )
        return subject, body
    if event == "syslog_flood_alert":
        # 1.18.0 syslog ingest: total volume over the flood threshold.
        subject = "MosNIC syslog flood alert: log volume over the threshold"
        body = (
            "MosNIC syslog ingest: total log volume is above the flood "
            "threshold.\n\n"
            f"Observed: {p.get('observed', '—')} messages in the last minute\n"
            f"Threshold: {p.get('threshold', '—')} per minute\n\n"
            "Check the Syslog ingest page (Alerts tab). Traffic over "
            "the global cap is throttled at the listener.\n"
        )
        return subject, body
    if event == "syslog_source_silent":
        # 1.18.0 syslog ingest: an enabled source has gone quiet.
        subject = (f"MosNIC syslog source silent: "
                   f"{p.get('source_name', p.get('source_id', 'a source'))}")
        body = (
            "MosNIC syslog ingest: an enabled source has not sent any "
            "logs for a while.\n\n"
            f"Source: {p.get('source_name', '—')} "
            f"({p.get('source_id', '—')})\n"
            f"Silent for: {p.get('silent_minutes', '—')} minutes\n\n"
            "Check the source device (OPNsense / firewall) — its "
            "forwarding may have stopped, or the device may be down.\n"
        )
        return subject, body
    if event == "syslog_parse_failures":
        # 1.18.0 syslog ingest: a sudden rise in unparseable lines.
        subject = "MosNIC syslog parse failures: many lines did not parse"
        body = (
            "MosNIC syslog ingest: a large number of log lines matched no "
            "parser in one aggregation.\n\n"
            f"Parse failures: {p.get('observed', '—')}\n"
            f"Threshold: {p.get('threshold', '—')}\n\n"
            "A new firmware's format change shows up as this number. "
            "The raw lines are kept in the sampled raw store for "
            "inspection.\n"
        )
        return subject, body
    if event == "syslog_receiver_down":
        # 1.18.0 syslog ingest: the receiver heartbeat went stale.
        subject = "MosNIC syslog receiver down: no heartbeat for 5 minutes"
        body = (
            "MosNIC syslog ingest: the receiver has not reported a "
            "heartbeat for over 5 minutes.\n\n"
            "Aggregation continues from what is already staged, but no "
            "new logs are arriving. Check the mosnic-syslog container "
            "on the server.\n"
        )
        return subject, body
    if event == "syslog_disk_guard":
        # 1.18.0 syslog ingest: the disk guard paused intake.
        subject = "MosNIC syslog disk guard: intake paused — disk low"
        body = (
            "MosNIC syslog ingest: free disk space fell below the "
            "critical level and the receiver was paused.\n\n"
            f"Free space: {p.get('free_bytes', '—')} bytes\n"
            "Level: 2 (manual Resume only)\n\n"
            "Free disk space, then resume the receiver from the Syslog "
            "ingest page.\n"
        )
        return subject, body
    if event == "cve_watch":
        # 1.23.0 CVE watch (D11 merge): a watched vendor/product has
        # a CVE published in the last 24 h. Delivered through the
        # existing channel — the Notifications page offers this event
        # once its list gains the entry; the backend accepts it today.
        cve = p.get("cve", "—")
        subject = f"MosNIC CVE watch: {cve} ({p.get('term', '—')})"
        body = (
            "MosNIC CVE watch: a new CVE was published for a "
            "vendor/product you watch.\n\n"
            f"CVE: {cve}\n"
            f"Watched term: {p.get('term', '—')}\n"
            f"Severity: {p.get('severity', '—')}"
            + (f" (CVSS {p.get('score')})" if p.get("score") is not None else "")
            + f"\nPublished: {p.get('published', '—')}\n"
            f"Details: {p.get('nvd_url', '—')}\n\n"
            f"{p.get('summary', '')}\n"
        )
        return subject, body
    if event == "patch_kev":
        # 1.28.0 patch tracking (Q2): a NEW KEV CVE affects a device
        # — one message per (device, CVE), sent only by the nightly
        # refresh (manual refresh does not alert) and suppressed
        # afterwards via patch_alerts.json. Email carries the full
        # copy; the Telegram path reuses the existing dict-dump
        # format (same as rogue_device).
        cve = p.get("cve", "—")
        subject = (f"MosNIC patch alert: {cve} affects "
                   f"{p.get('hostname') or p.get('device_ip', 'a device')}")
        body = (
            "MosNIC patch tracking: a known-exploited CVE (CISA KEV) "
            "affects a device on your network.\n\n"
            f"CVE: {cve}\n"
            f"Device: {p.get('hostname') or '—'} ({p.get('device_ip', '—')})\n"
            f"Product: {p.get('product', '—')} {p.get('version', '')}\n"
            f"Fixed in: {p.get('fixed_in') or 'no fixed version published'}\n"
            f"Severity: {p.get('band', '—')}"
            + (f" (CVSS {p.get('score')})" if p.get("score") is not None else "")
            + f"\nDetails: {p.get('nvd_url', '—')}\n\n"
            "Patch the device to the fixed version — this CVE is "
            "actively exploited in the wild.\n"
        )
        return subject, body
    if event == "config_drift":
        # 1.29.0 Config drift (§11): ONE nightly summary, not one
        # message per finding. The payload carries the device, the
        # severity and the plain-words summary — never a secret value
        # (§6.5) and never the raw diff. Low/Medium/Info findings do
        # not notify; they wait for the morning's drift page.
        count = p.get("count", 0)
        critical = p.get("critical", 0)
        high = p.get("high", 0)
        subject = (f"MosNIC config drift: {count} device(s) drifted"
                   + (f" ({critical} critical)" if critical else ""))
        lines = [
            "MosNIC config drift: the nightly collection found "
            "configuration changes since the approved baseline.\n",
            f"Devices drifted: {count}",
            f"Critical: {critical}  High: {high}",
            "",
        ]
        for item in p.get("findings") or []:
            lines.append(
                f"- {item.get('device', '—')} [{item.get('severity', '—')}]: "
                f"{item.get('summary', '—')}")
        lines.append("")
        lines.append("Review them on the Config drift page — approve the "
                     "changes you expect, or investigate the ones you do not.")
        return subject, "\n".join(lines) + "\n"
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


def check_patch_kev_alerts(db) -> dict:
    """1.28.0 patch tracking (Q2, brief §6.1): after the nightly
    refresh, send one ``patch_kev`` notification per NEW KEV CVE per
    device, via the existing delivery paths (Telegram bot + email,
    per-user telegram_enabled settings — see
    deliver_event_notifications). Suppression: a (device_id, cve_id)
    pair is recorded in patch_alerts.json (REPORTS_DIR, atomic
    writes) only when it was delivered >= 1, so the same CVE is
    never re-alerted nightly — and a pair retries next night if
    delivery failed or no notification rows exist yet. Nightly
    path ONLY: manual refresh (POST /patch/refresh) does not call
    this. Never raises — an alert failure must never fail the
    nightly run."""
    from . import patch as _patch_svc

    try:
        if not _patch_svc.patch_tracking_enabled(db):
            return {"delivered": 0, "event": "patch_kev",
                    "skipped": "patch_tracking_enabled=false"}
        if not notifications_enabled(db):
            return {"delivered": 0, "event": "patch_kev",
                    "skipped": "notifications_enabled=false"}
        pairs = _patch_svc.new_kev_pairs(db)
        if not pairs:
            return {"delivered": 0, "event": "patch_kev",
                    "new_pairs": 0}
        delivered_pairs = []
        for pair in pairs:
            _cvss = pair.get("cvss")
            _band = (None if _cvss is None else
                     "critical" if _cvss >= 9.0 else
                     "high" if _cvss >= 7.0 else
                     "medium" if _cvss >= 4.0 else "low")
            payload = {
                "device_id": pair["device_id"],
                "device_ip": pair.get("ip"),
                "hostname": pair.get("hostname"),
                "product": pair.get("product"),
                "version": pair.get("version"),
                "cve": pair["cve"],
                "fixed_in": pair.get("fixed_in"),
                "score": _cvss,
                "band": _band,
                "nvd_url": (f"https://nvd.nist.gov/vuln/detail/"
                            f"{pair['cve']}"),
            }
            try:
                res = deliver_event_notifications(db, "patch_kev", payload)
            except Exception as e:
                logger.warning("patch_kev delivery failed for %s / %s: %s",
                               pair.get("device_id"), pair["cve"], e)
                continue
            if res.get("delivered", 0) >= 1:
                delivered_pairs.append(pair)
        if delivered_pairs:
            _patch_svc.record_alerted_pairs(delivered_pairs)
        return {"delivered": len(delivered_pairs), "event": "patch_kev",
                "new_pairs": len(pairs),
                "skipped": len(pairs) - len(delivered_pairs)}
    except Exception as e:
        logger.warning("patch KEV alert check failed: %s", e)
        return {"delivered": 0, "event": "patch_kev",
                "skipped": f"error: {e}"}


# ---------------------------------------------------------------------------
# 1.29.0 Config drift alerts (§11, Rev. 4 point 13).
#
# One nightly SUMMARY (not one message per finding), sent only by
# the nightly run (manual runs do not alert — their results are on
# the page already). High/Critical findings only; Low/Medium/Info
# wait for the morning's drift page. Suppression copies the
# patch_alerts.json pattern: a finding id is recorded in
# config_drift_alerts.json (REPORTS_DIR, atomic writes) only when
# it was delivered >= 1, so a persisting drift alerts once, on
# first_seen — and a finding retries next night if delivery failed
# or no notification rows exist yet.
# ---------------------------------------------------------------------------

def _drift_alerts_path() -> str:
    import os
    from ..config import get_settings
    return os.path.join(get_settings().REPORTS_DIR, "config_drift_alerts.json")


def _load_drift_alerted() -> list[dict]:
    import json
    try:
        with open(_drift_alerts_path()) as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _record_drift_alerted(finding_ids: list[str]) -> None:
    import json
    import os
    from datetime import datetime, timezone
    if not finding_ids:
        return
    rows = _load_drift_alerted()
    seen = {str(r.get("finding_id")) for r in rows}
    now = datetime.now(timezone.utc).isoformat()
    for fid in finding_ids:
        if str(fid) not in seen:
            rows.append({"finding_id": str(fid), "alerted_at": now})
            seen.add(str(fid))
    try:
        path = _drift_alerts_path()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + f".tmp-{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump(rows, f)
        os.replace(tmp, path)
    except Exception:
        pass


def check_config_drift_alerts(db) -> dict:
    """After the nightly collection: send one ``config_drift``
    summary for NEW High/Critical findings (never alerted before).
    Nightly path ONLY — manual runs do not call this. Never raises
    — an alert failure must never fail the nightly run."""
    from ..models import ConfigDriftFinding, Device
    try:
        from . import config_drift as _drift_svc
        if not _drift_svc.drift_enabled(db):
            return {"delivered": 0, "event": "config_drift",
                    "skipped": "config_drift_enabled=false"}
        if not notifications_enabled(db):
            return {"delivered": 0, "event": "config_drift",
                    "skipped": "notifications_enabled=false"}
        alerted = {str(r.get("finding_id")) for r in _load_drift_alerted()}
        new = (db.query(ConfigDriftFinding)
               .filter(ConfigDriftFinding.status == "open",
                       ConfigDriftFinding.severity.in_(("critical", "high")))
               .order_by(ConfigDriftFinding.created_at.desc()).all())
        new = [f for f in new if str(f.id) not in alerted]
        if not new:
            return {"delivered": 0, "event": "config_drift", "new_findings": 0}
        devices = {str(d.id): d for d in db.query(Device).all()}
        items = []
        for f in new:
            d = devices.get(str(f.device_id)) if f.device_id else None
            items.append({
                "device": f"{d.hostname or d.ip} ({d.ip})" if d else "device removed",
                "severity": f.severity, "summary": f.change_summary,
            })
        payload = {
            "count": len(new),
            "critical": sum(1 for f in new if f.severity == "critical"),
            "high": sum(1 for f in new if f.severity == "high"),
            "findings": items,
        }
        res = deliver_event_notifications(db, "config_drift", payload)
        if res.get("delivered", 0) >= 1:
            _record_drift_alerted([str(f.id) for f in new])
            return {"delivered": res["delivered"], "event": "config_drift",
                    "new_findings": len(new)}
        return {"delivered": 0, "event": "config_drift",
                "new_findings": len(new), "skipped": "no notification rows delivered"}
    except Exception as e:
        logger.warning("Config drift alert check failed: %s", e)
        return {"delivered": 0, "event": "config_drift",
                "skipped": f"error: {e}"}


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
