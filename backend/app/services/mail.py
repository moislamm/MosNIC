"""Settings-backed SMTP mail for MosNIC.

Resolution order (settings table first, env config.py values as fallback,
free-provider preset last):
  1. a row in the ``settings`` table (smtp_host, smtp_port, smtp_use_tls,
     smtp_user, smtp_password, smtp_from, smtp_provider);
  2. the process env vars (SMTP_HOST/SMTP_PORT/SMTP_USER/SMTP_PASSWORD/
     SMTP_USE_TLS/SMTP_FROM) — used only when no row is stored;
  3. the preset for the chosen provider (Yahoo is the default provider:
     smtp.mail.yahoo.com:587 STARTTLS;
     Gmail is the alternative: smtp.gmail.com:587 STARTTLS).

A placeholder/unresolvable host never silently "succeeds": an empty host
or missing credentials for a provider that requires login raises
:class:`SmtpNotConfigured` (the caller turns that into an honest 400),
and any real smtplib/OS error propagates with its real message (the
caller turns that into a 502). The password is never logged.

Yahoo/Gmail both require an *app password* (generated in the account's
security settings), never the main account password. MosNIC cannot
generate one and never asks for the main password.
"""
from __future__ import annotations

import logging
import smtplib
from dataclasses import dataclass
from email.message import EmailMessage

from ..config import get_settings
from ..models import Setting

logger = logging.getLogger("mosnic.mail")

# Placeholder shown by GET /settings when a password is stored. PUT treats
# this exact value (and "") as "keep the stored password" (same convention
# as the RADIUS shared secret in services/radius.py).
MASKED_SECRET = "********"

# Default sending mailbox, chosen by the user 2026-11-28 (their Yahoo
# address). Used as the default smtp_user/smtp_from for the Yahoo provider
# only; the Gmail provider has no default user/from.
DEFAULT_YAHOO_ADDRESS = ""

PROVIDERS: dict[str, dict] = {
    # Default provider. Yahoo Mail SMTP, STARTTLS on 587.
    "yahoo": {"host": "smtp.mail.yahoo.com", "port": 587, "use_tls": True,
              "label": "Yahoo Mail"},
    # Alternative free provider. Gmail SMTP, STARTTLS on 587.
    "gmail": {"host": "smtp.gmail.com", "port": 587, "use_tls": True,
              "label": "Gmail"},
    # No preset host: the user fills in host/port/TLS themselves.
    "custom": {"host": "", "port": 587, "use_tls": True, "label": "Custom"},
}
DEFAULT_PROVIDER = "yahoo"

# Provider hosts that require SMTP AUTH (an app password). With no
# username/password configured for one of these, sending is "not
# configured" (honest 400) rather than a doomed AUTH attempt.
AUTH_REQUIRED_HOSTS = {"smtp.mail.yahoo.com", "smtp.gmail.com"}


class SmtpNotConfigured(Exception):
    """SMTP cannot send yet: no host, or no credentials for a provider
    that requires login. Callers report this as a 400, never as success."""


@dataclass
class SmtpConfig:
    provider: str = DEFAULT_PROVIDER
    host: str = ""
    port: int = 587
    use_tls: bool = True
    user: str = ""
    password: str = ""
    from_addr: str = ""

    @property
    def provider_label(self) -> str:
        return PROVIDERS.get(self.provider, {}).get("label", self.provider)


def _setting_rows(db) -> dict[str, str]:
    if db is None:
        return {}
    try:
        rows = db.query(Setting).filter(Setting.key.like("smtp_%")).all()
    except Exception:
        return {}
    return {r.key: (r.value or "") for r in rows}


def load_smtp_config(db=None, rows: dict | None = None) -> SmtpConfig:
    """Effective SMTP config: settings rows > env vars > provider preset."""
    env = get_settings()
    rows = ({k: (v or "") for k, v in rows.items()
             if k.startswith("smtp_")} if rows is not None
            else _setting_rows(db))
    provider = (rows.get("smtp_provider") or DEFAULT_PROVIDER).strip().lower()
    if provider not in PROVIDERS:
        provider = "custom"
    preset = PROVIDERS[provider]
    env_configured = bool(env.SMTP_HOST)

    def _pick(key: str, env_value, preset_value):
        if key in rows:
            return rows[key]
        if env_configured:
            return env_value
        return preset_value

    host = _pick("smtp_host", env.SMTP_HOST, preset["host"])
    if "smtp_port" in rows:
        try:
            port = int(rows["smtp_port"])
        except (TypeError, ValueError):
            port = preset["port"]
    elif env_configured:
        port = env.SMTP_PORT
    else:
        port = preset["port"]
    if "smtp_use_tls" in rows:
        use_tls = str(rows["smtp_use_tls"]).lower() == "true"
    elif env_configured:
        use_tls = bool(env.SMTP_USE_TLS)
    else:
        use_tls = bool(preset["use_tls"])
    default_user = DEFAULT_YAHOO_ADDRESS if provider == "yahoo" else ""
    default_from = DEFAULT_YAHOO_ADDRESS if provider == "yahoo" else ""
    user = _pick("smtp_user", env.SMTP_USER, default_user)
    password = _pick("smtp_password", env.SMTP_PASSWORD, "")
    from_addr = _pick("smtp_from", env.SMTP_FROM, default_from)
    return SmtpConfig(provider=provider, host=str(host or "").strip(),
                      port=port, use_tls=use_tls, user=str(user or "").strip(),
                      password=password or "", from_addr=str(from_addr or "").strip())


def recipients_from_config(config: dict | None) -> list[str]:
    """Recipient address(es) from a NotificationSetting config object.

    Accepts ``to``, ``email`` or ``recipients`` (the Notifications page
    stores ``recipients``), each a string (comma-separated) or a list.
    Returns the addresses in order, de-duplicated. Never guesses one.
    """
    if not isinstance(config, dict):
        return []
    out: list[str] = []
    for key in ("to", "email", "recipients"):
        raw = config.get(key)
        if raw is None:
            continue
        if isinstance(raw, (list, tuple)):
            parts = [str(p).strip() for p in raw]
        else:
            parts = [p.strip() for p in str(raw).split(",")]
        for p in parts:
            if p and "@" in p and p not in out:
                out.append(p)
    return out


def send_mail(to, subject: str, body_text: str, body_html: str | None = None,
              db=None, *, smtp_config: SmtpConfig | None = None,
              attachments: list | None = None) -> dict:
    """Send one plain-text (plus optional HTML) email via SMTP.

    ``to`` is one address, a comma-separated string, or a list. Raises
    :class:`SmtpNotConfigured` when nothing is configured, and lets the
    real smtplib/OSError error propagate otherwise — a placeholder or
    unresolvable host never reports success. Returns
    ``{"status": "sent", "to": [...]}`` only when the server accepted it.
    The password is never written to any log line.

    ``attachments`` (WS-C, scheduled emailed reports) is a list of
    ``(filename, bytes, mime_type)`` tuples, attached as-is.
    """
    cfg = smtp_config or load_smtp_config(db)
    if not cfg.host:
        raise SmtpNotConfigured(
            "SMTP is not configured: set an SMTP host in Settings → Email / SMTP "
            "— no email was sent")
    if cfg.host.lower() in AUTH_REQUIRED_HOSTS and (not cfg.user or not cfg.password):
        raise SmtpNotConfigured(
            f"SMTP is not configured for {cfg.provider_label}: enter the sending "
            f"address and an app password in Settings → Email / SMTP "
            f"({cfg.provider_label} needs an app password generated in the "
            f"account's security settings, not the main account password) "
            f"— no email was sent")
    if isinstance(to, (list, tuple)):
        recipients = [str(t).strip() for t in to if str(t).strip()]
    else:
        recipients = [p.strip() for p in str(to).split(",") if p.strip()]
    if not recipients:
        raise SmtpNotConfigured("No recipient address given — no email was sent")
    from_addr = cfg.from_addr or cfg.user or DEFAULT_YAHOO_ADDRESS

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = from_addr
    msg["To"] = ", ".join(recipients)
    msg.set_content(body_text)
    if body_html:
        msg.add_alternative(body_html, subtype="html")
    for filename, data, mime_type in (attachments or []):
        maintype, _, subtype = (mime_type or "application/octet-stream").partition("/")
        msg.add_attachment(data, maintype=maintype or "application",
                           subtype=subtype or "octet-stream", filename=filename)

    # The password is passed only to smtp.login; it is never logged.
    with smtplib.SMTP(cfg.host, cfg.port, timeout=15) as smtp:
        smtp.ehlo()
        if cfg.use_tls:
            smtp.starttls()
            smtp.ehlo()
        if cfg.user:
            smtp.login(cfg.user, cfg.password)
        smtp.send_message(msg)
    logger.info("Email sent via %s to %d recipient(s): %s",
                cfg.host, len(recipients), subject)
    return {"status": "sent", "to": recipients}
