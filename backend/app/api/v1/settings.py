"""Application settings, stored as key/value rows in the settings table.

Accepted keys (PUT rejects anything else with a clear 400, so the UI
cannot silently write dead keys):
  max_concurrent_scans    int 1-20 (default "3")
  scan_retention_days     int 1-3650 (default "90")
  allowed_target_networks comma-separated list of scope entries, e.g.
                          "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
                          (default: the 4 RFC1918 + loopback networks;
                          a JSON list is also accepted and joined).
                          An entry may be a CIDR, a single IP, an IP
                          range, a hostname, a domain or a wildcard
                          (*.example.com) — the same forms as scan
                          targets (see services/scope.py). INERT since
                          2026-11-29 (public scope checks removed by
                          user request): the list is still accepted
                          and stored, and name entries are still
                          resolved when saved (a name that does not
                          resolve is a 400 naming the entry), but
                          nothing gates scans against it any more.
  allow_public_targets    true/false (default "false") — INERT since
                          2026-11-29 (public scope checks removed):
                          accepted and stored for backward
                          compatibility, but it gates nothing any more
                          (see services/scope.py)
  max_scan_hosts          int 1-100000 (default "1024") — the expanded
                          host-count cap enforced on every scan/schedule
  dns_search_domain       DNS search domain(s) for PQDN targets, comma-
                          separated, e.g. "corp.example" (default "" = use
                          the system's search domains from
                          /etc/resolv.conf — live 2026-11-28 the backend
                          container already has "corp.example" and resolves webserver.corp.example, so
                          this is normally left empty)
  dns_server              DNS server for name-target lookups, a single
                          IP (default "" = the system resolver). Only
                          needed when the container's resolver cannot
                          see the LAN domain; when set, lookups go
                          direct to this server over UDP (stdlib client,
                          2 s timeout). Never a hostname (a resolver
                          cannot resolve its own resolver).
  watchlist_url           external watchlist URL (http/https, may be
                          empty = not configured; default "") — fetched
                          server-side by POST /watchlist/refresh
                          (SCAN-INPUT workstream 2026-11-28)
  watchlist_file_path     backend-local watchlist file (absolute path,
                          may be empty = not configured; default "")
  watchlist_last_*        last-fetch metadata written by the refresh
                          endpoint (fetched ISO time, source url/file,
                          accepted/rejected counts, last error, cached
                          accepted targets as JSON) — read-only in
                          practice; defaults "" / "0" / "[]"
  default_timing          T0-T5 (default "T3")
  notifications_enabled   true/false (default "true")
  rogue_alerts_enabled    true/false (default "true") — when true, a
                          newly discovered untrusted device raises a
                          `rogue_device` notification (Alembic 0011,
                          WS-A); when false, no rogue alert is sent.
                          Devices already in the inventory at migration
                          time are backfilled trusted, so this only
                          fires for devices discovered afterwards.
  smtp_provider           gmail | yahoo | custom (default "yahoo")
  smtp_host               SMTP hostname, may be empty = not configured
                          (default "smtp.mail.yahoo.com")
  smtp_port               int 1-65535 (default "587")
  smtp_use_tls            true/false — STARTTLS (default "true")
  smtp_user               SMTP username, usually the sending address
                          (default "")
  smtp_password           app password — NEVER returned by GET; a stored
                          password is shown as "********" and PUT only
                          overwrites it with a non-empty, non-masked value
  smtp_from               sending address, valid email
                          (default "")
  radius_enabled          true/false (default "false")
  radius_host             RADIUS server hostname/IP (default "")
  radius_port             int 1-65535 (default "1812")
  radius_secret           shared secret — NEVER returned by GET; a stored
                          secret is shown as "********" and PUT only
                          overwrites it with a non-empty, non-masked value
  radius_timeout          int seconds 1-120 (default "5")
  radius_retries          int total attempts 1-10 (default "2")
  radius_role_map         JSON object group -> role, e.g.
                          {"NetAdmins": "senior"} (default "{}"; legacy
                          names admin/network_admin/readonly are accepted
                          and stored as superadmin/senior/junior)
  totp_required_roles     JSON list of role names that must have TOTP
                          enabled, e.g. '["superadmin"]' (default "[]";
                          nobody is forced into TOTP by default)
  netbox_url              NetBox base URL, e.g.
                          "http://netbox.example.com:8000" (default "")
  netbox_token            NetBox API token (read access to devices) —
                          NEVER returned by GET; a stored token is shown
                          as "********" and PUT only overwrites it with
                          a non-empty, non-masked value (same convention
                          as smtp_password / radius_secret). The global
                          netbox_url/netbox_token rows are the SYSTEM
                          DEFAULT (Alembic 0025): a user who connects
                          their own NetBox in My settings overrides
                          them; a user who never does keeps using these.
  telegram_bot_token      The Telegram bot token — SYSTEM-level,
                          superadmin-only. NEVER returned by GET; a
                          stored token is shown as "********" and PUT
                          only overwrites it with a non-empty,
                          non-masked value. Each user's own chat id
                          lives in their per-user settings instead
                          (Alembic 0025; migrated from the old per-row
                          notification configs).
  snmp_community          SNMP read-only community string for seed
                          discovery (Alembic 0022, A9) — NEVER returned
                          by GET; a stored community is shown as
                          "********" and PUT only overwrites it with a
                          non-empty, non-masked value. Empty = not
                          configured (default "") — with no community
                          the SNMP stage probes nothing unless
                          snmp_use_default_community is true.
  snmp_use_default_community
                          true/false (default "false") — when true and
                          no community is stored, the SNMP stage uses
                          the default community "public". The default is
                          OFF: "public" is only ever used when the user
                          explicitly enables it here.
  wmi_username            Windows username for WMI seed discovery
                          (Alembic 0022, A9), e.g. "administrator" or
                          "DOMAIN\\user" (default "")
  wmi_password            Windows password for WMI seed discovery —
                          NEVER returned by GET; same masked convention
                          as the other secrets (default "")
  wmi_domain              Windows/AD domain for WMI auth (default "";
                          empty = local account on the target)

NOT accepted (400): scan_timeout_seconds, scan_concurrency,
retention_days, allowlist — none of those is a real backend key; no scan
timeout is enforced anywhere in the runner. GET returns the stored
values merged over the defaults, all as strings, with
allowed_target_networks as one comma-separated string.

Note: these rows are the stored source of truth surfaced by GET — and,
since 2026-11-28, the scanning scope (max_scan_hosts, dns settings)
is enforced from this table by backend/app/services/scope.py, which
the scanner actually calls; env vars are only the fallback when no
row exists. allowed_target_networks / allow_public_targets are INERT
since 2026-11-29 (public scope checks removed) — still stored, never
enforced. The scan concurrency
cap still reads the process env var (MAX_CONCURRENT_SCANS) — see
config.py — so changing max_concurrent_scans here does not by itself
change what the running scanner enforces.
"""
import ipaddress
import json
import re

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import Role, Setting, User
from ...permissions import (
    BASE_ROLES, LEGACY_ROLE_MAP, canonical_role_name, require_permission,
)
from ...services.audit import write_audit
from ...services.branding import BRANDING_DEFAULTS, validate_branding_value
from ...services.mail import MASKED_SECRET as MAIL_MASKED_SECRET
from ...services.mail import PROVIDERS as SMTP_PROVIDERS
from ...services.mail import load_smtp_config
from ...services.netbox import MASKED_SECRET as NETBOX_MASKED_SECRET
from ...services.netbox import load_netbox_config
from ...services.radius import (
    MASKED_SECRET, authenticate_radius, load_radius_config,
)

router = APIRouter()

DEFAULT_SETTINGS = {
    "max_concurrent_scans": "3",
    "default_timing": "T3",
    "allowed_target_networks": "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
    # Scanning scope (services/scope.py): allow_public_targets is
    # INERT since 2026-11-29 (kept for backward compatibility);
    # the expanded host-count cap is 1024, enforced from this
    # table by the scanner, not from env vars.
    "allow_public_targets": "false",
    "max_scan_hosts": "1024",
    # Name targets (services/scope.py, 2026-11-28): DNS search domain
    # for PQDNs + optional DNS server. Both empty = system defaults
    # (resolv.conf search domains, system resolver) — live the
    # container already resolves corp.example, so these are normally
    # untouched. Superadmin-only to change (scope_keys below).
    "dns_search_domain": "",
    "dns_server": "",
    # External watchlist (SCAN-INPUT workstream 2026-11-28): the URL
    # and/or backend-local file a watchlist is fetched from. Both empty
    # = no watchlist configured. The last_* rows are refresh metadata
    # (written by POST /watchlist/refresh, read by GET /watchlist).
    "watchlist_url": "",
    "watchlist_file_path": "",
    "watchlist_last_fetched": "",
    "watchlist_last_source": "",
    "watchlist_last_accepted": "0",
    "watchlist_last_rejected": "0",
    "watchlist_last_error": "",
    "watchlist_last_targets": "[]",
    "scan_retention_days": "90",
    "notifications_enabled": "true",
    "rogue_alerts_enabled": "true",
    # Email / SMTP. Default provider is Yahoo:
    # smtp.mail.yahoo.com:587 STARTTLS.
    # The user only has to enter the Yahoo
    # app password (generated in Yahoo Account Security → App passwords)
    # plus notification recipients. Gmail is the alternative provider.
    "smtp_provider": "yahoo",
    "smtp_host": "smtp.mail.yahoo.com",
    "smtp_port": "587",
    "smtp_use_tls": "true",
    "smtp_user": "",
    "smtp_password": "",
    "smtp_from": "",
    "radius_enabled": "false",
    "radius_host": "",
    "radius_port": "1812",
    "radius_secret": "",
    "radius_timeout": "5",
    "radius_retries": "2",
    "radius_role_map": "{}",
    # TOTP two-factor (WS-E): roles that must have TOTP enabled, as a
    # JSON list of role names, e.g. '["superadmin"]'. Default [] — nobody is
    # forced into TOTP; setup is opt-in. Enforced at login (see
    # backend/app/api/v1/auth.py): a required user without TOTP gets a
    # setup-required totp_token instead of a JWT.
    "totp_required_roles": "[]",
    # Asset classification (A10, Alembic 0023): what scan ingest does
    # with the auto-classifier's suggestion. "suggest" (default) only
    # records the suggestion — a device's class never changes without
    # a user acting. "apply" sets the class (source 'auto') but never
    # overrides a class a user set by hand ('manual').
    "auto_classification_mode": "suggest",
    # NetBox integration (read-only device browser): base URL of the
    # user's own NetBox instance and an API token with read access to
    # devices. Empty = not configured. The token is masked on GET and
    # only ever sent server-side from the backend to NetBox.
    # These global rows are the SYSTEM DEFAULT (Alembic 0025): a user
    # who connects their own NetBox in My settings overrides them;
    # a user who never does keeps using these.
    "netbox_url": "",
    "netbox_token": "",
    # Telegram bot token (Alembic 0025): SYSTEM-level, superadmin-only.
    # The token identifies the bot itself, so it is shared by every
    # user's Telegram alerts — each user supplies only their own
    # chat id (per-user telegram_chat_id in My settings). NEVER
    # returned by GET; a stored token is shown as "********" and PUT
    # only overwrites it with a non-empty, non-masked value (same
    # convention as smtp_password / radius_secret). Moved here from
    # the per-row notification configs by migration 0025.
    "telegram_bot_token": "",
    # Seed discovery (Alembic 0022, A9): SNMP community + WMI
    # credentials. The community / password are secrets (masked on
    # GET, same convention as smtp_password / radius_secret /
    # netbox_token); the default-community switch is OFF unless the
    # user explicitly enables "public".
    "snmp_community": "",
    "snmp_use_default_community": "false",
    "wmi_username": "",
    "wmi_password": "",
    "wmi_domain": "",
    # Report branding (Round 2 workstream A7): organisation name,
    # header/footer text, accent colour, per-type default sections and
    # the stored logo filename. Validated by services/branding.py; the
    # dedicated /branding endpoints are the UI's route, PUT /settings
    # is the API equivalent (same superadmin-only settings.edit gate).
    # branding_logo is managed by POST/DELETE /branding/logo, not here.
    **BRANDING_DEFAULTS,
    # NVD API key (vuln-data updater, 1.7.0): optional user-supplied
    # key for services.nvd.nist.gov (authenticated limit 50 req/30 s
    # vs 5 req/30 s unauthenticated) used by CVE/CVSS cache warming
    # and report-time fetches. NEVER returned by GET (masked); the
    # NVD_API_KEY env var is the fallback when no row is stored.
    # No key is ever signed up for on the user's behalf.
    "nvd_api_key": "",
}


def _validate(key: str, value, db: Session | None = None,
              dns=None) -> str:
    """Validate one setting value; returns the canonical string to store.
    Raises HTTPException 400 on any bad value. `db` (when given) lets the
    radius_role_map check accept custom role names that exist in the DB.
    `dns` (when given) is the DNSConfig used to resolve name entries in
    allowed_target_networks — update_settings builds it from the
    payload's dns_search_domain / dns_server so a save that changes
    the search domain validates names against the NEW settings."""
    if key == "auto_classification_mode":
        v = str(value or "").strip().lower()
        if v not in ("suggest", "apply"):
            raise HTTPException(
                status_code=400,
                detail="auto_classification_mode must be 'suggest' or 'apply'")
        return v
    if key == "max_concurrent_scans":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="max_concurrent_scans must be an integer")
        if not 1 <= n <= 20:
            raise HTTPException(status_code=400, detail="max_concurrent_scans must be between 1 and 20")
        return str(n)
    if key == "scan_retention_days":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="scan_retention_days must be an integer")
        if not 1 <= n <= 3650:
            raise HTTPException(status_code=400, detail="scan_retention_days must be between 1 and 3650")
        return str(n)
    if key == "allowed_target_networks":
        # Any target form (CIDR / IP / IP range / hostname / PQDN /
        # FQDN / domain / wildcard — same parser as scan targets):
        # network entries are checked syntactically; name entries
        # must RESOLVE (via the shared scope parser) or the save is
        # a 400 naming the entry. `dns` (when given by
        # update_settings) is the DNS config built from the
        # payload's dns_search_domain / dns_server, so a save that
        # changes the search domain validates names against the NEW
        # settings; otherwise the stored scope's DNS config applies.
        if isinstance(value, (list, tuple)):
            parts = [str(p).strip() for p in value if str(p).strip()]
        elif isinstance(value, str):
            parts = [p.strip() for p in value.split(",") if p.strip()]
        else:
            raise HTTPException(status_code=400,
                                detail="allowed_target_networks must be a comma-separated string (or a list of entries)")
        if not parts:
            raise HTTPException(status_code=400, detail="allowed_target_networks must not be empty")
        from backend.app.services.scope import (
            TargetValidationError, dns_config_for_scope, load_scope,
            resolve_allowlist_entry,
        )
        dns_cfg = dns or dns_config_for_scope(load_scope(db))
        for p in parts:
            try:
                resolve_allowlist_entry(p, dns=dns_cfg)
            except TargetValidationError as e:
                raise HTTPException(status_code=400, detail=f"allowed_target_networks: {e}")
        return ",".join(parts)
    if key == "allow_public_targets":
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail="allow_public_targets must be true or false")
    if key == "max_scan_hosts":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="max_scan_hosts must be an integer")
        if not 1 <= n <= 100000:
            raise HTTPException(status_code=400, detail="max_scan_hosts must be between 1 and 100000")
        return str(n)
    if key == "dns_search_domain":
        # Empty = system search domains (resolv.conf). Otherwise a
        # comma-separated list of DNS suffixes, each a valid hostname
        # (labels of letters/digits/hyphens, no leading/trailing dot).
        raw = str(value or "").strip()
        if not raw:
            return ""
        parts = [p.strip().rstrip(".") for p in raw.split(",") if p.strip()]
        if not parts:
            return ""
        label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
        for p in parts:
            if not re.fullmatch(rf"{label}(?:\.{label})*", p):
                raise HTTPException(
                    status_code=400,
                    detail=f"dns_search_domain: invalid domain {p!r}")
        return ",".join(parts)
    if key == "dns_server":
        # Empty = system resolver. Otherwise a single IP address —
        # never a hostname (a resolver cannot resolve its own server).
        raw = str(value or "").strip()
        if not raw:
            return ""
        try:
            ipaddress.ip_address(raw)
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail="dns_server must be an IP address (or empty for the system resolver)")
        return raw
    if key == "watchlist_url":
        # Empty = not configured; otherwise http/https only (the
        # backend fetches this server-side, so no other scheme).
        url = str(value or "").strip()
        if not url:
            return ""
        if len(url) > 2000:
            raise HTTPException(status_code=400, detail="watchlist_url is too long")
        from urllib.parse import urlparse
        parts = urlparse(url)
        if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
            raise HTTPException(status_code=400, detail="watchlist_url must start with http:// or https://")
        return url
    if key == "watchlist_file_path":
        # Empty = not configured; otherwise an absolute path the
        # backend can read (set by a superadmin — it decides which
        # local file the backend reads, so a relative path is a 400).
        path = str(value or "").strip()
        if not path:
            return ""
        if len(path) > 1024:
            raise HTTPException(status_code=400, detail="watchlist_file_path is too long")
        if not path.startswith("/"):
            raise HTTPException(status_code=400, detail="watchlist_file_path must be an absolute path")
        return path
    if key in ("watchlist_last_fetched", "watchlist_last_source",
               "watchlist_last_error"):
        # Last-fetch metadata (written by the refresh endpoint). A PUT
        # round-trip must not 400: accept any short string; the source
        # is "" / "url" / "file" / "auto" when written by the backend.
        text = str(value or "")
        if len(text) > 1000:
            raise HTTPException(status_code=400, detail=f"{key} is too long")
        return text
    if key in ("watchlist_last_accepted", "watchlist_last_rejected"):
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if n < 0:
            raise HTTPException(status_code=400, detail=f"{key} must not be negative")
        return str(n)
    if key == "watchlist_last_targets":
        # Cached accepted targets as a JSON list of strings.
        if isinstance(value, (list, tuple)):
            targets = [str(t) for t in value]
        elif isinstance(value, str):
            try:
                parsed = json.loads(value) if value.strip() else []
            except ValueError:
                raise HTTPException(status_code=400, detail="watchlist_last_targets must be a JSON list of targets")
            if not isinstance(parsed, list):
                raise HTTPException(status_code=400, detail="watchlist_last_targets must be a JSON list of targets")
            targets = [str(t) for t in parsed]
        else:
            raise HTTPException(status_code=400, detail="watchlist_last_targets must be a JSON list of targets")
        return json.dumps(targets, sort_keys=True)
    if key == "default_timing":
        if str(value) not in {"T0", "T1", "T2", "T3", "T4", "T5"}:
            raise HTTPException(status_code=400, detail="default_timing must be one of T0-T5")
        return str(value)
    if key == "notifications_enabled":
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail="notifications_enabled must be true or false")
    if key == "rogue_alerts_enabled":
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail="rogue_alerts_enabled must be true or false")
    if key == "smtp_provider":
        if str(value).strip().lower() not in ("gmail", "yahoo", "custom"):
            raise HTTPException(status_code=400,
                                detail="smtp_provider must be one of gmail, yahoo, custom")
        return str(value).strip().lower()
    if key == "smtp_host":
        host = str(value or "").strip()
        if len(host) > 255:
            raise HTTPException(status_code=400, detail="smtp_host is too long")
        return host
    if key == "smtp_port":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="smtp_port must be an integer")
        if not 1 <= n <= 65535:
            raise HTTPException(status_code=400, detail="smtp_port must be between 1 and 65535")
        return str(n)
    if key == "smtp_use_tls":
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail="smtp_use_tls must be true or false")
    if key == "smtp_user":
        user = str(value or "").strip()
        if len(user) > 255:
            raise HTTPException(status_code=400, detail="smtp_user is too long")
        return user
    if key == "smtp_password":
        # Any string, including "" (keep) and "********" (keep stored).
        # The actual store/keep decision is made in update_settings.
        return str(value or "")
    if key == "smtp_from":
        addr = str(value or "").strip()
        if not addr:
            return ""
        try:
            from email_validator import validate_email
            validate_email(addr, check_deliverability=False)
        except ImportError:
            import re
            if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", addr):
                raise HTTPException(status_code=400, detail="smtp_from must be a valid email address")
        except Exception:
            raise HTTPException(status_code=400, detail="smtp_from must be a valid email address")
        return addr
    if key == "radius_enabled":
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail="radius_enabled must be true or false")
    if key == "radius_host":
        host = str(value or "").strip()
        if len(host) > 255:
            raise HTTPException(status_code=400, detail="radius_host is too long")
        return host
    if key == "radius_port":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="radius_port must be an integer")
        if not 1 <= n <= 65535:
            raise HTTPException(status_code=400, detail="radius_port must be between 1 and 65535")
        return str(n)
    if key == "radius_secret":
        # Any string, including "" (clear) and "********" (keep stored).
        # The actual store/keep decision is made in update_settings.
        return str(value or "")
    if key == "radius_timeout":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="radius_timeout must be an integer")
        if not 1 <= n <= 120:
            raise HTTPException(status_code=400, detail="radius_timeout must be between 1 and 120")
        return str(n)
    if key == "radius_retries":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="radius_retries must be an integer")
        if not 1 <= n <= 10:
            # pyrad's retries is the total number of send attempts, so 0
            # would never send at all.
            raise HTTPException(status_code=400, detail="radius_retries must be between 1 and 10")
        return str(n)
    if key == "radius_role_map":
        if isinstance(value, dict):
            mapping = value
        elif isinstance(value, str):
            try:
                mapping = json.loads(value) if value.strip() else {}
            except ValueError:
                raise HTTPException(status_code=400, detail="radius_role_map must be a JSON object")
        else:
            raise HTTPException(status_code=400, detail="radius_role_map must be a JSON object")
        if not isinstance(mapping, dict):
            raise HTTPException(status_code=400, detail="radius_role_map must be a JSON object")
        # Both legacy (admin/network_admin/readonly) and new
        # (superadmin/senior/manager/junior) role names are accepted;
        # legacy values are stored canonicalised to the new names.
        # Custom role names that exist in the DB are accepted too (the
        # login path honours them via valid_roles, so the validator must
        # not reject them — integration fix 2026-11-28).
        valid_roles = set(BASE_ROLES) | set(LEGACY_ROLE_MAP)
        if db is not None:
            valid_roles |= {r.name for r in db.query(Role).all()}
        for group, role in mapping.items():
            if not isinstance(group, str) or not group.strip():
                raise HTTPException(status_code=400, detail="radius_role_map keys must be non-empty group names")
            if role not in valid_roles:
                raise HTTPException(
                    status_code=400,
                    detail=f"radius_role_map: role {role!r} for group {group!r} is not a valid role "
                           f"({', '.join(sorted(valid_roles))})")
        # canonical_role_name() returns None for custom role names, so
        # keep a validated custom name verbatim instead of storing null.
        def _canon(v: str) -> str:
            c = canonical_role_name(v)
            return c if c is not None else v

        canonical = {str(k): _canon(str(v)) for k, v in mapping.items()}
        return json.dumps(canonical, sort_keys=True)
    if key == "totp_required_roles":
        if isinstance(value, (list, tuple)):
            roles = [str(r) for r in value]
        elif isinstance(value, str):
            try:
                parsed = json.loads(value) if value.strip() else []
            except ValueError:
                raise HTTPException(status_code=400, detail="totp_required_roles must be a JSON list of role names")
            if not isinstance(parsed, list):
                raise HTTPException(status_code=400, detail="totp_required_roles must be a JSON list of role names")
            roles = [str(r) for r in parsed]
        else:
            raise HTTPException(status_code=400, detail="totp_required_roles must be a JSON list of role names")
        # RBAC-compat shim (roles coordinator owns the migration):
        # legacy names are accepted and stored canonicalised to the new
        # names (admin -> superadmin, network_admin -> senior,
        # readonly -> junior); custom role names are NOT accepted here
        # (they are not built-ins and may be deleted).
        valid_roles = set(BASE_ROLES) | set(LEGACY_ROLE_MAP)
        bad = sorted(set(roles) - valid_roles)
        if bad:
            raise HTTPException(
                status_code=400,
                detail=f"totp_required_roles: invalid role(s) {bad} (valid: {', '.join(sorted(valid_roles))})")
        canonical = sorted({canonical_role_name(r) for r in roles})
        return json.dumps(canonical, sort_keys=True)
    if key == "netbox_url":
        url = str(value or "").strip().rstrip("/")
        if not url:
            return ""
        if len(url) > 255:
            raise HTTPException(status_code=400, detail="netbox_url is too long")
        if not url.startswith(("http://", "https://")):
            raise HTTPException(status_code=400,
                                detail="netbox_url must start with http:// or https://")
        return url
    if key == "netbox_token":
        # Any string, including "" (keep) and "********" (keep stored).
        # The actual store/keep decision is made in update_settings.
        return str(value or "")
    if key == "telegram_bot_token":
        # The system Telegram bot token. Any string up to 512 chars,
        # including "" (keep) and "********" (keep stored) — the actual
        # store/keep decision is made in update_settings.
        token = str(value or "")
        if len(token) > 512:
            raise HTTPException(status_code=400, detail="telegram_bot_token is too long")
        return token
    if key == "snmp_community":
        # Any string, including "" (keep) and "********" (keep stored).
        # The actual store/keep decision is made in update_settings.
        # Length-capped: a community string is a short shared secret.
        community = str(value or "")
        if len(community) > 255:
            raise HTTPException(status_code=400, detail="snmp_community is too long")
        return community
    if key == "snmp_use_default_community":
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail="snmp_use_default_community must be true or false")
    if key == "wmi_username":
        user = str(value or "").strip()
        if len(user) > 255:
            raise HTTPException(status_code=400, detail="wmi_username is too long")
        return user
    if key == "wmi_password":
        # Any string, including "" (keep) and "********" (keep stored).
        # The actual store/keep decision is made in update_settings.
        return str(value or "")
    if key == "wmi_domain":
        domain = str(value or "").strip()
        if len(domain) > 255:
            raise HTTPException(status_code=400, detail="wmi_domain is too long")
        return domain
    if key == "nvd_api_key":
        # Any string, including "" (keep) and "********" (keep stored).
        # The actual store/keep decision is made in update_settings.
        token = str(value or "")
        if len(token) > 255:
            raise HTTPException(status_code=400, detail="nvd_api_key is too long")
        return token
    if key in BRANDING_DEFAULTS:
        # Report branding (A7): validated in services/branding.py.
        # branding_logo via PUT is rejected here — it is managed by
        # POST/DELETE /branding/logo so nobody can point it at an
        # arbitrary file.
        if key == "branding_logo":
            raise HTTPException(
                status_code=400,
                detail="branding_logo is managed by POST/DELETE /branding/logo, "
                       "not by PUT /settings")
        try:
            return validate_branding_value(key, value)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    raise HTTPException(status_code=400, detail=f"Unknown setting: {key!r}")


@router.get("/settings")
def get_settings_api(db: Session = Depends(get_db), user: User = Depends(require_permission("settings.view"))):
    rows = db.query(Setting).all()
    out = dict(DEFAULT_SETTINGS)
    out.update({r.key: r.value for r in rows})
    # RADIUS: show the EFFECTIVE values (env fallback where no row is
    # stored), and never return the shared secret — a stored secret is
    # shown masked so the UI can send it back unchanged.
    cfg = load_radius_config(db)
    out["radius_enabled"] = "true" if cfg.enabled else "false"
    out["radius_host"] = cfg.host
    out["radius_port"] = str(cfg.port)
    out["radius_timeout"] = str(cfg.timeout)
    out["radius_retries"] = str(cfg.retries)
    out["radius_role_map"] = json.dumps(cfg.role_map, sort_keys=True)
    out["radius_secret"] = MASKED_SECRET if cfg.secret else ""
    # Email / SMTP: never return the app password — a stored (or env)
    # password is shown masked so the UI can tell one is saved, and
    # sending the mask back keeps it unchanged. Other values are the
    # stored rows merged over the Yahoo defaults above.
    mail_cfg = load_smtp_config(db)
    out["smtp_password"] = MAIL_MASKED_SECRET if mail_cfg.password else ""
    # NetBox: never return the API token — a stored token is shown
    # masked so the UI can tell one is saved, and sending the mask
    # back keeps it unchanged.
    netbox_cfg = load_netbox_config(db)
    out["netbox_url"] = netbox_cfg.url
    out["netbox_token"] = NETBOX_MASKED_SECRET if netbox_cfg.token else ""
    # Telegram bot token (system-level): never return it — a stored
    # token is shown masked, sending the mask back keeps it unchanged.
    from ...services.user_settings import load_telegram_bot_token
    out["telegram_bot_token"] = MASKED_SECRET if load_telegram_bot_token(db) else ""
    # Seed discovery (Alembic 0022, A9): never return the SNMP community
    # or the WMI password — a stored secret is shown masked so the UI
    # can tell one is saved, and sending the mask back keeps it
    # unchanged. The username / domain / default-community switch are
    # not secrets and are returned as stored.
    _seed_rows = {r.key: r.value for r in db.query(Setting).all()
                  if r.key in ("snmp_community", "wmi_password")}
    out["snmp_community"] = MASKED_SECRET if _seed_rows.get("snmp_community") else ""
    out["wmi_password"] = MASKED_SECRET if _seed_rows.get("wmi_password") else ""
    # NVD API key (vuln-data updater): never return it — a stored key
    # is shown masked, sending the mask back keeps it unchanged.
    _nvd_row = next((r for r in rows if r.key == "nvd_api_key"), None)
    out["nvd_api_key"] = MASKED_SECRET if (_nvd_row and _nvd_row.value) else ""
    return out


@router.put("/settings")
def update_settings(payload: dict, request: Request, db: Session = Depends(get_db),
                    user: User = Depends(require_permission("settings.edit"))):
    if not isinstance(payload, dict) or not payload:
        raise HTTPException(status_code=400, detail="Settings payload must be a non-empty JSON object")
    # Scope keys are superadmin-only: the host cap and DNS settings
    # (and the inert allowlist / public-toggle keys, kept for backward
    # compatibility) decide what the scanner may touch. The watchlist
    # URL / file path join them (SCAN-INPUT 2026-11-28): they decide
    # which external list the backend fetches and offers as targets.
    # (Under RBAC the settings.edit permission already restricts PUT to
    # superadmin, so this is defence-in-depth — it stays correct if the
    # permission set ever widens, and it names the rule in the 403.)
    scope_keys = {"allowed_target_networks", "allow_public_targets", "max_scan_hosts",
                  "dns_search_domain", "dns_server",
                  "watchlist_url", "watchlist_file_path"}
    if scope_keys & set(payload):
        role_name = getattr(getattr(user, "role", None), "name", None)
        if canonical_role_name(role_name) != "superadmin":
            raise HTTPException(
                status_code=403,
                detail="Only a superadmin may change scanning-scope settings "
                       "(allowed_target_networks, allow_public_targets, max_scan_hosts, "
                       "dns_search_domain, dns_server, "
                       "watchlist_url, watchlist_file_path)")
    unknown = sorted(set(payload) - set(DEFAULT_SETTINGS))
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown setting key(s): {', '.join(unknown)}. Accepted keys: {', '.join(sorted(DEFAULT_SETTINGS))}. "
                   f"Note: scan_timeout_seconds is not a real setting (no scan timeout is enforced); "
                   f"use max_concurrent_scans / scan_retention_days / allowed_target_networks.")
    # DNS config for allowlist validation: a payload that changes
    # dns_search_domain / dns_server in the same save validates
    # names against the NEW settings; otherwise the stored scope's
    # DNS config applies.
    dns_cfg = None
    if "allowed_target_networks" in payload:
        from backend.app.services.scope import (
            DNSConfig, dns_config_for_scope, load_scope,
        )
        _stored_scope = load_scope(db)
        _domains = [p.strip().rstrip(".") for p in str(
            payload.get("dns_search_domain", _stored_scope.dns_search_domain)
            or "").split(",") if p.strip()]
        _server = str(payload.get("dns_server", _stored_scope.dns_server)
                      or "").strip()
        dns_cfg = DNSConfig(search_domains=_domains, dns_server=_server,
                            max_hosts=_stored_scope.max_hosts)
    stored = {k: _validate(k, v, db=db, dns=dns_cfg) for k, v in payload.items()}
    # Switching provider pre-fills host/port/TLS from that provider's
    # preset when the caller did not send them explicitly (the Settings
    # UI sends them too, so this mainly helps API callers). It never
    # touches the stored password.
    if "smtp_provider" in stored and "smtp_host" not in stored:
        preset = SMTP_PROVIDERS.get(stored["smtp_provider"])
        if preset and stored["smtp_provider"] != "custom":
            stored["smtp_host"] = preset["host"]
            stored["smtp_port"] = str(preset["port"])
            stored["smtp_use_tls"] = "true" if preset["use_tls"] else "false"
    for k, v in stored.items():
        # smtp_password is only overwritten by a real new value: an empty
        # string or the masked placeholder means "keep what is stored".
        if k == "smtp_password" and (not payload[k] or payload[k] == MAIL_MASKED_SECRET):
            continue
        # radius_secret is only overwritten by a real new value: an empty
        # string or the masked placeholder means "keep what is stored".
        if k == "radius_secret" and (not payload[k] or payload[k] == MASKED_SECRET):
            continue
        # netbox_token is only overwritten by a real new value: an empty
        # string or the masked placeholder means "keep what is stored".
        if k == "netbox_token" and (not payload[k] or payload[k] == NETBOX_MASKED_SECRET):
            continue
        # telegram_bot_token is only overwritten by a real new value:
        # an empty string or the masked placeholder means "keep what
        # is stored" (same convention as the other secrets).
        if k == "telegram_bot_token" and (not payload[k] or payload[k] == MASKED_SECRET):
            continue
        # snmp_community is only overwritten by a real new value: an
        # empty string or the masked placeholder means "keep what is
        # stored" (same convention as the other secrets).
        if k == "snmp_community" and (not payload[k] or payload[k] == MASKED_SECRET):
            continue
        # wmi_password is only overwritten by a real new value: an empty
        # string or the masked placeholder means "keep what is stored".
        if k == "wmi_password" and (not payload[k] or payload[k] == MASKED_SECRET):
            continue
        # nvd_api_key is only overwritten by a real new value: an empty
        # string or the masked placeholder means "keep what is stored"
        # (same convention as the other secrets).
        if k == "nvd_api_key" and (not payload[k] or payload[k] == MASKED_SECRET):
            continue
        row = db.query(Setting).filter(Setting.key == k).first()
        if row:
            row.value = v
        else:
            db.add(Setting(key=k, value=v))
    db.commit()
    write_audit(db, action="settings_updated", component="settings",
                description=f"Settings updated: {', '.join(payload.keys())}", user=user,
                ip_address=request.client.host if request.client else None)
    return get_settings_api(db, user)


class ScopeResolveIn(BaseModel):
    entries: list[str] = Field(default_factory=list)
    # Optional DNS overrides for this one resolution; when omitted
    # (or empty) the stored scope's DNS settings apply. Lets the UI
    # resolve against search-domain / server values the user has
    # typed but not saved yet.
    dns_search_domain: str = ""
    dns_server: str = ""


@router.post("/settings/scope/resolve")
def resolve_scope_entries(payload: ScopeResolveIn, request: Request,
                          db: Session = Depends(get_db),
                          user: User = Depends(require_permission("settings.edit"))):
    """Resolve allowlist entries the way scan targets resolve: CIDR /
    IP / range verbatim, names resolved (PQDN / FQDN / domain /
    wildcard via the shared scope parser — CT expansion for
    domain/wildcard, never AXFR). Per-entry errors, never a whole
    request 400: the UI adds entries one at a time and shows the
    resolved IPs under each entry. Superadmin-only (same gate as the
    scope keys in PUT /settings). Read-only: nothing is stored, so
    no audit row is written."""
    role_name = getattr(getattr(user, "role", None), "name", None)
    if canonical_role_name(role_name) != "superadmin":
        raise HTTPException(
            status_code=403,
            detail="Only a superadmin may resolve scanning-scope entries")
    from backend.app.services.scope import (
        DNSConfig, TargetValidationError, dns_config_for_scope,
        load_scope, resolve_allowlist_entry,
    )
    stored = load_scope(db)
    domains = [p.strip().rstrip(".") for p in str(
        payload.dns_search_domain or stored.dns_search_domain or ""
    ).split(",") if p.strip()]
    server = str(payload.dns_server or stored.dns_server or "").strip()
    cfg = DNSConfig(search_domains=domains, dns_server=server,
                    max_hosts=stored.max_hosts)
    out = []
    for raw in payload.entries or []:
        entry = str(raw or "").strip()
        if not entry:
            continue
        try:
            _nets, summary = resolve_allowlist_entry(entry, dns=cfg)
            out.append({**summary, "error": None})
        except TargetValidationError as e:
            out.append({"input": entry, "kind": "invalid",
                        "classification": "blocked", "resolved": [],
                        "hosts": 0, "expanded_names": [],
                        "failed_names": [entry], "notes": [],
                        "error": str(e)})
    return {"entries": out}


class RadiusTestIn(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=255)
    # Optional overrides for this one test; when omitted the stored /
    # env-fallback config is used. A masked secret means "use stored".
    host: str | None = None
    port: int | None = None
    secret: str | None = None


@router.post("/settings/radius/test")
def test_radius(payload: RadiusTestIn, request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_permission("settings.edit"))):
    """Real Access-Request against the configured RADIUS server.

    Admin only. Returns an honest outcome — "success" (Access-Accept),
    "rejected" (Access-Reject / bad credentials) or "unavailable"
    (timeout / unreachable / not configured) — with HTTP 200 for all
    three, since this is a diagnostic, not an authentication attempt.
    The password and secret are never logged or returned.
    """
    cfg = load_radius_config(db)
    if payload.host:
        cfg.host = payload.host.strip()
    if payload.port:
        cfg.port = payload.port
    if payload.secret and payload.secret != MASKED_SECRET:
        cfg.secret = payload.secret
    if not cfg.host or not cfg.secret:
        raise HTTPException(
            status_code=400,
            detail="RADIUS host and shared secret must be configured before testing")
    result = authenticate_radius(cfg, payload.username, payload.password)
    write_audit(db, action="radius_test", component="settings",
                description=f"RADIUS test for {payload.username}: {result.status} "
                            f"({result.detail})",
                user=user, ip_address=request.client.host if request.client else None)
    return {"status": result.status, "detail": result.detail,
            "attributes": result.attributes if result.status == "accept" else {}}

