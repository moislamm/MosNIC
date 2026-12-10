"""Application settings, stored as key/value rows in the settings table.

Accepted keys (PUT rejects anything else with a clear 400, so the UI
cannot silently write dead keys):
  max_concurrent_scans    int 1-20 (default "3")
  scan_retention_days     int 1-3650 (default "90")
  arp_runs_keep_last      int 0-100 (default "5") — ARP sync runs kept
                          per source, newest first; 0 keeps every run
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
                          container already has "vpn.example
                          corp.example" and resolves webserver.corp.example, so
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
                          "http://192.168.1.17:8000" (default "")
  netbox_token            NetBox API token (read access to devices and
                          IPAM) — NEVER returned by GET; a stored token
                          is shown as "********" and PUT only overwrites
                          it with a non-empty, non-masked value (same
                          convention as smtp_password / radius_secret).
                          The global netbox_url/netbox_token rows are
                          the SYSTEM DEFAULT (Alembic 0025): a user who
                          connects their own NetBox in My settings
                          overrides them; a user who never does keeps
                          using these.
  netbox_lookup_enabled   true/false (default "true") — the global
                          kill-switch for the IPAM lookup tab (1.11.0).
                          When false, the Lookup tab hides and
                          POST /netbox/lookup returns 403.
  patch_tracking_enabled  true/false (default "true") — the global
                          kill-switch for patch tracking (1.28.0,
                          registered 1.28.1). When false, the Patch
                          page hides, GET /patch/* returns 403, and
                          the nightly advisory step records "skipped".
  patch_score_enabled     true/false (default "true") — when false,
                          the patch deduction is never handed to the
                          posture score (Mo's Q4 answer, 1.28.0).
  syslog_enabled          true/false (default "false") — the global
                          kill-switch for syslog / SIEM streaming
                          (1.12.0). When false (the default) no
                          destination receives anything.
  syslog_hostname         The hostname the SIEM sees in every message
                          (default "mosnic") — e.g. mosnic or
                          server-01. Never the Docker container id.
  syslog_pen              Optional IANA PEN (digits only, default "")
                          for RFC 5424 structured data. Empty = no SD;
                          the 5424 envelope carries a JSON MSG instead.
                          MosNIC has no PEN and must not apply for one.
  syslog_max_queued       Per-destination queue cap (default 10000):
                          over the cap new messages are dropped with a
                          syslog_queue_overflow audit row.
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
from ...engines import ENGINE_SETTINGS, MASTER_SCAN_SETTINGS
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
from ...services.netbox_writeback import WRITEBACK_DEFAULTS, validate_writeback_value
from ...ratelimit import limiter
from ...services.entra import EntraError, discovery, jwks, load_entra_config
from ...services.radius import (
    MASKED_SECRET, authenticate_radius, load_radius_config,
)
from ...services.radius import resolve_role as resolve_radius_role
from ...services.secrets import encrypt_secret, looks_like_fernet_token
from ...services.tacacs import authenticate_tacacs, load_tacacs_config
from ...services.tacacs import resolve_role as resolve_tacacs_role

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
    # ARP sync runs retention (1.17.11, arp-sync-controls-brief.md
    # §3): sync runs kept per source, newest first. 0 = keep all.
    "arp_runs_keep_last": "5",
    "notifications_enabled": "true",
    "rogue_alerts_enabled": "true",
    # Email / SMTP. Default provider is Yahoo (the user's mailbox):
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
    # Unified authentication (1.36.0): password method order (local
    # always last, cannot be removed), TACACS+ and Entra SSO — all
    # OFF by default. Secrets are Fernet-encrypted at rest.
    "auth_method_order": '["radius", "tacacs", "local"]',
    "tacacs_enabled": "false",
    "tacacs_host": "",
    "tacacs_port": "49",
    "tacacs_secret": "",
    "tacacs_auth_type": "pap",
    "tacacs_timeout": "5",
    "tacacs_retries": "2",
    "tacacs_role_map": "{}",
    "tacacs_role_attr": "mosnic-role",
    "tacacs_priv_map": "{}",
    "entra_enabled": "false",
    "entra_tenant_id": "",
    "entra_client_id": "",
    "entra_client_secret": "",
    "entra_public_base_url": "https://mosnic.local:8443",
    "entra_role_map": "{}",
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
    # devices and IPAM. Empty = not configured. The token is masked on GET and
    # only ever sent server-side from the backend to NetBox.
    # These global rows are the SYSTEM DEFAULT (Alembic 0025): a user
    # who connects their own NetBox in My settings overrides them;
    # a user who never does keeps using these.
    "netbox_url": "",
    "netbox_token": "",
    # IPAM lookup kill-switch (1.11.0): the global off-switch for the
    # NetBox IPAM lookup tab (POST /netbox/lookup). Default on. When
    # off, the Lookup tab hides and the endpoint returns 403. It is
    # global, not per-user, because it is an off-switch for the
    # feature, not a connection setting.
    "netbox_lookup_enabled": "true",
    # NetBox write-back (1.35.0): separately gated, OFF by default,
    # review mode, separate write token (masked, never returned).
    **WRITEBACK_DEFAULTS,
    # Patch tracking (1.28.0 authenticated deep scan, registered
    # 1.28.1 — Bug 2: the readers in services/patch.py defaulted to
    # "true" but the keys were never in this registry, so every
    # Settings save 400'd on "Unknown setting key(s)"). Both default
    # ON: patch_tracking_enabled is the global kill-switch (false →
    # GET /patch/* 403, Patch page hides, nightly advisory step
    # records "skipped"); patch_score_enabled gates the patch
    # deduction in the posture score (Mo's Q4 answer). Plain settings
    # keys, NOT engine settings: patch is a feature page + nightly
    # step, not an ENGINE_SPECS engine, and the Settings page sends
    # them in the top-level / Updates-section save (Settings.tsx).
    "patch_tracking_enabled": "true",
    "patch_score_enabled": "true",
    # Config drift (1.29.0, brief §8.3 / Rev. 4 point 4): the
    # kill-switch (default ON — the brief decides it; the page hides
    # and the beat task no-ops when off), the nightly time (default
    # 03:30 — a change needs a scheduler restart, same as
    # VULN_UPDATE_HOUR; the Settings page says so), and retention
    # (default 90 days flat, Mo's Q7 answer). These are ALSO in
    # engines.ENGINE_SETTINGS["config_drift"] — the merge at the end
    # of this dict would register them on its own, but they are
    # listed here literally too so a future merge change can never
    # 400 a drift save (the 1.28.0 Bug 2 lesson, now a hard rule).
    "config_drift_enabled": "true",
    "config_drift_hour": "3",
    "config_drift_minute": "30",
    "config_drift_retention_days": "90",
    # BloodHound CE (1.33.0, brief §2.9): off by default, dc_only
    # scope, schedule off, Neo4j heap 512m. Also in
    # engines.ENGINE_SETTINGS["bloodhound"] — listed literally too
    # (the 1.28.0 Bug 2 lesson, same as config drift above).
    "bloodhound_enabled": "false",
    "bloodhound_default_scope": "dc_only",
    "bloodhound_schedule": "off",
    "bloodhound_neo4j_heap": "512m",
    "bloodhound_timeout_seconds": "0",
    "bloodhound_collect_throttle_ms": "0",
    # Traceroute 1.34.0 literal defaults (also ENGINE_SETTINGS).
    "traceroute_enabled": "false",
    "traceroute_public_enabled": "false",
    "traceroute_default_probe_type": "https",
    "traceroute_default_max_hops": "30",
    "traceroute_default_probes_per_hop": "10",
    "traceroute_default_timeout_seconds": "2",
    "traceroute_default_interval_ms": "50",
    "traceroute_default_packet_size": "64",
    "traceroute_paris_mode": "true",
    "traceroute_reverse_dns": "true",
    # Syslog / SIEM streaming (1.12.0): global off-switch (default
    # off — nothing is sent until the user turns it on), the hostname
    # the SIEM sees, an optional IANA PEN for RFC 5424 structured
    # data (empty = no SD, the 5424 envelope carries a JSON MSG
    # instead — MosNIC has no PEN and must not apply for one), and
    # the per-destination queue cap (default 10,000 pending
    # messages; over the cap new messages are dropped with a
    # syslog_queue_overflow audit row).
    "syslog_enabled": "false",
    "syslog_hostname": "mosnic",
    "syslog_pen": "",
    "syslog_max_queued": "10000",
    # Syslog ingest (1.18.0, inbound log collection — distinct from
    # the 1.12.0 outbound streaming above). Ports are compose env
    # vars, not settings keys (§2.2). `syslog_ingest_owned_networks`
    # is a comma-separated list of entries in the allowlist shapes
    # (CIDR / IP / range / FQDN / domain / wildcard), each optionally
    # labelled as "Label": network; empty = seeded from inventory at
    # first enable (§5.1). Thresholds are 0 = off (§7.2).
    "syslog_ingest_enabled": "false",
    "syslog_ingest_owned_networks": "",
    "syslog_ingest_raw_retention_hours": "24",
    "syslog_ingest_raw_cap_rows": "500000",
    "syslog_ingest_minute_retention_days": "90",
    "syslog_ingest_hourly_retention_days": "365",
    "syslog_ingest_rate_threshold": "500",
    "syslog_ingest_rate_window_minutes": "5",
    "syslog_ingest_flood_threshold": "10000",
    "syslog_ingest_silent_minutes": "30",
    "syslog_ingest_alert_cooldown_minutes": "15",
    # 1.30.1 D5: renamed from syslog_ingest_per_source_rate_cap
    # (Mo 2026-12-05 — the per-source cap is gone). The value was
    # always the GLOBAL cap, enforced per listener (ratelimit
    # interval/burst in services/syslog_ingest.py); only the name
    # was per-source. Migration 0043 renames the stored row.
    "syslog_ingest_global_rate_cap": "5000",
    "syslog_ingest_dns_enabled": "true",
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
    # Threat intelligence feeds (1.23.0, misp-brief.md): MISP light
    # IOC feeds (CIRCL, botvrij, Spamhaus DROP) + the merged CVE
    # watch (D11). ioc_enabled off until Mo enables it. ioc.feeds is
    # a JSON blob: per-feed enabled flag + optional key field (for a
    # future abuse.ch Auth-Key Mo already has — never signed up for).
    # ioc_blocklist_token / abusech_auth_key are secrets (masked on
    # GET, same convention as nvd_api_key, never logged); the token
    # is generated lazily on first enable. cve_watch_list is a JSON
    # list of vendor/product strings (default empty = nothing
    # watched). ioc_allowlist is comma-separated IPs/domains judged
    # "not bad".
    "ioc_enabled": "false",
    "ioc.feeds": "{\"circl\": {\"enabled\": true}, \"botvrij\": {\"enabled\": true}, \"drop\": {\"enabled\": true}}",
    "ioc_event_max_age_days": "730",
    "ioc_allowlist": "",
    "ioc_blocklist_token": "",
    "abusech_auth_key": "",
    "cve_watch_list": "",
    # CVE watch severity floor (1.30.13): alerts only — below-floor
    # CVEs are still cached and shown in the feed. Default "none"
    # alerts on everything, as before. Independent of ioc_enabled.
    "cve_watch_min_severity": "none",
    # 1.10.0 engines (backend/app/engines.py ENGINE_SETTINGS): one
    # toggle per engine, default OFF, plus each engine's defaults.
    # NO cap settings anywhere (user instruction): masscan_default_rate
    # and zmap_default_rate are pre-fills only, with no upper bound;
    # masscan_timeout_seconds / zmap_timeout_seconds / zmap_max_runtime_seconds
    # are 0 (no limit) by default, with no upper bound when set.
    # snmp_communities is a masked secret (never returned by GET).
    **{k: v for spec in ENGINE_SETTINGS.values() for k, v in spec.items()},
    # 1.30.11 Master Scan (backend/app/engines.py MASTER_SCAN_SETTINGS):
    # the toggle + defaults. Merged beside ENGINE_SETTINGS (Master
    # Scan is not an engine slug, so it has no ENGINE_SETTINGS entry).
    **dict(MASTER_SCAN_SETTINGS),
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
    if key == "arp_runs_keep_last":
        # 1.17.11 (arp-sync-controls-brief.md §3.1): sync runs kept
        # per source, newest first; 0 keeps every run (retention off).
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="arp_runs_keep_last must be an integer")
        if not 0 <= n <= 100:
            raise HTTPException(status_code=400, detail="arp_runs_keep_last must be between 0 and 100")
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
    if key == "netbox_lookup_enabled":
        # The IPAM lookup kill-switch (1.11.0): same boolean shape as
        # allow_public_targets.
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail="netbox_lookup_enabled must be true or false")
    if key == "syslog_enabled":
        # The syslog / SIEM kill-switch (1.12.0): same boolean shape.
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail="syslog_enabled must be true or false")
    if key in ("patch_tracking_enabled", "patch_score_enabled"):
        # Patch tracking kill-switch + posture-score gate (1.28.0,
        # registered 1.28.1): same boolean shape as
        # netbox_lookup_enabled. Frontend sends strings ("true" /
        # "false"); JSON booleans are accepted too.
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail=f"{key} must be true or false")
    if key in ("config_drift_hour", "config_drift_minute"):
        # Config drift nightly time (1.29.0): hour 0-23, minute
        # 0-59. A change needs a scheduler restart (the beat entries
        # read the settings at import); the Settings page says so.
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        hi = 23 if key.endswith("_hour") else 59
        if not 0 <= n <= hi:
            raise HTTPException(status_code=400, detail=f"{key} must be between 0 and {hi}")
        return str(n)
    if key == "config_drift_retention_days":
        # Config drift retention (1.29.0): 90 days flat by Mo's Q7
        # answer; the range matches scan_retention_days (1-3650).
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="config_drift_retention_days must be an integer")
        if not 1 <= n <= 3650:
            raise HTTPException(status_code=400, detail="config_drift_retention_days must be between 1 and 3650")
        return str(n)
    if key == "syslog_hostname":
        # The name the SIEM sees: a plain hostname (letters, digits,
        # hyphens, dots), 1-253 chars. Empty = the default "mosnic".
        v = str(value or "").strip()
        if not v:
            return "mosnic"
        if len(v) > 253 or not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?", v):
            raise HTTPException(status_code=400,
                                detail="syslog_hostname must be a valid hostname")
        return v
    if key == "syslog_pen":
        # Optional IANA PEN for RFC 5424 structured data: digits
        # only, empty = no SD (the 5424 envelope carries a JSON MSG
        # instead). MosNIC has no PEN; the user supplies their own.
        v = str(value or "").strip()
        if v and not v.isdigit():
            raise HTTPException(status_code=400,
                                detail="syslog_pen must be digits only (an IANA PEN), or empty")
        return v
    if key == "syslog_max_queued":
        # Per-destination queue cap: a positive integer, no upper
        # bound (user instruction: no limits).
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="syslog_max_queued must be an integer")
        if n < 1:
            raise HTTPException(status_code=400, detail="syslog_max_queued must be at least 1")
        return str(n)
    if key in ("traffic_enabled", "traffic_ioc_matching"):
        # NetFlow traffic analysis kill-switches (1.30.5): same
        # boolean shape as syslog_ingest_enabled. traffic_enabled
        # is the single toggle for the listener AND the aggregation
        # (migration 0046 copies flow_enabled onto it).
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail=f"{key} must be true or false")
    if key in ("traffic_5m_retention_days", "traffic_hourly_retention_days"):
        # Traffic rollup retention (1.30.5, brief §3.3): 1-3650 days,
        # the same range as scan_retention_days / config_drift.
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if not 1 <= n <= 3650:
            raise HTTPException(status_code=400, detail=f"{key} must be between 1 and 3650")
        return str(n)
    if key in ("traffic_raw_retention_hours", "traffic_raw_cap_rows"):
        # Raw flow ring (1.30.5, brief §3.3): mapped onto the live
        # ring (7 days / 1,000,000 rows). Hours and rows, at least 1
        # — a 0-hour ring or 0-row cap is meaningless. No upper
        # bound (user instruction: no limits).
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if n < 1:
            raise HTTPException(status_code=400, detail=f"{key} must be at least 1")
        return str(n)
    if key in ("syslog_ingest_enabled", "syslog_ingest_dns_enabled"):
        # Syslog-ingest kill-switches (1.18.0): same boolean shape as
        # syslog_enabled. dns_enabled is the master switch for all
        # outbound DNS lookups — "false" means no rDNS/ASN lookup is
        # made anywhere (§9.2).
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail=f"{key} must be true or false")
    if key == "syslog_ingest_owned_networks":
        # Owned networks (1.18.0, §5.1): a comma-separated list of
        # allowlist entries (CIDR / IP / range / FQDN / domain /
        # wildcard), each optionally labelled as "Label": network.
        # Name entries must RESOLVE via the shared scope parser or
        # the save is a 400 naming the entry (the allowlist's
        # resolve-or-fail rule) — never a silent runtime gap. Empty
        # = seeded from inventory at first enable.
        if isinstance(value, (list, tuple)):
            parts = [str(p).strip() for p in value if str(p).strip()]
        elif isinstance(value, str):
            parts = [p.strip() for p in value.split(",") if p.strip()]
        else:
            raise HTTPException(status_code=400,
                                detail="syslog_ingest_owned_networks must be a comma-separated string (or a list of entries)")
        if not parts:
            return ""
        from backend.app.services.scope import (
            TargetValidationError, dns_config_for_scope, load_scope,
            resolve_allowlist_entry,
        )
        dns_cfg = dns or dns_config_for_scope(load_scope(db))
        canonical = []
        for p in parts:
            m = re.fullmatch(r'"([^"]+)"\s*:\s*(.+)', p)
            if m:
                label, network = m.group(1).strip(), m.group(2).strip()
            else:
                label, network = "", p
            try:
                resolve_allowlist_entry(network, dns=dns_cfg)
            except TargetValidationError as e:
                raise HTTPException(
                    status_code=400,
                    detail=f"syslog_ingest_owned_networks: {e}")
            canonical.append(f'"{label}": {network}' if label else network)
        return ",".join(canonical)
    if key in ("syslog_ingest_raw_retention_hours",
               "syslog_ingest_raw_cap_rows",
               "syslog_ingest_minute_retention_days",
               "syslog_ingest_hourly_retention_days",
               "syslog_ingest_rate_threshold",
               "syslog_ingest_rate_window_minutes",
               "syslog_ingest_flood_threshold",
               "syslog_ingest_silent_minutes",
               "syslog_ingest_alert_cooldown_minutes",
               "syslog_ingest_global_rate_cap"):
        # Syslog-ingest numeric thresholds (1.18.0, §9.2). 0 = off
        # (or "keep no raw lines" for raw_retention_hours, "no cap"
        # for the global rate cap) — the masscan-timeout rule: 0
        # means no bound, and the UI says so.
        _ranges = {
            "syslog_ingest_raw_retention_hours": (0, 8760),
            "syslog_ingest_raw_cap_rows": (0, 10000000),
            "syslog_ingest_minute_retention_days": (0, 3650),
            "syslog_ingest_hourly_retention_days": (0, 3650),
            "syslog_ingest_rate_threshold": (0, 1000000),
            "syslog_ingest_rate_window_minutes": (1, 1440),
            "syslog_ingest_flood_threshold": (0, 10000000),
            "syslog_ingest_silent_minutes": (0, 10080),
            "syslog_ingest_alert_cooldown_minutes": (0, 1440),
            "syslog_ingest_global_rate_cap": (0, 1000000),
        }
        lo, hi = _ranges[key]
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if not lo <= n <= hi:
            raise HTTPException(status_code=400, detail=f"{key} must be between {lo} and {hi}")
        return str(n)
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
            # `re` is the module-level import (line 150): do NOT import
            # it here — a local `import re` makes `re` a local of this
            # whole function, so every other `re.fullmatch` in _validate
            # (dns_search_domain, harvester_default_sources, nikto_tuning)
            # raised NameError/UnboundLocalError and the global Settings
            # save 500'd (1.10.1).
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
    if key == "auth_method_order":
        if isinstance(value, (list, tuple)):
            order = [str(m) for m in value]
        elif isinstance(value, str):
            try:
                parsed = json.loads(value) if value.strip() else []
            except ValueError:
                raise HTTPException(status_code=400, detail="auth_method_order must be a JSON list")
            if not isinstance(parsed, list):
                raise HTTPException(status_code=400, detail="auth_method_order must be a JSON list")
            order = [str(m) for m in parsed]
        else:
            raise HTTPException(status_code=400, detail="auth_method_order must be a JSON list")
        if (not order or "local" not in order or order[-1] != "local"
                or len(set(order)) != len(order)
                or set(order) - {"radius", "tacacs", "local"}):
            raise HTTPException(
                status_code=400,
                detail="auth_method_order must list radius/tacacs in order with "
                       "local last (local cannot be removed)")
        return json.dumps(order)
    if key in ("tacacs_enabled", "entra_enabled"):
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail=f"{key} must be true or false")
    if key == "tacacs_host":
        host = str(value or "").strip()
        if len(host) > 253:
            raise HTTPException(status_code=400, detail="tacacs_host is too long")
        return host
    if key == "tacacs_port":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="tacacs_port must be an integer")
        if not 1 <= n <= 65535:
            raise HTTPException(status_code=400, detail="tacacs_port must be between 1 and 65535")
        return str(n)
    if key in ("tacacs_secret", "entra_client_secret"):
        return str(value or "")
    if key == "tacacs_auth_type":
        v = str(value or "").strip().lower()
        if v not in ("pap", "ascii"):
            raise HTTPException(status_code=400,
                                detail="tacacs_auth_type must be pap or ascii (CHAP is not implemented)")
        return v
    if key == "tacacs_timeout":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="tacacs_timeout must be an integer")
        if not 1 <= n <= 120:
            raise HTTPException(status_code=400, detail="tacacs_timeout must be between 1 and 120")
        return str(n)
    if key == "tacacs_retries":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="tacacs_retries must be an integer")
        if not 1 <= n <= 10:
            raise HTTPException(status_code=400, detail="tacacs_retries must be between 1 and 10")
        return str(n)
    if key == "tacacs_role_attr":
        v = str(value or "").strip()
        if not v or len(v) > 64:
            raise HTTPException(status_code=400, detail="tacacs_role_attr must be 1-64 characters")
        return v
    if key in ("tacacs_role_map", "entra_role_map", "tacacs_priv_map"):
        if isinstance(value, dict):
            mapping = value
        elif isinstance(value, str):
            try:
                mapping = json.loads(value) if value.strip() else {}
            except ValueError:
                raise HTTPException(status_code=400, detail=f"{key} must be a JSON object")
        else:
            raise HTTPException(status_code=400, detail=f"{key} must be a JSON object")
        if not isinstance(mapping, dict):
            raise HTTPException(status_code=400, detail=f"{key} must be a JSON object")
        valid_roles = set(BASE_ROLES) | set(LEGACY_ROLE_MAP)
        if db is not None:
            valid_roles |= {r.name for r in db.query(Role).all()}
        for group, role in mapping.items():
            if key == "tacacs_priv_map":
                try:
                    priv = int(group)
                except (TypeError, ValueError):
                    raise HTTPException(status_code=400,
                                        detail="tacacs_priv_map keys must be priv-lvl integers 0-15")
                if not 0 <= priv <= 15:
                    raise HTTPException(status_code=400,
                                        detail="tacacs_priv_map keys must be priv-lvl integers 0-15")
            elif not isinstance(group, str) or not group.strip():
                raise HTTPException(status_code=400, detail=f"{key} keys must be non-empty")
            if role not in valid_roles:
                raise HTTPException(
                    status_code=400,
                    detail=f"{key}: role {role!r} for {group!r} is not a valid role "
                           f"({', '.join(sorted(valid_roles))})")
        def _canon2(v: str) -> str:
            c = canonical_role_name(v)
            return c if c is not None else v
        return json.dumps({str(k): _canon2(str(v)) for k, v in mapping.items()},
                          sort_keys=True)
    if key in ("entra_tenant_id", "entra_client_id"):
        v = str(value or "").strip()
        if v and not re.fullmatch(
                r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", v):
            raise HTTPException(status_code=400, detail=f"{key} must be a GUID")
        return v
    if key == "entra_public_base_url":
        v = str(value or "").strip().rstrip("/")
        if not (v.startswith("https://") and len(v) > 8) and not (
                v.startswith("http://localhost")):
            raise HTTPException(
                status_code=400,
                detail="entra_public_base_url must be https:// (Entra rejects "
                       "http redirect URIs except localhost)")
        if " " in v or "?" in v or "#" in v:
            raise HTTPException(status_code=400,
                                detail="entra_public_base_url must be a plain base URL")
        return v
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
    if key in WRITEBACK_DEFAULTS:
        try:
            return validate_writeback_value(key, value)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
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
    if key == "ioc_enabled":
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail="ioc_enabled must be true or false")
    if key == "ioc.feeds":
        # JSON blob: per-feed enabled flag + optional key field.
        from backend.app.services.ioc import parse_feeds_config
        try:
            parsed = parse_feeds_config(value)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        return json.dumps(parsed, sort_keys=True)
    if key == "ioc_event_max_age_days":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="ioc_event_max_age_days must be an integer")
        if not 1 <= n <= 3650:
            raise HTTPException(status_code=400, detail="ioc_event_max_age_days must be between 1 and 3650")
        return str(n)
    if key == "ioc_allowlist":
        # Comma-separated IPs / CIDRs / domains; every entry must
        # be a valid one of those (a typo must fail loudly, not be
        # silently ignored — the allowlist decides what never matches).
        from backend.app.services.ioc import (
            normalise_domain, parse_ip, parse_network)
        entries = [p.strip() for p in str(value or "").split(",") if p.strip()]
        for entry in entries:
            if parse_ip(entry) is not None:
                continue
            if "/" in entry and parse_network(entry) is not None:
                continue
            if normalise_domain(entry) is not None:
                continue
            raise HTTPException(
                status_code=400,
                detail=f"ioc_allowlist entry {entry!r} is not a valid IP, CIDR or domain")
        return ", ".join(entries)
    if key in ("ioc_blocklist_token", "abusech_auth_key"):
        # Secrets: any string, including "" (keep) and "********"
        # (keep stored). The actual store/keep decision is made in
        # update_settings. Never logged.
        token = str(value or "")
        if len(token) > 255:
            raise HTTPException(status_code=400, detail=f"{key} is too long")
        return token
    if key == "cve_watch_list":
        # JSON list of vendor/product strings (empty = nothing watched).
        from backend.app.services.ioc import parse_cve_watch_list
        try:
            terms = parse_cve_watch_list(value)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if len(terms) > 20:
            raise HTTPException(status_code=400, detail="cve_watch_list holds at most 20 terms")
        for term in terms:
            if len(term) > 255:
                raise HTTPException(status_code=400, detail="cve_watch_list terms are at most 255 characters")
        return json.dumps(terms)
    if key == "cve_watch_min_severity":
        from backend.app.services.ioc import CVE_WATCH_MIN_SEVERITIES
        v = str(value or "").strip().lower()
        if v not in CVE_WATCH_MIN_SEVERITIES:
            raise HTTPException(
                status_code=400,
                detail="cve_watch_min_severity must be one of: "
                       + ", ".join(CVE_WATCH_MIN_SEVERITIES))
        return v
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
    # --- 1.10.0 engine settings (backend/app/engines.py) -------------
    if key.endswith("_enabled") and key[:-len("_enabled")] in ENGINE_SETTINGS:
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail=f"{key} must be true or false")
    if key in ("traceroute_public_enabled", "traceroute_paris_mode", "traceroute_reverse_dns"):
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail=f"{key} must be true or false")
    if key == "traceroute_default_probe_type":
        v = str(value or "").strip().lower()
        if v not in ("icmp", "udp", "tcp", "http", "https", "dns"):
            raise HTTPException(status_code=400, detail="traceroute_default_probe must be icmp, udp, tcp, http, https or dns")
        return v
    if key in ("traceroute_default_max_hops", "traceroute_default_probes_per_hop", "traceroute_default_interval_ms", "traceroute_default_packet_size"):
        bounds = {"traceroute_default_max_hops": (1, 64), "traceroute_default_probes_per_hop": (1, 200), "traceroute_default_interval_ms": (10, 5000), "traceroute_default_packet_size": (28, 512)}[key]
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if not bounds[0] <= n <= bounds[1]:
            raise HTTPException(status_code=400, detail=f"{key} must be between {bounds[0]} and {bounds[1]}")
        return str(n)
    if key == "traceroute_default_timeout_seconds":
        try:
            n = float(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="traceroute_default_timeout_seconds must be a number")
        if not 0.2 <= n <= 5:
            raise HTTPException(status_code=400, detail="traceroute_default_timeout_seconds must be between 0.2 and 5")
        return str(n)
    # --- 1.30.11 Master Scan settings ----------------------------------
    if key == "masterscan_enabled":
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail=f"{key} must be true or false")
    if key == "masterscan_default_mode":
        if str(value).lower() not in ("sequential", "parallel", "smart"):
            raise HTTPException(
                status_code=400,
                detail="masterscan_default_mode must be sequential, parallel or smart")
        return str(value).lower()
    if key == "masterscan_default_fast_scanner":
        if str(value).lower() not in ("masscan", "zmap"):
            raise HTTPException(
                status_code=400,
                detail="masterscan_default_fast_scanner must be masscan or zmap")
        return str(value).lower()
    if key in ("masterscan_max_parallel_stages", "masterscan_timeout_hours"):
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if n < 1:
            raise HTTPException(status_code=400, detail=f"{key} must be at least 1")
        return str(n)
    if key.startswith("masterscan_handoff_r"):
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail=f"{key} must be true or false")
    if key == "harvester_default_sources":
        raw = str(value or "").strip()
        if not raw:
            raise HTTPException(status_code=400, detail="harvester_default_sources must not be empty")
        parts = [p.strip().lower() for p in raw.split(",") if p.strip()]
        if not parts or any(not re.fullmatch(r"[a-z0-9-]+", p) for p in parts):
            raise HTTPException(status_code=400, detail="harvester_default_sources must be a comma-separated list of source names")
        return ",".join(parts)
    if key == "harvester_limit_per_source":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="harvester_limit_per_source must be an integer")
        if not 1 <= n <= 5000:
            raise HTTPException(status_code=400, detail="harvester_limit_per_source must be between 1 and 5000")
        return str(n)
    if key == "harvester_timeout_seconds":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="harvester_timeout_seconds must be an integer")
        if not 60 <= n <= 7200:
            raise HTTPException(status_code=400, detail="harvester_timeout_seconds must be between 60 and 7200")
        return str(n)
    if key == "harvester_dns_lookup":
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail="harvester_dns_lookup must be true or false")
    if key in ("masscan_default_rate", "zmap_default_rate"):
        # Positive number only — NO upper bound (user instruction).
        try:
            f = float(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be a number")
        if f <= 0:
            raise HTTPException(status_code=400, detail=f"{key} must be a positive number")
        return str(value).strip()
    if key in ("masscan_timeout_seconds", "zmap_timeout_seconds"):
        # 1.10.1 item 7: whole seconds, 0 = NO timeout (the default).
        # No upper bound (user instruction — no limits): a set value
        # is honoured exactly, however large.
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if n < 0:
            raise HTTPException(status_code=400, detail=f"{key} must be 0 (no timeout) or a positive number of seconds")
        return str(n)
    if key == "amass_timeout_minutes":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="amass_timeout_minutes must be an integer")
        if not 1 <= n <= 1440:
            raise HTTPException(status_code=400, detail="amass_timeout_minutes must be between 1 and 1440")
        return str(n)
    if key in ("amass_passive", "amass_brute", "amass_active",
               "ffuf_auto_calibrate"):
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail=f"{key} must be true or false")
    if key == "whatweb_aggression":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="whatweb_aggression must be an integer")
        if n not in (1, 2, 3, 4):
            raise HTTPException(status_code=400, detail="whatweb_aggression must be 1, 2, 3 or 4")
        return str(n)
    if key == "nikto_tuning":
        tuning = str(value or "").strip().lower()
        if tuning and not re.fullmatch(r"[0-9abx]+", tuning):
            raise HTTPException(status_code=400, detail="nikto_tuning must be tuning categories (0-9, a, b, x)")
        return tuning
    if key == "nikto_timeout_seconds":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="nikto_timeout_seconds must be an integer")
        if not 1 <= n <= 120:
            raise HTTPException(status_code=400, detail="nikto_timeout_seconds must be between 1 and 120")
        return str(n)
    if key in ("gobuster_threads", "ffuf_threads"):
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if n < 1:
            raise HTTPException(status_code=400, detail=f"{key} must be at least 1")
        return str(n)
    if key in ("gobuster_wordlist", "ffuf_wordlist"):
        name = str(value or "").strip()
        if len(name) > 255 or "/" in name or "\\" in name:
            raise HTTPException(status_code=400, detail=f"{key} must be a plain wordlist filename")
        return name
    # --- 1.14.0 engine pack (Prowler, massdns, subfinder) ------------
    if key == "prowler_default_severity":
        sev = str(value or "").strip().lower()
        if sev and sev not in ("critical", "high", "medium", "low", "informational"):
            raise HTTPException(
                status_code=400,
                detail="prowler_default_severity must be empty (all) or one of "
                       "critical, high, medium, low, informational")
        return sev
    if key == "prowler_providers":
        raw = str(value or "").strip().lower()
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        if not parts or any(p not in ("aws", "azure", "gcp") for p in parts):
            raise HTTPException(
                status_code=400,
                detail="prowler_providers must be a comma-separated list of aws, azure, gcp")
        return ",".join(sorted(set(parts)))
    if key in ("prowler_timeout_seconds", "massdns_timeout_seconds",
               "subfinder_timeout_seconds"):
        # 0 = NO timeout (the 1.10.1 rule). No upper bound (user
        # instruction — no limits): a set value is honoured exactly.
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if n < 0:
            raise HTTPException(status_code=400, detail=f"{key} must be 0 (no timeout) or a positive number of seconds")
        return str(n)
    if key == "massdns_resolvers":
        mode = str(value or "").strip().lower()
        if mode not in ("system", "public", "custom"):
            raise HTTPException(status_code=400, detail="massdns_resolvers must be system, public or custom")
        return mode
    if key == "massdns_custom_resolvers":
        import ipaddress
        lines = [ln.strip() for ln in str(value or "").splitlines() if ln.strip()]
        for ln in lines:
            try:
                ipaddress.ip_address(ln)
            except ValueError:
                raise HTTPException(
                    status_code=400,
                    detail=f"massdns_custom_resolvers must be one IP per line — {ln!r} is not an IP")
        return "\n".join(lines)
    if key == "massdns_record_types":
        raw = str(value or "").strip().upper()
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        allowed = {"A", "AAAA", "CNAME", "MX", "TXT", "NS"}
        if not parts or any(p not in allowed for p in parts):
            raise HTTPException(
                status_code=400,
                detail="massdns_record_types must be a comma-separated list of A, AAAA, CNAME, MX, TXT, NS")
        return ",".join(sorted(set(parts)))
    if key == "massdns_retries":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="massdns_retries must be an integer")
        if n < 0:
            raise HTTPException(status_code=400, detail="massdns_retries must be 0 or more")
        return str(n)
    if key in ("subfinder_all", "subfinder_recursive"):
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail=f"{key} must be true or false")
    if key == "subfinder_sources":
        from scanner.subfinder_runner import KNOWN_SOURCES
        raw = str(value or "").strip().lower()
        if not raw:
            return ""
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        unknown = sorted(set(parts) - KNOWN_SOURCES)
        if unknown:
            raise HTTPException(status_code=400, detail=f"unknown subfinder source(s): {', '.join(unknown)}")
        return ",".join(sorted(set(parts)))
    if key == "ffuf_match_codes":
        raw = str(value or "").strip()
        if not raw:
            raise HTTPException(status_code=400, detail="ffuf_match_codes must not be empty")
        for part in raw.split(","):
            part = part.strip()
            if "-" in part:
                a, b = part.split("-", 1)
                if not (a.strip().isdigit() and b.strip().isdigit()):
                    raise HTTPException(status_code=400, detail="ffuf_match_codes must be status codes or ranges")
            elif not part.isdigit():
                raise HTTPException(status_code=400, detail="ffuf_match_codes must be status codes or ranges")
        return raw
    if key == "snmp_version":
        if str(value).strip() not in ("1", "2c", "3"):
            raise HTTPException(status_code=400, detail="snmp_version must be 1, 2c or 3")
        return str(value).strip()
    if key == "snmp_timeout_seconds":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="snmp_timeout_seconds must be an integer")
        if not 1 <= n <= 60:
            raise HTTPException(status_code=400, detail="snmp_timeout_seconds must be between 1 and 60")
        return str(n)
    if key == "snmp_retries":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="snmp_retries must be an integer")
        if not 0 <= n <= 10:
            raise HTTPException(status_code=400, detail="snmp_retries must be between 0 and 10")
        return str(n)
    if key == "snmp_communities":
        # Masked secret (same convention as snmp_community): any
        # string up to 2000 chars, including "" (keep) and "********"
        # (keep stored) — the store/keep decision is in update_settings.
        text = str(value or "")
        if len(text) > 2000:
            raise HTTPException(status_code=400, detail="snmp_communities is too long")
        return text
    if key == "zmap_max_runtime_seconds":
        # 1.10.1 item 7: 0 = NO ZMap-side -t cap (the default — the
        # old default of 300 stopped long low-rate runs after 5
        # minutes). No upper bound (user instruction).
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="zmap_max_runtime_seconds must be an integer")
        if n < 0:
            raise HTTPException(status_code=400, detail="zmap_max_runtime_seconds must be 0 (no limit) or a positive number of seconds")
        return str(n)
    if key == "zmap_cooldown_seconds":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="zmap_cooldown_seconds must be an integer")
        if not 0 <= n <= 300:
            raise HTTPException(status_code=400, detail="zmap_cooldown_seconds must be between 0 and 300")
        return str(n)
    # --- 1.27.0 Deep Discovery (neighbours/WMI/sweep/zeroconf/banner/
    # flow/firewall/correlation/polling + the SNMP deep-discovery keys)
    # Booleans use the same true/false rule as the 1.10.0 engine flags.
    if key in ("neighbours_cdp", "neighbours_lldp",
               "neighbours_capture_helper", "sweep_arp", "sweep_icmp",
               "sweep_dns", "sweep_netbios", "sweep_dhcp",
               "snmp_trap_listener", "correlation_auto_resolve_dhcp_churn",
               "correlation_run_on_ingest"):
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise HTTPException(status_code=400, detail=f"{key} must be true or false")
    # Counts / intervals: integers, at least 1 (a 0 poll interval or
    # 0-row flow ring is meaningless). No upper bound (user instruction).
    # 1.30.5: flow_retention_days / flow_max_rows are dormant — the
    # ring is now owned by traffic_raw_retention_hours /
    # traffic_raw_cap_rows (migration 0046 copies the values over).
    if key in ("neighbours_max_hops", "neighbours_max_hosts",
               "sweep_max_hosts",
               "firewall_unused_days", "firewall_poll_minutes",
               "snmp_poll_minutes", "discovery_poll_interval_minutes",
               "correlation_disappeared_polls"):
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if n < 1:
            raise HTTPException(status_code=400, detail=f"{key} must be at least 1")
        return str(n)
    # Timeouts: 1..300 seconds (same shape as the other engine
    # timeouts — a 0 timeout is meaningless here).
    if key in ("wmi_timeout_seconds", "zeroconf_listen_seconds"):
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if not 1 <= n <= 300:
            raise HTTPException(status_code=400, detail=f"{key} must be between 1 and 300")
        return str(n)
    # 1.28.0 SSH collector timeouts (brief §3.1): same 1..300 shape
    # as the WMI timeout — the SSH collector's sibling engine.
    if key in ("ssh_connect_timeout_seconds", "ssh_command_timeout_seconds"):
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if not 1 <= n <= 300:
            raise HTTPException(status_code=400, detail=f"{key} must be between 1 and 300")
        return str(n)
    # 1.30.1 D3: ssh_accepted_host_keys was deleted (Mo 2026-12-05)
    # — it is no longer a known setting, so PUT 400s on it as an
    # unknown key (the check above) and GET never returns it.
    if key == "snmp_trap_port":
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="snmp_trap_port must be an integer")
        if not 1 <= n <= 65535:
            raise HTTPException(status_code=400, detail="snmp_trap_port must be between 1 and 65535")
        return str(n)
    # Port lists: comma-separated 1..65535, non-empty.
    if key in ("banner_ssh_ports", "banner_http_ports", "flow_ports"):
        raw = str(value or "").strip()
        if not raw:
            raise HTTPException(status_code=400, detail=f"{key} must not be empty")
        for part in raw.split(","):
            part = part.strip()
            if not part.isdigit() or not 1 <= int(part) <= 65535:
                raise HTTPException(
                    status_code=400,
                    detail=f"{key} must be comma-separated ports 1-65535 — {part!r} is not one")
        return ",".join(p.strip() for p in raw.split(",") if p.strip())
    if key == "snmp_mib_groups":
        # The MIB groups the deep SNMP walk covers (brief §2.1).
        allowed = {"system", "interfaces", "ip", "arp", "bridge", "vlan",
                   "stp", "lacp", "poe", "lldp-cdp", "ospf-bgp",
                   "host-resources", "wireless"}
        raw = str(value or "").strip().lower()
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        unknown = sorted(set(parts) - allowed)
        if not parts or unknown:
            raise HTTPException(
                status_code=400,
                detail=f"snmp_mib_groups must be a comma-separated list of "
                       f"{', '.join(sorted(allowed))} — unknown: {', '.join(unknown)}")
        return ",".join(sorted(set(parts), key=parts.index))
    if key in ("snmp_v3_default_user", "wmi_domain", "wmi_username"):
        # Plain strings (empty = none set), at most 255 chars.
        text = str(value or "")
        if len(text) > 255:
            raise HTTPException(status_code=400, detail=f"{key} is too long")
        return text
    if key == "wmi_transport_preference":
        allowed = {"winrm", "dcim", "psremoting"}
        raw = str(value or "").strip().lower()
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        unknown = sorted(set(parts) - allowed)
        if not parts or unknown:
            raise HTTPException(
                status_code=400,
                detail="wmi_transport_preference must be a comma-separated list of "
                       f"winrm, dcim, psremoting — unknown: {', '.join(unknown)}")
        return ",".join(parts)
    if key == "firewall_vendor":
        # 1.31.0 multi-vendor: global default vendor (per-device
        # pick in firewall_vendor_by_device wins over this).
        from scanner.firewall_vendors import VENDOR_SLUGS
        vendor = str(value or "").strip().lower()
        if vendor not in VENDOR_SLUGS:
            raise HTTPException(
                status_code=400,
                detail=f"firewall_vendor must be one of: {', '.join(VENDOR_SLUGS)}")
        return vendor
    if key == "firewall_vendor_by_device":
        # 1.31.0: JSON map device-id-or-IP -> vendor slug (Mo picks
        # the vendor per box; never auto-assigned).
        import json as _json
        from scanner.firewall_vendors import VENDOR_SLUGS
        try:
            parsed = _json.loads(str(value or "{}"))
        except ValueError:
            raise HTTPException(status_code=400,
                                detail="firewall_vendor_by_device must be a JSON object")
        if not isinstance(parsed, dict):
            raise HTTPException(status_code=400,
                                detail="firewall_vendor_by_device must be a JSON object")
        cleaned = {}
        for ref, vendor in parsed.items():
            vendor = str(vendor or "").strip().lower()
            if vendor not in VENDOR_SLUGS:
                raise HTTPException(
                    status_code=400,
                    detail=f"firewall vendor for {ref!r} must be one of: {', '.join(VENDOR_SLUGS)}")
            cleaned[str(ref).strip()] = vendor
        return _json.dumps(cleaned, sort_keys=True)
    if key == "firewall_collection":
        allowed = {"api", "snmp", "ssh"}
        raw = str(value or "").strip().lower()
        parts = [p.strip() for p in raw.split(",") if p.strip()]
        unknown = sorted(set(parts) - allowed)
        if not parts or unknown:
            raise HTTPException(
                status_code=400,
                detail="firewall_collection must be a comma-separated list of "
                       f"api, snmp, ssh — unknown: {', '.join(unknown)}")
        return ",".join(parts)
    # --- 1.32.0 NetExec (brief §2.9) -----------------------------------
    if key == "netexec_default_tier":
        if str(value).strip().lower() not in ("check", "prove", "full"):
            raise HTTPException(
                status_code=400,
                detail="netexec_default_tier must be check, prove or full")
        return str(value).strip().lower()
    if key in ("netexec_default_threads", "netexec_timeout_seconds",
               "netexec_spray_gfail_limit", "netexec_spray_ufail_limit",
               "netexec_spray_fail_limit", "netexec_spray_jitter_seconds"):
        # Integers, 0 allowed (threads 0 = the tool's own default,
        # timeout 0 = no timeout). No upper bound (user instruction
        # — spray limits are defaults, not caps; brief §3.5).
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if n < 0:
            raise HTTPException(status_code=400, detail=f"{key} must be 0 or more")
        return str(n)
    if key == "netexec_wordlist":
        name = str(value or "").strip()
        if not name or len(name) > 255 or "/" in name or "\\" in name:
            raise HTTPException(
                status_code=400,
                detail="netexec_wordlist must be a plain wordlist name")
        return name
    # --- 1.33.0 BloodHound CE (brief §2.9) ----------------------------
    if key == "bloodhound_default_scope":
        if str(value).strip().lower() not in ("dc_only", "standard", "deep"):
            raise HTTPException(
                status_code=400,
                detail="bloodhound_default_scope must be dc_only, "
                       "standard or deep")
        return str(value).strip().lower()
    if key == "bloodhound_schedule":
        if str(value).strip().lower() not in ("off", "nightly", "weekly"):
            raise HTTPException(
                status_code=400,
                detail="bloodhound_schedule must be off, nightly or weekly")
        return str(value).strip().lower()
    if key == "bloodhound_neo4j_heap":
        heap = str(value or "").strip().lower()
        if not heap or not heap[:-1].isdigit() or heap[-1] not in "mg" \
                or int(heap[:-1]) <= 0:
            raise HTTPException(
                status_code=400,
                detail="bloodhound_neo4j_heap must look like 512m or 1g "
                       "(it mirrors BLOODHOUND_NEO4J_HEAP in compose; "
                       "changing it needs a container recreate)")
        return heap
    if key in ("bloodhound_timeout_seconds",
               "bloodhound_collect_throttle_ms"):
        try:
            n = int(value)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{key} must be an integer")
        if n < 0:
            raise HTTPException(status_code=400, detail=f"{key} must be 0 or more")
        return str(n)
    if key in ("sweep_seeds", "sweep_exclusions", "discovery_poll_targets"):
        # Free text (comma-separated hosts / IPs / CIDRs, parsed at
        # run time) — length-checked only, like snmp_communities.
        text = str(value or "")
        if len(text) > 2000:
            raise HTTPException(status_code=400, detail=f"{key} is too long")
        return text
    raise HTTPException(status_code=400, detail=f"Unknown setting: {key!r}")


@router.get("/settings")
def get_settings_api(db: Session = Depends(get_db), user: User = Depends(require_permission("settings.view"))):
    # 1.35.3: ONE batched settings load for the whole response
    # (was: all() twice + radius/smtp/netbox/telegram each
    # re-querying their slice).
    stored_rows = dict(db.query(Setting.key, Setting.value).all())
    out = dict(DEFAULT_SETTINGS)
    out.update(stored_rows)
    # RADIUS: show the EFFECTIVE values (env fallback where no row is
    # stored), and never return the shared secret — a stored secret is
    # shown masked so the UI can send it back unchanged.
    cfg = load_radius_config(db, rows=stored_rows)
    out["radius_enabled"] = "true" if cfg.enabled else "false"
    out["radius_host"] = cfg.host
    out["radius_port"] = str(cfg.port)
    out["radius_timeout"] = str(cfg.timeout)
    out["radius_retries"] = str(cfg.retries)
    out["radius_role_map"] = json.dumps(cfg.role_map, sort_keys=True)
    out["radius_secret"] = MASKED_SECRET if cfg.secret else ""
    # Unified authentication: effective values, secrets masked.
    tcfg = load_tacacs_config(db, rows=stored_rows)
    out["tacacs_enabled"] = "true" if tcfg.enabled else "false"
    out["tacacs_host"] = tcfg.host
    out["tacacs_port"] = str(tcfg.port)
    out["tacacs_auth_type"] = tcfg.auth_type
    out["tacacs_timeout"] = str(tcfg.timeout)
    out["tacacs_retries"] = str(tcfg.retries)
    out["tacacs_role_map"] = json.dumps(tcfg.role_map, sort_keys=True)
    out["tacacs_role_attr"] = tcfg.role_attr
    out["tacacs_priv_map"] = json.dumps(tcfg.priv_map, sort_keys=True)
    out["tacacs_secret"] = MASKED_SECRET if stored_rows.get("tacacs_secret") else ""
    ecfg = load_entra_config(db, rows=stored_rows)
    out["entra_enabled"] = "true" if ecfg.enabled else "false"
    out["entra_tenant_id"] = ecfg.tenant_id
    out["entra_client_id"] = ecfg.client_id
    out["entra_public_base_url"] = ecfg.public_base_url
    out["entra_role_map"] = json.dumps(ecfg.role_map, sort_keys=True)
    out["entra_client_secret"] = MASKED_SECRET if stored_rows.get("entra_client_secret") else ""
    # Email / SMTP: never return the app password — a stored (or env)
    # password is shown masked so the UI can tell one is saved, and
    # sending the mask back keeps it unchanged. Other values are the
    # stored rows merged over the Yahoo defaults above.
    mail_cfg = load_smtp_config(db, rows=stored_rows)
    out["smtp_password"] = MAIL_MASKED_SECRET if mail_cfg.password else ""
    # NetBox: never return the API token — a stored token is shown
    # masked so the UI can tell one is saved, and sending the mask
    # back keeps it unchanged.
    netbox_cfg = load_netbox_config(db, rows=stored_rows)
    out["netbox_url"] = netbox_cfg.url
    out["netbox_token"] = NETBOX_MASKED_SECRET if netbox_cfg.token else ""
    _wb = stored_rows.get("netbox_write_token")
    out["netbox_write_token"] = NETBOX_MASKED_SECRET if _wb else ""
    # Telegram bot token (system-level): never return it — a stored
    # token is shown masked, sending the mask back keeps it unchanged.
    from ...services.user_settings import load_telegram_bot_token
    out["telegram_bot_token"] = MASKED_SECRET if load_telegram_bot_token(db, rows=stored_rows) else ""
    # Seed discovery (Alembic 0022, A9): never return the SNMP community
    # or the WMI password — a stored secret is shown masked so the UI
    # can tell one is saved, and sending the mask back keeps it
    # unchanged. The username / domain / default-community switch are
    # not secrets and are returned as stored.
    _seed_rows = {k: stored_rows.get(k)
                  for k in ("snmp_community", "wmi_password")}
    out["snmp_community"] = MASKED_SECRET if _seed_rows.get("snmp_community") else ""
    out["wmi_password"] = MASKED_SECRET if _seed_rows.get("wmi_password") else ""
    # NVD API key (vuln-data updater): never return it — a stored key
    # is shown masked, sending the mask back keeps it unchanged.
    out["nvd_api_key"] = MASKED_SECRET if stored_rows.get("nvd_api_key") else ""
    # 1.23.0 IOC blocklist token + abuse.ch key: never returned — a
    # stored secret is shown masked, sending the mask back keeps it
    # unchanged (same convention as nvd_api_key).
    for _secret_key in ("ioc_blocklist_token", "abusech_auth_key"):
        out[_secret_key] = MASKED_SECRET if stored_rows.get(_secret_key) else ""
    # 1.10.0 SNMP communities (saved): masked secret, same convention.
    out["snmp_communities"] = MASKED_SECRET if stored_rows.get("snmp_communities") else ""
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
    # 1.35.3: preload existing rows in one query (was one SELECT
    # per key in the save loop).
    _existing = {r.key: r for r in db.query(Setting).filter(
        Setting.key.in_(list(stored) + ["syslog_ingest_owned_networks"])).all()}
    for k, v in stored.items():
        # smtp_password is only overwritten by a real new value: an empty
        # string or the masked placeholder means "keep what is stored".
        if k == "smtp_password" and (not payload[k] or payload[k] == MAIL_MASKED_SECRET):
            continue
        # radius_secret is only overwritten by a real new value: an empty
        # string or the masked placeholder means "keep what is stored".
        if k in ("radius_secret", "tacacs_secret", "entra_client_secret"):
            if not payload[k] or payload[k] == MASKED_SECRET:
                # Keep stored; self-migrate legacy plaintext to Fernet.
                row = _existing.get(k)
                if row and row.value and not looks_like_fernet_token(row.value):
                    row.value = encrypt_secret(row.value)
                continue
            v = encrypt_secret(v)
        # netbox_token is only overwritten by a real new value: an empty
        # string or the masked placeholder means "keep what is stored".
        if k == "netbox_token" and (not payload[k] or payload[k] == NETBOX_MASKED_SECRET):
            continue
        if k == "netbox_write_token" and (not payload[k] or payload[k] == NETBOX_MASKED_SECRET):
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
        # ioc_blocklist_token / abusech_auth_key are only overwritten
        # by a real new value: an empty string or the masked
        # placeholder means "keep what is stored" (same convention
        # as the other secrets).
        if k in ("ioc_blocklist_token", "abusech_auth_key") and (not payload[k] or payload[k] == MASKED_SECRET):
            continue
        # snmp_communities (saved SNMP communities) is only overwritten
        # by a real new value: empty or the masked placeholder means
        # "keep what is stored" (same convention as the other secrets).
        if k == "snmp_communities" and (not payload[k] or payload[k] == MASKED_SECRET):
            continue
        row = _existing.get(k)
        if row:
            row.value = v
        else:
            row = Setting(key=k, value=v)
            db.add(row)
            _existing[k] = row
    # Syslog ingest (1.18.0, §5.1): first enable seeds the owned
    # networks from inventory when the list is still empty — the
    # networks the user already knows, as /24s of the devices' IPs.
    # Only when this save flips the feature on; an explicit owned
    # list in the same save (or an existing one) is never overwritten.
    if stored.get("syslog_ingest_enabled") == "true":
        _owned_row = _existing.get("syslog_ingest_owned_networks")
        if not (_owned_row and _owned_row.value and _owned_row.value.strip()):
            from backend.app.services.syslog_ingest import (
                seed_owned_networks_from_inventory,
            )
            _seeded = seed_owned_networks_from_inventory(db)
            if _seeded:
                if _owned_row:
                    _owned_row.value = _seeded
                else:
                    db.add(Setting(key="syslog_ingest_owned_networks",
                                   value=_seeded))
    # Report branding (1.26.0): PUT /settings is the API equivalent
    # of PUT /branding — a branding key saved here updates the
    # Default template row too, so the row and the keys never
    # disagree. (branding_logo is excluded: it is managed by the
    # logo endpoints, and _validate already rejects it here.)
    _branding_keys = {k for k in stored
                      if k in BRANDING_DEFAULTS and k != "branding_logo"}
    if _branding_keys:
        from backend.app.services.branding import ensure_default_template
        _default = ensure_default_template(db)
        _field_map = {
            "branding_org_name": "org_name",
            "branding_header_text": "header_text",
            "branding_footer_text": "footer_text",
            "branding_accent_color": "accent_color",
            "branding_sections": "sections",
        }
        for _k in _branding_keys:
            setattr(_default, _field_map[_k], stored[_k])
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



class TacacsTestIn(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=255)
    host: str | None = None
    port: int | None = None
    secret: str | None = None


@router.post("/settings/tacacs/test")
@limiter.limit("10/minute")
def test_tacacs(payload: TacacsTestIn, request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_permission("settings.edit"))):
    """Real AUTHEN attempt against the configured TACACS+ server.
    HTTP 200 with accept / reject / unavailable; secret and password
    are never logged or returned."""
    cfg = load_tacacs_config(db)
    if payload.host:
        cfg.host = payload.host.strip()
    if payload.port:
        cfg.port = payload.port
    if payload.secret and payload.secret != MASKED_SECRET:
        cfg.secret = payload.secret
    if not cfg.host or not cfg.secret:
        raise HTTPException(
            status_code=400,
            detail="TACACS+ host and shared secret must be configured before testing")
    result = authenticate_tacacs(cfg, payload.username, payload.password)
    role = None
    if result.status == "accept":
        valid_roles = {r.name for r in db.query(Role).all()}
        role = resolve_tacacs_role(result.attributes, cfg.role_map, cfg.priv_map,
                                   role_attr=cfg.role_attr, valid_roles=valid_roles)
    write_audit(db, action="tacacs_test", component="settings",
                description=f"TACACS+ test for {payload.username}: {result.status} "
                            f"({result.detail})",
                user=user, ip_address=request.client.host if request.client else None)
    return {"status": result.status, "detail": result.detail, "role": role,
            "attributes": result.attributes if result.status == "accept" else {}}


class EntraTestIn(BaseModel):
    tenant_id: str | None = None
    client_id: str | None = None


@router.post("/settings/entra/test")
@limiter.limit("10/minute")
def test_entra(payload: EntraTestIn, request: Request, db: Session = Depends(get_db),
               user: User = Depends(require_permission("settings.edit"))):
    """Discovery + JWKS reachable and client ID well-formed. Does not
    sign anyone in and cannot prove the role map."""
    cfg = load_entra_config(db)
    if payload.tenant_id:
        cfg.tenant_id = payload.tenant_id.strip()
    if payload.client_id:
        cfg.client_id = payload.client_id.strip()
    guid = (r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
    if not re.fullmatch(guid, cfg.tenant_id or ""):
        raise HTTPException(status_code=400, detail="Entra tenant ID must be a GUID")
    if not re.fullmatch(guid, cfg.client_id or ""):
        raise HTTPException(status_code=400, detail="Entra client ID must be a GUID")
    try:
        doc = discovery(cfg, force=True)
        keys = jwks(cfg, doc, force=True)
        status_out, detail = "reachable", f"Discovery and JWKS reachable ({len(keys.get('keys', []))} signing keys)"
        issuer = doc.get("issuer", "")
    except EntraError as exc:
        status_out, detail, issuer = "unreachable", str(exc), ""
    write_audit(db, action="entra_test", component="settings",
                description=f"Entra test: {status_out} ({detail})",
                user=user, ip_address=request.client.host if request.client else None)
    return {"status": status_out, "detail": detail, "issuer": issuer,
            "redirect_uri": cfg.redirect_uri}
