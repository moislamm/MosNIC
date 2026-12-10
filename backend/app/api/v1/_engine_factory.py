"""Generic router factory for the ten 1.10.0/1.14.0 table-engines.

One factory builds the full CRUD + results + graph + export + import
+ handoff surface for harvester, amass, whatweb, nikto, gobuster,
ffuf, snmp, prowler, massdns and subfinder, parameterised by the
engine registry (backend/app/engines.py). The twelve thin router
modules (backend/app/api/v1/<engine>.py) are one-liners over this
factory so each engine still has its own importable router + OpenAPI
tag.

Per-engine differences live in _validate_target() (target_kind),
_parse_import() (each tool's own output format) and the handoff
endpoints (harvester/amass/subfinder only, plus massdns). Everything
else is shared:
- the <engine>_enabled setting gates every endpoint (403 when off);
- RBAC via the uniform 7 keys (<engine>.view/.run/.cancel/.import/
  .export/.archive/.delete);
- the shared MAX_CONCURRENT_SCANS cap counts scans + all engine runs;
- cancel is a DB flag + best-effort Celery revoke (never os.kill);
- exports are CSV+JSON of the run's stored rows;
- imports validate loudly (400 naming the problem) and enforce scope
  on every IP in the file.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import uuid
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile
from sqlalchemy import String, cast, or_
from sqlalchemy.orm import Session

from ...auth import get_current_user
from ...database import get_db
from ...engines import ENGINE_SPECS, engine_enabled_key
from ...models import Scan, engine_result_model, engine_run_model
from ...permissions import has_permission, require_permission
from ...ratelimit import limiter
from ...schemas import BulkActionIn
from ...services import audit as audit_svc
from ...services.bulk import (
    BULK_MAX, describe_filter, describe_ids,
    require_superadmin, resolve_bulk_action,
)
from ...services.dashboard_widgets import parse_range_params
from ...services.engine_graph import (
    add_engine_hosts_to_inventory, build_engine_graph, create_nmap_scan_for_ips,
)
from ...services.owner_scope import (apply_owner_param, apply_owner_scope,
                                     owner_display, owner_usernames,
                                     require_visible)
from ...services.scope import TargetValidationError, enforce

MAX_IMPORT_BYTES = 10 * 1024 * 1024  # 10 MB (masscan brief §10; harvester imports are small)
MAX_IMPORT_ROWS = 10000


def _setting(db: Session, key: str, default: str) -> str:
    from ...models import Setting
    row = db.query(Setting).filter(Setting.key == key).first()
    if row is not None and row.value not in (None, ""):
        return row.value
    return default


def _engine_enabled(db: Session, slug: str) -> bool:
    # 1.30.5: the flow engine's toggle is traffic_enabled, not
    # flow_enabled — engine_enabled_key() is the one place that
    # knows (backend/app/engines.py).
    return _setting(db, engine_enabled_key(slug), "false").lower() == "true"


# --- 1.32.0 NetExec -------------------------------------------------------
# Credential secret keys that must NEVER be persisted on a run row,
# in options JSON, in a log, in a report or in an export (brief §7).
# They travel only as the transient Celery task arg.
NETEXEC_SECRET_KEYS = frozenset({
    "password", "spray_password", "spray_passwords", "passwords",
    "hash", "ntlm_hash", "secret",
})
NETEXEC_TIERS = ("check", "prove", "full")


def _strip_secret_keys(obj):
    """Recursively drop credential secret keys from a dict/list."""
    if isinstance(obj, dict):
        return {k: _strip_secret_keys(v) for k, v in obj.items()
                if str(k).lower() not in NETEXEC_SECRET_KEYS}
    if isinstance(obj, list):
        return [_strip_secret_keys(v) for v in obj]
    return obj


def _split_host_list(target: str) -> list[str]:
    """host_list target string -> individual IPs/hostnames/CIDRs."""
    return [t.strip() for t in re.split(r"[\s,;]+", str(target or ""))
            if t.strip()]


def _extract_netexec_credential(options: dict) -> dict:
    """The transient credential from raw run options (typed-in form):
    {username, password, spray_passwords, domain, local_auth}.
    Reads the flat keys and a nested `credential` dict. The caller
    keeps this in memory only and passes it as the Celery task arg;
    _validate_options strips every secret key from what is stored."""
    options = dict(options or {})
    nested = options.get("credential")
    nested = dict(nested) if isinstance(nested, dict) else {}

    def _pick(*keys):
        for src in (options, nested):
            for key in keys:
                if src.get(key) not in (None, ""):
                    return src.get(key)
        return None

    spray = _pick("spray_passwords", "spray_password", "passwords")
    if isinstance(spray, str):
        spray = [spray] if spray else []
    elif isinstance(spray, (list, tuple)):
        spray = [str(x) for x in spray if str(x)]
    else:
        spray = []
    local_auth = _pick("local_auth")
    if isinstance(local_auth, str):
        local_auth = local_auth.strip().lower() in ("true", "1", "yes")
    cred = {
        "username": str(_pick("username", "user") or "").strip(),
        "password": str(_pick("password") or ""),
        "spray_passwords": spray,
        "domain": str(_pick("domain") or "").strip(),
        "local_auth": bool(local_auth),
    }
    return cred


def _netexec_policy():
    """scanner/netexec_policy.py, imported lazily (the scanner
    worker owns it; backend tests stub it via sys.modules).
    Contract: NETEXEC_MODES, PRESETS,
    validate_netexec_request(options, targets) -> normalized dict,
    raising ValueError on a forbidden/invalid request. Fail closed
    (422) when the policy module is unavailable — a NetExec run
    must never be created unvalidated."""
    try:
        from scanner import netexec_policy
        return netexec_policy
    except Exception:
        raise HTTPException(
            status_code=422,
            detail="NetExec policy is unavailable — the run was refused "
                   "rather than created unvalidated")

# --- 1.33.0 BloodHound CE -------------------------------------------------
# Same secret discipline as NetExec: the domain password travels only
# as the transient Celery task arg; stored options/results/exports
# never carry it (brief §7).

def _bloodhound_policy():
    """scanner/bloodhound_policy.py, imported lazily. Fail closed
    (422) when unavailable — a BloodHound run must never be created
    unvalidated."""
    try:
        from scanner import bloodhound_policy
        return bloodhound_policy
    except Exception:
        raise HTTPException(
            status_code=422,
            detail="BloodHound policy is unavailable — the run was "
                   "refused rather than created unvalidated")


def _extract_bloodhound_credential(options: dict) -> dict:
    """Transient {username, password} from flat keys or a nested
    credential dict. Memory only; _validate_options strips secrets
    from what is stored."""
    options = dict(options or {})
    nested = options.get("credential")
    nested = dict(nested) if isinstance(nested, dict) else {}

    def _pick(*keys):
        for src in (options, nested):
            for key in keys:
                if src.get(key) not in (None, ""):
                    return src.get(key)
        return None

    return {
        "username": str(_pick("username", "user") or "").strip(),
        "password": str(_pick("password") or ""),
    }


def _bloodhound_domain_row(db, domain: str):
    from ...models import BloodhoundDomain
    return (db.query(BloodhoundDomain)
            .filter(BloodhoundDomain.domain == domain).first())


def _validate_bloodhound_target(db, target: str):
    """Domain must be in bloodhound_domains and its DC private-LAN
    (brief §3.3). Returns the domain row. 400 naming the problem."""
    policy = _bloodhound_policy()
    try:
        domain = policy.validate_domain_name(target)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    row = _bloodhound_domain_row(db, domain) if db is not None else None
    if row is None:
        raise HTTPException(
            status_code=400,
            detail=f"domain {domain!r} is not in the BloodHound "
                   "domains table — add the domain (with its DC) "
                   "first; MosNIC never collects an unlisted domain")
    dc = row.dc_ip or row.dc_host
    if not dc:
        raise HTTPException(
            status_code=400,
            detail=f"domain {domain!r} has no DC recorded — add "
                   "the DC hostname or IP first")
    try:
        policy.validate_dc_private(dc)
        if row.dc_host and row.dc_host != dc:
            policy.validate_dc_private(row.dc_host)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return row


def _bloodhound_can_see_sensitive(user) -> bool:
    return user is not None and has_permission(
        user, "bloodhound.query.sensitive")


def _sanitize_bloodhound_extra(extra) -> dict:
    """Export/results-safe extra: secrets stripped and the drift
    snapshot (privileged-member / edge lists kept only so the next
    collect can diff) never leaves the results table."""
    cleaned = _strip_secret_keys(dict(extra or {}))
    cleaned.pop("drift_snapshot", None)
    return cleaned


def _filter_bloodhound_rows(rows, user):
    """Junior (view only) reads facts answers; sensitive answers,
    paths and findings need bloodhound.query.sensitive."""
    if _bloodhound_can_see_sensitive(user):
        return list(rows)
    kept = []
    for row in rows:
        extra = dict(row.extra or {})
        if row.kind == "path":
            continue
        if extra.get("sensitivity") == "sensitive":
            continue
        kept.append(row)
    return kept


def _traceroute_policy():
    try:
        from scanner import traceroute_policy
        return traceroute_policy
    except Exception:
        raise HTTPException(status_code=422, detail="Traceroute policy is unavailable — the run was refused rather than created unvalidated")


def _require_enabled(db: Session, slug: str) -> None:
    if not _engine_enabled(db, slug):
        label = ENGINE_SPECS[slug]["label"]
        raise HTTPException(status_code=403, detail=f"{label} is disabled — enable it in Settings first")


def _running_count(db: Session) -> int:
    """Pending/running scans + engine runs, for the shared cap."""
    from ...models import ScanStatus
    total = db.query(Scan).filter(Scan.status.in_(
        [ScanStatus.PENDING, ScanStatus.RUNNING])).count()
    for slug in ENGINE_SPECS:
        if ENGINE_SPECS[slug]["kind"] != "table":
            continue
        model = engine_run_model(slug)
        total += db.query(model).filter(model.status.in_(["pending", "running"])).count()
    return total


def _check_concurrency(db: Session) -> None:
    cap = int(_setting(db, "max_concurrent_scans", "3") or 3)
    if _running_count(db) >= cap:
        raise HTTPException(
            status_code=429,
            detail=f"Too many runs in progress ({cap} max) — wait for one to finish")


def _run_out(run, owner_username: str | None = None) -> dict:
    """Serialise a run row. `owner_username` is resolved by the caller
    (see `_run_out_for`) — run dicts carry no ORM attribute for it."""
    return {
        "id": str(run.id), "target": run.target,
        "options": _strip_secret_keys(run.options or {}),
        "status": run.status, "stage": run.stage,
        "progress_note": run.progress_note,
        "error": run.error, "raw_output_path": run.raw_output_path,
        "emails_found": run.emails_found, "hosts_found": run.hosts_found,
        "ips_found": run.ips_found, "results_count": run.results_count,
        "created_by": str(run.created_by) if run.created_by else None,
        # Per-user visibility (1.21.0): the owner's display name
        # ("—" for NULL, "deleted user" where the id no longer resolves).
        "owner_username": owner_username,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "ended_at": run.ended_at.isoformat() if run.ended_at else None,
        "elapsed_seconds": run.elapsed_seconds,
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "archived": run.archived,
        "archived_at": run.archived_at.isoformat() if run.archived_at else None,
    }


def _run_out_for(db: Session, run) -> dict:
    """_run_out with the owner name resolved (one lookup)."""
    names = owner_usernames(db, [run.created_by])
    return _run_out(run, owner_display(names, run.created_by))


def _result_out(row) -> dict:
    return {"id": str(row.id), "run_id": str(row.run_id), "kind": row.kind,
            "value": row.value, "source": row.source,
            "extra": _strip_secret_keys(row.extra or {}),
            "created_at": row.created_at.isoformat() if row.created_at else None}


def _validate_target(slug: str, target: str, options: dict, db: Session) -> None:
    """Scope validation for an engine target (own network/hosts/domains
    only; blocked ranges refuse loudly). Raises HTTPException 400."""
    spec = ENGINE_SPECS[slug]
    kind = spec["target_kind"]
    target = (target or "").strip()
    if not target:
        raise HTTPException(status_code=400, detail="target is required")
    try:
        if slug == "traceroute":
            # Options were normalized first; destination scope is in options.
            if not options.get("destination_ip"):
                raise HTTPException(status_code=400, detail="traceroute destination was not validated")
        elif slug == "bloodhound":
            # 1.33.0: target is a domain FROM THE TABLE, DC on the
            # private LAN — never a free-text domain (brief §3.3).
            _validate_bloodhound_target(db, target)
        elif kind == "domain":
            enforce([target], db=db)
        elif kind == "host":
            if slug == "ssh":
                # 1.28.0: SSH targets accept host:port (default 22)
                # and comma-separated hosts — the scope check runs
                # on the bare host part of each entry.
                from scanner.ssh_runner import parse_target
                hosts = [parse_target(t)[0]
                         for t in target.split(",") if t.strip()]
                if not hosts:
                    raise HTTPException(status_code=400,
                                        detail="target is required")
                enforce(hosts, db=db)
            else:
                enforce([target], db=db)
        elif kind == "host_list":
            # 1.32.0 NetExec: comma/space separated IPs, hostnames
            # or CIDRs — scope is enforced on EACH entry, so one
            # out-of-scope host refuses the whole run naming it.
            hosts = _split_host_list(target)
            if not hosts:
                raise HTTPException(status_code=400,
                                    detail="target is required")
            for host in hosts:
                enforce([host], db=db)
            # NetExec own-LAN allowlist (brief §0.3): private
            # addresses only, whatever the general scan scope says.
            try:
                _netexec_policy().validate_netexec_targets(hosts)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
        elif kind == "cloud":
            # Prowler: target is "provider:account" (e.g.
            # aws:123456789012) — no IP/domain validation; instead a
            # known provider + an existing credential set for it.
            provider, _, account = target.partition(":")
            provider = provider.strip().lower()
            account = account.strip()
            if provider not in ("aws", "azure", "gcp") or not account:
                raise HTTPException(
                    status_code=400,
                    detail="Prowler target must be '<provider>:<account>' "
                           "with provider aws, azure or gcp (e.g. aws:123456789012)")
            cred_id = str(options.get("credential_set_id") or "").strip()
            if not cred_id:
                raise HTTPException(
                    status_code=400,
                    detail="Prowler needs a credential set — pick one in "
                           "the run form (Settings → Credentials)")
            from ...models import EngineCredential
            cred = None
            try:
                cred = db.query(EngineCredential).filter(
                    EngineCredential.id == uuid.UUID(cred_id)).first()
            except (ValueError, TypeError):
                cred = None
            if cred is None:
                raise HTTPException(
                    status_code=400,
                    detail=f"credential set {cred_id!r} does not exist")
            if cred.provider != provider:
                raise HTTPException(
                    status_code=400,
                    detail=f"credential set {cred.name!r} is for {cred.provider}, "
                           f"not {provider}")
        elif kind == "domain_list":
            # massdns: one domain, or a list of names (one per line or
            # comma-separated, max 10,000 — a file-size bound, not a
            # rate cap; the 1024-host cap does NOT apply because
            # massdns resolves names, it does not scan hosts).
            names = [n.strip().rstrip(".") for n in
                     re.split(r"[\s,;]+", target) if n.strip()]
            if not names:
                raise HTTPException(status_code=400, detail="target is required")
            if len(names) > 10000:
                raise HTTPException(
                    status_code=400,
                    detail=f"massdns takes at most 10,000 names per run ({len(names)} given)")
            for name in names:
                if not re.fullmatch(r"[A-Za-z0-9_.*-]+(\.[A-Za-z0-9_.*-]+)*", name):
                    raise HTTPException(status_code=400, detail=f"not a valid name: {name!r}")
            # Best-effort per name (1.14.1): an unresolvable name must NOT
            # block the run — massdns records it as NXDOMAIN evidence
            # (brief §5). Blocked/invalid names still fail loudly: only
            # "Cannot resolve hostname" is tolerated here.
            for name in names:
                try:
                    enforce([name], db=db)
                except TargetValidationError as e:
                    if "Cannot resolve hostname" not in str(e):
                        raise
        elif kind == "url":
            _validate_url_target(target, db)
            if slug == "ffuf" and "FUZZ" not in target:
                raise HTTPException(status_code=400,
                                    detail="ffuf URL must contain the FUZZ keyword")
        elif kind == "url_or_domain":
            mode = str(options.get("mode") or "dir")
            if mode == "dns":
                enforce([target], db=db)
            else:
                _validate_url_target(target, db)
        else:
            enforce([target], db=db)
    except TargetValidationError as e:
        raise HTTPException(status_code=400, detail=str(e))


def _validate_url_target(target: str, db: Session) -> None:
    parts = urlparse(target if "://" in target else f"http://{target}")
    if parts.scheme not in ("http", "https"):
        raise HTTPException(status_code=400,
                            detail="target URL must start with http:// or https://")
    host = parts.hostname
    if not host:
        raise HTTPException(status_code=400, detail="target URL has no host")
    enforce([host], db=db)


def _resolve_firewall_vendor(db, target: str, options: dict) -> str:
    """1.31.0 vendor pick: run-form pick > per-device pick
    (firewall_vendor_by_device JSON map, device id or IP) > global
    firewall_vendor default. Mo picks per box; never auto-assigned
    from discovery data."""
    from scanner.firewall_vendors import VENDOR_SLUGS
    vendor = str(options.get("vendor") or "").strip().lower()
    if vendor:
        if vendor not in VENDOR_SLUGS:
            raise HTTPException(
                status_code=400,
                detail=f"unknown firewall vendor {vendor!r} (one of: {', '.join(VENDOR_SLUGS)})")
        return vendor
    if db is not None:
        try:
            by_device = json.loads(_setting(db, "firewall_vendor_by_device", "{}") or "{}")
        except ValueError:
            by_device = {}
        if isinstance(by_device, dict):
            from ...models import Device as _Device
            device = (db.query(_Device).filter(_Device.ip == target).first()
                      or db.query(_Device).filter(_Device.hostname == target).first())
            for ref in (str(device.id) if device else "", target):
                picked = str(by_device.get(ref) or "").strip().lower()
                if picked in VENDOR_SLUGS:
                    return picked
        vendor = _setting(db, "firewall_vendor", "opnsense").strip().lower()
        if vendor in VENDOR_SLUGS:
            return vendor
    return "opnsense"


def _validate_options(slug: str, options: dict, db=None, user=None,
                      targets: list | None = None) -> dict:
    """Engine-specific option validation (400 naming the problem).

    Defaults come from Settings when the caller omits them (the
    *_default_* keys in backend/app/engines.py ENGINE_SETTINGS) —
    the harvester defaults live in Settings, not hard-coded here, so
    the Settings page actually controls them."""
    options = dict(options or {})
    if slug == "harvester":
        from scanner.harvester_runner import validate_sources
        try:
            default_sources = _setting(db, "harvester_default_sources",
                                       ENGINE_SPECS["harvester"]["default_sources"]) if db else \
                ENGINE_SPECS["harvester"]["default_sources"]
            options["sources"] = validate_sources(
                options.get("sources") or default_sources.split(","))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        try:
            default_limit = int(_setting(db, "harvester_limit_per_source", "500") or 500) if db else 500
            limit = int(options.get("limit", default_limit) or default_limit)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="limit must be an integer")
        if not 1 <= limit <= 5000:
            raise HTTPException(status_code=400, detail="limit must be between 1 and 5000")
        options["limit"] = limit
        default_dns = (_setting(db, "harvester_dns_lookup", "false") == "true") if db else False
        options["dns_lookup"] = bool(options.get("dns_lookup", default_dns))
    elif slug == "gobuster":
        mode = str(options.get("mode") or "dir")
        if mode not in ("dir", "dns", "vhost"):
            raise HTTPException(status_code=400, detail=f"unknown gobuster mode: {mode!r}")
        options["mode"] = mode
        try:
            threads = int(options.get("threads", 10) or 10)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="threads must be an integer")
        if threads < 1:
            raise HTTPException(status_code=400, detail="threads must be at least 1")
        options["threads"] = threads
    elif slug == "ffuf":
        try:
            threads = int(options.get("threads", 10) or 10)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="threads must be an integer")
        if threads < 1:
            raise HTTPException(status_code=400, detail="threads must be at least 1")
        options["threads"] = threads
        options["auto_calibrate"] = bool(options.get("auto_calibrate", True))
    elif slug == "whatweb":
        try:
            agg = int(options.get("aggression", 1) or 1)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="aggression must be an integer")
        if agg not in (1, 2, 3, 4):
            raise HTTPException(status_code=400, detail="aggression must be 1, 2, 3 or 4")
        options["aggression"] = agg
    elif slug == "nikto":
        tuning = str(options.get("tuning") or "").strip().lower()
        if tuning and not re.fullmatch(r"[0-9abx]+", tuning):
            raise HTTPException(status_code=400, detail=f"invalid nikto tuning: {tuning!r}")
        options["tuning"] = tuning
    elif slug == "amass":
        options["passive"] = bool(options.get("passive", True))
        options["brute"] = bool(options.get("brute", False))
        options["active"] = bool(options.get("active", False))
    elif slug == "snmp":
        options["use_default_communities"] = bool(options.get("use_default_communities", False))
        options["use_saved_communities"] = bool(options.get("use_saved_communities", False))
    elif slug == "prowler":
        # The credential set is validated against the DB in
        # _validate_target (provider match); here the option is just
        # carried through (a string id, never a secret).
        options["credential_set_id"] = str(options.get("credential_set_id") or "")
        for key in ("checks", "services", "regions"):
            raw = options.get(key) or []
            if isinstance(raw, str):
                raw = [p.strip() for p in raw.split(",") if p.strip()]
            options[key] = [str(p).strip() for p in raw if str(p).strip()]
        sev = str(options.get("severity") or "").strip().lower()
        if sev and sev not in ("critical", "high", "medium", "low", "informational"):
            raise HTTPException(status_code=400, detail=f"unknown Prowler severity: {sev!r}")
        options["severity"] = sev
        options["compliance"] = str(options.get("compliance") or "").strip()
        try:
            timeout = int(options.get("timeout_seconds",
                                      _setting(db, "prowler_timeout_seconds", "3600")) if db else 3600)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="timeout_seconds must be an integer")
        if timeout < 0:
            raise HTTPException(status_code=400, detail="timeout_seconds must be 0 or more (0 = no timeout)")
        options["timeout_seconds"] = timeout
    elif slug == "ssh":
        # 1.28.0: the run form sends credential_set_id (engineConfigs
        # sshConfig) but the runner reads credential_id — carry both,
        # so the credential the user picked is the one that runs. A
        # missing row, or a row of the wrong kind, fails here at
        # creation (400 naming it) instead of silently falling back
        # to the vault global default at run time. host_credentials
        # maps host -> vault row id for a different login per machine
        # (Q8); each value must name a real ssh_password row.
        from ...models import EngineCredential as _SshCred
        cred = str(options.get("credential_set_id")
                   or options.get("credential_id") or "").strip()
        options["credential_set_id"] = cred
        if cred:
            options["credential_id"] = cred
        host_creds = options.get("host_credentials")
        if host_creds is not None:
            if not isinstance(host_creds, dict):
                raise HTTPException(
                    status_code=400,
                    detail="host_credentials must be an object mapping host to credential id")
            cleaned: dict[str, str] = {}
            for _host, _cid in host_creds.items():
                _cid = str(_cid or "").strip()
                if not _cid:
                    continue
                cleaned[str(_host).strip()] = _cid
            options["host_credentials"] = cleaned
        if db is not None:
            for _cid in ([cred] if cred else []) + list(
                    (options.get("host_credentials") or {}).values()):
                try:
                    _row = db.query(_SshCred).filter(
                        _SshCred.id == uuid.UUID(_cid)).first()
                except (ValueError, TypeError):
                    _row = None
                if _row is None:
                    raise HTTPException(
                        status_code=400,
                        detail=f"SSH credential {_cid!r} does not exist")
                if _row.kind != "ssh_password":
                    raise HTTPException(
                        status_code=400,
                        detail=f"credential '{_row.name}' is kind "
                               f"'{_row.kind}', not 'ssh_password' — pick "
                               f"an SSH password credential")
    elif slug == "firewall":
        # 1.31.0 multi-vendor: vendor pick (run form / per-device /
        # global, resolved in create_engine_run) + credential kind
        # must match the picked vendor. A supplied id must name a
        # real row of that kind at creation (400 naming it). The
        # credential is optional — without one the scoped resolver
        # is tried at run creation, then SNMP/SSH fallback.
        from scanner.firewall_vendors import KIND_BY_VENDOR, VENDOR_SLUGS
        vendor = str(options.get("vendor") or "").strip().lower()
        if vendor and vendor not in VENDOR_SLUGS:
            raise HTTPException(
                status_code=400,
                detail=f"unknown firewall vendor {vendor!r} (one of: {', '.join(VENDOR_SLUGS)})")
        if vendor:
            options["vendor"] = vendor
        from ...models import EngineCredential as _FwCred
        cred = str(options.get("credential_set_id") or "").strip()
        options["credential_set_id"] = cred
        if cred and db is not None:
            try:
                _row = db.query(_FwCred).filter(
                    _FwCred.id == uuid.UUID(cred)).first()
            except (ValueError, TypeError):
                _row = None
            if _row is None:
                raise HTTPException(
                    status_code=400,
                    detail=f"firewall credential {cred!r} does not exist")
            expected = KIND_BY_VENDOR.get(vendor or "opnsense", "firewall_api")
            if _row.kind != expected:
                raise HTTPException(
                    status_code=400,
                    detail=f"credential '{_row.name}' is kind "
                           f"'{_row.kind}', not '{expected}' — pick "
                           f"a credential for vendor '{vendor or 'opnsense'}'")
            options["credential_name"] = _row.name
    elif slug == "massdns":
        raw = options.get("record_types")
        if raw is None:
            raw = _setting(db, "massdns_record_types", "A,AAAA") if db else "A,AAAA"
        if isinstance(raw, str):
            raw = [p.strip().upper() for p in raw.split(",") if p.strip()]
        allowed_types = {"A", "AAAA", "CNAME", "MX", "TXT", "NS"}
        types = [str(t).strip().upper() for t in raw if str(t).strip()]
        unknown = sorted(set(types) - allowed_types)
        if not types:
            raise HTTPException(status_code=400, detail="at least one record type is required")
        if unknown:
            raise HTTPException(status_code=400, detail=f"unknown massdns record type(s): {', '.join(unknown)}")
        options["record_types"] = sorted(set(types))
        resolvers = str(options.get("resolvers") or
                        (_setting(db, "massdns_resolvers", "system") if db else "system")).strip().lower()
        if resolvers not in ("system", "public", "custom"):
            raise HTTPException(status_code=400, detail=f"unknown massdns resolver mode: {resolvers!r}")
        options["resolvers"] = resolvers
        if resolvers == "custom":
            custom = options.get("custom_resolvers")
            if custom is None:
                custom = _setting(db, "massdns_custom_resolvers", "") if db else ""
            if isinstance(custom, str):
                custom = [p.strip() for p in custom.splitlines() if p.strip()]
            custom = [str(c).strip() for c in custom if str(c).strip()]
            if not custom:
                raise HTTPException(status_code=400,
                                    detail="custom resolvers selected but no resolver list supplied")
            options["custom_resolvers"] = custom
        try:
            retries = int(options.get("retries",
                                      _setting(db, "massdns_retries", "5")) if db else 5)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="retries must be an integer")
        if retries < 0:
            raise HTTPException(status_code=400, detail="retries must be 0 or more")
        options["retries"] = retries
        try:
            timeout = int(options.get("timeout_seconds",
                                      _setting(db, "massdns_timeout_seconds", "0")) if db else 0)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="timeout_seconds must be an integer")
        if timeout < 0:
            raise HTTPException(status_code=400, detail="timeout_seconds must be 0 or more (0 = no timeout)")
        options["timeout_seconds"] = timeout
    elif slug == "subfinder":
        from scanner.subfinder_runner import validate_sources as _validate_sub_sources
        try:
            default_sources = _setting(db, "subfinder_sources", "") if db else ""
            raw = options.get("sources")
            if raw is None:
                raw = [p.strip() for p in str(default_sources).split(",") if p.strip()]
            if isinstance(raw, str):
                raw = [p.strip() for p in raw.split(",") if p.strip()]
            options["sources"] = _validate_sub_sources(list(raw))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        options["all"] = bool(options.get("all",
                                          (_setting(db, "subfinder_all", "false") == "true") if db else False))
        options["recursive"] = bool(options.get("recursive",
                                                (_setting(db, "subfinder_recursive", "false") == "true") if db else False))
        try:
            timeout = int(options.get("timeout_seconds",
                                      _setting(db, "subfinder_timeout_seconds", "0")) if db else 0)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="timeout_seconds must be an integer")
        if timeout < 0:
            raise HTTPException(status_code=400, detail="timeout_seconds must be 0 or more (0 = no timeout)")
        options["timeout_seconds"] = timeout
    elif slug == "netexec":
        # 1.32.0 NetExec (brief §3): tier key first (403 naming
        # pentest.netexec.<tier> — a junior never reaches the
        # confirmation gate), then the shared policy (422 on a
        # forbidden module/flag/preset), then the confirmation
        # gate for prove/full. Secrets are stripped from the
        # returned options unconditionally: what is stored on the
        # run row can never carry a password (brief §7).
        tier = str(options.get("tier") or options.get("mode") or
                   (_setting(db, "netexec_default_tier", "check")
                    if db is not None else "check")).strip().lower()
        if tier not in NETEXEC_TIERS:
            raise HTTPException(
                status_code=422,
                detail=f"netexec tier must be one of "
                       f"{', '.join(NETEXEC_TIERS)} (got {tier!r})")
        if user is not None and not has_permission(
                user, f"pentest.netexec.{tier}"):
            raise HTTPException(
                status_code=403,
                detail=f"Requires permission 'pentest.netexec.{tier}'")
        options["tier"] = tier
        options["mode"] = tier
        # Presets: list or single, normalised to upper-case ids.
        presets = options.get("presets")
        if presets is None and options.get("preset"):
            presets = [options.get("preset")]
        if isinstance(presets, str):
            presets = [x.strip() for x in presets.split(",") if x.strip()]
        presets = [str(x).strip().upper() for x in (presets or [])
                   if str(x).strip()]
        if presets:
            options["presets"] = presets
            options["preset"] = presets[0]
        # Confirmation aliases (brief §3.2 names; plain names too).
        confirmed = options.get("netexec_confirmed",
                                options.get("confirmed", False))
        if isinstance(confirmed, str):
            confirmed = confirmed.strip().lower() in ("true", "1", "yes")
        confirm_target = str(
            options.get("netexec_confirm_target")
            or options.get("confirm_target") or "").strip()
        options["netexec_confirmed"] = bool(confirmed)
        options["confirmed"] = bool(confirmed)
        options["netexec_confirm_target"] = confirm_target
        options["confirm_target"] = confirm_target
        # Settings defaults (brief §2.9/§3.5) when the form omits
        # them. Both the settings-style and short key names are set
        # so the policy/runner see whichever they read.
        def _default(key, fallback):
            return _setting(db, key, fallback) if db is not None else fallback
        for opt_key, setting_key, fallback in (
                ("threads", "netexec_default_threads", "0"),
                ("timeout_seconds", "netexec_timeout_seconds", "0"),
                ("spray_gfail_limit", "netexec_spray_gfail_limit", "3"),
                ("spray_ufail_limit", "netexec_spray_ufail_limit", "3"),
                ("spray_fail_limit", "netexec_spray_fail_limit", "10"),
                ("spray_jitter_seconds", "netexec_spray_jitter_seconds", "0")):
            if options.get(opt_key) in (None, ""):
                try:
                    options[opt_key] = int(_default(setting_key, fallback))
                except (TypeError, ValueError):
                    options[opt_key] = int(fallback)
        options.setdefault("gfail_limit", options["spray_gfail_limit"])
        options.setdefault("ufail_limit", options["spray_ufail_limit"])
        options.setdefault("fail_limit", options["spray_fail_limit"])
        # Policy contract (scanner/netexec_policy.py): threads is
        # absent/None for the tool default (0 is refused), and the
        # spray jitter key is `jitter` (a seconds string).
        if options.get("threads") in (0, "0"):
            options.pop("threads", None)
        _jitter = options.get("jitter", options.get("spray_jitter_seconds"))
        if _jitter not in (None, "", 0, "0"):
            options["jitter"] = str(_jitter)
        # Local auth and a domain are mutually exclusive in policy.
        if options.get("local_auth") in (True, "true", "1", "yes"):
            options["local_auth"] = True
            options.pop("domain", None)
        if not str(options.get("wordlist") or "").strip():
            options["wordlist"] = _default("netexec_wordlist", "default")
        # Saved credential set: must exist and be kind 'netexec'
        # (400 naming it — never a silent fallback to no login).
        cred_id = str(options.get("credential_set_id")
                      or options.get("credential_id") or "").strip()
        options["credential_set_id"] = cred_id
        if cred_id and db is not None:
            from ...models import EngineCredential as _NxCred
            try:
                _row = db.query(_NxCred).filter(
                    _NxCred.id == uuid.UUID(cred_id)).first()
            except (ValueError, TypeError):
                _row = None
            if _row is None:
                raise HTTPException(
                    status_code=400,
                    detail=f"netexec credential {cred_id!r} does not exist")
            if _row.kind != "netexec":
                raise HTTPException(
                    status_code=400,
                    detail=f"credential '{_row.name}' is kind "
                           f"'{_row.kind}', not 'netexec' — pick a "
                           f"NetExec credential set")
            options["credential_name"] = _row.name
            # Policy needs the username to judge credential presets;
            # identifiers are plaintext, the secret stays in vault.
            _ids = dict(_row.identifiers or {})
            if not str(options.get("username") or "").strip():
                options["username"] = _ids.get("username") or ""
            _la = str(_ids.get("local_auth") or "").strip().lower()
            if _la in ("true", "1", "yes"):
                options["local_auth"] = True
                options.pop("domain", None)
            elif not str(options.get("domain") or "").strip():
                options["domain"] = _ids.get("domain") or ""
        # Targets for the policy + confirmation gate.
        target_list = [str(t).strip() for t in (targets or [])
                       if str(t).strip()]
        if not target_list:
            raw_t = options.get("targets") or options.get("target") or ""
            if isinstance(raw_t, (list, tuple)):
                target_list = [str(t).strip() for t in raw_t if str(t).strip()]
            elif raw_t:
                target_list = _split_host_list(str(raw_t))
        # The shared policy: forbidden modules/flags/presets and
        # tier/preset mismatches are a 422 naming the item.
        policy = _netexec_policy()
        # Master Scan plan validation has no concrete targets yet
        # (R19 hosts come from the Nmap stage); check-tier shape is
        # validated against a placeholder. Run creation always
        # passes real targets, and prove/full still need a real
        # confirm target below.
        policy_targets = target_list or (
            ["plan-validation"] if tier == "check" else [])
        try:
            normalized = policy.validate_netexec_request(
                dict(options), list(policy_targets))
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        merged = _strip_secret_keys(dict(options))
        if isinstance(normalized, dict):
            merged.update(_strip_secret_keys(normalized))
        # Canonical fields win over whatever the policy echoed.
        merged["tier"] = tier
        merged["mode"] = tier
        if presets:
            merged["presets"] = presets
        merged["credential_set_id"] = cred_id
        merged["netexec_confirmed"] = bool(confirmed)
        merged["netexec_confirm_target"] = confirm_target
        # Flatten credential identifiers (never the secret): the
        # nested credential dict is dropped from stored options.
        cred = _extract_netexec_credential(options)
        merged.pop("credential", None)
        for key in ("username", "domain", "local_auth"):
            if cred.get(key) not in (None, "", False):
                merged[key] = cred[key]
        options = _strip_secret_keys(merged)
        # Confirmation gate (brief §3.2): prove/full need
        # netexec_confirmed=true AND a confirm target naming one
        # of the run's targets exactly.
        if tier in ("prove", "full"):
            if not confirmed:
                raise HTTPException(
                    status_code=422,
                    detail=f"netexec {tier} tier requires confirmation "
                           f"(netexec_confirmed=true) — this tier tries "
                           f"logins on the target computers")
            if not confirm_target:
                raise HTTPException(
                    status_code=422,
                    detail=f"netexec {tier} tier requires "
                           f"netexec_confirm_target naming one of the "
                           f"run's targets")
            if target_list and confirm_target not in target_list:
                raise HTTPException(
                    status_code=422,
                    detail=f"netexec_confirm_target {confirm_target!r} "
                           f"does not name one of the run's targets")
    elif slug == "traceroute":
        target_list = [str(t).strip() for t in (targets or []) if str(t).strip()]
        destination = target_list[0] if target_list else str(options.get("target") or options.get("destination") or "")
        if not destination:
            raise HTTPException(status_code=400, detail="traceroute destination is required")
        defaults = {
            "probe_type": _setting(db, "traceroute_default_probe_type", "https") if db is not None else "https",
            "max_hops": _setting(db, "traceroute_default_max_hops", "30") if db is not None else "30",
            "probes_per_hop": _setting(db, "traceroute_default_probes_per_hop", "10") if db is not None else "10",
            "timeout_seconds": _setting(db, "traceroute_default_timeout_seconds", "2") if db is not None else "2",
            "interval_ms": _setting(db, "traceroute_default_interval_ms", "50") if db is not None else "50",
        }
        public_enabled = (_setting(db, "traceroute_public_enabled", "false").lower() == "true") if db is not None else False
        try:
            normalized = _traceroute_policy().validate_traceroute_request(
                destination, options, public_enabled=public_enabled, defaults=defaults)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if normalized["destination_scope"] == "public" and user is not None and not has_permission(user, "traceroute.run.public"):
            raise HTTPException(status_code=403, detail="Requires permission 'traceroute.run.public'")
        options = normalized
    elif slug == "bloodhound":
        # 1.33.0 BloodHound (brief §3): sensitivity key first (403
        # naming bloodhound.query.sensitive), then the collect key
        # for the scope (403), then the shared policy (422 on a
        # forbidden method/flag/query/Azure shape or a question the
        # scope cannot answer), then the deep confirmation gate
        # (422, exact domain). Secrets are stripped unconditionally.
        policy = _bloodhound_policy()
        domain = ""
        target_list = [str(t).strip() for t in (targets or [])
                       if str(t).strip()]
        if target_list:
            domain = target_list[0]
        elif options.get("domain"):
            domain = str(options.get("domain")).strip()
        scope = str(options.get("scope") or
                    (_setting(db, "bloodhound_default_scope", "dc_only")
                     if db is not None else "dc_only")).strip().lower()
        if scope not in policy.BLOODHOUND_SCOPES:
            raise HTTPException(
                status_code=422,
                detail=f"bloodhound scope must be one of "
                       f"{', '.join(policy.BLOODHOUND_SCOPES)} "
                       f"(got {scope!r})")
        try:
            questions = policy.normalise_questions(
                options.get("questions", options.get("question")))
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        if user is not None:
            if policy.sensitive_questions(questions) and not \
                    has_permission(user, "bloodhound.query.sensitive"):
                raise HTTPException(
                    status_code=403,
                    detail="Requires permission "
                           "'bloodhound.query.sensitive'")
            collect_key = ("bloodhound.collect.full" if scope == "deep"
                           else "bloodhound.collect.scoped")
            if not has_permission(user, collect_key):
                raise HTTPException(
                    status_code=403,
                    detail=f"Requires permission '{collect_key}'")
        # Settings defaults when the form omits them.
        def _bh_default(key, fallback):
            return _setting(db, key, fallback) if db is not None else fallback
        if options.get("timeout_seconds") in (None, ""):
            options["timeout_seconds"] = _bh_default(
                "bloodhound_timeout_seconds", "0")
        if options.get("collect_throttle_ms") in (None, ""):
            options["collect_throttle_ms"] = _bh_default(
                "bloodhound_collect_throttle_ms", "0")
        options["scope"] = scope
        options["questions"] = questions
        # Saved credential set: must exist and be kind 'bloodhound'
        # (400 naming it — never a silent fallback).
        cred_id = str(options.get("credential_set_id")
                      or options.get("credential_id") or "").strip()
        options["credential_set_id"] = cred_id
        if cred_id and db is not None:
            from ...models import EngineCredential as _BhCred
            try:
                _row = db.query(_BhCred).filter(
                    _BhCred.id == uuid.UUID(cred_id)).first()
            except (ValueError, TypeError):
                _row = None
            if _row is None:
                raise HTTPException(
                    status_code=400,
                    detail=f"bloodhound credential {cred_id!r} does "
                           "not exist")
            if _row.kind != "bloodhound":
                raise HTTPException(
                    status_code=400,
                    detail=f"credential '{_row.name}' is kind "
                           f"'{_row.kind}', not 'bloodhound' — pick "
                           "a BloodHound credential set")
            options["credential_name"] = _row.name
            _ids = dict(_row.identifiers or {})
            if not str(options.get("username") or "").strip():
                options["username"] = _ids.get("username") or ""
            cred_domain = str(_ids.get("domain") or "").strip().lower()
            if cred_domain and domain and \
                    cred_domain != domain.strip().lower():
                raise HTTPException(
                    status_code=400,
                    detail=f"credential '{_row.name}' is for domain "
                           f"{cred_domain!r}, not {domain!r}")
        # The shared policy: forbidden shapes, question/scope
        # compatibility and the deep confirmation gate (422).
        try:
            normalised = policy.validate_bloodhound_request(
                dict(options), domain or None)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        merged = _strip_secret_keys(dict(options))
        merged.update(_strip_secret_keys(normalised))
        merged.pop("credential", None)
        merged["credential_set_id"] = cred_id
        if options.get("credential_name"):
            merged["credential_name"] = options["credential_name"]
        cred = _extract_bloodhound_credential(options)
        if cred.get("username"):
            merged["username"] = cred["username"]
        options = _strip_secret_keys(merged)
    return options


def _parse_netexec_import(filename: str, text: str) -> list[dict]:
    """Parse a saved `nxc` stdout log into result rows (brief §2.6).

    Credential exports are REFUSED: a credentials CSV / nxcdb
    credential dump / hash list never imports — MosNIC never
    imports a password or hash file. A login line in a stdout log
    (`[+] DOMAIN\\user:password`) imports as a login fact only;
    the password is scrubbed here and never reaches a row.
    """
    low_name = (filename or "").lower()
    if "credential" in low_name:
        raise HTTPException(
            status_code=400,
            detail="import refused: credential exports are never "
                   "imported into MosNIC")
    lines = [ln.rstrip() for ln in text.splitlines()]
    for ln in lines:
        stripped = ln.strip()
        if not stripped:
            continue
        # CSV header naming a secret column = a credential export.
        if "," in stripped:
            fields = [f.strip().lower().strip('"')
                      for f in stripped.split(",")]
            if any(f in ("password", "passwd", "ntlm", "hash",
                         "ntlm_hash", "pwd") for f in fields):
                raise HTTPException(
                    status_code=400,
                    detail="import refused: this looks like a credential "
                           "export (password/hash column) — MosNIC never "
                           "imports credentials")
        if "nxcdb" in stripped.lower() and "credential" in stripped.lower():
            raise HTTPException(
                status_code=400,
                detail="import refused: nxcdb credential exports are "
                       "never imported into MosNIC")
        if re.search(r"\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b", stripped):
            raise HTTPException(
                status_code=400,
                detail="import refused: this file contains password "
                       "hashes — MosNIC never imports credentials")
    rows: list[dict] = []
    seen: set[tuple] = set()

    def _add(kind, value, source, extra):
        key = (kind, value, source)
        if key in seen:
            return
        seen.add(key)
        rows.append({"kind": kind, "value": value[:500],
                     "source": source, "extra": extra})

    line_re = re.compile(
        r"^(SMB|LDAP|WINRM|RDP|MSSQL|SSH|WMI|FTP|VNC|NFS)\s+"
        r"(\S+)\s+(\d+)\s+(\S+)\s+(.*)$", re.IGNORECASE)
    share_mode: set[str] = set()
    user_mode: set[str] = set()
    for ln in lines:
        m = line_re.match(ln.strip())
        if not m:
            continue
        proto = m.group(1).lower()
        host = m.group(2)
        hostname = m.group(4)
        rest = m.group(5).strip()
        base_extra = {"host": host, "ip": host, "hostname": hostname,
                      "protocol": proto}
        if rest.startswith("[*]"):
            body = rest[3:].strip()
            extra = dict(base_extra)
            for key, pat in (("name", r"\(name:([^)]*)\)"),
                             ("domain", r"\(domain:([^)]*)\)"),
                             ("signing", r"\(signing:(True|False)\)"),
                             ("smbv1", r"\(SMBv1:(True|False)\)")):
                mm = re.search(pat, body)
                if mm:
                    val = mm.group(1)
                    extra[key] = (val == "True") if key in (
                        "signing", "smbv1") else val
            os_part = re.split(r"\(name:", body)[0].strip()
            if os_part:
                extra["os"] = os_part
            _add("host", host, proto, extra)
            continue
        if rest.startswith("[+]") or rest.startswith("[-]"):
            success = rest.startswith("[+]")
            body = rest[3:].strip()
            # DOMAIN\user:password ... — keep the user, scrub the rest.
            token = body.split()[0] if body.split() else ""
            user = token.split(":", 1)[0]
            if user:
                extra = dict(base_extra)
                extra.update({"user": user, "success": success,
                              "admin": "Pwn3d" in body})
                _add("login", f"{host} {user} {proto}", proto, extra)
            continue
        low = rest.lower()
        if "share" in low and "permission" in low:
            share_mode.add(host)
            user_mode.discard(host)
            continue
        if low.startswith("username") or (
                "username" in low and "last pw" in low):
            user_mode.add(host)
            share_mode.discard(host)
            continue
        if set(rest) <= set("- "):
            continue
        if host in share_mode:
            parts = rest.split()
            if len(parts) >= 2 and parts[0].lower() not in ("share",):
                access_raw = " ".join(parts[1:3]).upper()
                access = ("write" if "WRITE" in access_raw else
                          "read" if "READ" in access_raw else "none")
                share = parts[0]
                extra = dict(base_extra)
                extra.update({"share": share, "access": access,
                              "guest": False})
                _add("share", f"\\\\{host}\\{share}", proto, extra)
            continue
        if host in user_mode:
            parts = rest.split()
            if parts and parts[0].lower() not in ("username",):
                extra = dict(base_extra)
                extra.update({"user": parts[0], "admin": False})
                _add("user", parts[0], proto, extra)
            continue
    if not rows:
        raise HTTPException(
            status_code=400,
            detail="no NetExec results found in the file — import a "
                   "saved nxc stdout log")
    return rows


def _parse_import(slug: str, filename: str, data: bytes,
                  mode: str = "dir", db=None) -> tuple[list[dict], dict]:
    """Parse an imported tool-output file into result rows + counts.
    Raises HTTPException 400 naming the problem on malformed input.
    Returns (rows, counts)."""
    if slug == "bloodhound":
        # 1.33.0: collector ZIP (binary). Domain must be in the
        # domains table; manifest counts are validated by the
        # parser; answers/findings are top-5 only; credential
        # material / full dumps are refused by the parser.
        if not filename.endswith(".zip"):
            raise HTTPException(
                status_code=400,
                detail="BloodHound import must be the collector .zip "
                       "(SharpHound or bloodhound-ce-python output)")
        from scanner.bloodhound_runner import (
            analyse_graph, build_graph, parse_bloodhound_zip,
            result_rows_for)
        try:
            parsed = parse_bloodhound_zip(data)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        if db is not None:
            # Refuses a ZIP whose domain is not configured (400
            # naming it) and re-checks the DC is private-LAN.
            _validate_bloodhound_target(db, parsed["domain"])
        graph = build_graph(parsed)
        analysis = analyse_graph(
            graph, [f"Q{i}" for i in range(1, 13)])
        rows = result_rows_for(parsed, analysis, scope="import",
                               ingest={"status": "import"})
        counts = {"emails": 0,
                  "hosts": parsed["counts"].get("computers", 0),
                  "ips": 0, "results": len(rows)}
        return rows, counts
    text = data.decode("utf-8", errors="replace")
    try:
        if slug == "harvester":
            from scanner.harvester_runner import (
                parse_harvester_json, parse_harvester_jsonl,
                parse_harvester_xml_pairs,
            )
            if filename.endswith(".jsonl"):
                rows, _summary = parse_harvester_jsonl(text)
            elif filename.endswith(".json"):
                rows = parse_harvester_json(text)
            elif filename.endswith(".xml"):
                rows = []
                import xml.etree.ElementTree as ET
                try:
                    root = ET.fromstring(text)
                except ET.ParseError as e:
                    raise HTTPException(status_code=400, detail=f"harvester XML is not valid XML: {e}")
                for el in root.findall("email"):
                    if el.text and el.text.strip():
                        rows.append({"kind": "email", "value": el.text.strip(), "source": None, "extra": {}})
                for el in root.findall("host"):
                    name_el = el.find("hostname")
                    name = (name_el.text or "").strip() if name_el is not None else (el.text or "").strip()
                    if name:
                        rows.append({"kind": "host", "value": name, "source": None, "extra": {}})
                pairs = parse_harvester_xml_pairs(text)
                for row in rows:
                    if row["kind"] == "host" and row["value"] in pairs:
                        rows.append({"kind": "ip", "value": pairs[row["value"]], "source": None,
                                     "extra": {"resolves_host": row["value"]}})
            else:
                raise HTTPException(status_code=400, detail="harvester import must be .json, .jsonl or .xml")
        elif slug == "amass":
            from scanner.amass_runner import parse_amass_txt
            rows = [{"kind": "host", "value": n, "source": "amass", "extra": {}}
                    for n in parse_amass_txt(text)]
        elif slug == "whatweb":
            from scanner.whatweb_runner import parse_whatweb_json
            try:
                plugins = parse_whatweb_json(text)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            rows = [{"kind": "technology",
                     "value": p["plugin"] + (f" {p['display']}" if p["display"] else ""),
                     "source": "whatweb",
                     "extra": {"plugin": p["plugin"], "values": p["values"]}}
                    for p in plugins]
        elif slug == "nikto":
            from scanner.nikto_runner import _first_clause, parse_nikto_xml
            try:
                _details, items = parse_nikto_xml(text)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            # Value must match the live runner (method + URI + first
            # clause of the description): three distinct header
            # findings share "GET /" and would otherwise collapse to
            # one row on import (found live 2026-11-29).
            rows = [{"kind": "finding",
                     "value": f"{i['method']} {i['uri']} — {_first_clause(i['description'])}",
                     "source": "nikto",
                     "extra": {"osvdbid": i["osvdbid"], "method": i["method"],
                               "description": i["description"]}}
                    for i in items]
        elif slug == "gobuster":
            from scanner.gobuster_runner import parse_gobuster_dir, parse_gobuster_dns
            # Mode comes from the import form (?mode=dns); default dir.
            rows = parse_gobuster_dns(text) if mode == "dns" else parse_gobuster_dir(text)
        elif slug == "ffuf":
            from scanner.ffuf_runner import parse_ffuf_json
            try:
                rows = parse_ffuf_json(text)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
        elif slug == "snmp":
            from scanner.snmp_runner import (
                parse_onesixtyone_output, parse_snmpwalk_output,
            )
            rows = []
            for hit in parse_onesixtyone_output(text):
                rows.append({"kind": "community", "value": hit["host"],
                             "source": "onesixtyone",
                             "extra": {"community_fingerprint": hit["community_fingerprint"],
                                       "is_default": hit["is_default"],
                                       "sysdescr": hit["sysdescr"]}})
            for w in parse_snmpwalk_output(text):
                rows.append({"kind": "oid", "value": w["oid"], "source": "snmpwalk",
                             "extra": {"name": w["name"], "value": w["value"]}})
            if not rows:
                raise HTTPException(status_code=400, detail="no SNMP results found in the file")
        elif slug == "prowler":
            from scanner.prowler_runner import parse_prowler_ocsf
            try:
                rows, _summary = parse_prowler_ocsf(text)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            if not rows:
                raise HTTPException(status_code=400, detail="no Prowler findings in the file")
        elif slug == "massdns":
            from scanner.massdns_runner import parse_massdns_ndjson, parse_massdns_simple
            try:
                if filename.endswith(".ndjson") or text.lstrip().startswith("{"):
                    rows, _summary = parse_massdns_ndjson(text)
                else:
                    rows, _summary = parse_massdns_simple(text)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            if not rows:
                raise HTTPException(status_code=400, detail="no massdns results in the file")
        elif slug == "subfinder":
            from scanner.subfinder_runner import parse_subfinder_json, parse_subfinder_txt
            try:
                if filename.endswith(".json"):
                    rows = parse_subfinder_json(text)
                else:
                    rows = parse_subfinder_txt(text)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
            if not rows:
                raise HTTPException(status_code=400, detail="no subfinder subdomains in the file")
        elif slug == "netexec":
            rows = _parse_netexec_import(filename, text)
        elif slug == "traceroute":
            from scanner.traceroute_runner import parse_traceroute_text
            try:
                rows = parse_traceroute_text(text)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
        else:
            raise HTTPException(status_code=400, detail=f"no import parser for {slug}")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"could not parse {filename}: {e}")
    counts = {"emails": sum(1 for r in rows if r["kind"] == "email"),
              "hosts": sum(1 for r in rows if r["kind"] in ("host",)),
              "ips": sum(1 for r in rows if r["kind"] == "ip"),
              "results": len(rows)}
    return rows, counts


def _enqueue_engine_run(slug: str, run_id: uuid.UUID, db: Session,
                        secrets: dict | None = None) -> str | None:
    """Enqueue worker.celery_app.run_<slug> (same pattern as
    scans._enqueue_scan: lazy import, log-but-never-silently-drop)."""
    import logging
    logger = logging.getLogger("mosnic.engines")
    try:
        from worker.celery_app import celery_app
        result = celery_app.send_task(
            f"worker.celery_app.run_{slug}",
            args=[str(run_id)], kwargs={"secrets": secrets} if secrets else {},
            queue="scans")
        task_id = getattr(result, "id", None)
        if task_id:
            model = engine_run_model(slug)
            run = db.query(model).filter(model.id == run_id).first()
            if run is not None:
                run.celery_task_id = task_id
                db.commit()
        return task_id
    except Exception:
        logger.exception("Failed to enqueue %s run %s", slug, run_id)
        return None


def _delete_run_rows(db: Session, run_model, result_model, run) -> None:
    """Delete a run and its stored result rows.

    The result tables declare FK ondelete="CASCADE" to their run
    table, but the run model has no ORM relationship to the results,
    so an ORM delete does not cascade in-process — it relies on the
    database FK. SQLite (the test DB) runs with FK enforcement off,
    so the rows would be orphaned there; deleting them explicitly
    makes the outcome identical on SQLite and Postgres.
    """
    db.query(result_model).filter(result_model.run_id == run.id).delete(
        synchronize_session=False)
    db.delete(run)


# Bulk delete by filter (1.10.1, same A1 pattern as devices/scans):
# the filter keys are the list endpoint's params (minus
# skip/limit) — status / search on the target, plus archived.
# 1.22.0: from/to narrow the bulk set to runs started in range.
_ENGINE_FILTER_KEYS = {"status", "search", "archived", "from", "to"}


def _filter_runs_query(db: Session, run_model, filt: dict, user=None):
    """Apply a bulk filter dict to a table-engine runs query.
    Archived defaults to False, matching the list endpoint.
    Owner-scoped (1.21.0) — a no-op for the superadmin-only bulk
    delete today, but the scope is applied here so the rule holds
    if the gate ever changes. Date-scoped (1.22.0): from/to filter
    run_model.created_at, exactly as the list endpoint does."""
    archived = filt.get("archived", False)
    if not isinstance(archived, bool):
        raise HTTPException(status_code=400, detail="filter.archived must be true or false")
    try:
        range_from, range_to = parse_range_params(filt.get("from"), filt.get("to"))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    q = db.query(run_model).filter(run_model.archived == archived)
    if user is not None:
        q = apply_owner_scope(q, run_model, db, user)
    if range_from is not None:
        q = q.filter(run_model.created_at >= range_from)
    if range_to is not None:
        q = q.filter(run_model.created_at < range_to)
    if filt.get("status"):
        q = q.filter(run_model.status == filt["status"])
    if filt.get("search"):
        like = f"%{filt['search']}%"
        q = q.filter(or_(
            cast(run_model.target, String).ilike(like),
            cast(run_model.status, String).ilike(like),
        ))
    return q


def _rename_run_endpoint(slug: str):
    """Give an engine's run-creation endpoint a per-slug __name__.

    slowapi keys its limits by module.function_name and every factory
    engine shares `create_run`, so the ten identical "20/minute"
    limits stacked into ~2 run-creations/min. The rename must run
    BEFORE @limiter.limit applies (decorators run bottom-up), so it
    sits directly above `def create_run`, under the limiter decorator.
    """
    def deco(fn):
        fn.__name__ = f"create_run_{slug}"
        return fn
    return deco


def create_engine_run(db: Session, slug: str, target: str, options: dict,
                      user, *, communities: list | None = None,
                      secrets: dict | None = None, enqueue: bool = True,
                      ip_address: str | None = None):
    """Create + enqueue one table-engine run WITHOUT an HTTP request
    (1.30.11 Master Scan, brief §1.3): the exact body of the factory's
    `create_run` endpoint, hoisted so the master-scan orchestrator
    can call the same validated path the API uses. The endpoint
    below is now a thin wrapper over this function — the validation,
    scope, concurrency cap, secret handling and enqueue are identical
    for a standalone run and a master-scan stage.

    `communities` is the caller's SNMP community list (snmp only);
    `secrets` overrides the derived transient Celery secrets when
    the caller already resolved them. Returns the run row.
    """
    _require_enabled(db, slug)
    target = str(target or "").strip()
    options = dict(options or {})
    # 1.32.0 NetExec: extract the typed-in credential BEFORE
    # validation/storage. It lives only in this local and in the
    # transient Celery task arg; _validate_options strips every
    # secret key from the options that reach the run row.
    netexec_credential = None
    if slug == "netexec":
        netexec_credential = _extract_netexec_credential(options)
    bloodhound_credential = None
    if slug == "bloodhound":
        bloodhound_credential = _extract_bloodhound_credential(options)
    if slug == "firewall":
        options["vendor"] = _resolve_firewall_vendor(db, target, options)
    options = _validate_options(
        slug, options, db, user=user,
        targets=(_split_host_list(target) if slug == "netexec"
                 else [target] if slug in ("bloodhound", "traceroute") else None))
    _validate_target(slug, target, options, db)
    _check_concurrency(db)
    # SNMP communities are secrets: they travel only as the
    # transient Celery task arg (never stored in the run row).
    if secrets is None and slug == "snmp":
        comms = [str(c) for c in (communities if isinstance(communities, list) else [])
                 if str(c).strip()]
        if not comms and not options.get("use_default_communities") \
                and not options.get("use_saved_communities"):
            raise HTTPException(status_code=400, detail="no SNMP community strings supplied")
        secrets = {"communities": comms} if comms else None
    if secrets is None and slug == "firewall":
        # 1.31.0: resolve the picked vendor's credential (explicit
        # run-form row first, else scoped resolver device > group >
        # engine > global) into transient Celery secrets. The secret
        # travels only as the task arg, never on the run row.
        from scanner.firewall_vendors import KIND_BY_VENDOR
        from ...models import Device as _Device
        from ...models import EngineCredential as _FwCred
        from ...services.credentials import (
            decrypt_credential as _decrypt,
            resolve_vault_credentials as _resolve_vault,
            snmp_communities_for_host as _snmp_comms)
        vendor = str(options.get("vendor") or "opnsense")
        kind = KIND_BY_VENDOR.get(vendor, "firewall_api")
        cred_id = str(options.get("credential_set_id") or "").strip()
        _row = None
        if cred_id:
            try:
                _row = db.query(_FwCred).filter(
                    _FwCred.id == uuid.UUID(cred_id)).first()
            except (ValueError, TypeError):
                _row = None
            if _row is None or _row.kind != kind:
                raise HTTPException(
                    status_code=400,
                    detail=f"firewall credential {cred_id!r} does not exist")
        else:
            device = (db.query(_Device).filter(_Device.ip == target).first()
                      or db.query(_Device).filter(_Device.hostname == target).first())
            rows = _resolve_vault(db, kind,
                                  device_id=device.id if device else None,
                                  engine="firewall")
            _row = rows[0] if rows else None
            if _row is not None:
                options["credential_name"] = _row.name
                options["credential_scope"] = getattr(_row, "scope", None) or "global"
        secrets = {}
        if _row is not None:
            _secret = _decrypt(_row)
            if not _secret:
                raise HTTPException(
                    status_code=400,
                    detail=f"credential '{_row.name}' has no usable "
                           "secret — re-enter it in Settings → Credentials")
            _ids = {str(k): str(v) for k, v in dict(_row.identifiers or {}).items()}
            secrets["firewall"] = {
                "vendor": vendor, "kind": kind,
                "username": str(_ids.get("username") or "").strip(),
                "secret": _secret, "identifiers": _ids,
                "base_url": str(_ids.get("base_url") or "").strip()}
            if vendor == "opnsense":
                # Legacy shape the OPNsense collector consumes.
                secrets["firewall_api"] = {
                    "api_key": str(_ids.get("username") or "").strip(),
                    "api_secret": _secret,
                    "base_url": str(_ids.get("base_url") or "").strip()}
        # SNMP/SSH fallback credentials via the scoped resolver.
        try:
            comms = _snmp_comms(db, host=target, engine="firewall")
            if comms:
                secrets["communities"] = comms
        except Exception:
            pass
        try:
            device = (db.query(_Device).filter(_Device.ip == target).first()
                      or db.query(_Device).filter(_Device.hostname == target).first())
            ssh_rows = _resolve_vault(db, "ssh_password",
                                      device_id=device.id if device else None,
                                      engine="firewall")
            if ssh_rows:
                _ssh_secret = _decrypt(ssh_rows[0])
                _ssh_user = str((ssh_rows[0].identifiers or {}).get("username") or "")
                if _ssh_secret and _ssh_user:
                    secrets["ssh_username"] = _ssh_user
                    secrets["ssh_password"] = _ssh_secret
        except Exception:
            pass
        if not secrets:
            secrets = None
    if slug == "netexec" and secrets is None:
        # Resolve the saved credential set server-side (vault kind
        # 'netexec'); the secret goes only into the task arg. A
        # typed-in password wins over the saved set's secret.
        cred = dict(netexec_credential or {})
        cred_id = str(options.get("credential_set_id") or "").strip()
        if cred_id:
            from ...models import EngineCredential as _NxCred
            from ...services.credentials import decrypt_credential as _decrypt
            try:
                _row = db.query(_NxCred).filter(
                    _NxCred.id == uuid.UUID(cred_id)).first()
            except (ValueError, TypeError):
                _row = None
            if _row is None or _row.kind != "netexec":
                raise HTTPException(
                    status_code=400,
                    detail=f"netexec credential {cred_id!r} does not exist")
            if not cred.get("password"):
                secret = _decrypt(_row)
                if not secret:
                    raise HTTPException(
                        status_code=400,
                        detail=f"credential '{_row.name}' has no usable "
                               "secret — re-enter it in Settings → Credentials")
                cred["password"] = secret
            _ids = dict(_row.identifiers or {})
            if not cred.get("username"):
                cred["username"] = str(_ids.get("username") or "").strip()
            if not cred.get("domain"):
                cred["domain"] = str(_ids.get("domain") or "").strip()
            if not cred.get("local_auth"):
                _la = _ids.get("local_auth")
                cred["local_auth"] = _la is True or str(_la).strip().lower() in (
                    "true", "1", "yes")
            cred["credential_set_id"] = cred_id
            cred["credential_name"] = _row.name
        if any(cred.get(k) for k in
               ("username", "password", "spray_passwords")):
            secrets = {"netexec_credential": cred}
    if slug == "bloodhound" and secrets is None:
        # Resolve the saved credential set server-side (vault kind
        # 'bloodhound' only): explicit pick first, else the domain
        # row's saved set (the Master Scan R20 path — no credential
        # ever rides in a master plan). Typed-in password wins.
        cred = dict(bloodhound_credential or {})
        cred_id = str(options.get("credential_set_id") or "").strip()
        if not cred_id:
            domain_row = _bloodhound_domain_row(db, target.lower())
            if domain_row is not None and domain_row.credential_set_id:
                cred_id = str(domain_row.credential_set_id)
                options["credential_set_id"] = cred_id
        if cred_id:
            from ...models import EngineCredential as _BhCred
            from ...services.credentials import decrypt_credential as _decrypt
            try:
                _row = db.query(_BhCred).filter(
                    _BhCred.id == uuid.UUID(cred_id)).first()
            except (ValueError, TypeError):
                _row = None
            if _row is None or _row.kind != "bloodhound":
                raise HTTPException(
                    status_code=400,
                    detail=f"bloodhound credential {cred_id!r} does "
                           "not exist")
            if not cred.get("password"):
                secret = _decrypt(_row)
                if not secret:
                    raise HTTPException(
                        status_code=400,
                        detail=f"credential '{_row.name}' has no "
                               "usable secret — re-enter it in "
                               "Settings → Credentials")
                cred["password"] = secret
            _ids = dict(_row.identifiers or {})
            if not cred.get("username"):
                cred["username"] = str(_ids.get("username") or "").strip()
            cred["credential_set_id"] = cred_id
            cred["credential_name"] = _row.name
            options["credential_name"] = _row.name
        if not cred.get("username") or not cred.get("password"):
            raise HTTPException(
                status_code=400,
                detail="BloodHound collect needs a read-only domain "
                       "login — type one in or pick a saved "
                       "BloodHound credential set for this domain")
        secrets = {"bloodhound_credential": cred}
    run = run_model_for(slug)(target=target, options=_strip_secret_keys(options), status="pending",
                              created_by=getattr(user, "id", None))
    db.add(run)
    db.commit()
    db.refresh(run)
    _audit_desc = f"{ENGINE_SPECS[slug]['label']} run {run.id} for {target}"
    if slug == "bloodhound":
        # Scope + questions + confirmation are audited (brief
        # §3.2); the credential never is.
        _audit_desc += (
            f" (scope {options.get('scope')}, questions "
            f"{','.join(options.get('questions') or [])}, "
            f"confirmed {bool(options.get('bloodhound_confirmed'))})")
    if slug == "traceroute":
        _audit_desc += f" ({options.get('probe_type')} to {options.get('destination_ip')}, scope {options.get('destination_scope')}, public confirmed {bool(options.get('public_confirmed'))})"
    if slug == "netexec":
        # Tier + presets + confirmation are audited (brief §3.2);
        # the credential never is.
        _audit_desc += (
            f" (tier {options.get('tier')}, presets "
            f"{','.join(options.get('presets') or []) or 'default'}, "
            f"confirmed {bool(options.get('netexec_confirmed'))})")
    audit_svc.write_audit(db, action=f"{slug}_run_created", component=slug,
                          description=_audit_desc,
                          user=user, ip_address=ip_address)
    if enqueue:
        _enqueue_engine_run(slug, run.id, db, secrets=secrets)
    return run


def run_model_for(slug: str):
    """The run-table model class for a table engine."""
    return engine_run_model(slug)


def make_engine_router(slug: str) -> APIRouter:
    spec = ENGINE_SPECS[slug]
    label = spec["label"]
    router = APIRouter()
    run_model = engine_run_model(slug)
    result_model = engine_result_model(slug)
    base = f"/{slug}"

    @router.post(f"{base}/runs", status_code=201)
    @limiter.limit("20/minute")
    @_rename_run_endpoint(slug)
    def create_run(payload: dict, request: Request,
                   db: Session = Depends(get_db),
                   user=Depends(require_permission(f"{slug}.run"))):
        # 1.30.11: the body lives in create_engine_run() above so the
        # master-scan orchestrator can reuse this exact path.
        run = create_engine_run(
            db, slug, str(payload.get("target") or "").strip(),
            payload.get("options") or {}, user,
            communities=payload.get("communities"),
            ip_address=request.client.host if request.client else None)
        return _run_out(run, user.username)

    @router.post(f"{base}/runs/validate")
    def validate_run_targets(payload: dict,
                             db: Session = Depends(get_db),
                             user=Depends(get_current_user)):
        """Dry-run target validation for a table engine (1.17.4).

        Same contract as the scan-engine validate (any authenticated
        role, no run created): the posted lines are checked with this
        engine's rules and the verdict comes back as accepted +
        rejected lines with per-line reasons — the shape the engine
        page's watchlist "Add selected" consumes. Prowler takes no
        list, so it refuses with 400 here as on the upload endpoint.
        """
        _require_enabled(db, slug)
        targets = [str(t).strip() for t in (payload.get("targets") or [])
                   if str(t).strip()]
        options = payload.get("options") or {}
        mode = str(options.get("mode") or "dir")
        from ...services.watchlist import (
            parse_target_lines, validate_target_lines_for_engine)
        lines = parse_target_lines("\n".join(targets))
        try:
            return validate_target_lines_for_engine(
                lines, slug, user=user, db=db, mode=mode)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    @router.get(f"{base}/runs")
    def list_runs(response: Response,
                  archived: bool = Query(False),
                  owner: str | None = Query(None, description="Superadmin only: a user id, or 'mine' for the caller's own runs. Ignored for anyone else"),
                  from_: str | None = Query(None, alias="from", description="Only runs started at or after this ISO 8601 UTC time"),
                  to: str | None = Query(None, description="Only runs started before this ISO 8601 UTC time"),
                  destination: str | None = Query(None),
                  ip: str | None = Query(None),
                  subnet: str | None = Query(None),
                  protocol: str | None = Query(None),
                  status: str | None = Query(None),
                  reached: str | None = Query(None),
                  asn: str | None = Query(None),
                  isp: str | None = Query(None),
                  country: str | None = Query(None),
                  city: str | None = Query(None),
                  keyword: str | None = Query(None),
                  search: str | None = Query(None),
                  min_loss: str | None = Query(None),
                  max_loss: str | None = Query(None),
                  min_latency: str | None = Query(None),
                  max_latency: str | None = Query(None),
                  hop_scope: str | None = Query(None),
                  destination_only: str | None = Query(None),
                  skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                  db: Session = Depends(get_db),
                  user=Depends(require_permission(f"{slug}.view"))):
        _require_enabled(db, slug)
        try:
            range_from, range_to = parse_range_params(from_, to)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        # Visual traceroute filters: validated, traceroute-only. Other
        # engines refuse them loudly instead of silently ignoring.
        raw_filters = {
            "destination": destination, "ip": ip, "subnet": subnet,
            "protocol": protocol, "status": status, "reached": reached,
            "asn": asn, "isp": isp, "country": country, "city": city,
            "keyword": keyword, "search": search, "min_loss": min_loss,
            "max_loss": max_loss, "min_latency": min_latency,
            "max_latency": max_latency, "hop_scope": hop_scope,
            "destination_only": destination_only}
        filters = None
        if any(v is not None and str(v).strip() != ""
               for v in raw_filters.values()):
            if slug != "traceroute":
                raise HTTPException(
                    status_code=400,
                    detail="destination/IP/ISP/hop filters are only "
                           "available on Traceroute runs")
            from ...services.traceroute_path import parse_filters
            try:
                filters = parse_filters(raw_filters)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
        q = apply_owner_scope(
            db.query(run_model).filter(run_model.archived == archived),
            run_model, db, user)
        q = apply_owner_param(q, run_model, db, user, owner)
        if range_from is not None:
            q = q.filter(run_model.created_at >= range_from)
        if range_to is not None:
            q = q.filter(run_model.created_at < range_to)
        if filters is None:
            total = q.count()
            rows = q.order_by(run_model.created_at.desc()).offset(skip).limit(limit).all()
        else:
            if filters.get("status"):
                q = q.filter(run_model.status == filters["status"])
            # Bounded candidate scan (traceroute history is small):
            # newest 2000 owner-scoped runs, hop extras fetched in one
            # query only when hop criteria need them, then exact
            # in-Python matching and pagination.
            candidates = (q.order_by(run_model.created_at.desc())
                          .limit(2000).all())
            from ...services.traceroute_path import (
                has_hop_criteria, run_matches)
            hops_by_run = {}
            if has_hop_criteria(filters) or filters.get("keyword") \
                    or filters.get("reached") is not None:
                ids = [r.id for r in candidates]
                if ids:
                    for run_id, extra in db.query(
                            result_model.run_id, result_model.extra).filter(
                            result_model.run_id.in_(ids),
                            result_model.kind == "hop").all():
                        hops_by_run.setdefault(run_id, []).append(extra or {})
            matched = [r for r in candidates
                       if run_matches(r, hops_by_run.get(r.id, []), filters)]
            total = len(matched)
            rows = matched[skip:skip + limit]
            if len(candidates) >= 2000:
                response.headers["X-Filter-Scan-Capped"] = "2000"
        response.headers["X-Total-Count"] = str(total)
        names = owner_usernames(db, [r.created_by for r in rows])
        return [_run_out(r, owner_display(names, r.created_by)) for r in rows]

    @router.post(f"{base}/runs/bulk-delete")
    def bulk_delete_runs(payload: BulkActionIn, request: Request,
                         db: Session = Depends(get_db),
                         user=Depends(require_permission(f"{slug}.delete"))):
        """Bulk delete runs (1.10.1): the devices/scans A1 pattern —
        {slug}.delete plus superadmin-only, ids or filter mode via
        resolve_bulk_action, BULK_MAX cap, one audit entry. Pending/
        running runs are skipped with a per-id reason (same refusal
        as the single delete — cancel first), never deleted
        mid-flight; unknown ids are skipped as "not found"."""
        require_superadmin(db, user)
        mode, ids, filt = resolve_bulk_action(payload, delete=True,
                                              allowed_filter_keys=_ENGINE_FILTER_KEYS)
        if mode == "noop":
            return {"deleted": 0, "ids": [], "skipped": []}
        if mode == "filter":
            q = _filter_runs_query(db, run_model, filt, user)
            total = q.count()
            if total > BULK_MAX:
                raise HTTPException(
                    status_code=400,
                    detail=f"Bulk operations are capped at {BULK_MAX} rows per call "
                           f"({total} runs match this filter) — refine the filter")
            done, skipped = [], []
            for run in q.limit(BULK_MAX).all():
                if run.status in ("pending", "running"):
                    skipped.append({"id": str(run.id),
                                    "reason": f"run is {run.status} — cancel the run first"})
                    continue
                _delete_run_rows(db, run_model, result_model, run)
                done.append(str(run.id))
            db.commit()
            audit_svc.write_audit(db, action=f"{slug}_runs_bulk_deleted", component=slug,
                                  description=f"Bulk-deleted {len(done)} {label} run(s) "
                                              f"matching filter {describe_filter(filt)}"
                                              + (f" (skipped {len(skipped)} running/pending)"
                                                 if skipped else ""),
                                  user=user,
                                  ip_address=request.client.host if request.client else None)
            return {"deleted": len(done), "ids": done, "skipped": skipped,
                    "scope": "filter", "matched": total, "filter": filt}
        done, skipped = [], []
        for rid in ids:
            run = db.query(run_model).filter(run_model.id == rid).first()
            if not run:
                skipped.append({"id": str(rid), "reason": "not found"})
                continue
            if run.status in ("pending", "running"):
                skipped.append({"id": str(rid),
                                "reason": f"run is {run.status} — cancel the run first"})
                continue
            _delete_run_rows(db, run_model, result_model, run)
            done.append(str(rid))
        db.commit()
        audit_svc.write_audit(db, action=f"{slug}_runs_bulk_deleted", component=slug,
                              description=f"Bulk-deleted {len(done)} {label} run(s): "
                                          f"{describe_ids(done)}"
                                          + (f" (skipped {len(skipped)})" if skipped else ""),
                              user=user,
                              ip_address=request.client.host if request.client else None)
        return {"deleted": len(done), "ids": done, "skipped": skipped, "scope": "ids"}

    @router.get(f"{base}/runs/{{run_id}}")
    def get_run(run_id: uuid.UUID, db: Session = Depends(get_db),
                user=Depends(require_permission(f"{slug}.view"))):
        _require_enabled(db, slug)
        run = db.query(run_model).filter(run_model.id == run_id).first()
        require_visible(db, run, user, detail="Run not found")
        return _run_out_for(db, run)

    @router.post(f"{base}/runs/{{run_id}}/cancel")
    def cancel_run_endpoint(run_id: uuid.UUID, request: Request,
                            db: Session = Depends(get_db),
                            user=Depends(require_permission(f"{slug}.cancel"))):
        _require_enabled(db, slug)
        run = db.query(run_model).filter(run_model.id == run_id).first()
        require_visible(db, run, user, detail="Run not found")
        if run.status in ("completed", "failed", "cancelled"):
            raise HTTPException(status_code=400, detail=f"Run already {run.status}")
        if run.celery_task_id:
            try:
                from worker.celery_app import celery_app
                celery_app.control.revoke(run.celery_task_id, terminate=False)
            except Exception:
                pass
        run.status = "cancelled"
        run.stage = "cancelled"
        run.ended_at = datetime.utcnow()
        if run.started_at:
            run.elapsed_seconds = (run.ended_at - run.started_at).total_seconds()
        db.commit()
        audit_svc.write_audit(db, action=f"{slug}_run_cancelled", component=slug,
                              description=f"{label} run {run.id} cancelled", user=user,
                              ip_address=request.client.host if request.client else None)
        return {"status": "cancelled", "id": str(run_id)}

    @router.post(f"{base}/runs/{{run_id}}/archive")
    def archive_run(run_id: uuid.UUID, request: Request,
                    db: Session = Depends(get_db),
                    user=Depends(require_permission(f"{slug}.archive"))):
        run = db.query(run_model).filter(run_model.id == run_id).first()
        require_visible(db, run, user, detail="Run not found")
        run.archived = True
        run.archived_at = datetime.utcnow()
        db.commit()
        return _run_out_for(db, run)

    @router.post(f"{base}/runs/{{run_id}}/restore")
    def restore_run(run_id: uuid.UUID, request: Request,
                    db: Session = Depends(get_db),
                    user=Depends(require_permission(f"{slug}.archive"))):
        run = db.query(run_model).filter(run_model.id == run_id).first()
        require_visible(db, run, user, detail="Run not found")
        run.archived = False
        run.archived_at = None
        db.commit()
        return _run_out_for(db, run)

    @router.delete(f"{base}/runs/{{run_id}}")
    def delete_run(run_id: uuid.UUID, request: Request,
                   db: Session = Depends(get_db),
                   user=Depends(require_permission(f"{slug}.delete"))):
        run = db.query(run_model).filter(run_model.id == run_id).first()
        require_visible(db, run, user, detail="Run not found")
        if run.status in ("pending", "running"):
            raise HTTPException(status_code=400,
                                detail="Cancel the run first — running/pending runs cannot be deleted")
        _delete_run_rows(db, run_model, result_model, run)
        db.commit()
        audit_svc.write_audit(db, action=f"{slug}_run_deleted", component=slug,
                              description=f"{label} run {run.id} deleted", user=user,
                              ip_address=request.client.host if request.client else None)
        return {"status": "deleted", "id": str(run_id)}

    @router.get(f"{base}/runs/{{run_id}}/results")
    def list_results(run_id: uuid.UUID, response: Response,
                     kind: str | None = Query(None),
                     source: str | None = Query(None),
                     search: str | None = Query(None),
                     skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                     db: Session = Depends(get_db),
                     user=Depends(require_permission(f"{slug}.view"))):
        _require_enabled(db, slug)
        run = db.query(run_model).filter(run_model.id == run_id).first()
        require_visible(db, run, user, detail="Run not found")
        q = db.query(result_model).filter(result_model.run_id == run_id)
        if kind:
            q = q.filter(result_model.kind == kind)
        if source:
            q = q.filter(result_model.source == source)
        if search:
            like = f"%{search}%"
            clauses = [cast(result_model.value, String).ilike(like),
                       cast(result_model.source, String).ilike(like)]
            if slug in ("prowler", "massdns", "netexec", "bloodhound"):
                # Prowler: check_id/resource are in `value`, but the
                # account id and title live in `extra`; massdns: the
                # answer IPs live in `extra.answers`. The search must
                # cover those too (the IP/FQDN search story for these
                # engines — brief §2).
                clauses.append(cast(result_model.extra, String).ilike(like))
            q = q.filter(or_(*clauses))
        if slug == "bloodhound" and not _bloodhound_can_see_sensitive(user):
            # Junior view: facts answers only. Sensitive rows are
            # filtered before counting so pagination stays honest.
            all_rows = _filter_bloodhound_rows(
                q.order_by(result_model.value, result_model.id).all(),
                user)
            total = len(all_rows)
            response.headers["X-Total-Count"] = str(total)
            page = all_rows[skip:skip + limit]
            return [{**_result_out(r),
                     "extra": _sanitize_bloodhound_extra(r.extra)}
                    for r in page]
        total = q.count()
        # Deterministic order: `value` alone is NOT a total order —
        # many rows share a value (same host/IP from several sources),
        # and Postgres re-orders ties between LIMIT/OFFSET queries, so
        # a row could appear on two pages and another be skipped
        # entirely (found live 2026-11-29: harvester run 659c4c61, one
        # row duplicated across the page 1/2 boundary at 549 rows).
        # The id tiebreaker makes paging stable.
        rows = q.order_by(result_model.value, result_model.id).offset(skip).limit(limit).all()
        response.headers["X-Total-Count"] = str(total)
        if slug == "bloodhound":
            return [{**_result_out(r),
                     "extra": _sanitize_bloodhound_extra(r.extra)}
                    for r in rows]
        return [_result_out(r) for r in rows]

    @router.get(f"{base}/runs/{{run_id}}/graph")
    def get_graph(run_id: uuid.UUID,
                  limit: int = Query(200, ge=1, le=1000),
                  db: Session = Depends(get_db),
                  user=Depends(require_permission(f"{slug}.view"))):
        _require_enabled(db, slug)
        run = db.query(run_model).filter(run_model.id == run_id).first()
        require_visible(db, run, user, detail="Run not found")
        rows = db.query(result_model).filter(result_model.run_id == run_id).all()
        if slug == "bloodhound":
            rows = _filter_bloodhound_rows(rows, user)
        graph = build_engine_graph(slug, run, rows, db=db)
        if limit != 200:
            graph["truncated"] = graph["total_nodes"] > limit
            graph["nodes"] = graph["nodes"][:limit]
            keep = {n["id"] for n in graph["nodes"]}
            graph["edges"] = [e for e in graph["edges"]
                              if e["from"] in keep and e["to"] in keep]
        return graph

    @router.get(f"{base}/runs/{{run_id}}/export")
    def export_run(run_id: uuid.UUID, format: str = Query("csv"),
                   db: Session = Depends(get_db),
                   user=Depends(require_permission(f"{slug}.export"))):
        _require_enabled(db, slug)
        run = db.query(run_model).filter(run_model.id == run_id).first()
        require_visible(db, run, user, detail="Run not found")
        rows = db.query(result_model).filter(
            result_model.run_id == run_id).order_by(result_model.value).all()
        if format == "json":
            if slug == "bloodhound":
                # Safe export: top answers/paths only (stored that
                # way), no drift snapshot, no credential, no full
                # directory dump.
                return {"run_id": str(run.id), "engine": slug,
                        "target": run.target, "status": run.status,
                        "results": [
                            {**_result_out(r),
                             "extra": _sanitize_bloodhound_extra(r.extra)}
                            for r in rows]}
            return {"run_id": str(run.id), "engine": slug, "target": run.target,
                    "status": run.status,
                    "results": [_result_out(r) for r in rows]}
        if format != "csv":
            raise HTTPException(status_code=400, detail="format must be csv or json")
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=["kind", "value", "source", "run_id", "target", "created_at"])
        writer.writeheader()
        for r in rows:
            writer.writerow({"kind": r.kind, "value": r.value, "source": r.source or "",
                             "run_id": str(run.id), "target": run.target,
                             "created_at": r.created_at.isoformat() if r.created_at else ""})
        return Response(content=buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition":
                                 f"attachment; filename={slug}-{run_id}.csv"})

    @router.post(f"{base}/import", status_code=201)
    async def import_file(request: Request, file: UploadFile = File(...),
                          db: Session = Depends(get_db),
                          user=Depends(require_permission(f"{slug}.import"))):
        _require_enabled(db, slug)
        data = await file.read()
        if len(data) > MAX_IMPORT_BYTES:
            raise HTTPException(status_code=400, detail="import file is too large (max 10 MB)")
        if not data.strip():
            raise HTTPException(status_code=400, detail="import file is empty")
        filename = (file.filename or "").lower()
        rows, counts = _parse_import(slug, filename, data,
                                     mode=str(request.query_params.get("mode") or "dir"),
                                     db=db)
        if len(rows) > MAX_IMPORT_ROWS:
            raise HTTPException(status_code=400,
                                detail=f"import has {len(rows)} rows, over the {MAX_IMPORT_ROWS} import limit")
        # Scope applies to imports too: every IP in the file is checked.
        ips = [r["value"] for r in rows if r["kind"] == "ip"]
        ips += [r["extra"].get("ip") for r in rows if isinstance(r.get("extra"), dict)
                and r["extra"].get("ip")]
        # massdns: the resolved answers live in extra.answers.
        for r in rows:
            if isinstance(r.get("extra"), dict):
                for ans in r["extra"].get("answers") or []:
                    if isinstance(ans, str) and ans:
                        ips.append(ans)
        ips = [ip for ip in ips if ip]
        if ips:
            try:
                enforce(ips, db=db)
            except TargetValidationError as e:
                raise HTTPException(status_code=400, detail=f"import refused: {e}")
        # subfinder: scope is enforced on every NAME in the file —
        # a name outside the user's domains is refused, naming it.
        if slug == "subfinder":
            names = sorted({r["value"] for r in rows if r["kind"] == "host"})
            if names:
                try:
                    enforce(names, db=db)
                except TargetValidationError as e:
                    raise HTTPException(status_code=400, detail=f"import refused: {e}")
        if slug == "netexec":
            # Scope enforced on every host in the log (brief §2.6):
            # a host outside the allowlist refuses the whole import.
            hosts = sorted({
                str((r.get("extra") or {}).get("host") or r["value"])
                for r in rows if r["kind"] == "host"})
            hosts += sorted({
                str((r.get("extra") or {}).get("host"))
                for r in rows
                if isinstance(r.get("extra"), dict)
                and (r.get("extra") or {}).get("host")})
            for host in sorted(set(hosts)):
                try:
                    enforce([host], db=db)
                except TargetValidationError as e:
                    raise HTTPException(
                        status_code=400,
                        detail=f"import refused: host {host} is out of "
                               f"scope ({e})")
        target = str(request.query_params.get("target") or "") or rows[0]["value"] if rows else ""
        import_options = {"sources": ["import"]}
        if slug == "bloodhound":
            # Target is the ZIP's domain (already checked against
            # the domains table); a mismatched ?target= refuses.
            domain_row_value = next(
                (r["value"] for r in rows if r["kind"] == "domain"), "")
            if target and target.lower() != domain_row_value.lower():
                raise HTTPException(
                    status_code=400,
                    detail=f"import ZIP is for domain "
                           f"{domain_row_value!r}, not {target!r}")
            target = domain_row_value
            import_options = {"sources": ["import"], "scope": "import",
                              "questions": [f"Q{i}" for i in range(1, 13)]}
            # Ingest into CE when it is configured (compose always
            # configures it): fail loud if CE refuses, never fake
            # the graph update. Unconfigured (tests/dev) records
            # the import as local-only in the domain row.
            import os as _os
            if _os.environ.get("BLOODHOUND_API_URL") and \
                    _os.environ.get("BLOODHOUND_ADMIN_PASSWORD"):
                from scanner.bloodhound_runner import (
                    BloodhoundCEUnavailable, upload_to_bloodhound_ce)
                try:
                    ingest = upload_to_bloodhound_ce(
                        data, filename=filename)
                except BloodhoundCEUnavailable as e:
                    raise HTTPException(status_code=502, detail=str(e))
                for r in rows:
                    if r["kind"] == "domain":
                        r["extra"] = {**(r.get("extra") or {}),
                                      "ingest": ingest}
        if slug == "prowler" and not request.query_params.get("target"):
            # The run target is provider:account, read from the
            # file's cloud.account.uid (or the import form) — never
            # the first finding's "check :: resource" value.
            first_extra = rows[0].get("extra") or {} if rows else {}
            account = first_extra.get("account_id") or ""
            provider = first_extra.get("provider") or ""
            if provider and account:
                target = f"{provider}:{account}"
        run = run_model(target=target or "import", options=import_options,
                        status="completed", created_by=user.id,
                        started_at=datetime.utcnow(), ended_at=datetime.utcnow())
        run.emails_found = counts["emails"]
        run.hosts_found = counts["hosts"]
        run.ips_found = counts["ips"]
        run.results_count = counts["results"]
        db.add(run)
        db.commit()
        db.refresh(run)
        from scanner.engine_common import store_results
        stored = store_results(db, run, rows, result_model)
        # results_count must reflect rows actually stored (dedup can
        # drop exact duplicates) — not the parsed count (found live
        # 2026-11-29: Nikto import said 6, stored 4).
        if stored != run.results_count:
            run.results_count = stored
            db.commit()
        if slug == "bloodhound":
            # Mirror findings into vulnerability_findings like a
            # collect run (source bloodhound, no CVE/CVSS).
            from scanner.engine_common import store_findings_for_engine
            finding_rows = []
            for r in rows:
                if r["kind"] != "finding":
                    continue
                extra = dict(r.get("extra") or {})
                finding_rows.append({
                    "template_id": extra.get("template_id"),
                    "severity": extra.get("severity"),
                    "host": r["value"], "name": extra.get("name"),
                    "plain_summary": extra.get("plain_summary"),
                    "description": extra.get("plain_summary"),
                    "remediation": extra.get("remediation")})
            if finding_rows:
                store_findings_for_engine(
                    db, finding_rows, "bloodhound",
                    engine_run_id=run.id)
        audit_svc.write_audit(db, action=f"{slug}_imported", component=slug,
                              description=f"{label} import {filename}: {len(rows)} rows",
                              user=user,
                              ip_address=request.client.host if request.client else None)
        return _run_out(run, user.username)

    if slug in ("harvester", "amass", "subfinder", "netexec"):
        @router.post(f"{base}/runs/{{run_id}}/hosts/{{host}}/scan", status_code=201)
        def handoff_scan(run_id: uuid.UUID, host: str, request: Request,
                         db: Session = Depends(get_db),
                         user=Depends(require_permission(f"{slug}.run"))):
            """One-click Nmap scan of a discovered host's resolved IP."""
            _require_enabled(db, slug)
            run = db.query(run_model).filter(run_model.id == run_id).first()
            require_visible(db, run, user, detail="Run not found")
            if not has_permission(user, "scans.create"):
                raise HTTPException(status_code=403, detail="Requires permission 'scans.create'")
            rows = db.query(result_model).filter(
                result_model.run_id == run_id, result_model.kind == "host",
                result_model.value == host).all()
            ips: list[str] = []
            for row in rows:
                ips.extend((row.extra or {}).get("ips") or [])
                if slug == "netexec":
                    # NetExec host rows carry the host in value /
                    # extra.host (extra.ip when it is an IP).
                    for cand in ((row.extra or {}).get("ip"),
                                 (row.extra or {}).get("host"),
                                 row.value):
                        if cand:
                            ips.append(str(cand))
            # Plus any ip row whose extra says it resolves from this host.
            for row in db.query(result_model).filter(
                    result_model.run_id == run_id, result_model.kind == "ip").all():
                if (row.extra or {}).get("resolves_host") == host:
                    ips.append(row.value)
            ips = sorted(set(ips))
            if not ips:
                raise HTTPException(status_code=400,
                                    detail=f"no resolved IP for {host} — resolve it first "
                                           f"(subfinder: 'Resolve with massdns'; "
                                           f"theHarvester/Amass: run with DNS lookup)")
            try:
                scan = create_nmap_scan_for_ips(db, user, ips)
            except TargetValidationError as e:
                raise HTTPException(status_code=400, detail=str(e))
            return {"scan_id": str(scan.id), "targets": ips}

        @router.post(f"{base}/runs/{{run_id}}/add-to-inventory")
        def add_to_inventory(run_id: uuid.UUID, request: Request,
                             db: Session = Depends(get_db),
                             user=Depends(require_permission(f"{slug}.run"))):
            """Add resolved host/IP pairs to the inventory (untrusted,
            rogue notification suppressed — see engine_graph)."""
            _require_enabled(db, slug)
            run = db.query(run_model).filter(run_model.id == run_id).first()
            require_visible(db, run, user, detail="Run not found")
            pairs: list[tuple[str, str | None]] = []
            for row in db.query(result_model).filter(
                    result_model.run_id == run_id, result_model.kind == "host").all():
                ips = (row.extra or {}).get("ips") or []
                for ip in ips:
                    pairs.append((row.value, ip))
                if slug == "netexec":
                    extra = row.extra or {}
                    ip = extra.get("ip") or extra.get("host") or row.value
                    pairs.append((extra.get("hostname") or extra.get("name")
                                  or row.value, str(ip) if ip else None))
            for row in db.query(result_model).filter(
                    result_model.run_id == run_id, result_model.kind == "ip").all():
                host = (row.extra or {}).get("resolves_host")
                if host:
                    pairs.append((host, row.value))
            count = add_engine_hosts_to_inventory(db, pairs)
            return {"added": count, "note": (
                f"{count} external host(s) added to the inventory as "
                "untrusted (not LAN devices) — rogue-device alerts were "
                "not raised for these.")}

    if slug == "subfinder":
        @router.post(f"{base}/runs/{{run_id}}/resolve-with-massdns", status_code=201)
        def resolve_with_massdns(run_id: uuid.UUID, request: Request,
                                 db: Session = Depends(get_db),
                                 user=Depends(require_permission(f"{slug}.run"))):
            """Hand the run's discovered subdomains to massdns for bulk
            resolution (the Master Scan R16 step, available standalone
            too). The massdns run's target is the deduplicated host
            list; its own results then feed the Nmap handoff."""
            _require_enabled(db, slug)
            if not _engine_enabled(db, "massdns"):
                raise HTTPException(status_code=403,
                                    detail="massdns is disabled — enable it in Settings first")
            if not has_permission(user, "massdns.run"):
                raise HTTPException(status_code=403, detail="Requires permission 'massdns.run'")
            run = db.query(run_model).filter(run_model.id == run_id).first()
            require_visible(db, run, user, detail="Run not found")
            hosts = sorted({r.value for r in db.query(result_model).filter(
                result_model.run_id == run_id, result_model.kind == "host").all()})
            if not hosts:
                raise HTTPException(status_code=400, detail="this subfinder run found no subdomains to resolve")
            if len(hosts) > 10000:
                raise HTTPException(status_code=400,
                                    detail=f"massdns takes at most 10,000 names per run ({len(hosts)} found)")
            _check_concurrency(db)
            massdns_run_model = engine_run_model("massdns")
            mrun = massdns_run_model(target="\n".join(hosts),
                                     options={"record_types": ["A", "AAAA"],
                                              "resolvers": "system",
                                              "source_run_id": str(run.id),
                                              "source_engine": "subfinder"},
                                     status="pending", created_by=user.id)
            db.add(mrun)
            db.commit()
            db.refresh(mrun)
            audit_svc.write_audit(db, action="massdns_run_created", component="massdns",
                                  description=f"massdns run {mrun.id} resolving "
                                              f"{len(hosts)} subfinder host(s) from run {run.id}",
                                  user=user,
                                  ip_address=request.client.host if request.client else None)
            _enqueue_engine_run("massdns", mrun.id, db)
            return {"massdns_run_id": str(mrun.id), "hosts": len(hosts)}

    if slug == "massdns":
        @router.post(f"{base}/runs/{{run_id}}/add-to-inventory")
        def massdns_add_to_inventory(run_id: uuid.UUID, request: Request,
                                     db: Session = Depends(get_db),
                                     user=Depends(require_permission(f"{slug}.run"))):
            """Add resolved (name, IP) pairs to the inventory (untrusted,
            rogue notification suppressed — see engine_graph)."""
            _require_enabled(db, slug)
            run = db.query(run_model).filter(run_model.id == run_id).first()
            require_visible(db, run, user, detail="Run not found")
            pairs: list[tuple[str, str | None]] = []
            for row in db.query(result_model).filter(
                    result_model.run_id == run_id,
                    result_model.kind.in_(("a", "aaaa"))).all():
                for ip in (row.extra or {}).get("answers") or []:
                    pairs.append((row.value, ip))
            count = add_engine_hosts_to_inventory(db, pairs)
            return {"added": count, "note": (
                f"{count} external host(s) added to the inventory as "
                "untrusted (not LAN devices) — rogue-device alerts were "
                "not raised for these.")}

        @router.post(f"{base}/runs/{{run_id}}/hosts/{{host}}/scan", status_code=201)
        def massdns_handoff_scan(run_id: uuid.UUID, host: str, request: Request,
                                 db: Session = Depends(get_db),
                                 user=Depends(require_permission(f"{slug}.run"))):
            """One-click Nmap scan of a resolved name's answer IPs."""
            _require_enabled(db, slug)
            run = db.query(run_model).filter(run_model.id == run_id).first()
            require_visible(db, run, user, detail="Run not found")
            if not has_permission(user, "scans.create"):
                raise HTTPException(status_code=403, detail="Requires permission 'scans.create'")
            ips: list[str] = []
            for row in db.query(result_model).filter(
                    result_model.run_id == run_id, result_model.value == host,
                    result_model.kind.in_(("a", "aaaa"))).all():
                ips.extend((row.extra or {}).get("answers") or [])
            ips = sorted(set(ips))
            if not ips:
                raise HTTPException(status_code=400,
                                    detail=f"no resolved IP for {host} in this massdns run")
            try:
                scan = create_nmap_scan_for_ips(db, user, ips)
            except TargetValidationError as e:
                raise HTTPException(status_code=400, detail=str(e))
            return {"scan_id": str(scan.id), "targets": ips}

    if slug in ("gobuster", "ffuf"):
        @router.get(f"{base}/wordlists")
        def list_wordlists(db: Session = Depends(get_db),
                           user=Depends(require_permission(f"{slug}.view"))):
            from scanner.gobuster_runner import default_wordlist, wordlist_dir
            out = []
            seen: set[str] = set()
            for path in (default_wordlist("dir"), default_wordlist("dns")):
                if path.exists() and path.name not in seen:
                    seen.add(path.name)
                    out.append({"name": path.name, "lines": len(path.read_text().splitlines()),
                                "size": path.stat().st_size, "builtin": True})
            wd = wordlist_dir()
            if wd.exists():
                for path in sorted(wd.glob("*.txt")):
                    if path.name not in seen:
                        seen.add(path.name)
                        out.append({"name": path.name,
                                    "lines": len(path.read_text(errors="replace").splitlines()),
                                    "size": path.stat().st_size, "builtin": False})
            return out

        @router.post(f"{base}/wordlists", status_code=201)
        async def upload_wordlist(request: Request, file: UploadFile = File(...),
                                  db: Session = Depends(get_db),
                                  user=Depends(require_permission(f"{slug}.run"))):
            from scanner.gobuster_runner import wordlist_dir
            data = await file.read()
            if len(data) > 50 * 1024 * 1024:
                raise HTTPException(status_code=400, detail="wordlist upload is too large (max 50 MB)")
            name = os.path.basename(file.filename or "")
            if not name.endswith(".txt") or not name:
                raise HTTPException(status_code=400, detail="wordlist must be a .txt file")
            lines = [ln for ln in data.decode("utf-8", errors="replace").splitlines() if ln.strip()]
            if not lines:
                raise HTTPException(status_code=400, detail="wordlist is empty")
            wd = wordlist_dir()
            wd.mkdir(parents=True, exist_ok=True)
            (wd / name).write_text("\n".join(lines) + "\n")
            return {"name": name, "lines": len(lines), "size": len(data)}

        @router.get(f"{base}/wordlists/{{name}}")
        def download_wordlist(name: str,
                              db: Session = Depends(get_db),
                              user=Depends(require_permission(f"{slug}.view"))):
            from scanner.gobuster_runner import default_wordlist, wordlist_dir
            safe = os.path.basename(name)
            path = wordlist_dir() / safe
            if not path.exists():
                path = Path(__file__).resolve().parents[3] / "scanner" / "wordlists" / safe
            if not path.exists():
                raise HTTPException(status_code=404, detail="wordlist not found")
            return Response(content=path.read_text(errors="replace"),
                            media_type="text/plain",
                            headers={"Content-Disposition": f"attachment; filename={safe}"})

    return router
