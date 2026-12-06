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
        "id": str(run.id), "target": run.target, "options": run.options or {},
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
            "extra": row.extra or {},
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
        if kind == "domain":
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


def _validate_options(slug: str, options: dict, db=None) -> dict:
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
        # 1.28.1: the run form sends credential_set_id (engineConfigs
        # firewallConfig). A supplied id must name a real firewall_api
        # row at creation (400 naming it) instead of the run silently
        # skipping API collection at run time. The credential is
        # optional — without one the runner falls back to SNMP/SSH.
        # The row NAME is stashed on the run options so a login
        # failure can name the credential, never the value.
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
            if _row.kind != "firewall_api":
                raise HTTPException(
                    status_code=400,
                    detail=f"credential '{_row.name}' is kind "
                           f"'{_row.kind}', not 'firewall_api' — pick "
                           f"an OPNsense API credential")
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
    return options


def _parse_import(slug: str, filename: str, data: bytes,
                  mode: str = "dir") -> tuple[list[dict], dict]:
    """Parse an imported tool-output file into result rows + counts.
    Raises HTTPException 400 naming the problem on malformed input.
    Returns (rows, counts)."""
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
        _require_enabled(db, slug)
        target = str(payload.get("target") or "").strip()
        options = _validate_options(slug, payload.get("options") or {}, db)
        _validate_target(slug, target, options, db)
        _check_concurrency(db)
        # SNMP communities are secrets: they travel only as the
        # transient Celery task arg (never stored in the run row).
        secrets = None
        communities = payload.get("communities")
        if slug == "snmp" and isinstance(communities, list):
            communities = [str(c) for c in communities if str(c).strip()]
            if not communities and not options.get("use_default_communities") \
                    and not options.get("use_saved_communities"):
                raise HTTPException(status_code=400, detail="no SNMP community strings supplied")
            secrets = {"communities": communities}
        if slug == "firewall":
            # 1.28.1: resolve the vault firewall_api row into the
            # transient Celery secrets the runner consumes
            # ({"firewall_api": {"api_key", "api_secret", "base_url"}} —
            # scanner/firewall_runner.py). The secret travels only as
            # the Celery task arg, never on the run row (the snmp
            # precedent above); the row id + name ride in options.
            cred_id = str(options.get("credential_set_id") or "").strip()
            if cred_id:
                from ...models import EngineCredential as _FwCred
                from ...services.credentials import decrypt_credential as _decrypt
                try:
                    _row = db.query(_FwCred).filter(
                        _FwCred.id == uuid.UUID(cred_id)).first()
                except (ValueError, TypeError):
                    _row = None
                if _row is None or _row.kind != "firewall_api":
                    raise HTTPException(
                        status_code=400,
                        detail=f"firewall credential {cred_id!r} does not exist")
                _secret = _decrypt(_row) or ""
                if not _secret:
                    raise HTTPException(
                        status_code=400,
                        detail=f"credential '{_row.name}' has no usable "
                               "secret — re-enter it in Settings → Credentials")
                _ids = dict(_row.identifiers or {})
                secrets = {"firewall_api": {
                    "api_key": str(_ids.get("username") or "").strip(),
                    "api_secret": _secret,
                    "base_url": str(_ids.get("base_url") or "").strip()}}
        run = run_model(target=target, options=options, status="pending",
                        created_by=user.id)
        db.add(run)
        db.commit()
        db.refresh(run)
        audit_svc.write_audit(db, action=f"{slug}_run_created", component=slug,
                              description=f"{label} run {run.id} for {target}",
                              user=user,
                              ip_address=request.client.host if request.client else None)
        _enqueue_engine_run(slug, run.id, db, secrets=secrets)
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
                  skip: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500),
                  db: Session = Depends(get_db),
                  user=Depends(require_permission(f"{slug}.view"))):
        _require_enabled(db, slug)
        try:
            range_from, range_to = parse_range_params(from_, to)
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
        total = q.count()
        rows = q.order_by(run_model.created_at.desc()).offset(skip).limit(limit).all()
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
            if slug in ("prowler", "massdns"):
                # Prowler: check_id/resource are in `value`, but the
                # account id and title live in `extra`; massdns: the
                # answer IPs live in `extra.answers`. The search must
                # cover those too (the IP/FQDN search story for these
                # engines — brief §2).
                clauses.append(cast(result_model.extra, String).ilike(like))
            q = q.filter(or_(*clauses))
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
        graph = build_engine_graph(slug, run, rows)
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
                                     mode=str(request.query_params.get("mode") or "dir"))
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
        target = str(request.query_params.get("target") or "") or rows[0]["value"] if rows else ""
        if slug == "prowler" and not request.query_params.get("target"):
            # The run target is provider:account, read from the
            # file's cloud.account.uid (or the import form) — never
            # the first finding's "check :: resource" value.
            first_extra = rows[0].get("extra") or {} if rows else {}
            account = first_extra.get("account_id") or ""
            provider = first_extra.get("provider") or ""
            if provider and account:
                target = f"{provider}:{account}"
        run = run_model(target=target or "import", options={"sources": ["import"]},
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
        audit_svc.write_audit(db, action=f"{slug}_imported", component=slug,
                              description=f"{label} import {filename}: {len(rows)} rows",
                              user=user,
                              ip_address=request.client.host if request.client else None)
        return _run_out(run, user.username)

    if slug in ("harvester", "amass", "subfinder"):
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
