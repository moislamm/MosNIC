"""Master Scan service (1.30.11, master-scan-brief.md).

The thin orchestration layer over the existing engines: plan
validation (§3.8), stage creation wrapping the hoisted factory/scan
creation paths (§1.3), the deterministic §4 handoff rules, the
beat-poller state machine (§1.2/§1.4), funnel counts (§7.1), the
combined graph (§5) and the cancel/restart/delete lifecycle (§6/§8.3).

Zero engine-runner changes: a stage task never knows it belongs to
a master scan. Stage completion is detected by polling, not by
callback — the poller (`poll_master_run`, driven by the
`check_master_scans` beat task) is the authority, and the
`run_master_scan` orchestrator only starts the first stage.
"""
from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timedelta

from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..engines import (
    MASTER_SCAN_CHAIN_ORDER, MASTER_SCAN_ENGINES,
    MASTER_SCAN_HANDOFF_DEFAULTS, MASTER_SCAN_RULES,
    MASTER_SCAN_UNWIRED_RULES, MASTER_SCAN_WEB_PORTS,
    MASTER_SCAN_WEB_SERVICES, MASTER_SCAN_SETTINGS,
)
from ..models import (
    MasterRun, MasterStage, Port, Device, Report, Scan, ScanStatus,
    ScheduledReport, VulnerabilityFinding, engine_result_model,
    engine_run_model,
)
from ..permissions import has_permission

logger = logging.getLogger("mosnic.master_scan")

MASTER_MODES = ("sequential", "parallel", "smart")
MASTER_STATUSES = ("pending", "running", "completed", "failed", "cancelled")
STAGE_STATUSES = ("pending", "running", "completed", "failed", "cancelled",
                  "skipped")
STAGE_TERMINAL = ("completed", "failed", "cancelled", "skipped")
# Table engines whose run rows carry the counts the funnel reads.
TABLE_STAGE_ENGINES = ("harvester", "amass", "subfinder", "massdns",
                       "whatweb", "nikto", "gobuster", "ffuf", "snmp",
                       "netexec", "bloodhound")
SCAN_STAGE_ENGINES = ("masscan", "zmap")
# Nmap is a scan-table stage but is created directly (not through
# the masscan/zmap factory) — its scan_type + sub-stage flags come
# from the plan's nmap options.
NMAP_SCAN_TYPES = ("standard", "quick", "full", "service", "os", "udp",
                   "comprehensive", "vuln", "vulnerability")
POLLER_LOCK_SECONDS = 120


# --------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------

def _setting(db: Session, key: str, default: str) -> str:
    from ..models import Setting
    row = db.query(Setting).filter(Setting.key == key).first()
    if row is not None and row.value not in (None, ""):
        return row.value
    return default


def masterscan_enabled(db: Session) -> bool:
    return _setting(db, "masterscan_enabled", "false").lower() == "true"


def require_masterscan_enabled(db: Session) -> None:
    if not masterscan_enabled(db):
        raise HTTPException(
            status_code=403,
            detail="Master Scan is disabled — enable it in Settings first")


def master_scan_defaults(db: Session) -> dict:
    """The Settings defaults for a new master run (mode, fast
    scanner, max parallel stages, wall-clock timeout, handoff
    toggles)."""
    out = {
        "mode": _setting(db, "masterscan_default_mode", "smart"),
        "fast_scanner": _setting(db, "masterscan_default_fast_scanner",
                                 "masscan"),
        "max_parallel": int(_setting(db, "masterscan_max_parallel_stages", "3") or 3),
        "timeout_hours": int(_setting(db, "masterscan_timeout_hours", "12") or 12),
        "handoffs": {},
    }
    for rule in MASTER_SCAN_RULES:
        key = f"masterscan_handoff_{rule.lower()}"
        default = MASTER_SCAN_SETTINGS.get(key, "true")
        out["handoffs"][rule] = (
            _setting(db, key, default).lower() == "true")
    return out


# --------------------------------------------------------------------------
# Plan validation (brief §3.8 — server-side, before any row is created)
# --------------------------------------------------------------------------

def _engine_run_permission(engine: str) -> str:
    """The .run key creating a stage of this engine needs. Nmap is
    not an engine slug — its stages are scans, so scans.create."""
    if engine == "nmap":
        return "scans.create"
    return f"{engine}.run"


def _engine_enabled(db: Session, engine: str) -> bool:
    """Nmap has no toggle (it is core); every other stage engine
    honours its <slug>_enabled setting."""
    if engine == "nmap":
        return True
    from ..engines import engine_enabled_key
    return _setting(db, engine_enabled_key(engine), "false").lower() == "true"


def validate_plan(db: Session, payload: dict, user) -> dict:
    """Validate a master-scan creation payload and return the frozen
    plan. Raises HTTPException 400/403 naming the problem — nothing
    is created on failure. The per-engine permission check names the
    missing key (the scans.py:88-108 pattern)."""
    payload = dict(payload or {})
    # --- targets ------------------------------------------------------
    raw_targets = payload.get("targets")
    if isinstance(raw_targets, str):
        targets = [t.strip() for t in raw_targets.replace(",", "\n").split("\n")
                   if t.strip()]
    elif isinstance(raw_targets, list):
        targets = [str(t).strip() for t in raw_targets if str(t).strip()]
    else:
        targets = []
    if not targets:
        raise HTTPException(status_code=400, detail="targets are required")
    # Whole-target-set scope validation (the POST /scans/validate
    # pattern): blocked ranges / unresolvable names fail loudly here.
    from ..services.scope import TargetValidationError, validate_preview
    try:
        preview = validate_preview(targets, db=db)
    except TargetValidationError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not preview.get("allowed", True):
        errors = preview.get("errors") or ["targets are out of scope"]
        raise HTTPException(status_code=400, detail="; ".join(errors))
    # --- mode ---------------------------------------------------------
    defaults = master_scan_defaults(db)
    mode = str(payload.get("mode") or defaults["mode"]).lower()
    if mode not in MASTER_MODES:
        raise HTTPException(
            status_code=400,
            detail=f"mode must be one of {', '.join(MASTER_MODES)}")
    # --- engines ------------------------------------------------------
    engines = payload.get("engines")
    if isinstance(engines, str):
        engines = [engines]
    engines = [str(e).strip().lower() for e in (engines or []) if str(e).strip()]
    # Deduplicate, preserving order.
    engines = list(dict.fromkeys(engines))
    if not engines:
        raise HTTPException(status_code=400,
                            detail="at least one engine must be picked")
    unknown = [e for e in engines if e not in MASTER_SCAN_ENGINES]
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"unknown master-scan engine(s): {', '.join(unknown)} — "
                   f"pick from {', '.join(MASTER_SCAN_ENGINES)}")
    # Both fast scanners is refused (§3.6): one fast scanner per
    # master scan — two high-rate raw scanners at once can flood
    # the LAN (§2.2).
    if "masscan" in engines and "zmap" in engines:
        raise HTTPException(
            status_code=400,
            detail="pick one fast scanner (masscan or zmap) — running both "
                   "at once can flood the LAN; run the other in a second "
                   "master scan")
    fast_scanner = str(payload.get("fast_scanner")
                       or defaults["fast_scanner"]).lower()
    if fast_scanner not in ("masscan", "zmap"):
        raise HTTPException(status_code=400,
                            detail="fast_scanner must be masscan or zmap")
    # --- per-engine enabled + permission ------------------------------
    for engine in engines:
        if not _engine_enabled(db, engine):
            raise HTTPException(
                status_code=403,
                detail=f"{engine} is disabled — enable it in Settings first")
        key = _engine_run_permission(engine)
        if not has_permission(user, key):
            raise HTTPException(
                status_code=403, detail=f"Requires permission '{key}'")
    # --- nmap sub-stage flags (§4 R9/R11/R12) -------------------------
    engine_options = dict(payload.get("engine_options") or {})
    nmap_opts = dict(engine_options.get("nmap") or {})
    if "nmap" in engines:
        scan_type = str(nmap_opts.get("scan_type") or "service").lower()
        if scan_type not in NMAP_SCAN_TYPES:
            raise HTTPException(
                status_code=400, detail=f"unknown nmap scan_type: {scan_type!r}")
        nmap_opts["scan_type"] = scan_type
        for flag in ("vulnerability_scan", "zap_scan", "metasploit_checks",
                     "default_creds_check", "snmp_discovery", "cdp_discovery",
                     "lldp_discovery", "wmi_discovery"):
            nmap_opts[flag] = bool(nmap_opts.get(flag, False))
        # Nuclei Full is never a Master Scan option/default (1.33.1):
        # its per-scan confirmation cannot be satisfied by a chain.
        if nmap_opts.get("nuclei_full_mode"):
            raise HTTPException(
                status_code=400,
                detail="Nuclei Full mode is excluded from Master Scan — "
                       "run it as a confirmed individual scan")
        nmap_opts["nuclei_full_mode"] = False
        nmap_opts["nuclei_full_confirmed"] = False
        if nmap_opts.get("vulnerability_scan") or nmap_opts.get("default_creds_check"):
            if not has_permission(user, "vuln.run"):
                raise HTTPException(
                    status_code=403, detail="Requires permission 'vuln.run'")
        if nmap_opts.get("zap_scan") and not has_permission(user, "pentest.zap"):
            raise HTTPException(
                status_code=403, detail="Requires permission 'pentest.zap'")
        if nmap_opts.get("metasploit_checks"):
            msf_mode = str(nmap_opts.get("metasploit_mode") or "check").lower()
            # Prove/full are excluded from master scans entirely (§4
            # R11): their confirmation gate cannot be satisfied by a
            # chain, and auto-running exploits is not something a
            # chain should ever do.
            if msf_mode != "check":
                raise HTTPException(
                    status_code=400,
                    detail="Metasploit in a master scan is check mode only — "
                           "prove/full are excluded")
            nmap_opts["metasploit_mode"] = "check"
            if not has_permission(user, "pentest.metasploit.check"):
                raise HTTPException(
                    status_code=403,
                    detail="Requires permission 'pentest.metasploit.check'")
        engine_options["nmap"] = nmap_opts
    # --- per-engine options (the factory validators) ------------------
    from ..api.v1._engine_factory import _validate_options
    for engine in engines:
        if engine == "nmap":
            continue
        opts = dict(engine_options.get(engine) or {})
        if engine == "snmp" and "communities" in opts:
            # Secrets are never stored in the plan (§1.3): SNMP
            # communities come from Settings at stage creation.
            raise HTTPException(
                status_code=400,
                detail="snmp communities must not be sent in the plan — "
                       "set them in Settings (or tick 'use saved "
                       "communities') and the stage reads them at run time")
        if engine == "netexec":
            # R19 / master NetExec is check tier only, preset P1,
            # never a credential (brief §9): prove/full cannot be
            # satisfied by a chain and auto-trying logins is not
            # something a chain should ever do.
            if any(k in opts for k in (
                    "password", "spray_password", "spray_passwords",
                    "passwords", "credential", "credential_set_id",
                    "credential_id", "username")):
                raise HTTPException(
                    status_code=400,
                    detail="netexec credentials must not be sent in a "
                           "master-scan plan — master NetExec is check "
                           "tier only and never carries a credential")
            tier = str(opts.get("tier") or opts.get("mode") or "check").lower()
            if tier != "check":
                raise HTTPException(
                    status_code=400,
                    detail="NetExec in a master scan is check tier only "
                           "— prove/full are excluded")
            presets = opts.get("presets") or (
                [opts["preset"]] if opts.get("preset") else ["P1"])
            if isinstance(presets, str):
                presets = [x.strip() for x in presets.split(",") if x.strip()]
            presets = [str(x).strip().upper() for x in presets]
            if presets != ["P1"]:
                raise HTTPException(
                    status_code=400,
                    detail="NetExec in a master scan runs preset P1 "
                           "(quick Windows health check) only")
            opts = {**opts, "tier": "check", "mode": "check",
                    "presets": ["P1"], "preset": "P1"}
            if not has_permission(user, "pentest.netexec.check"):
                raise HTTPException(
                    status_code=403,
                    detail="Requires permission 'pentest.netexec.check'")
        if engine == "bloodhound":
            # R20 / master BloodHound is dc_only only and never
            # carries a credential in the plan (brief §9): the
            # stage resolves the domain's saved credential set at
            # creation, or skips with a note.
            if any(k in opts for k in (
                    "password", "credential", "credential_set_id",
                    "credential_id", "username")):
                raise HTTPException(
                    status_code=400,
                    detail="bloodhound credentials must not be sent "
                           "in a master-scan plan — save the "
                           "read-only login on the domain instead")
            scope = str(opts.get("scope") or "dc_only").lower()
            if scope != "dc_only":
                raise HTTPException(
                    status_code=400,
                    detail="BloodHound in a master scan is dc_only "
                           "only — standard/deep are excluded")
            opts = {**opts, "scope": "dc_only"}
            if not has_permission(user, "bloodhound.collect.scoped"):
                raise HTTPException(
                    status_code=403,
                    detail="Requires permission "
                           "'bloodhound.collect.scoped'")
        if engine in TABLE_STAGE_ENGINES:
            try:
                engine_options[engine] = _validate_options(
                    engine, opts, db, user=user)
            except HTTPException:
                raise
            except Exception as e:
                raise HTTPException(status_code=400, detail=str(e))
        elif engine in SCAN_STAGE_ENGINES:
            ports = str(opts.get("ports") or "").strip()
            if ports:
                engine_options[engine] = {"ports": ports}
                rate = opts.get("rate")
                if rate is not None and rate != "":
                    try:
                        rate = float(rate)
                    except (TypeError, ValueError):
                        raise HTTPException(
                            status_code=400, detail="rate must be a number")
                    if rate <= 0:
                        raise HTTPException(
                            status_code=400, detail="rate must be a positive number")
                    engine_options[engine]["rate"] = rate
            else:
                engine_options[engine] = {}
    # --- handoffs ------------------------------------------------------
    handoffs = dict(defaults["handoffs"])
    for rule, value in (payload.get("handoffs") or {}).items():
        rule = str(rule).upper()
        if rule not in MASTER_SCAN_RULES:
            raise HTTPException(status_code=400, detail=f"unknown handoff rule: {rule}")
        if rule in MASTER_SCAN_UNWIRED_RULES and bool(value):
            raise HTTPException(
                status_code=400,
                detail=f"handoff rule {rule} is not wired in v1 — "
                       f"its engine is not built (see brief §4)")
        handoffs[rule] = bool(value)
    if handoffs.get("R19") and not has_permission(
            user, "pentest.netexec.check"):
        raise HTTPException(
            status_code=403,
            detail="Requires permission 'pentest.netexec.check'")
    if handoffs.get("R20") and not has_permission(
            user, "bloodhound.collect.scoped"):
        raise HTTPException(
            status_code=403,
            detail="Requires permission 'bloodhound.collect.scoped'")
    # --- parallel grouping (§2.2) --------------------------------------
    parallel_groups: list[list[str]] = []
    if mode == "parallel":
        parallel_groups = compute_parallel_groups(engines)
    max_parallel = payload.get("max_parallel", defaults["max_parallel"])
    try:
        max_parallel = int(max_parallel)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="max_parallel must be an integer")
    if max_parallel < 1:
        raise HTTPException(status_code=400, detail="max_parallel must be at least 1")
    timeout_hours = payload.get("timeout_hours", defaults["timeout_hours"])
    try:
        timeout_hours = int(timeout_hours)
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="timeout_hours must be an integer")
    if timeout_hours < 1:
        raise HTTPException(status_code=400, detail="timeout_hours must be at least 1")
    plan = {
        "mode": mode,
        "targets": targets,
        "engines": engines,
        "fast_scanner": fast_scanner,
        "handoffs": handoffs,
        "engine_options": engine_options,
        "parallel_groups": parallel_groups,
        "max_parallel": max_parallel,
        "timeout_hours": timeout_hours,
    }
    return plan


def compute_parallel_groups(engines: list[str]) -> list[list[str]]:
    """Auto-group picked engines into parallel groups (§2.2).

    OSINT sources run together (passive, no packets to the target);
    the fast scanner runs alone; Nmap runs alone; web engines run
    one per group (same-host web work is sequential even in parallel
    mode — Nikto + Gobuster/ffuf against one host can swamp it);
    SNMP runs alone. A group starts only when the previous groups
    are terminal.
    """
    groups: list[list[str]] = []
    osint = [e for e in ("harvester", "amass", "subfinder", "massdns")
             if e in engines]
    if osint:
        groups.append(osint)
    for e in ("masscan", "zmap"):
        if e in engines:
            groups.append([e])
    if "nmap" in engines:
        groups.append(["nmap"])
    for e in ("whatweb", "nikto", "gobuster", "ffuf"):
        if e in engines:
            groups.append([e])
    if "snmp" in engines:
        groups.append(["snmp"])
    # NetExec is its own group after Nmap (brief §9): it consumes
    # Nmap's port output, so never parallel with Nmap.
    if "netexec" in engines:
        groups.append(["netexec"])
    # BloodHound is its own group (domain collect, own queue time).
    if "bloodhound" in engines:
        groups.append(["bloodhound"])
    return groups


def ordered_plan_engines(plan: dict) -> list[str]:
    """The plan's engines in canonical chain order (§4.1)."""
    engines = list(plan.get("engines") or [])
    return [e for e in MASTER_SCAN_CHAIN_ORDER if e in engines] + \
        [e for e in engines if e not in MASTER_SCAN_CHAIN_ORDER]


# --------------------------------------------------------------------------
# Run + stage creation
# --------------------------------------------------------------------------

def _expanded_targets(db: Session, targets: list[str]) -> list[str] | None:
    from ..services.scope import expand_targets
    try:
        expanded, _parsed = expand_targets(targets, db=db)
        return list(expanded)
    except Exception:
        return None


def create_master_run(db: Session, plan: dict, user,
                      *, name: str | None = None) -> MasterRun:
    """Create the master run + its initial stage rows (all pending,
    run_id NULL). Smart mode creates only the chain head at creation
    (OSINT + fast scanner, or the first engine); the rules create
    the rest as they fire. Sequential/parallel create every planned
    stage up front."""
    mode = plan["mode"]
    targets = list(plan["targets"])
    if not name:
        first = targets[0] if targets else ""
        name = f"Master scan {first} {datetime.utcnow().date().isoformat()}"
    run = MasterRun(
        name=name, targets=targets,
        expanded_targets=_expanded_targets(db, targets),
        mode=mode, status="pending", plan=plan,
        options={"fast_scanner": plan.get("fast_scanner"),
                 "max_parallel": plan.get("max_parallel"),
                 "timeout_hours": plan.get("timeout_hours")},
        created_by=getattr(user, "id", None))
    db.add(run)
    db.commit()
    db.refresh(run)
    if mode in ("sequential", "parallel"):
        stage_engines = ordered_plan_engines(plan)
        for i, engine in enumerate(stage_engines):
            depends = i - 1 if mode == "sequential" and i > 0 else None
            db.add(MasterStage(
                master_run_id=run.id, seq=i, engine=engine,
                kind="scan" if engine in ("masscan", "zmap", "nmap") else "table",
                status="pending", targets=list(targets), trigger="plan",
                depends_on_seq=depends))
    else:  # smart: chain head only
        head = _smart_head_engines(plan)
        for i, engine in enumerate(head):
            db.add(MasterStage(
                master_run_id=run.id, seq=i, engine=engine,
                kind="scan" if engine in ("masscan", "zmap", "nmap") else "table",
                status="pending",
                # OSINT stages take the verbatim targets (domains);
                # the fast scanner's targets are deferred — R2 fills
                # them from the OSINT results at start time.
                targets=list(targets) if engine not in ("masscan", "zmap") else None,
                trigger="plan"))
    db.commit()
    return run


def _smart_head_engines(plan: dict) -> list[str]:
    """The smart chain's head: the OSINT engines in the plan, then
    the fast scanner. IP-only plans have no OSINT — the head is the
    first canonical plan engine (usually the fast scanner / Nmap)."""
    engines = ordered_plan_engines(plan)
    head = [e for e in engines
            if e in ("harvester", "amass", "subfinder")]
    fast = plan.get("fast_scanner")
    if fast in engines and fast not in head:
        head.append(fast)
    if not head and engines:
        head = [engines[0]]
    return head


def _stage_kind(engine: str) -> str:
    return "scan" if engine in ("masscan", "zmap", "nmap") else "table"


def resolve_master_run(db: Session, run_id) -> MasterRun:
    """Load a master run or raise LookupError (the API maps it to
    404; generation maps it to a failed report, never to another
    run's data — the resolve_engine_run pattern)."""
    try:
        rid = uuid.UUID(str(run_id))
    except (ValueError, AttributeError, TypeError):
        raise LookupError(f"invalid master run id: {run_id!r}")
    run = db.query(MasterRun).filter(MasterRun.id == rid).first()
    if run is None:
        raise LookupError(f"no master run with id {rid}")
    return run


def stages_of(db: Session, run: MasterRun) -> list[MasterStage]:
    return (db.query(MasterStage)
            .filter(MasterStage.master_run_id == run.id)
            .order_by(MasterStage.seq).all())


# --------------------------------------------------------------------------
# Stage run rows + status
# --------------------------------------------------------------------------

def stage_run(db: Session, stage: MasterStage):
    """The stage's run row (table-engine run or Scan), or None when
    the stage has not started / the row is gone (renders as "run
    deleted", never a 500)."""
    if stage.kind == "scan":
        scan_id = stage.scan_id or stage.run_id
        if not scan_id:
            return None
        return db.query(Scan).filter(Scan.id == scan_id).first()
    if not stage.run_id:
        return None
    try:
        model = engine_run_model(stage.engine)
    except KeyError:
        return None
    return db.query(model).filter(model.id == stage.run_id).first()


def stage_status(db: Session, stage: MasterStage) -> str | None:
    """The stage run row's status, normalised to lowercase, or None
    when there is no run row yet."""
    row = stage_run(db, stage)
    if row is None:
        return None
    status = getattr(row, "status", None)
    if hasattr(status, "value"):
        status = status.value
    return str(status).lower() if status is not None else None


def stage_result_counts(db: Session, stage: MasterStage) -> dict:
    """Denormalised counts copied from the stage run at completion —
    the funnel reads these, never recomputed summaries."""
    row = stage_run(db, stage)
    if row is None:
        return {}
    if stage.kind == "scan":
        return {
            "hosts": int(getattr(row, "hosts_discovered", 0) or 0),
            "ports": int(getattr(row, "ports_found", 0) or 0),
            "results": int(getattr(row, "ports_found", 0) or 0),
        }
    return {
        "emails": int(getattr(row, "emails_found", 0) or 0),
        "hosts": int(getattr(row, "hosts_found", 0) or 0),
        "ips": int(getattr(row, "ips_found", 0) or 0),
        "results": int(getattr(row, "results_count", 0) or 0),
    }


def _stage_targets(db: Session, run: MasterRun, stage: MasterStage) -> list:
    """The targets a stage runs against. Stored targets win; a
    deferred fast-scanner stage resolves from the OSINT results
    (R2); a rule-created stage carries its data in trigger_detail."""
    if stage.targets:
        return list(stage.targets)
    detail = dict(stage.trigger_detail or {})
    if detail.get("targets"):
        return list(detail["targets"])
    if detail.get("ips"):
        return list(detail["ips"])
    if detail.get("urls"):
        return list(detail["urls"])
    if detail.get("hosts"):
        return list(detail["hosts"])
    if stage.engine in ("masscan", "zmap"):
        return resolve_scan_targets(db, run)
    return list(run.targets or [])


def create_stage_run(db: Session, run: MasterRun, stage: MasterStage,
                     user) -> object:
    """Create + enqueue one stage's run row through the same path
    the API uses (§1.3). Returns the run row (table-engine run) or
    the Scan row. Raises HTTPException on validation failure — the
    poller marks the stage failed with the real error, never
    silently skipped."""
    plan = dict(run.plan or {})
    engine_options = dict(plan.get("engine_options") or {})
    opts = dict(engine_options.get(stage.engine) or {})
    # A rule stage may carry per-stage option overrides in its
    # trigger_detail (e.g. R10's zap_scan, R13's seed-discovery
    # flags) — they win over the plan's options for that engine.
    overrides = dict((stage.trigger_detail or {}).get("engine_options") or {})
    opts.update(overrides)
    targets = _stage_targets(db, run, stage)
    if stage.engine in TABLE_STAGE_ENGINES:
        from ..api.v1._engine_factory import create_engine_run
        # One target per stage run (massdns takes the whole name
        # list as one target string).
        if stage.engine == "massdns":
            target = "\n".join(targets)
        elif stage.engine == "netexec":
            # host_list: every triggered host in one run; check
            # tier + P1 forced, never a credential (brief §9).
            target = ",".join(str(t) for t in targets)
            opts = {k: v for k, v in opts.items() if k not in (
                "password", "spray_password", "spray_passwords",
                "passwords", "credential", "credential_set_id",
                "credential_id", "username")}
            opts.update({"tier": "check", "mode": "check",
                         "presets": ["P1"], "preset": "P1"})
        elif stage.engine == "bloodhound":
            # Target is a configured domain, never the plan target
            # list: trigger detail / plan domain first, else the
            # first domain with a saved credential. No domain or
            # no saved credential -> skipped with a note (brief
            # §9), never a credential in the plan.
            from ..models import BloodhoundDomain
            detail = dict(stage.trigger_detail or {})
            wanted = str(detail.get("domain") or opts.get("domain")
                         or "").strip().lower()
            q = db.query(BloodhoundDomain)
            if wanted:
                q = q.filter(BloodhoundDomain.domain == wanted)
            domain_row = (q.filter(
                BloodhoundDomain.credential_set_id.isnot(None))
                .order_by(BloodhoundDomain.domain).first())
            if domain_row is None:
                stage.status = "skipped"
                stage.error = (
                    "BloodHound skipped: no configured domain with "
                    "a saved credential — add the domain and save "
                    "its read-only login first")
                db.commit()
                return None
            target = domain_row.domain
            opts = {k: v for k, v in opts.items() if k not in (
                "password", "credential", "credential_set_id",
                "credential_id", "username", "domain")}
            opts.update({"scope": "dc_only"})
        else:
            target = targets[0] if targets else ""
        row = create_engine_run(db, stage.engine, target, opts, user)
        stage.run_id = row.id
        stage.celery_task_id = row.celery_task_id
        return row
    if stage.engine in SCAN_STAGE_ENGINES:
        from ..api.v1._scan_engine_factory import create_scan_engine_run
        scan = create_scan_engine_run(
            db, stage.engine, targets, user,
            ports=opts.get("ports"), rate=opts.get("rate"),
            banners=opts.get("banners", False))
        stage.run_id = scan.id
        stage.scan_id = scan.id
        stage.celery_task_id = scan.celery_task_id
        return scan
    if stage.engine == "nmap":
        return _create_nmap_stage(db, run, stage, user, opts, targets)
    raise HTTPException(status_code=400,
                        detail=f"unknown master-scan engine: {stage.engine!r}")


def _create_nmap_stage(db: Session, run: MasterRun, stage: MasterStage,
                       user, opts: dict, targets: list) -> Scan:
    """An Nmap stage: a Scan row with the plan's sub-stage flags,
    enqueued via _enqueue_scan (the create_nmap_scan_for_ips path
    for the R3 handoff form, the direct insert for the planned
    form)."""
    from ..api.v1._engine_factory import _check_concurrency
    from ..api.v1.scans import _enqueue_scan
    from ..services.scope import TargetValidationError, enforce
    try:
        enforce([str(t) for t in targets], db=db)
    except TargetValidationError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _check_concurrency(db)
    ports = opts.get("ports")
    if stage.trigger == "R3":
        # R3 handoff: the host:port pairs from the fast scan.
        detail = dict(stage.trigger_detail or {})
        pairs = detail.get("host_ports") or []
        hosts = sorted({str(p).split(":")[0] for p in pairs if ":" in str(p)})
        port_list = sorted({int(str(p).split(":")[1]) for p in pairs
                            if ":" in str(p) and str(p).split(":")[1].isdigit()})
        if hosts:
            targets = hosts
        if port_list:
            ports = ",".join(str(p) for p in port_list)
    scan = Scan(
        scan_type=str(opts.get("scan_type") or "service"),
        targets=[str(t) for t in targets],
        ports=str(ports) if ports else None,
        status=ScanStatus.PENDING,
        vulnerability_scan=bool(opts.get("vulnerability_scan", False)),
        nuclei_full_mode=False,
        nuclei_full_confirmed=False,
        zap_scan=bool(opts.get("zap_scan", False)),
        metasploit_checks=bool(opts.get("metasploit_checks", False)),
        metasploit_mode=str(opts.get("metasploit_mode") or "check"),
        default_creds_check=bool(opts.get("default_creds_check", False)),
        snmp_discovery=bool(opts.get("snmp_discovery", False)),
        cdp_discovery=bool(opts.get("cdp_discovery", False)),
        lldp_discovery=bool(opts.get("lldp_discovery", False)),
        wmi_discovery=bool(opts.get("wmi_discovery", False)),
        created_by=getattr(user, "id", None))
    db.add(scan)
    db.commit()
    db.refresh(scan)
    stage.run_id = scan.id
    stage.scan_id = scan.id
    _enqueue_scan(scan.id, db)
    db.refresh(scan)
    stage.celery_task_id = scan.celery_task_id
    return scan


# --------------------------------------------------------------------------
# OSINT result reads (the rules read stored rows, never log text)
# --------------------------------------------------------------------------

def _result_rows(db: Session, engine: str, run_id) -> list:
    """Stored result rows for one table-engine run."""
    try:
        model = engine_result_model(engine)
    except KeyError:
        return []
    return db.query(model).filter(model.run_id == run_id).all()


def _stage_result_rows(db: Session, stage: MasterStage) -> list:
    if stage.kind != "table" or not stage.run_id:
        return []
    return _result_rows(db, stage.engine, stage.run_id)


def osint_hosts_ips(db: Session, run: MasterRun) -> tuple[list[str], list[str]]:
    """(hostnames, resolved IPs) from the completed OSINT stages'
    stored rows: `host` rows (extra.ips when dns_lookup was on),
    `ip` rows (extra.resolves_host), and massdns answers
    (extra.answers). Deduplicated, in first-seen order."""
    hosts: list[str] = []
    ips: list[str] = []
    for stage in stages_of(db, run):
        if stage.engine not in ("harvester", "amass", "subfinder", "massdns"):
            continue
        for row in _stage_result_rows(db, stage):
            extra = dict(row.extra or {})
            if row.kind == "host":
                if row.value not in hosts:
                    hosts.append(row.value)
                for ip in (extra.get("ips") or []):
                    if str(ip) not in ips:
                        ips.append(str(ip))
            elif row.kind == "ip":
                if str(row.value) not in ips:
                    ips.append(str(row.value))
                host = extra.get("resolves_host")
                if host and str(host) not in hosts:
                    hosts.append(str(host))
            if stage.engine == "massdns":
                for ip in (extra.get("answers") or []):
                    if str(ip) not in ips:
                        ips.append(str(ip))
                if row.kind == "host" and row.value not in hosts:
                    hosts.append(row.value)
    return hosts, ips


def unresolved_hostnames(db: Session, run: MasterRun) -> list[str]:
    """OSINT hostnames with no resolved IP yet (R16's input)."""
    hosts, ips = osint_hosts_ips(db, run)
    resolved: set[str] = set()
    for stage in stages_of(db, run):
        if stage.engine not in ("harvester", "amass", "subfinder"):
            continue
        for row in _stage_result_rows(db, stage):
            extra = dict(row.extra or {})
            if row.kind == "host" and extra.get("ips"):
                resolved.add(row.value)
            if row.kind == "ip" and extra.get("resolves_host"):
                resolved.add(str(extra["resolves_host"]))
    return [h for h in hosts if h not in resolved]


def resolve_scan_targets(db: Session, run: MasterRun) -> list[str]:
    """The IP list the fast scanner runs against (R2): the resolved
    OSINT IPs when there are any, else the run's own IP targets
    (expanded). A domain-only run with no resolved IPs returns []
    and the caller fails the stage loudly (§6/§10)."""
    _hosts, ips = osint_hosts_ips(db, run)
    if ips:
        return ips
    expanded = list(run.expanded_targets or [])
    import ipaddress
    out = []
    for t in expanded:
        try:
            ipaddress.ip_address(str(t))
            out.append(str(t))
        except ValueError:
            continue
    if out:
        return out
    return [str(t) for t in (run.targets or [])
            if _looks_like_ip(str(t))]


def _looks_like_ip(value: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def open_ports_from_scan(db: Session, stage: MasterStage) -> list[dict]:
    """Open host:port pairs from a completed masscan/zmap stage:
    parsed from the scan row's stored masscan_output (the runners
    write it), falling back to the scan's ports + expanded targets
    when there is no parseable output but ports were found."""
    scan = stage_run(db, stage)
    if scan is None:
        return []
    raw = getattr(scan, "masscan_output", None)
    if raw:
        try:
            if stage.engine == "masscan":
                from scanner.masscan_runner import parse_masscan_json
                rows = parse_masscan_json(raw)
            else:
                from scanner.zmap_runner import parse_zmap_json
                rows = parse_zmap_json(raw)
            return [{"ip": r["ip"], "port": int(r["port"]),
                     "proto": r.get("proto") or "tcp"} for r in rows]
        except Exception:
            logger.warning("Could not parse %s output for stage %s",
                           stage.engine, stage.id)
    # Fallback: ports_found > 0 with a known port list.
    ports_found = int(getattr(scan, "ports_found", 0) or 0)
    if ports_found and getattr(scan, "ports", None):
        hosts = list(getattr(scan, "expanded_targets", None)
                     or getattr(scan, "targets", None) or [])
        ports = [p.strip() for p in str(scan.ports).split(",") if p.strip().isdigit()]
        return [{"ip": h, "port": int(p), "proto": "tcp"}
                for h in hosts for p in ports]
    return []


def nmap_open_ports(db: Session, stage: MasterStage) -> list[dict]:
    """Open ports from a completed Nmap stage: the Port rows for the
    scan's target IPs (the runners upsert devices/ports)."""
    scan = stage_run(db, stage)
    if scan is None:
        return []
    targets = list(getattr(scan, "expanded_targets", None)
                   or getattr(scan, "targets", None) or [])
    if not targets:
        return []
    ips = [t for t in targets if _looks_like_ip(str(t))]
    if not ips:
        return []
    devices = db.query(Device).filter(Device.ip.in_(ips)).all()
    dev_ids = [d.id for d in devices]
    ip_by_id = {d.id: d.ip for d in devices}
    if not dev_ids:
        return []
    rows = db.query(Port).filter(Port.device_id.in_(dev_ids),
                                 Port.state == "open").all()
    return [{"ip": ip_by_id.get(p.device_id, ""), "port": p.port,
             "proto": p.protocol or "tcp",
             "service": p.service_name or ""} for p in rows]


def web_urls_from_ports(open_ports: list[dict]) -> list[str]:
    """http(s) URLs for the web ports in an open-port list (R4)."""
    urls: list[str] = []
    for p in open_ports:
        port = int(p["port"])
        service = str(p.get("service") or "").lower()
        if port in MASTER_SCAN_WEB_PORTS or service in MASTER_SCAN_WEB_SERVICES:
            scheme = "https" if port in (443, 8443) or service == "https" else "http"
            url = f"{scheme}://{p['ip']}:{port}"
            if url not in urls:
                urls.append(url)
    return urls


# --------------------------------------------------------------------------
# Handoff rules (§4) — evaluated in order after each stage completes
# --------------------------------------------------------------------------

def _plan_has(run: MasterRun, engine: str) -> bool:
    return engine in (dict(run.plan or {}).get("engines") or [])


def _handoff_on(run: MasterRun, rule: str) -> bool:
    handoffs = dict((run.plan or {}).get("handoffs") or {})
    if rule in handoffs:
        return bool(handoffs[rule])
    return MASTER_SCAN_HANDOFF_DEFAULTS.get(rule, False)


def _stage_exists(db: Session, run: MasterRun, engine: str,
                  *, trigger: str | None = None,
                  statuses: tuple = ("pending", "running", "completed")) -> bool:
    q = db.query(MasterStage).filter(
        MasterStage.master_run_id == run.id,
        MasterStage.engine == engine,
        MasterStage.status.in_(statuses))
    if trigger is not None:
        q = q.filter(MasterStage.trigger == trigger)
    return q.first() is not None


def evaluate_rules(db: Session, run: MasterRun,
                   completed_stage: MasterStage) -> list[dict]:
    """Evaluate the §4 rules against a completed stage's STORED rows
    and return the actions the poller should take. Each action is
    {"action": "create"|"retarget"|"inventory", ...}; a rule that
    does not fire returns nothing (the run detail lists it as "not
    triggered: <reason>" from the caller's side). Only engines in
    the plan are ever created, and only rules toggled on in the plan
    fire. R17/R18 never fire (not wired); R19/R20 are wired but
    OFF by default."""
    actions: list[dict] = []
    engine = completed_stage.engine
    plan_engines = set(dict(run.plan or {}).get("engines") or [])

    def _create(target_engine: str, rule: str, *, targets=None,
                trigger_detail=None, depends_on_seq=None, options=None):
        if target_engine not in plan_engines:
            return
        if not _handoff_on(run, rule):
            return
        # No duplicate stage for an engine that already has a live
        # one (a plan head stage, or one this rule already made) —
        # the Nmap follow-up passes (R10/R11/R13) bypass _create
        # precisely because they ARE a second Nmap stage, guarded
        # by trigger instead.
        if _stage_exists(db, run, target_engine):
            return
        actions.append({
            "action": "create", "engine": target_engine, "trigger": rule,
            "targets": targets, "trigger_detail": trigger_detail or {},
            "depends_on_seq": depends_on_seq,
            "options": options or {},
        })

    # --- OSINT rules ------------------------------------------------------
    if engine in ("harvester", "amass", "subfinder"):
        rows = _stage_result_rows(db, completed_stage)
        hosts = [r for r in rows if r.kind == "host"]
        ips = [r for r in rows if r.kind == "ip"]
        # R1: Amass as a FALLBACK — only when theHarvester found 0.
        if engine == "harvester" and not hosts and not ips:
            _create("amass", "R1", targets=list(run.targets or []),
                    trigger_detail={"reason": "theHarvester found 0 hosts",
                                    "domain": (run.targets or [None])[0]},
                    depends_on_seq=completed_stage.seq)
        # R15: subfinder as a second passive source.
        if hosts and engine in ("harvester", "amass"):
            _create("subfinder", "R15", targets=list(run.targets or []),
                    trigger_detail={"reason": f"{engine} found {len(hosts)} host(s)",
                                    "hosts": len(hosts)},
                    depends_on_seq=completed_stage.seq)
        # R16: unresolved hostnames go to massdns in bulk.
        unresolved = unresolved_hostnames(db, run)
        if unresolved:
            _create("massdns", "R16", targets=list(unresolved),
                    trigger_detail={"reason": f"{len(unresolved)} hostname(s) unresolved",
                                    "hosts": unresolved},
                    depends_on_seq=completed_stage.seq)
        # R2: resolved IPs go to the fast scanner. When the fast
        # scanner stage already exists pending with deferred
        # targets, retarget it instead of creating a duplicate.
        _hosts, resolved_ips = osint_hosts_ips(db, run)
        fast = (run.plan or {}).get("fast_scanner") or "masscan"
        if resolved_ips and fast in plan_engines and _handoff_on(run, "R2"):
            pending_fast = db.query(MasterStage).filter(
                MasterStage.master_run_id == run.id,
                MasterStage.engine == fast,
                MasterStage.status == "pending").first()
            if pending_fast is not None and not pending_fast.targets:
                actions.append({
                    "action": "retarget", "stage_id": str(pending_fast.id),
                    "engine": fast, "trigger": "R2",
                    "targets": list(resolved_ips),
                    "trigger_detail": {"reason": f"OSINT resolved {len(resolved_ips)} IP(s)",
                                       "ips": list(resolved_ips)},
                    "depends_on_seq": completed_stage.seq})
            elif pending_fast is None and not _stage_exists(db, run, fast):
                _create(fast, "R2", targets=list(resolved_ips),
                        trigger_detail={"ips": list(resolved_ips)},
                        depends_on_seq=completed_stage.seq)
        # R14: new external hosts go to the inventory (bookkeeping,
        # not a stage).
        if hosts or ips:
            pairs = []
            _h, all_ips = osint_hosts_ips(db, run)
            for row in rows:
                extra = dict(row.extra or {})
                if row.kind == "host" and extra.get("ips"):
                    for ip in extra["ips"]:
                        pairs.append((row.value, str(ip)))
                elif row.kind == "ip" and extra.get("resolves_host"):
                    pairs.append((str(extra["resolves_host"]), str(row.value)))
            if pairs and _handoff_on(run, "R14"):
                actions.append({"action": "inventory", "pairs": pairs,
                                "trigger": "R14"})
    # --- massdns resolves into the fast scan (R2, second half) --------
    if engine == "massdns":
        _hosts, resolved_ips = osint_hosts_ips(db, run)
        fast = (run.plan or {}).get("fast_scanner") or "masscan"
        if resolved_ips and fast in plan_engines and _handoff_on(run, "R2"):
            pending_fast = db.query(MasterStage).filter(
                MasterStage.master_run_id == run.id,
                MasterStage.engine == fast,
                MasterStage.status == "pending").first()
            if pending_fast is not None and not pending_fast.targets:
                actions.append({
                    "action": "retarget", "stage_id": str(pending_fast.id),
                    "engine": fast, "trigger": "R2",
                    "targets": list(resolved_ips),
                    "trigger_detail": {"reason": f"massdns resolved {len(resolved_ips)} IP(s)",
                                       "ips": list(resolved_ips)},
                    "depends_on_seq": completed_stage.seq})
    # --- fast scan -> Nmap (R3) ------------------------------------------
    if engine in ("masscan", "zmap"):
        open_ports = open_ports_from_scan(db, completed_stage)
        if open_ports:
            host_ports = [f"{p['ip']}:{p['port']}" for p in open_ports]
            _create("nmap", "R3",
                    targets=sorted({p["ip"] for p in open_ports}),
                    trigger_detail={"host_ports": host_ports,
                                    "open_ports": len(open_ports)},
                    depends_on_seq=completed_stage.seq)
    # --- Nmap branches (R4/R8/R10/R11/R13) -------------------------------
    if engine == "nmap":
        open_ports = nmap_open_ports(db, completed_stage)
        urls = web_urls_from_ports(open_ports)
        if urls:
            _create("whatweb", "R4", targets=urls,
                    trigger_detail={"urls": urls,
                                    "reason": f"{len(urls)} web service(s) found"},
                    depends_on_seq=completed_stage.seq)
            # R10: ZAP follow-up pass (the ZAP flag rides on an Nmap
            # stage; the first Nmap pass already ran, so a second
            # pass carries it — the R13 second-pass precedent).
            if _handoff_on(run, "R10") and "nmap" in plan_engines:
                if not _stage_exists(db, run, "nmap", trigger="R10"):
                    actions.append({
                        "action": "create", "engine": "nmap", "trigger": "R10",
                        "targets": sorted({p["ip"] for p in open_ports}),
                        "trigger_detail": {"urls": urls,
                                           "reason": "web service found and ZAP enabled"},
                        "depends_on_seq": completed_stage.seq,
                        "options": {"zap_scan": True}})
        if any(int(p["port"]) == 161 for p in open_ports):
            snmp_hosts = sorted({p["ip"] for p in open_ports
                                 if int(p["port"]) == 161})
            _create("snmp", "R8", targets=snmp_hosts,
                    trigger_detail={"hosts": snmp_hosts,
                                    "reason": "SNMP port 161 open"},
                    depends_on_seq=completed_stage.seq)
        # R19 (OFF by default, 1.32.0): Windows services found ->
        # NetExec check-tier fingerprint (P1 only, never a
        # credential). Triggers on SMB 445 / WinRM 5985 / RDP 3389.
        nx_hosts = sorted({p["ip"] for p in open_ports
                           if int(p["port"]) in (445, 5985, 3389)})
        if nx_hosts:
            _create("netexec", "R19", targets=nx_hosts,
                    trigger_detail={
                        "hosts": nx_hosts,
                        "ports": sorted({int(p["port"]) for p in open_ports
                                         if int(p["port"]) in (445, 5985, 3389)}),
                        "reason": "Windows service (445/5985/3389) open — "
                                  "NetExec check-tier fingerprint (P1)"},
                    depends_on_seq=completed_stage.seq,
                    options={"tier": "check", "mode": "check",
                             "presets": ["P1"], "preset": "P1"})
        # R20 (OFF by default, 1.33.0): LDAP found -> BloodHound
        # dc_only collect of the configured domain (saved
        # credential only; no domain/saved credential = no stage,
        # the rule-firing record names the skip).
        if any(int(p["port"]) == 389 for p in open_ports):
            from ..models import BloodhoundDomain
            domain_row = (db.query(BloodhoundDomain)
                          .filter(BloodhoundDomain
                                  .credential_set_id.isnot(None))
                          .order_by(BloodhoundDomain.domain).first())
            if domain_row is not None:
                _create("bloodhound", "R20",
                        targets=[domain_row.domain],
                        trigger_detail={
                            "domain": domain_row.domain,
                            "ports": [389],
                            "reason": "LDAP port 389 open — "
                                      "BloodHound dc_only collect"},
                        depends_on_seq=completed_stage.seq,
                        options={"scope": "dc_only"})
        # R11 (OFF by default): a check-mode Metasploit pass. The
        # runner itself matches services to modules; the chain only
        # asks for the pass when Nmap found services at all.
        if _handoff_on(run, "R11") and "nmap" in plan_engines and open_ports:
            if not _stage_exists(db, run, "nmap", trigger="R11"):
                actions.append({
                    "action": "create", "engine": "nmap", "trigger": "R11",
                    "targets": sorted({p["ip"] for p in open_ports}),
                    "trigger_detail": {"reason": "Nmap found services; check-mode pass requested",
                                       "services": sorted({p.get("service", "") for p in open_ports if p.get("service")})},
                    "depends_on_seq": completed_stage.seq,
                    "options": {"metasploit_checks": True,
                                "metasploit_mode": "check"}})
    # --- web chain (R5/R6/R7) ---------------------------------------------
    if engine == "whatweb":
        rows = _stage_result_rows(db, completed_stage)
        techs = [r for r in rows if r.kind == "technology"]
        urls = []
        for r in rows:
            extra = dict(r.extra or {})
            url = extra.get("url") or (r.value if str(r.value).startswith("http") else None)
            if url and url not in urls:
                urls.append(url)
        if not urls and completed_stage.targets:
            urls = [t for t in completed_stage.targets if str(t).startswith("http")]
        if techs and urls:
            _create("nikto", "R5", targets=urls,
                    trigger_detail={"urls": urls,
                                    "technologies": len(techs)},
                    depends_on_seq=completed_stage.seq)
            # R6 via the WhatWeb leg (a real site exists to explore).
            _create("gobuster", "R6", targets=urls,
                    trigger_detail={"urls": urls,
                                    "reason": "WhatWeb fingerprinted a real site"},
                    depends_on_seq=completed_stage.seq)
    if engine == "nikto":
        rows = _stage_result_rows(db, completed_stage)
        urls = []
        for r in rows:
            extra = dict(r.extra or {})
            url = extra.get("url")
            if url and url not in urls:
                urls.append(url)
        if not urls and completed_stage.targets:
            urls = [t for t in completed_stage.targets if str(t).startswith("http")]
        if urls:
            _create("gobuster", "R6", targets=urls,
                    trigger_detail={"urls": urls,
                                    "reason": "Nikto completed"},
                    depends_on_seq=completed_stage.seq)
    if engine == "gobuster":
        rows = _stage_result_rows(db, completed_stage)
        paths = [r for r in rows if r.kind == "path"]
        urls = []
        for r in rows:
            extra = dict(r.extra or {})
            url = extra.get("url")
            if url and url not in urls:
                urls.append(url)
        if not urls and completed_stage.targets:
            urls = [t for t in completed_stage.targets if str(t).startswith("http")]
        if paths and urls:
            _create("ffuf", "R7", targets=[f"{u}/FUZZ" if "FUZZ" not in u else u
                                           for u in urls],
                    trigger_detail={"urls": urls, "paths": len(paths)},
                    depends_on_seq=completed_stage.seq)
    # --- SNMP -> seed discovery (R13) --------------------------------------
    if engine == "snmp":
        rows = _stage_result_rows(db, completed_stage)
        answered = any((dict(r.extra or {}).get("sysdescr") or
                        dict(r.extra or {}).get("sysobjectid") or
                        r.kind in ("sysdescr", "community"))
                       for r in rows) or bool(rows)
        if answered and "nmap" in plan_engines and _handoff_on(run, "R13"):
            if not _stage_exists(db, run, "nmap", trigger="R13"):
                hosts = sorted({str(r.value) for r in rows
                                if r.kind in ("host", "ip")} |
                               {str(t) for t in (completed_stage.targets or [])})
                actions.append({
                    "action": "create", "engine": "nmap", "trigger": "R13",
                    "targets": hosts or list(run.targets or []),
                    "trigger_detail": {"reason": "SNMP answered — seed discovery pass",
                                       "hosts": hosts},
                    "depends_on_seq": completed_stage.seq,
                    "options": {"snmp_discovery": True,
                                "cdp_discovery": True,
                                "lldp_discovery": True}})
    return actions


def apply_rule_actions(db: Session, run: MasterRun, actions: list[dict],
                       user=None) -> list[MasterStage]:
    """Apply evaluate_rules() actions: create stages, retarget a
    pending stage, or run the R14 inventory step. Idempotent per
    action — a retarget only applies while the stage is still
    pending with no targets, and a create is skipped when a live
    stage for that engine+trigger already exists."""
    created: list[MasterStage] = []
    stages = stages_of(db, run)
    next_seq = (max([s.seq for s in stages]) + 1) if stages else 0
    for action in actions:
        kind = action.get("action")
        if kind == "retarget":
            stage = db.query(MasterStage).filter(
                MasterStage.id == uuid.UUID(str(action["stage_id"]))).first()
            if stage is None or stage.status != "pending" or stage.targets:
                continue
            stage.targets = list(action.get("targets") or [])
            stage.trigger = action.get("trigger") or stage.trigger
            stage.trigger_detail = dict(action.get("trigger_detail") or {})
            stage.depends_on_seq = action.get("depends_on_seq")
            db.commit()
        elif kind == "create":
            engine = action["engine"]
            trigger = action.get("trigger")
            if _stage_exists(db, run, engine, trigger=trigger):
                continue
            # Nmap follow-up passes (R10/R11/R13) are the exception
            # to the one-stage-per-engine rule — they are distinct
            # passes with distinct triggers, so _stage_exists with
            # the trigger above is the right guard.
            stage = MasterStage(
                master_run_id=run.id, seq=next_seq, engine=engine,
                kind=_stage_kind(engine), status="pending",
                targets=list(action.get("targets") or []),
                trigger=trigger,
                trigger_detail=dict(action.get("trigger_detail") or {}),
                depends_on_seq=action.get("depends_on_seq"))
            db.add(stage)
            db.commit()
            db.refresh(stage)
            created.append(stage)
            next_seq += 1
            # Per-engine options for a rule stage: the plan's options
            # for that engine, plus the rule's overrides (e.g. R10's
            # zap_scan). Stored on the stage's trigger_detail so the
            # poller can pass them at creation time.
            overrides = dict(action.get("options") or {})
            if overrides:
                detail = dict(stage.trigger_detail or {})
                detail["engine_options"] = overrides
                stage.trigger_detail = detail
                db.commit()
        elif kind == "inventory":
            from ..services.engine_graph import add_engine_hosts_to_inventory
            pairs = [(str(h), str(i) if i else None)
                     for h, i in (action.get("pairs") or [])]
            try:
                added = add_engine_hosts_to_inventory(db, pairs)
            except Exception:
                logger.warning("R14 inventory step failed for run %s",
                               run.id, exc_info=True)
                added = 0
            warnings = list(run.warnings or [])
            warnings.append(f"Added {added} host(s) to the inventory "
                            f"(OSINT results)")
            run.warnings = warnings
            db.commit()
    return created


# --------------------------------------------------------------------------
# Funnel (§7.1) + graph (§5)
# --------------------------------------------------------------------------

def _scan_stage_graph(db: Session, stage: MasterStage) -> dict:
    """A stage graph for a scan-table stage (masscan/zmap/nmap):
    host -> open port, from the scan's own stored output / Port
    rows. No invented links — a host with no open ports is a lone
    node."""
    if stage.engine in ("masscan", "zmap"):
        open_ports = open_ports_from_scan(db, stage)
    else:
        open_ports = nmap_open_ports(db, stage)
    nodes: list[dict] = []
    edges: list[dict] = []
    seen: set[str] = set()
    scan = stage_run(db, stage)
    hosts = sorted({str(p["ip"]) for p in open_ports} |
                   {str(t) for t in (getattr(scan, "targets", None) or [])
                    if _looks_like_ip(str(t))})
    for host in hosts:
        nid = f"host:{host}"
        if nid not in seen:
            seen.add(nid)
            nodes.append({"id": nid, "kind": "host", "label": host,
                          "sublabel": ""})
    for p in open_ports:
        pid = f"port:{p['ip']}:{p['port']}"
        if pid not in seen:
            seen.add(pid)
            nodes.append({"id": pid, "kind": "port",
                          "label": f"{p['port']}/{p.get('proto') or 'tcp'}",
                          "sublabel": str(p.get("service") or "")})
        edges.append({"from": f"host:{p['ip']}", "to": pid,
                      "label": "open"})
    return {"nodes": nodes, "edges": edges,
            "total_nodes": len(nodes), "total_edges": len(edges),
            "truncated": False}


def build_master_funnel(db: Session, run: MasterRun) -> dict:
    """The funnel: one entry per stage (in execution order) plus a
    plain-language summary line per stage. Every number comes from
    the stage's result_counts — the same numbers the stage sections
    render — so the funnel and the sections reconcile exactly."""
    stages = stages_of(db, run)
    entries = []
    lines = []
    totals = {"hosts": 0, "ips": 0, "ports": 0, "findings": 0, "results": 0}
    for stage in stages:
        counts = dict(stage.result_counts or {})
        if not counts and stage.status == "completed":
            counts = stage_result_counts(db, stage)
        entry = {
            "seq": stage.seq, "engine": stage.engine,
            "trigger": stage.trigger or "plan",
            "status": stage.status,
            "targets": list(stage.targets or []),
            "counts": counts,
            "error": stage.error,
            "elapsed_seconds": stage.elapsed_seconds,
        }
        entries.append(entry)
        for key in totals:
            totals[key] += int(counts.get(key, 0) or 0)
        lines.append(_funnel_line(stage, counts))
    return {"stages": entries, "lines": [l for l in lines if l],
            "totals": totals}


def _funnel_line(stage: MasterStage, counts: dict) -> str:
    engine = stage.engine
    if stage.status in ("pending", "running"):
        return f"{engine}: {stage.status}"
    if stage.status == "skipped":
        return f"{engine}: skipped — {stage.error or 'dependency not met'}"
    if stage.status == "failed":
        return f"{engine}: failed — {stage.error or 'see stage error'}"
    if stage.status == "cancelled":
        return f"{engine}: cancelled"
    if engine in ("harvester", "amass", "subfinder"):
        return (f"{engine} found {counts.get('hosts', 0)} host(s) "
                f"({counts.get('ips', 0)} IP(s))")
    if engine == "massdns":
        return f"massdns resolved {counts.get('results', 0)} name(s)"
    if engine in ("masscan", "zmap"):
        return (f"{engine} scanned {counts.get('hosts', 0)} host(s), "
                f"found {counts.get('ports', 0)} open port(s)")
    if engine == "nmap":
        return (f"nmap fingerprinted {counts.get('ports', 0)} service(s) "
                f"on {counts.get('hosts', 0)} host(s)")
    if engine == "whatweb":
        return f"whatweb found {counts.get('results', 0)} technologie(s)"
    if engine == "netexec":
        return (f"netexec checked {counts.get('hosts', 0)} Windows "
                f"host(s), {counts.get('results', 0)} result(s)")
    if engine == "bloodhound":
        return (f"bloodhound collected {counts.get('hosts', 0)} "
                f"computer(s), {counts.get('results', 0)} result(s)")
    if engine in ("nikto", "gobuster", "ffuf", "snmp"):
        return (f"{engine} found {counts.get('results', 0)} result(s)")
    return f"{engine}: {counts.get('results', 0)} result(s)"


def build_master_graph(db: Session, run: MasterRun, limit: int = 200) -> dict:
    """The combined graph (§5): each stage's graph merged, node ids
    namespaced by stage so a host found by two stages appears once
    per stage context, plus a `stage` node per stage so the graph
    shows the chain. Honest edges only (the stage graphs already
    are); the 200-node cap applies to the merged graph."""
    from ..services.engine_graph import build_engine_graph
    nodes: list[dict] = []
    edges: list[dict] = []
    seen: set[str] = set()

    def _add(node: dict):
        if node["id"] not in seen:
            seen.add(node["id"])
            nodes.append(node)

    for stage in stages_of(db, run):
        stage_node = f"master:stage:{stage.seq}"
        _add({"id": stage_node, "kind": "stage", "label": stage.engine,
              "sublabel": f"{stage.trigger or 'plan'} · {stage.status}"})
        row = stage_run(db, stage)
        if row is None:
            continue
        try:
            if stage.kind == "table":
                rows = _stage_result_rows(db, stage)
                graph = build_engine_graph(stage.engine, row, rows)
            else:
                # Scan-table stages (masscan/zmap/nmap) have no
                # engine-result rows and no .target attribute, so
                # build_engine_graph cannot read them — build the
                # honest graph from the scan's own open ports
                # instead (host -> port, service as the sublabel).
                graph = _scan_stage_graph(db, stage)
        except Exception:
            logger.warning("Master graph: stage %s graph failed",
                           stage.id, exc_info=True)
            continue
        for node in graph.get("nodes", []):
            nid = f"master:{stage.seq}:{node['id']}"
            _add({"id": nid, "kind": node.get("kind", ""),
                  "label": node.get("label", ""),
                  "sublabel": node.get("sublabel", "")})
            edges.append({"from": stage_node, "to": nid,
                          "label": "found"})
        for edge in graph.get("edges", []):
            edges.append({"from": f"master:{stage.seq}:{edge['from']}",
                          "to": f"master:{stage.seq}:{edge['to']}",
                          "label": edge.get("label", "")})
    total_nodes = len(nodes)
    total_edges = len(edges)
    truncated = total_nodes > limit
    return {"nodes": nodes[:limit],
            "edges": [e for e in edges
                      if e["from"] in {n["id"] for n in nodes[:limit]}
                      and e["to"] in {n["id"] for n in nodes[:limit]}],
            "total_nodes": total_nodes, "total_edges": total_edges,
            "truncated": truncated}


# --------------------------------------------------------------------------
# Poller state machine (§1.2/§1.4) — the beat task calls poll_master_runs
# --------------------------------------------------------------------------

def _task_state(task_id: str | None):
    """Celery task state via AsyncResult, or None when there is no
    broker / no task id (unknown — the poller leaves the stage
    alone). Isolated here so tests can inject a stub."""
    if not task_id:
        return None
    try:
        from worker.celery_app import celery_app
        return celery_app.AsyncResult(task_id).state
    except Exception:
        return None


def _finish_stage(db: Session, stage: MasterStage, status: str,
                  error: str | None = None) -> None:
    now = datetime.utcnow()
    stage.status = status
    stage.stage = status
    stage.ended_at = now
    if stage.started_at:
        stage.elapsed_seconds = (now - stage.started_at).total_seconds()
    if error:
        stage.error = str(error)[:2000]
    if status == "completed":
        stage.result_counts = stage_result_counts(db, stage)
    db.commit()


def _skip_dependents(db: Session, run: MasterRun, failed_stage: MasterStage,
                     reason: str) -> None:
    """Mark stages that depend on a failed stage as skipped (§6) —
    transitively (a stage skipped this way skips its own
    dependents). In sequential mode every later stage depends on
    the failed one."""
    stages = stages_of(db, run)
    failed_seqs = {failed_stage.seq}
    changed = True
    while changed:
        changed = False
        for stage in stages:
            if stage.status != "pending" or stage.seq in failed_seqs:
                continue
            depends = stage.depends_on_seq is not None and \
                stage.depends_on_seq in failed_seqs
            sequential = (run.mode == "sequential" and
                          stage.seq > failed_stage.seq)
            if depends or sequential:
                stage.status = "skipped"
                stage.stage = "skipped"
                stage.error = reason
                stage.ended_at = datetime.utcnow()
                db.commit()
                failed_seqs.add(stage.seq)
                changed = True


def _stage_ready(db: Session, run: MasterRun, stage: MasterStage,
                 stages: list[MasterStage]) -> bool:
    """Whether a pending stage may start now (mode rules §2/§3)."""
    if run.mode == "sequential":
        return all(s.status in STAGE_TERMINAL for s in stages
                   if s.seq < stage.seq)
    if run.mode == "parallel":
        groups = list((run.plan or {}).get("parallel_groups") or [])
        group_idx = None
        for i, group in enumerate(groups):
            if stage.engine in group:
                group_idx = i
                break
        if group_idx is None:
            return True
        earlier = [e for g in groups[:group_idx] for e in g]
        return all(s.status in STAGE_TERMINAL for s in stages
                   if s.engine in earlier)
    # Smart: a rule stage starts when its dependency completed; an
    # initial fast-scanner stage starts when the OSINT head is
    # terminal (its targets come from R2); anything else starts.
    if stage.depends_on_seq is not None:
        dep = next((s for s in stages if s.seq == stage.depends_on_seq), None)
        return dep is not None and dep.status == "completed"
    if stage.engine in ("masscan", "zmap") and stage.trigger == "plan":
        osint = [s for s in stages
                 if s.engine in ("harvester", "amass", "subfinder")
                 and s.seq < stage.seq]
        return all(s.status in STAGE_TERMINAL for s in osint)
    return True


def _running_slots_free(db: Session, run: MasterRun) -> bool:
    """The shared MAX_CONCURRENT_SCANS cap (§1.3): a master stage
    counts against the same cap as ordinary scans/runs, one slot
    per running stage."""
    from ..api.v1._engine_factory import _running_count, _setting as _fsetting
    try:
        cap = int(_fsetting(db, "max_concurrent_scans", "3") or 3)
    except (TypeError, ValueError):
        cap = 3
    return _running_count(db) < cap


def poll_master_run(db: Session, run: MasterRun, *,
                    task_state_fn=None, now: datetime | None = None) -> dict:
    """One poller pass over one master run. Idempotent: re-running
    on the same state creates no duplicate stage and enqueues no
    duplicate task. Returns a summary dict (started/advanced/
    finished/skipped counts) for the beat task's log."""
    now = now or datetime.utcnow()
    if run.status in ("completed", "failed", "cancelled"):
        return {"run_id": str(run.id), "status": run.status,
                "action": "none"}
    # Per-run lock (§1.2): a crashed poller cannot wedge a run —
    # the lock expires after 120 s.
    if run.locked_until is not None and run.locked_until > now:
        return {"run_id": str(run.id), "status": run.status,
                "action": "locked"}
    run.locked_until = now + timedelta(seconds=POLLER_LOCK_SECONDS)
    db.commit()
    summary = {"run_id": str(run.id), "status": run.status,
               "started": 0, "advanced": 0, "failed": 0, "skipped": 0}
    try:
        timeout_hours = int((run.plan or {}).get("timeout_hours") or
                            (run.options or {}).get("timeout_hours") or 12)
        if run.started_at and (now - run.started_at) > timedelta(hours=timeout_hours):
            _fail_run_for_timeout(db, run, timeout_hours)
            summary["status"] = run.status
            return summary
        stages = stages_of(db, run)
        # --- reconcile running stages --------------------------------
        for stage in stages:
            if stage.status != "running":
                continue
            row_status = stage_status(db, stage)
            if row_status in ("completed", "failed", "cancelled"):
                _finish_stage(db, stage, row_status,
                              error=getattr(stage_run(db, stage), "error", None)
                              if row_status == "failed" else None)
                summary["advanced"] += 1
                if row_status == "failed":
                    summary["failed"] += 1
                    _skip_dependents(
                        db, run, stage,
                        f"needs {stage.engine} output — {stage.engine} failed: "
                        f"{stage.error or 'see stage error'}")
                elif row_status == "completed":
                    # Rules fire on completion (smart mode only —
                    # sequential/parallel plans are fixed).
                    if run.mode == "smart":
                        actions = evaluate_rules(db, run, stage)
                        apply_rule_actions(db, run, actions)
                        # R14's inventory note lands in warnings; the
                        # fan-out warning (§4.3) too.
                        _warn_fanout(db, run, stage)
                stages = stages_of(db, run)
                continue
            # Still running (or no row yet): reconcile via the Celery
            # task state (§1.4).
            state_fn = task_state_fn or _task_state
            state = state_fn(stage.celery_task_id) if stage.celery_task_id else None
            if state in ("FAILURE", "REVOKED"):
                _finish_stage(db, stage, "failed",
                              error="worker task ended without completing")
                summary["failed"] += 1
                _skip_dependents(
                    db, run, stage,
                    f"needs {stage.engine} output — {stage.engine} failed: "
                    f"worker task ended without completing")
                stages = stages_of(db, run)
            elif state == "PENDING" and stage.started_at and \
                    (now - stage.started_at) > timedelta(hours=timeout_hours):
                _finish_stage(db, stage, "failed",
                              error="no progress / task lost")
                summary["failed"] += 1
                _skip_dependents(
                    db, run, stage,
                    f"needs {stage.engine} output — {stage.engine} failed: "
                    f"no progress / task lost")
                stages = stages_of(db, run)
        # --- start pending stages ------------------------------------
        stages = stages_of(db, run)
        if run.status == "pending":
            run.status = "running"
            run.started_at = run.started_at or now
            db.commit()
        for stage in stages:
            if stage.status != "pending":
                continue
            if not _stage_ready(db, run, stage, stages):
                continue
            if not _running_slots_free(db, run):
                break
            try:
                user = _run_owner(db, run)
                create_stage_run(db, run, stage, user)
            except HTTPException as e:
                _finish_stage(db, stage, "failed", error=e.detail)
                summary["failed"] += 1
                _skip_dependents(
                    db, run, stage,
                    f"needs {stage.engine} output — {stage.engine} failed: {e.detail}")
                stages = stages_of(db, run)
                continue
            except Exception as e:
                _finish_stage(db, stage, "failed", error=str(e))
                summary["failed"] += 1
                _skip_dependents(
                    db, run, stage,
                    f"needs {stage.engine} output — {stage.engine} failed: {e}")
                stages = stages_of(db, run)
                continue
            if stage.status == "skipped":
                # create_stage_run skipped it with a note (e.g.
                # BloodHound with no configured domain/saved
                # credential) — terminal, never "running".
                stages = stages_of(db, run)
                continue
            stage.status = "running"
            stage.stage = "starting"
            stage.started_at = now
            db.commit()
            summary["started"] += 1
            run.stage = stage.engine
            run.progress_note = f"Running {stage.engine}"
            db.commit()
            # Sequential mode starts one stage per pass (the next
            # stage waits for this one to complete). Smart mode
            # starts the whole plan head (the OSINT sources) in one
            # pass, then one rule stage at a time. Parallel starts
            # as many as the cap allows.
            if run.mode == "sequential":
                break
            if run.mode == "smart" and stage.trigger != "plan":
                break
        # --- finish the run when every stage is terminal ------------
        stages = stages_of(db, run)
        if stages and all(s.status in STAGE_TERMINAL for s in stages):
            _finalize_run(db, run)
        elif stages:
            current = next((s for s in stages if s.status == "running"), None)
            if current is not None:
                run.stage = current.engine
            db.commit()
        summary["status"] = run.status
        return summary
    finally:
        # The lock is per-pass, never held across passes.
        try:
            db.refresh(run)
        except Exception:
            pass
        run.locked_until = None
        db.commit()


def _run_owner(db: Session, run: MasterRun):
    """The run's owner (for stage creation, which records
    created_by). Falls back to a bare namespace when the user row
    is gone — stage creation only reads .id."""
    if run.created_by is None:
        return None
    from ..models import User
    user = db.query(User).filter(User.id == run.created_by).first()
    if user is not None:
        return user
    class _Gone:
        id = run.created_by
    return _Gone()


def _warn_fanout(db: Session, run: MasterRun, stage: MasterStage) -> None:
    """Fan-out guard (§4.3): when OSINT found many hosts, say so in
    the run's warnings before the port sweep covers them."""
    if stage.engine not in ("harvester", "amass", "subfinder", "massdns"):
        return
    counts = stage.result_counts or {}
    hosts = int(counts.get("hosts", 0) or 0)
    ips = int(counts.get("ips", 0) or 0)
    if hosts >= 100 or ips >= 100:
        warnings = list(run.warnings or [])
        note = (f"OSINT found {hosts} host(s) ({ips} IP(s)) — the port "
                f"sweep will cover {ips or hosts} host(s)")
        if note not in warnings:
            warnings.append(note)
            run.warnings = warnings
            db.commit()


def _finalize_run(db: Session, run: MasterRun) -> None:
    """Master completion (§6): completed when every stage is
    terminal and at least one completed; completed + has_failures
    when some failed/were skipped-for-dependency; failed when no
    stage completed; cancelled is set by cancel, never here."""
    stages = stages_of(db, run)
    now = datetime.utcnow()
    completed = [s for s in stages if s.status == "completed"]
    failed = [s for s in stages if s.status in ("failed", "skipped")]
    run.has_failures = bool(failed)
    if not completed:
        run.status = "failed"
        run.error = "no stage completed"
    else:
        run.status = "completed"
        if failed:
            warnings = list(run.warnings or [])
            for s in failed:
                warnings.append(f"{s.engine} {s.status}: {s.error or ''}".strip())
            run.warnings = warnings
    run.ended_at = now
    if run.started_at:
        run.elapsed_seconds = (now - run.started_at).total_seconds()
    run.stage = "completed" if run.status == "completed" else run.stage
    db.commit()


def _fail_run_for_timeout(db: Session, run: MasterRun, timeout_hours: int) -> None:
    """Wall-clock safety bound (§8.2): the run is failed, remaining
    stages skipped, nothing left running."""
    for stage in stages_of(db, run):
        if stage.status in ("pending", "running"):
            stage.status = "skipped"
            stage.stage = "skipped"
            stage.error = (f"master scan wall-clock timeout "
                           f"({timeout_hours}h) reached")
            stage.ended_at = datetime.utcnow()
    run.status = "failed"
    run.error = (f"master scan exceeded its {timeout_hours}h wall-clock "
                 f"timeout (a safety bound)")
    run.ended_at = datetime.utcnow()
    if run.started_at:
        run.elapsed_seconds = (run.ended_at - run.started_at).total_seconds()
    run.locked_until = None
    db.commit()


def poll_master_runs(db: Session, *, task_state_fn=None) -> dict:
    """Poll every live master run once (the beat task's body)."""
    runs = db.query(MasterRun).filter(
        MasterRun.status.in_(("pending", "running"))).all()
    results = []
    for run in runs:
        try:
            results.append(poll_master_run(db, run, task_state_fn=task_state_fn))
        except Exception as e:
            logger.warning("Master poll failed for run %s: %s", run.id, e)
            results.append({"run_id": str(run.id), "status": run.status,
                            "action": "error", "error": str(e)})
    return {"checked": len(results), "runs": results}


# --------------------------------------------------------------------------
# Lifecycle (§6/§8.3) — cancel / restart / delete
# --------------------------------------------------------------------------

def cancel_master_run(db: Session, run: MasterRun, user,
                      *, ip_address: str | None = None) -> MasterRun:
    """Cancel (§6): the master row CANCELLED + ended_at; the running
    stage's Celery task is revoked best-effort (terminate=False)
    and its run-row status flag is set so the runner notices
    (check_cancelled / _require_not_cancelled — the exact scans.py
    cancel_scan mechanism). Queued stages are skipped with reason
    "master scan cancelled". Completed stages keep their results."""
    from ..services import audit as audit_svc
    now = datetime.utcnow()
    if run.status in ("completed", "failed", "cancelled"):
        raise HTTPException(status_code=400,
                            detail=f"Master scan already {run.status}")
    for stage in stages_of(db, run):
        if stage.status == "running":
            if stage.celery_task_id:
                try:
                    from worker.celery_app import celery_app
                    celery_app.control.revoke(stage.celery_task_id,
                                              terminate=False)
                except Exception:
                    logger.warning("Could not revoke master stage task %s",
                                   stage.celery_task_id, exc_info=True)
            row = stage_run(db, stage)
            if row is not None:
                try:
                    if stage.kind == "scan":
                        row.status = ScanStatus.CANCELLED
                        row.stage = "cancelled"
                        row.end_time = now
                    else:
                        row.status = "cancelled"
                        row.stage = "cancelled"
                        row.ended_at = now
                    db.commit()
                except Exception:
                    db.rollback()
            _finish_stage(db, stage, "cancelled")
        elif stage.status == "pending":
            stage.status = "skipped"
            stage.stage = "skipped"
            stage.error = "master scan cancelled"
            stage.ended_at = now
            db.commit()
    run.status = "cancelled"
    run.stage = "cancelled"
    run.ended_at = now
    if run.started_at:
        run.elapsed_seconds = (now - run.started_at).total_seconds()
    db.commit()
    audit_svc.write_audit(db, action="masterscan_cancelled",
                          component="master_scan",
                          description=f"Master scan {run.id} cancelled",
                          user=user, ip_address=ip_address)
    return run


def restart_master_run(db: Session, run: MasterRun, user) -> MasterRun:
    """Restart (§6): a NEW master run from the same frozen plan (new
    stage rows, new run rows) — never reuses old stage rows, so the
    old run stays as an audit trail."""
    if run.status in ("pending", "running"):
        raise HTTPException(status_code=400,
                            detail="Master scan is still running")
    plan = dict(run.plan or {})
    new_run = create_master_run(db, plan, user, name=run.name)
    new_run.targets = list(run.targets or [])
    new_run.expanded_targets = list(run.expanded_targets or []) \
        if run.expanded_targets else None
    db.commit()
    return new_run


def delete_master_run(db: Session, run: MasterRun, user,
                      *, ip_address: str | None = None) -> None:
    """Delete (§8.3): the master run, its stage rows (FK cascade)
    and its stage runs + results (the existing per-engine delete
    paths — _delete_run_rows for table engines, _unlink_scan_rows +
    row delete for scan rows). Inventory devices/ports are kept, and
    reports generated from the run are kept with master_run_id
    nulled (the _unlink_scan_rows pattern). Running/pending runs
    cannot be deleted — cancel first."""
    from ..services import audit as audit_svc
    if run.status in ("pending", "running"):
        raise HTTPException(
            status_code=400,
            detail="Master scan is still running — cancel the master scan first")
    from ..api.v1._engine_factory import _delete_run_rows
    from ..api.v1.scans import _unlink_scan_rows
    for stage in stages_of(db, run):
        row = stage_run(db, stage)
        if row is None:
            continue
        if stage.kind == "scan":
            _unlink_scan_rows(db, row.id)
            db.delete(row)
        else:
            try:
                result_model = engine_result_model(stage.engine)
            except KeyError:
                continue
            _delete_run_rows(db, engine_run_model(stage.engine),
                             result_model, row)
    db.query(Report).filter(Report.master_run_id == run.id).update(
        {Report.master_run_id: None}, synchronize_session=False)
    db.query(ScheduledReport).filter(
        ScheduledReport.master_run_id == run.id).update(
        {ScheduledReport.master_run_id: None}, synchronize_session=False)
    db.delete(run)
    db.commit()
    audit_svc.write_audit(db, action="masterscan_deleted",
                          component="master_scan",
                          description=f"Master scan {run.id} deleted",
                          user=user, ip_address=ip_address)


# --------------------------------------------------------------------------
# Serialisers
# --------------------------------------------------------------------------

def stage_out(db: Session, stage: MasterStage) -> dict:
    counts = dict(stage.result_counts or {})
    row = stage_run(db, stage)
    return {
        "id": str(stage.id), "seq": stage.seq, "engine": stage.engine,
        "kind": stage.kind,
        "run_id": str(stage.run_id) if stage.run_id else None,
        "scan_id": str(stage.scan_id) if stage.scan_id else None,
        "status": stage.status, "stage": stage.stage,
        "targets": list(stage.targets or []),
        "trigger": stage.trigger, "trigger_detail": stage.trigger_detail or {},
        "progress_note": getattr(row, "progress_note", None),
        "depends_on_seq": stage.depends_on_seq,
        "error": stage.error, "result_counts": counts,
        "celery_task_id": stage.celery_task_id,
        "created_at": stage.created_at.isoformat() if stage.created_at else None,
        "started_at": stage.started_at.isoformat() if stage.started_at else None,
        "ended_at": stage.ended_at.isoformat() if stage.ended_at else None,
        "elapsed_seconds": stage.elapsed_seconds,
    }


_RULE_NAMES = {
    "R1": "OSINT finds subdomains",
    "R2": "Subdomains resolve to IPs",
    "R3": "Fast scan finds open ports",
    "R4": "Nmap finds a web service",
    "R5": "A real website was fingerprinted",
    "R6": "Nikto found something, or a site exists to explore",
    "R7": "Content discovery found real paths",
    "R8": "SNMP port is open",
    "R9": "A vulnerability scan was requested",
    "R10": "A web target exists and ZAP is healthy",
    "R11": "A discovered service matches a Metasploit module",
    "R12": "A discovered service matches a default login",
    "R13": "A device answers SNMP",
    "R14": "New external hosts discovered",
    "R15": "OSINT finds subdomains (second source)",
    "R16": "Subdomains need resolving to IPs",
    "R17": "Cloud account picked (not wired)",
    "R18": "Wireless network found (not wired)",
    "R19": "Windows service (SMB/WinRM/RDP) is open",
    "R20": "LDAP service is open (BloodHound dc_only collect)",
}

_RULE_TARGETS = {
    "R1": "amass", "R3": "nmap", "R4": "whatweb", "R5": "nikto",
    "R6": "gobuster", "R7": "ffuf", "R8": "snmp", "R10": "nmap",
    "R11": "nmap", "R13": "nmap", "R15": "subfinder",
    "R16": "massdns", "R19": "netexec", "R20": "bloodhound",
}


def rule_firings_out(db: Session, run: MasterRun,
                     stages: list[MasterStage]) -> list[dict]:
    """The canonical §4.3 audit record for the detail page.

    Stage-triggered rules are proven by the stage rows themselves.
    R2's retarget also stamps the fast-scanner stage trigger. R9/R12
    are flags inside the Nmap stage, and R14 is the inventory warning;
    those are reported from the frozen plan / warnings rather than
    invented stage rows. Non-smart runs return no rule record.
    """
    if run.mode != "smart":
        return []
    plan = dict(run.plan or {})
    engines = set(plan.get("engines") or [])
    nmap_options = dict((plan.get("engine_options") or {}).get("nmap") or {})
    out: list[dict] = []
    for rule in [f"R{i}" for i in range(1, 21)]:
        fired_stages = [s for s in stages if s.trigger == rule]
        fired = bool(fired_stages)
        detail = None
        reason = None
        if fired:
            details = [dict(s.trigger_detail or {}) for s in fired_stages]
            detail = details[0] if len(details) == 1 else {"stages": details}
        elif rule == "R9":
            fired = bool(nmap_options.get("vulnerability_scan"))
            detail = {"engine": "nmap"} if fired else None
            reason = None if fired else "Vulnerability scan was not requested"
        elif rule == "R12":
            fired = bool(nmap_options.get("default_creds_check"))
            detail = {"engine": "nmap"} if fired else None
            reason = None if fired else "Default-credential check was not requested"
        elif rule == "R14":
            warning = next((w for w in (run.warnings or [])
                            if "Added " in w and "to the inventory" in w), None)
            fired = warning is not None
            detail = {"reason": warning} if warning else None
            reason = None if fired else (
                "Not triggered yet" if run.status in ("pending", "running")
                else "No resolved external hosts were added to inventory")
        elif rule in ("R17", "R18"):
            reason = "Not wired — its engine is not built"
        elif not _handoff_on(run, rule):
            reason = "Switched off in this run's plan"
        elif rule == "R2":
            fast = plan.get("fast_scanner") or "masscan"
            reason = (f"{fast} was not picked" if fast not in engines else
                      "Not triggered yet" if run.status in ("pending", "running")
                      else "No resolved IPs were passed to the fast scanner")
        elif rule == "R20" and _RULE_TARGETS.get(rule) in engines:
            from ..models import BloodhoundDomain
            has_domain = (db.query(BloodhoundDomain)
                          .filter(BloodhoundDomain
                                  .credential_set_id.isnot(None))
                          .first()) is not None
            reason = (None if has_domain else
                      "Skipped: no configured domain with a saved "
                      "credential")
            if reason is None:
                reason = ("Not triggered yet"
                          if run.status in ("pending", "running")
                          else "Trigger condition was not met")
        elif _RULE_TARGETS.get(rule) not in engines:
            reason = f"{_RULE_TARGETS[rule]} was not picked"
        elif run.status in ("pending", "running"):
            reason = "Not triggered yet"
        else:
            reason = "Trigger condition was not met"
        out.append({
            "rule": rule, "name": _RULE_NAMES[rule], "fired": fired,
            "reason": reason, "detail": detail,
        })
    return out


def run_out(db: Session, run: MasterRun, *, include_stages: bool = True) -> dict:
    out = {
        "id": str(run.id), "name": run.name,
        "targets": list(run.targets or []),
        "expanded_targets": list(run.expanded_targets or [])
        if run.expanded_targets else None,
        "mode": run.mode, "status": run.status, "stage": run.stage,
        "progress_note": run.progress_note,
        "plan": dict(run.plan or {}),
        "options": dict(run.options or {}),
        "has_failures": run.has_failures,
        "warnings": list(run.warnings or []),
        "error": run.error,
        "celery_task_id": run.celery_task_id,
        "created_by": str(run.created_by) if run.created_by else None,
        "created_at": run.created_at.isoformat() if run.created_at else None,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "ended_at": run.ended_at.isoformat() if run.ended_at else None,
        "elapsed_seconds": run.elapsed_seconds,
        "archived": run.archived,
        "archived_at": run.archived_at.isoformat() if run.archived_at else None,
    }
    stages = stages_of(db, run)
    out["rule_firings"] = rule_firings_out(db, run, stages)
    if include_stages:
        out["stages"] = [stage_out(db, s) for s in stages]
    return out


def enqueue_orchestrator(run_id) -> str | None:
    """Enqueue run_master_scan for a run; returns the Celery task id
    (None when the broker is down — the poller re-drives the run).
    Same log-but-never-silently-drop pattern as _enqueue_scan."""
    try:
        from worker.celery_app import celery_app
        result = celery_app.send_task(
            "worker.celery_app.run_master_scan", args=[str(run_id)],
            queue="scans")
        return getattr(result, "id", None)
    except Exception:
        logger.exception("Failed to enqueue master scan %s", run_id)
        return None
