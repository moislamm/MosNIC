"""Config drift orchestration (1.29.0, config-drift-brief.md §4.2).

Lives at services/config_drift/orchestration.py (NOT services/
config_drift.py): a module and a package cannot share the name
`config_drift` — the package shadows the module, so the
orchestration file moved inside the package and is re-exported
from services/config_drift/__init__.py.

Read-only, nightly, per-device (Decision D2). Collectors only
read; the only write MosNIC performs is to its own database.

Public interface:
- ``run_nightly_collection(db, triggered_by="beat", device_id=None,
  user=None)`` — start a run (already-running returns the running
  run, ARP-sync pattern) and execute it inline. The beat task and
  the manual API both go through here.
- ``start_run(db, device_id, triggered_by, user)`` — the
  already-running guard + run-row creation (the API creates the row
  synchronously so the response can return the run id, then enqueues
  the Celery task, which calls ``execute_run``).
- ``execute_run(db, run)`` — the collection loop for a run row.
- ``collect_device(db, device, run, user)`` — one device.
- ``import_config(db, device, family, raw_text, user)`` — the
  import endpoint's pipeline: a config captured by hand goes through
  the same normalise / compare / score path as a collection.
- ``purge_old_configs(db, retention_days=None)`` — retention purge.
- ``drift_enabled(db)`` / ``drift_schedule(db)`` /
  ``drift_retention_days(db)`` — the settings readers.

Scope: MosNIC never collects a config from a public IP unless Mo
has explicitly confirmed it (services/scope.py) — there is no
confirmation mechanism in v1, so a non-private IP is skipped with
a reason, never collected.

Secrets never appear in a run row, audit description, error message
or log line from this module (the §0.1 rule, applied here exactly
as in arp_sync.py). Raw/clean configs and diffs are Fernet-encrypted
at rest; secret values are masked at READ time (the API), never by
mutating the stored text.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from ...models import (
    ConfigBaseline, ConfigCredential, ConfigDriftFinding, ConfigDriftRun,
    Device, DeviceConfig, EngineCredential, Setting, User,
)
from ..audit import write_audit
from ..scope import classify_ip
from ..secrets import decrypt_secret, encrypt_secret, secret_fingerprint
from . import golden as _golden
from . import normalise as _normalise
from . import scored as _scored
from .collectors import (
    CollectError, CollectResult, JSON_RAW_FAMILIES, SUPPORTED_FAMILIES,
    get_collector, resolve_collector_family,
)

logger = logging.getLogger("mosnic.config_drift")

__all__ = [
    "drift_enabled", "drift_schedule", "drift_retention_days",
    "start_run", "execute_run", "run_nightly_collection",
    "collect_device", "import_config", "purge_old_configs",
    "resolve_credential", "mask_config_text",
    "build_config_drift_report",
]

# Per-device collection timeout (brief §4.2): 30 s SSH/API.
COLLECTION_TIMEOUT_SECONDS = 30
# A run stuck in "running" longer than this is stale (the worker
# died mid-run) — it is marked failed so the next run is not
# blocked forever by a dead run.
STALE_RUN_AFTER = timedelta(hours=6)

# Family -> golden rule-set role (§7.1). A family with no entry
# falls back to generic_network (firewalls to generic_firewall).
FAMILY_GOLDEN_ROLE = {
    "cisco_ios": "cisco_ios_access_switch",
    "cisco_nxos": "cisco_ios_access_switch",
    "opnsense": "opnsense_firewall",
    "pfsense": "opnsense_firewall",
    "meraki": "meraki_mx",
    "panos": "generic_firewall",
    "fortios": "generic_firewall",
    "asa": "generic_firewall",
    "srx": "generic_firewall",
    "checkpoint": "generic_firewall",
    "sophos": "generic_firewall",
    "sonicwall": "generic_firewall",
    "watchguard": "generic_firewall",
}


# ---------------------------------------------------------------------------
# Settings readers (DEFAULT_SETTINGS defaults; a stored row wins)
# ---------------------------------------------------------------------------

def _setting(db: Session, key: str, default: str) -> str:
    try:
        row = db.query(Setting).filter(Setting.key == key).first()
    except Exception:
        return default
    return str(row.value) if row is not None and row.value is not None else default


def drift_enabled(db: Session) -> bool:
    return _setting(db, "config_drift_enabled", "true").lower() != "false"


def drift_schedule(db: Session) -> tuple[int, int]:
    try:
        hour = int(_setting(db, "config_drift_hour", "3"))
    except ValueError:
        hour = 3
    try:
        minute = int(_setting(db, "config_drift_minute", "30"))
    except ValueError:
        minute = 30
    return max(0, min(23, hour)), max(0, min(59, minute))


def drift_retention_days(db: Session) -> int:
    try:
        return max(1, int(_setting(db, "config_drift_retention_days", "90")))
    except ValueError:
        return 90


# ---------------------------------------------------------------------------
# Secrets (read-time masking; storage is Fernet)
# ---------------------------------------------------------------------------

def mask_config_text(text: str | None) -> str:
    """Mask secret values for display (§6.5)."""
    return _normalise.mask_secrets(text or "")


def _encrypt(text: str | None) -> str | None:
    if text is None:
        return None
    return encrypt_secret(text)


def _decrypt(ciphertext: str | None) -> str | None:
    if not ciphertext:
        return None
    return decrypt_secret(ciphertext)


# ---------------------------------------------------------------------------
# Credentials — dedicated config rows (Q14), OPNsense reuses firewall_api
# ---------------------------------------------------------------------------

def resolve_credential(db: Session, device: Device, family: str) -> dict | None:
    """The read-only credential for one collection, or None.

    Order: (1) for family "opnsense", an EngineCredential row of
    kind firewall_api (Rev. 4 point 11 — reuse the firewall engine's
    vault kind and client, do not duplicate it); (2) a dedicated
    ConfigCredential row for the family (Mo's Q14 answer), preferring
    a scope match on the device IP, then a family match, then a
    family-less row. Returns {kind, username, secret, source} with
    the DECRYPTED secret — the caller passes it to the collector and
    never stores or logs it. A row whose secret cannot be decrypted
    (SECRET_KEY rotated) is treated as "no usable credential".
    """
    if family == "opnsense":
        fw = (db.query(EngineCredential)
              .filter(EngineCredential.kind == "firewall_api").first())
        if fw is not None:
            identifiers = dict(fw.identifiers or {})
            secret = _decrypt(fw.secret_encrypted)
            if secret:
                return {"kind": "firewall_api",
                        "username": identifiers.get("username") or "",
                        "base_url": identifiers.get("base_url") or "",
                        "secret": secret, "source": "firewall_api",
                        "scope": ""}
    rows = (db.query(ConfigCredential)
            .filter((ConfigCredential.family == family)
                    | (ConfigCredential.family.is_(None))).all())
    # Prefer: scope == device IP, then family match, then any.
    def _rank(row: ConfigCredential) -> int:
        if row.scope and row.scope.strip() == (device.ip or ""):
            return 0
        if row.family == family:
            return 1
        return 2
    for row in sorted(rows, key=_rank):
        secret = _decrypt(row.secret_encrypted)
        if secret:
            return {"kind": row.kind, "username": row.username or "",
                    "secret": secret, "source": f"config_credentials:{row.name}",
                    # Phase 2: the scope rides along — API/cloud
                    # collectors read it (controller URL, org id,
                    # cloud region/project/subscription). It is a
                    # locator, never a secret.
                    "scope": row.scope or ""}
    return None


# ---------------------------------------------------------------------------
# Baseline approval / dismissal (§7.2 steps 4–5) — database-only
# actions, NOT device writes (Q15: read-only only, no restore).
# ---------------------------------------------------------------------------

def approve_finding_as_baseline(db: Session, finding: ConfigDriftFinding,
                                user: User | None, note: str | None = None) -> ConfigBaseline:
    """Approve the change in a finding as the new last_known_good
    (§7.2 step 4): the finding becomes `approved`, and the new clean
    config becomes the new last_known_good. The old baseline row is
    replaced (one row per type per device) and the old config remains
    in device_configs history, so the approval is reversible by
    re-approving the old one. A finding with no config (e.g. a
    collection_failed finding) has nothing to approve — ValueError.
    Audit-logged by the caller (the router, which knows the request).
    """
    if finding.device_config_id is None:
        raise ValueError("This finding has no stored config to approve as the baseline")
    config_row = db.query(DeviceConfig).filter(
        DeviceConfig.id == finding.device_config_id).first()
    if config_row is None:
        raise ValueError("The stored config for this finding is gone")
    clean = _decrypt(config_row.clean_config)
    if clean is None or config_row.config_hash is None:
        raise ValueError("The stored config cannot be decrypted")
    device = db.query(Device).filter(Device.id == finding.device_id).first()
    if device is None:
        raise ValueError("The device for this finding is gone")
    baseline = _set_baseline(
        db, device=device, baseline_type="last_known_good",
        config_hash=config_row.config_hash, clean_config=clean,
        approved_by=user)
    finding.status = "approved"
    db.commit()
    return baseline


def dismiss_finding(db: Session, finding: ConfigDriftFinding,
                    reason: str, user: User | None) -> ConfigDriftFinding:
    """Dismiss a finding (§7.2 step 5): the baseline does NOT move.
    The same change will not re-alert tomorrow (the finding's
    last_seen updates), but a FURTHER change will. A dismissal
    without a reason is not recorded — the caller enforces that."""
    finding.status = "dismissed"
    finding.dismiss_reason = reason
    finding.last_seen = datetime.utcnow()
    db.commit()
    return finding


# ---------------------------------------------------------------------------
# Runs — the already-running guard (§4.2, ARP-sync pattern)
# ---------------------------------------------------------------------------

def _running_run(db: Session) -> ConfigDriftRun | None:
    run = (db.query(ConfigDriftRun)
           .filter(ConfigDriftRun.status == "running")
           .order_by(ConfigDriftRun.started_at.desc()).first())
    if run is None:
        return None
    if run.started_at and datetime.utcnow() - run.started_at > STALE_RUN_AFTER:
        # Stale (the worker died mid-run): mark it failed so the
        # next run is not blocked forever by a dead run.
        run.status = "failed"
        run.ended_at = datetime.utcnow()
        run.error = "Run did not finish (worker stopped) — marked failed so the next run can start."
        db.commit()
        logger.warning("Config drift run %s was stale; marked failed", run.id)
        return None
    return run


def start_run(db: Session, device_id=None, triggered_by: str = "manual",
              user: User | None = None) -> tuple[ConfigDriftRun, bool]:
    """Create a run row, or return the already-running run instead
    of starting a second collection (any running run blocks a new
    one — a per-device run during a nightly run would duplicate its
    work, and vice versa). Returns (run, created_new)."""
    existing = _running_run(db)
    if existing is not None:
        return existing, False
    run = ConfigDriftRun(
        status="running", triggered_by=triggered_by,
        device_id=device_id,
        created_by=user.id if user else None,
        started_at=datetime.utcnow(),
    )
    db.add(run)
    db.commit()
    return run, True


# ---------------------------------------------------------------------------
# Findings — one open finding per (device, kind); a persisting drift
# updates last_seen, it does not create a new row each night (§5.1).
# ---------------------------------------------------------------------------

def _open_finding(db: Session, device_id, kind: str, rule_id: str | None = None):
    rows = (db.query(ConfigDriftFinding)
            .filter(ConfigDriftFinding.device_id == device_id,
                    ConfigDriftFinding.status == "open").all())
    for row in rows:
        parts = dict(row.scored_parts or {})
        if parts.get("kind") == kind and parts.get("rule_id") == rule_id:
            return row
    return None


def _upsert_finding(db: Session, *, device, config_row, severity: str,
                    summary: str, diff_text: str | None, scored_parts: dict,
                    kind: str, rule_id: str | None = None,
                    created_by=None) -> tuple[ConfigDriftFinding, bool]:
    """Create or update the open finding for (device, kind). Returns
    (finding, created_new). The summary never contains a secret value
    (callers build it from scored parts, which never hold values)."""
    now = datetime.utcnow()
    parts = dict(scored_parts or {})
    parts["kind"] = kind
    if rule_id:
        parts["rule_id"] = rule_id
    existing = _open_finding(db, device.id, kind, rule_id)
    if existing is not None:
        existing.last_seen = now
        existing.severity = severity
        existing.change_summary = summary[:500]
        if diff_text is not None:
            existing.diff_text = _encrypt(diff_text)
        existing.scored_parts = parts
        if config_row is not None:
            existing.device_config_id = config_row.id
        db.commit()
        return existing, False
    row = ConfigDriftFinding(
        device_id=device.id,
        device_config_id=config_row.id if config_row else None,
        severity=severity, change_summary=summary[:500],
        diff_text=_encrypt(diff_text) if diff_text else None,
        scored_parts=parts, status="open",
        first_seen=now, last_seen=now, created_at=now,
        created_by=created_by,
    )
    db.add(row)
    db.commit()
    return row, True


# ---------------------------------------------------------------------------
# Baselines
# ---------------------------------------------------------------------------

def _get_baseline(db: Session, device_id, baseline_type: str):
    return (db.query(ConfigBaseline)
            .filter(ConfigBaseline.device_id == device_id,
                    ConfigBaseline.baseline_type == baseline_type).first())


def _set_baseline(db: Session, *, device, baseline_type: str, config_hash: str,
                  clean_config: str, approved_by=None, golden_rule_set=None):
    row = _get_baseline(db, device.id, baseline_type)
    if row is None:
        row = ConfigBaseline(device_id=device.id, baseline_type=baseline_type,
                             baseline_hash=config_hash,
                             baseline_config=_encrypt(clean_config),
                             approved_by=approved_by.id if approved_by else None,
                             approved_at=datetime.utcnow(),
                             golden_rule_set=golden_rule_set)
        db.add(row)
    else:
        row.baseline_hash = config_hash
        row.baseline_config = _encrypt(clean_config)
        row.approved_by = approved_by.id if approved_by else None
        row.approved_at = datetime.utcnow()
        if golden_rule_set is not None:
            row.golden_rule_set = golden_rule_set
    db.commit()
    return row


def _baseline_clean(db: Session, device_id, baseline_type: str):
    """(clean_config, hash) of a baseline, decrypted — or (None, None)."""
    row = _get_baseline(db, device_id, baseline_type)
    if row is None:
        return None, None
    return _decrypt(row.baseline_config), row.baseline_hash


# ---------------------------------------------------------------------------
# The compare pipeline — shared by collection and import
# ---------------------------------------------------------------------------

def _process_collection(db: Session, *, device, family: str, raw_text: str,
                        run: ConfigDriftRun | None, user: User | None,
                        source_scope: str | None = None,
                        partial: bool = False) -> dict:
    """Normalise, store, compare with the baseline, score and open /
    update findings. Returns a per-device result dict. Never raises
    for a device problem — a failure is a finding, not an exception.
    """
    now = datetime.utcnow()
    created_by = user.id if user else None
    # API/cloud collectors hand over canonical JSON already; text
    # collectors hand over raw text. JSON canonicalisation is
    # detected by family (JSON_RAW_FAMILIES), not by sniffing the
    # text — the same branch is used for the strip-list re-baseline
    # below, so a JSON baseline is never re-normalised as text.
    if family in JSON_RAW_FAMILIES:
        clean, config_hash = _normalise.normalise_json(raw_text)
    else:
        clean, config_hash = _normalise.normalise(raw_text, family)
    config_row = DeviceConfig(
        device_id=device.id, collector_family=family,
        collected_at=now, raw_config=_encrypt(raw_text),
        clean_config=_encrypt(clean), config_hash=config_hash,
        normaliser_version=_normalise.NORMALISER_VERSION,
        collection_status="partial" if partial else "ok",
        source_scope=source_scope,
    )
    db.add(config_row)
    db.commit()

    baseline_clean, baseline_hash = _baseline_clean(db, device.id, "last_known_good")
    if baseline_clean is None:
        # First collection (§7.2 step 1): the clean config is
        # auto-seeded as last_known_good (approved_by NULL) and a
        # golden baseline is PROPOSED from the device's own config
        # (approved_by NULL = proposed, not approved). No drift
        # finding is created for a first collection.
        _set_baseline(db, device=device, baseline_type="last_known_good",
                      config_hash=config_hash, clean_config=clean)
        _set_baseline(db, device=device, baseline_type="golden",
                      config_hash=config_hash, clean_config=clean,
                      golden_rule_set=FAMILY_GOLDEN_ROLE.get(family, "generic_network"))
        return {"device_id": str(device.id), "status": "first_seen",
                "findings_created": 0}
    if baseline_hash == config_hash:
        # Hash matches baseline → no drift. (Golden checks still run
        # below — a device that never changed can still be
        # non-compliant, §7.1.)
        drifted = False
    else:
        # A strip-list change re-baselines instead of reporting a
        # flood of false drift (§6.1): re-normalise the baseline
        # text with the CURRENT strip-list; if it now hashes the
        # same as the new config, the difference was only volatile
        # lines, so the baseline moves silently and the run says so.
        if family in JSON_RAW_FAMILIES:
            re_clean, re_hash = _normalise.normalise_json(baseline_clean)
        else:
            re_clean, re_hash = _normalise.normalise(baseline_clean, family)
        if re_hash == config_hash:
            _set_baseline(db, device=device, baseline_type="last_known_good",
                          config_hash=config_hash, clean_config=clean)
            if run is not None:
                note = (run.note or "")
                run.note = (note + f"Re-baselined {device.ip} after a strip-list change. ").strip()
                db.commit()
            drifted = False
        else:
            drifted = True

    findings_created = 0
    if drifted:
        old_parts = _scored.parse_scored(baseline_clean, family)
        new_parts = _scored.parse_scored(clean, family)
        severity, summaries, scored = _scored.score_diff(old_parts, new_parts)
        diff_text = _normalise.unified_diff(baseline_clean, clean)
        if summaries == ["Configuration changed (unparsed lines — see the diff)"]:
            # Nothing parsed: version-only is info (§6.2), anything
            # else is capped at Medium (§6.3).
            if _normalise.is_version_only_diff(baseline_clean, clean):
                severity = "info"
                summaries = ["Firmware/version changed only (not a config change)"]
        summary = "; ".join(summaries)[:500]
        _finding, created = _upsert_finding(
            db, device=device, config_row=config_row, severity=severity,
            summary=summary, diff_text=diff_text,
            scored_parts={"scored": scored}, kind="drift",
            created_by=created_by)
        if created:
            findings_created += 1

    # Golden checks run on EVERY collection (§7.1) — a golden
    # failure on a device that never changed is still a finding.
    role = FAMILY_GOLDEN_ROLE.get(family, "generic_network")
    new_parts = _scored.parse_scored(clean, family)
    for failure in _golden.golden_checks(clean, role, parts=new_parts):
        summary = f"Golden check failed: {failure['label']} — {failure['detail']}"
        _finding, created = _upsert_finding(
            db, device=device, config_row=config_row,
            severity=failure["severity"], summary=summary,
            diff_text=None,
            scored_parts={"golden_detail": failure["detail"]},
            kind="golden", rule_id=failure["rule_id"],
            created_by=created_by)
        if created:
            findings_created += 1

    return {"device_id": str(device.id),
            "status": "drifted" if drifted else "ok",
            "findings_created": findings_created}


def _collection_failed(db: Session, *, device, reason: str,
                       user: User | None, config_row=None) -> None:
    """A failed collection is a finding of its own (severity low,
    §6.4) — never 'no drift' on no evidence, never silence."""
    _upsert_finding(
        db, device=device, config_row=config_row, severity="low",
        summary=f"Collection failed: {reason}",
        diff_text=None,
        scored_parts={"reason": reason}, kind="collection_failed",
        created_by=user.id if user else None)


# ---------------------------------------------------------------------------
# One device
# ---------------------------------------------------------------------------

def collect_device(db: Session, device: Device, run: ConfigDriftRun | None = None,
                   user: User | None = None) -> dict:
    """Collect one device's config and run the compare pipeline.
    Returns a per-device result dict (never raises for a device
    problem — the failure lives on a finding / the run row)."""
    # Scope (§8.1): never collect from a public IP unless explicitly
    # confirmed — there is no confirmation mechanism in v1, so a
    # non-private IP is skipped with a reason.
    if classify_ip(device.ip or "") != "private":
        return {"device_id": str(device.id), "status": "skipped",
                "reason": f"IP {device.ip} is not a private address — never collected without explicit confirmation"}
    family = resolve_collector_family(db, device)
    if family is None:
        return {"device_id": str(device.id), "status": "skipped",
                "reason": "No collector picked for this device — pick one in Settings"}
    collector = get_collector(family)
    if collector is None:
        # Phase 1: no vendor model file is registered yet (phase 2).
        # A vendor with no model file is skipped, never guessed —
        # and it is NOT a collection failure: the device did nothing
        # wrong, the platform has no collector for it yet.
        return {"device_id": str(device.id), "status": "skipped",
                "reason": f"No collector registered for family {family!r} yet (phase 2)"}
    credential = resolve_credential(db, device, family)
    if credential is None:
        _collection_failed(
            db, device=device,
            reason="No usable credential configured for this device — add one in Settings",
            user=user)
        return {"device_id": str(device.id), "status": "failed",
                "reason": "no credential"}
    try:
        result = collector.collect(device, credential,
                                   timeout=COLLECTION_TIMEOUT_SECONDS)
    except Exception as e:  # pragma: no cover — collector contract is no-raise
        logger.warning("Collector %s raised for %s: %s", family, device.ip, e)
        result = CollectError(reason=f"Collector error: {e}")
    if isinstance(result, CollectError):
        _collection_failed(db, device=device, reason=result.reason, user=user)
        return {"device_id": str(device.id), "status": "failed",
                "reason": result.reason}
    if not result.raw:
        _collection_failed(db, device=device,
                           reason="Collector returned an empty config",
                           user=user)
        return {"device_id": str(device.id), "status": "failed",
                "reason": "empty config"}
    return _process_collection(
        db, device=device, family=family, raw_text=result.raw,
        run=run, user=user, source_scope=result.source_scope,
        partial=result.partial)


def import_config(db: Session, device: Device, family: str, raw_text: str,
                  user: User | None = None) -> dict:
    """The import endpoint's pipeline: a config captured by hand
    (config.import) goes through the same normalise / compare /
    score path as a collection. The family must be a known pick-list
    family; the device must be a private IP (same scope rule)."""
    if family not in SUPPORTED_FAMILIES:
        raise ValueError(f"unknown collector family: {family!r}")
    if classify_ip(device.ip or "") != "private":
        raise ValueError(f"IP {device.ip} is not a private address — never collected without explicit confirmation")
    return _process_collection(
        db, device=device, family=family, raw_text=raw_text,
        run=None, user=user)


# ---------------------------------------------------------------------------
# Retention (§5.3, Mo's Q7 answer: 90 days flat)
# ---------------------------------------------------------------------------

def purge_old_configs(db: Session, retention_days: int | None = None) -> int:
    """Delete device_configs older than the retention, but NEVER a
    config that is a current baseline or that a still-open finding
    points at. Returns the number of rows deleted."""
    if retention_days is None:
        retention_days = drift_retention_days(db)
    cutoff = datetime.utcnow() - timedelta(days=retention_days)
    baseline_hashes = {b.baseline_hash for b in db.query(ConfigBaseline).all()}
    open_config_ids = {f.device_config_id for f in
                       db.query(ConfigDriftFinding)
                       .filter(ConfigDriftFinding.status == "open").all()
                       if f.device_config_id}
    old = (db.query(DeviceConfig)
           .filter(DeviceConfig.collected_at < cutoff).all())
    deleted = 0
    for row in old:
        if row.config_hash in baseline_hashes:
            continue
        if row.id in open_config_ids:
            continue
        db.delete(row)
        deleted += 1
    if deleted:
        db.commit()
    return deleted


# ---------------------------------------------------------------------------
# The run loop
# ---------------------------------------------------------------------------

def execute_run(db: Session, run: ConfigDriftRun) -> dict:
    """Run the collection loop for a run row (created by start_run).
    Sequential, one device at a time (§4.2). A device failing never
    stops the others. Finalises the run row and returns its summary."""
    devices: list[Device] = []
    if run.device_id is not None:
        device = db.query(Device).filter(Device.id == run.device_id).first()
        if device is not None:
            devices = [device]
    else:
        devices = (db.query(Device).filter(Device.archived == False)  # noqa: E712
                   .order_by(Device.ip).all())
    checked = drifted = failed = findings_created = skipped = 0
    run_user = (db.query(User).filter(User.id == run.created_by).first()
                if run.created_by else None)
    for device in devices:
        # Cancellation (config.cancel): the loop checks between
        # devices — a run marked cancelled stops at the next device.
        db.refresh(run)
        if run.status == "cancelled":
            break
        try:
            result = collect_device(db, device, run=run, user=run_user)
        except Exception as e:  # pragma: no cover — belt and braces
            logger.warning("Config drift collection for %s failed: %s", device.ip, e)
            result = {"status": "failed", "reason": str(e)[:200]}
        status = result.get("status")
        if status == "ok" or status == "first_seen":
            checked += 1
        elif status == "drifted":
            checked += 1
            drifted += 1
        elif status == "failed":
            failed += 1
        else:
            skipped += 1
        findings_created += int(result.get("findings_created") or 0)
    run.devices_checked = checked
    run.devices_drifted = drifted
    run.devices_failed = failed
    run.findings_created = findings_created
    if run.status != "cancelled":
        run.status = "completed"
    run.ended_at = datetime.utcnow()
    db.commit()
    # Retention purge at the end of a full (all-devices) run.
    purged = 0
    if run.device_id is None and run.status == "completed":
        purged = purge_old_configs(db)
    summary = {"run_id": str(run.id), "status": run.status,
               "devices_checked": checked, "devices_drifted": drifted,
               "devices_failed": failed, "devices_skipped": skipped,
               "findings_created": findings_created,
               "configs_purged": purged, "note": run.note}
    # Notifications: one nightly summary, not one per finding (§11).
    # Only the nightly (beat) run notifies, and only when it
    # completed — a manual run's results are on the page already.
    if run.triggered_by == "beat" and run.status == "completed":
        try:
            from .notifications import check_config_drift_alerts
            summary["notifications"] = check_config_drift_alerts(db)
        except Exception as e:  # pragma: no cover — alerts never fail the run
            logger.warning("Config drift notification check failed: %s", e)
    return summary


def run_nightly_collection(db: Session, triggered_by: str = "beat",
                           device_id=None, user: User | None = None) -> dict:
    """Start a run and execute it inline (the beat task and the
    manual API's synchronous path). When drift is off, the beat
    task no-ops (§8.3) — a manual run is still allowed (the user
    asked for it explicitly)."""
    if triggered_by == "beat" and not drift_enabled(db):
        return {"status": "skipped", "reason": "config_drift_enabled=false"}
    run, created = start_run(db, device_id=device_id, triggered_by=triggered_by, user=user)
    if not created:
        # Already-running: start_run returned the running row.
        return {"status": "already_running", "run_id": str(run.id),
                "started_at": run.started_at.isoformat() if run.started_at else None}
    return execute_run(db, run)


# ---------------------------------------------------------------------------
# Report context (services/reports.py calls this for type config_drift)
# ---------------------------------------------------------------------------

def build_config_drift_report(db: Session, options: dict | None = None) -> dict:
    """The drift report context (§11): open drift by severity, per
    device, with the before/after summary and the approver, for a
    date range. No secret values, no raw configs — the report carries
    summaries and counts only; the full diff lives on the page."""
    options = options or {}
    # Date range: reports pass date_from/date_to (ISO strings); the
    # drift API passes from/to. Both are accepted, parsed to
    # datetimes so the comparison is a real datetime comparison.
    from datetime import datetime as _dt
    start = options.get("from") or options.get("date_from")
    end = options.get("to") or options.get("date_to")
    if isinstance(start, str):
        start = _dt.fromisoformat(start.replace("Z", "+00:00"))
    if isinstance(end, str):
        end = _dt.fromisoformat(end.replace("Z", "+00:00"))
    q = db.query(ConfigDriftFinding)
    if start:
        q = q.filter(ConfigDriftFinding.created_at >= start)
    if end:
        q = q.filter(ConfigDriftFinding.created_at <= end)
    findings = q.order_by(ConfigDriftFinding.created_at.desc()).all()
    devices = {str(d.id): d for d in db.query(Device).all()}
    counts: dict[str, int] = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    rows: list[dict] = []
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        d = devices.get(str(f.device_id)) if f.device_id else None
        rows.append({
            "device": f"{d.hostname or d.ip} ({d.ip})" if d else "device removed",
            "ip": d.ip if d else "",
            "severity": f.severity, "status": f.status,
            "summary": f.change_summary,
            "first_seen": f.first_seen.isoformat() if f.first_seen else None,
            "last_seen": f.last_seen.isoformat() if f.last_seen else None,
        })
    open_count = sum(1 for f in findings if f.status == "open")
    return {
        "counts": counts,
        "open_count": open_count,
        "total": len(findings),
        "rows": rows,
        "devices_checked": db.query(DeviceConfig.device_id).distinct().count(),
        "scope_note": (
            f"Config drift across the inventory — {open_count} open drift "
            f"finding(s) out of {len(findings)} in range, by severity: "
            + ", ".join(f"{s} {counts[s]}" for s in
                        ("critical", "high", "medium", "low", "info")) + "."),
    }
