"""Discovery credential helpers (Deep Discovery 1.27.0, brief §3).

The vault is the EXISTING engine_credentials table (contract
deviation 1 — do NOT create a second discovery_credentials table).
Migration 0038 adds `scope` (default 'global') + `scope_ref`
(UUID, nullable) and the new kinds snmp_v1v2c, snmp_v3, wmi, ssh,
firewall_api. All §3 rules still apply: masked reads, test button,
try-in-order, audit every use.

What the existing engine_credentials API does NOT have — and what
lives here, genuinely missing:
  * try-in-order credential selection (multiple credentials per
    device/site, tried until one works; the one that worked is
    recorded as a reference — name + fingerprint — never the secret);
  * decryption of a vault row for a runner (Fernet via
    services/secrets.py — the ONE key derivation, never a second);
  * a masked read shape for discovery kinds.

Secrets are never logged, never in an audit description, never in
an error message. The fingerprint belongs in the vault row, not
the log. Runs in flight keep the old value for their duration (the
secret is passed as a transient value, never persisted on a run row).

1.30.1 D4 (Mo 2026-12-05 ~09:15: one home for credentials, with
scope options per device / group / global / per engine):

  * Scope model — global (no ref), device (scope_ref = Device
    id), group (scope_ref = Tag id), engine (scope_ref_text =
    engine slug, Alembic 0044 — a slug is not a UUID, so it
    cannot live in scope_ref). "Group" is grounded in the real
    data model: there is NO device-group entity in this
    codebase. The only user-managed grouping of devices is
    Tag (tags table, many-to-many device_tags, Alembic 0023)
    — the same grouping the Inventory page groups by
    (services/inventory_grouping GROUP_BY_KEYS includes
    "tag"). A group-scoped credential applies to every device
    carrying that tag. (The other group-by keys — subnet,
    type, vendor, os, status, trusted, class, drift, patch —
    are computed views, not stored memberships, so they cannot
    be a scope_ref.)
  * Precedence, most-specific-wins: run-form transient
    credential first, then device-scoped vault, then
    group-scoped, then engine-scoped, then global vault
    (resolve_vault_credentials). A dangling scope_ref — a
    device/tag that no longer exists, or an engine slug no
    runner passes — simply never matches; resolution falls
    back to the next tier, never errors.
  * Legacy-settings fallback: the old homes
    (snmp_community / snmp_communities / wmi_username /
    wmi_password / wmi_domain settings rows) are kept in the
    DB but are no longer editable in the UI. The resolvers
    read them ONLY as a last resort, and only when NO vault
    row of that kind exists at all — so a migrated value can
    never be shadowed by a stale setting, and a run can never
    lose its community if the startup backfill has not run
    yet. A future release deletes the settings rows and this
    fallback with them.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy.orm import Session

from ..models import EngineCredential
from .secrets import decrypt_secret, encrypt_secret, secret_fingerprint

MASKED = "********"

# 1.30.1 D4 scopes, most-specific first. "site" (0038-era docstring)
# was never a validated scope — the API only ever accepted global /
# device — and no row carries it; it is not a scope here.
CREDENTIAL_SCOPES = ("global", "device", "group", "engine")
_SCOPE_RANK = {"device": 0, "group": 1, "engine": 2, "global": 3}

# Legacy settings keys that used to be the second credential home
# (seed discovery + engine-snmp / engine-wmi). Kept in the DB,
# inert in the UI since 1.30.1 D4 — see the module docstring.
LEGACY_SNMP_SETTINGS = ("snmp_communities", "snmp_community")
LEGACY_WMI_SETTINGS = ("wmi_username", "wmi_password", "wmi_domain")

# 1.31.0 multi-vendor firewall: one vault kind per vendor family
# (OPNsense keeps firewall_api). Registry: scanner/firewall_vendors.
FIREWALL_VENDOR_KINDS = (
    "firewall_api", "firewall_paloalto", "firewall_fortios",
    "firewall_asa", "firewall_ftd", "firewall_srx",
    "firewall_checkpoint", "firewall_sophos", "firewall_sonicwall",
    "firewall_watchguard", "firewall_meraki", "firewall_pfsense")

DISCOVERY_KINDS = ("snmp_v1v2c", "snmp_v3", "wmi", "ssh", "firewall_api",
                   "ssh_password", "netexec", "bloodhound") + FIREWALL_VENDOR_KINDS[1:]

# Identifiers each discovery kind expects in EngineCredential.identifiers.
KIND_IDENTIFIERS: dict[str, tuple[str, ...]] = {
    "snmp_v1v2c": (),
    "snmp_v3": ("username",),
    "wmi": ("username",),
    "ssh": ("username",),
    # 1.28.0 (Q5: password only in v1 — no key auth): the SSH
    # collector's vault kind. The plain "ssh" kind predates it
    # (0038) and stays for rows created before 1.28.0; new SSH
    # password rows use ssh_password.
    "ssh_password": ("username",),
    # 1.32.0 NetExec saved credential set: username required;
    # domain / local_auth are optional identifiers kept by the API
    # validator — the password is the encrypted secret.
    "netexec": ("username",),
    # 1.33.0 BloodHound saved credential set: username required;
    # domain is an optional identifier kept by the API validator.
    "bloodhound": ("username",),
    "firewall_api": ("username",),
    # 1.31.0: identifiers each vendor kind carries (extras such as
    # domain / manager / network_ids are kept by the API validator).
    "firewall_paloalto": ("username", "base_url"),
    "firewall_fortios": ("base_url",),
    "firewall_asa": ("username",),
    "firewall_ftd": ("username", "base_url"),
    "firewall_srx": ("username",),
    "firewall_checkpoint": ("username", "base_url"),
    "firewall_sophos": ("username", "base_url"),
    "firewall_sonicwall": ("username", "base_url"),
    "firewall_watchguard": ("username", "account_id", "api_key", "base_url"),
    "firewall_meraki": ("organization_id",),
    "firewall_pfsense": ("username",),
}


def validate_discovery_kind(kind: str) -> str:
    """The kind, or a ValueError naming the allowed kinds."""
    kind = (kind or "").strip()
    if kind not in DISCOVERY_KINDS:
        raise ValueError(
            f"unknown discovery credential kind: {kind!r} "
            f"(one of: {', '.join(DISCOVERY_KINDS)})")
    return kind


def masked_out(cred: EngineCredential) -> dict:
    """Masked read: the secret is NEVER returned (UserSetting
    pattern). Scope columns are read via getattr so this works
    before and after the 0038 migration lands."""
    return {
        "id": str(cred.id),
        "name": cred.name,
        "kind": cred.kind,
        "provider": cred.provider,
        "identifiers": dict(cred.identifiers or {}),
        "secret": MASKED if cred.secret_encrypted else None,
        "fingerprint": cred.fingerprint,
        "scope": getattr(cred, "scope", None) or "global",
        "scope_ref": (str(getattr(cred, "scope_ref", None))
                      if getattr(cred, "scope_ref", None) else None),
        "last_used_at": cred.last_used_at.isoformat() if cred.last_used_at else None,
        "last_used_ok": cred.last_used_ok,
        "created_by": str(cred.created_by) if cred.created_by else None,
        "created_at": cred.created_at.isoformat() if cred.created_at else None,
    }


def decrypt_credential(cred: EngineCredential) -> str | None:
    """Plaintext secret for a vault row, or None when there is
    nothing stored or it cannot be decrypted (e.g. SECRET_KEY
    rotated — caller treats that as 'credential unusable, needs
    re-entry'). Never raises, never logs the secret."""
    return decrypt_secret(getattr(cred, "secret_encrypted", None))


def masked_out(cred: EngineCredential) -> dict:
    """Masked read: the secret is NEVER returned (UserSetting
    pattern). Scope columns are read via getattr so this works
    before and after the 0038 migration lands."""
    return {
        "id": str(cred.id),
        "name": cred.name,
        "kind": cred.kind,
        "provider": cred.provider,
        "identifiers": dict(cred.identifiers or {}),
        "secret": MASKED if cred.secret_encrypted else None,
        "fingerprint": cred.fingerprint,
        "scope": getattr(cred, "scope", None) or "global",
        "scope_ref": (str(getattr(cred, "scope_ref", None))
                      if getattr(cred, "scope_ref", None) else None),
        "scope_ref_text": getattr(cred, "scope_ref_text", None) or None,
        "last_used_at": cred.last_used_at.isoformat() if cred.last_used_at else None,
        "last_used_ok": cred.last_used_ok,
        "created_by": str(cred.created_by) if cred.created_by else None,
        "created_at": cred.created_at.isoformat() if cred.created_at else None,
    }


def decrypt_credential(cred: EngineCredential) -> str | None:
    """Plaintext secret for a vault row, or None when there is
    nothing stored or it cannot be decrypted (e.g. SECRET_KEY
    rotated — caller treats that as 'credential unusable, needs
    re-entry'). Never raises, never logs the secret."""
    return decrypt_secret(getattr(cred, "secret_encrypted", None))


def _device_tag_ids(db: Session, device_id) -> set[str]:
    """Tag ids on one device (the group-membership lookup for
    group-scoped rows). Empty when the device has no tags or the
    device id is unknown — never an error."""
    if device_id is None:
        return set()
    try:
        from ..models import DeviceTag
        rows = db.query(DeviceTag.tag_id).filter(
            DeviceTag.device_id == device_id).all()
        return {str(r[0]) for r in rows}
    except Exception:
        return set()


def _row_scope_tier(row) -> int | None:
    """The precedence tier of one vault row, or None when the row
    carries a scope this build does not know (defensive — an
    unknown scope never matches anything, it is not an error)."""
    scope = getattr(row, "scope", None) or "global"
    return _SCOPE_RANK.get(scope)


def resolve_vault_credentials(db: Session, kind: str, *,
                              device_id=None, engine: str | None = None
                              ) -> list[EngineCredential]:
    """Vault rows for `kind` in try-order, most-specific-wins:
    device (scope_ref == device_id) > group (scope_ref is one of
    the device's tags) > engine (scope_ref_text == engine) >
    global. Oldest first within each tier (creation order — the
    vault has no `order` column). A row scoped to a different
    device / a tag the device does not carry / another engine is
    never returned, and a dangling scope_ref (device or tag since
    deleted, or an engine slug no runner passes) simply never
    matches — resolution falls back, never raises.

    `device_id` may be a Device id or None; `engine` is the
    calling engine's slug (None for the seed-discovery scan
    stage, which is not an engine — engine-scoped rows never
    apply there)."""
    validate_discovery_kind(kind)
    rows = (db.query(EngineCredential)
            .filter(EngineCredential.kind == kind)
            .order_by(EngineCredential.created_at.asc()).all())
    tag_ids = _device_tag_ids(db, device_id)
    tiers: dict[int, list[EngineCredential]] = {0: [], 1: [], 2: [], 3: []}
    for row in rows:
        tier = _row_scope_tier(row)
        if tier is None:
            continue
        if tier == 0:
            if device_id is not None and str(
                    getattr(row, "scope_ref", None)) == str(device_id):
                tiers[0].append(row)
        elif tier == 1:
            if str(getattr(row, "scope_ref", None)) in tag_ids:
                tiers[1].append(row)
        elif tier == 2:
            if engine is not None and str(
                    getattr(row, "scope_ref_text", None) or "") == str(engine):
                tiers[2].append(row)
        else:
            tiers[3].append(row)
    return tiers[0] + tiers[1] + tiers[2] + tiers[3]


def _legacy_settings(db: Session, keys) -> dict[str, str]:
    """The legacy settings values for `keys` (the inert rows).
    Missing rows read as empty. Values are secrets — callers
    must never log them."""
    try:
        from ..models import Setting
        out = {k: "" for k in keys}
        for row in db.query(Setting).filter(Setting.key.in_(list(keys))).all():
            out[row.key] = str(row.value or "")
        return out
    except Exception:
        return {k: "" for k in keys}


def snmp_communities_for_host(db: Session, host: str | None = None,
                              engine: str | None = None) -> list[str]:
    """SNMPv2c communities for one host, in try-order: the vault's
    snmp_v1v2c rows (device > group > engine > global, oldest
    first within a tier), decrypted. When the vault holds NO
    snmp_v1v2c row at all, the legacy settings fall back instead
    (snmp_communities list + the single snmp_community, deduped,
    list first) — the transitional safety net from the module
    docstring. Once any vault row exists the legacy values are
    never read, so a stale setting can never shadow a migrated
    credential. Never returns the masked placeholder."""
    device_id = _device_id_for_host(db, host) if host else None
    rows = resolve_vault_credentials(db, "snmp_v1v2c",
                                     device_id=device_id, engine=engine)
    out: list[str] = []
    for row in rows:
        secret = decrypt_credential(row)
        if secret and secret.strip() and secret.strip() != MASKED:
            out.append(secret.strip())
    if out:
        return list(dict.fromkeys(out))
    legacy = _legacy_settings(db, LEGACY_SNMP_SETTINGS)
    for raw in (legacy.get("snmp_communities") or "",
                legacy.get("snmp_community") or ""):
        out.extend(c.strip() for c in str(raw).split(",") if c.strip())
    return list(dict.fromkeys(c for c in out if c and c != MASKED))


def resolve_seed_snmp_community(db: Session, host: str | None = None
                                ) -> str | None:
    """The one community seed discovery uses for a host: the first
    vault snmp_v1v2c community for that host (device > group >
    global — seed discovery is a scan stage, not an engine, so no
    engine tier), else the legacy seed config (stored community
    wins, otherwise "public" only when the default-community
    switch is on). None when SNMP must not probe."""
    communities = snmp_communities_for_host(db, host=host, engine=None)
    if communities:
        return communities[0]
    # No vault row and no legacy stored community: the switch is
    # the only remaining source. (snmp_communities_for_host already
    # returned the stored legacy values above, so reaching here
    # with the switch on means "public" is the answer.)
    from scanner.seed_discovery import effective_snmp_community, load_seed_config
    return effective_snmp_community(load_seed_config(db))


def wmi_credential_for_host(db: Session, host: str | None = None,
                            engine: str = "wmi") -> dict | None:
    """{username, password, domain, cred} for one Windows host:
    the best vault `wmi` row (device > group > engine > global),
    else the legacy settings — but only when the vault holds NO
    `wmi` row at all (same transitional rule as SNMP). The domain
    rides in the row's identifiers (optional). None when no
    credential exists anywhere."""
    device_id = _device_id_for_host(db, host) if host else None
    rows = resolve_vault_credentials(db, "wmi", device_id=device_id,
                                     engine=engine)
    for row in rows:
        password = decrypt_credential(row)
        username = str((row.identifiers or {}).get("username") or "").strip()
        if username and password:
            return {"username": username, "password": password,
                    "domain": str((row.identifiers or {}).get("domain") or ""),
                    "cred": row}
    if db.query(EngineCredential).filter(
            EngineCredential.kind == "wmi").count():
        return None
    legacy = _legacy_settings(db, LEGACY_WMI_SETTINGS)
    username = (legacy.get("wmi_username") or "").strip()
    password = legacy.get("wmi_password") or ""
    if username and password and password != MASKED:
        return {"username": username, "password": password,
                "domain": (legacy.get("wmi_domain") or "").strip(),
                "cred": None}
    return None


def backfill_legacy_credentials(db: Session) -> list[str]:
    """One-time, idempotent migration of the legacy settings homes
    into vault rows (1.30.1 D4). Runs at backend startup
    (main.lifespan) through the app's own encryption path
    (create_discovery_credential → services/secrets Fernet) —
    never in an Alembic migration, which cannot prove the key
    derivation. Creates ONLY what is missing:

    * one global snmp_v1v2c row per distinct community found in
      snmp_communities + snmp_community (both held 'public'
      live, so one row) — named "SNMP community (migrated from
      Settings)", suffixed " #2", " #3" … when several differ;
    * one global wmi row (identifiers username + domain) when
      wmi_username + wmi_password are both set — named "WMI
      login (migrated from Settings)".

    Existing vault rows are NEVER touched: when any snmp_v1v2c
    (or wmi) row already exists, that kind is skipped entirely,
    and a row whose name already exists is skipped by name.
    The legacy settings rows are left in place, inert. Returns
    the names of the rows created (empty when nothing was due).
    Never raises — a failure is logged and the resolvers'
    legacy fallback keeps runs working."""
    import logging
    logger = logging.getLogger("mosnic.credentials_backfill")
    created: list[str] = []
    try:
        legacy = _legacy_settings(
            db, LEGACY_SNMP_SETTINGS + LEGACY_WMI_SETTINGS)
        communities: list[str] = []
        for raw in (legacy.get("snmp_communities") or "",
                    legacy.get("snmp_community") or ""):
            communities.extend(c.strip() for c in str(raw).split(",")
                               if c.strip() and c.strip() != MASKED)
        communities = list(dict.fromkeys(communities))
        if communities and not db.query(EngineCredential).filter(
                EngineCredential.kind == "snmp_v1v2c").count():
            for i, community in enumerate(communities):
                name = ("SNMP community (migrated from Settings)"
                        if i == 0 else
                        f"SNMP community (migrated from Settings) #{i + 1}")
                if db.query(EngineCredential).filter(
                        EngineCredential.name == name).first():
                    continue
                create_discovery_credential(
                    db, name=name, kind="snmp_v1v2c", secret=community,
                    scope="global")
                created.append(name)
        username = (legacy.get("wmi_username") or "").strip()
        password = legacy.get("wmi_password") or ""
        if username and password and password != MASKED and not \
                db.query(EngineCredential).filter(
                    EngineCredential.kind == "wmi").count():
            name = "WMI login (migrated from Settings)"
            if not db.query(EngineCredential).filter(
                    EngineCredential.name == name).first():
                identifiers = {"username": username}
                if (legacy.get("wmi_domain") or "").strip():
                    identifiers["domain"] = legacy["wmi_domain"].strip()
                create_discovery_credential(
                    db, name=name, kind="wmi", secret=password,
                    identifiers=identifiers, scope="global")
                created.append(name)
    except Exception:
        logger.exception("legacy credential backfill failed — "
                         "resolvers fall back to the legacy settings")
        try:
            db.rollback()
        except Exception:
            pass
        return []
    if created:
        logger.info("legacy credential backfill created: %s",
                    ", ".join(created))
    return created


def select_credentials(db: Session, kind: str, scope: str = "global",
                       scope_ref=None) -> list[EngineCredential]:
    """Credentials for a kind, try-order first: global rows, then
    rows scoped to this device/site, each ordered by the vault
    `order`... EngineCredential has no `order` column in the tree —
    try-order is creation order (oldest first) within each scope
    tier, which is the order rows were added in. Scoped rows are
    tried before global rows when a scope_ref is given (a
    device-specific credential beats a global one).

    1.30.1 D4: kept for backwards compatibility — it is the old
    device+global-only view of resolve_vault_credentials. New
    code calls resolve_vault_credentials (which adds the group
    and engine tiers) directly."""
    validate_discovery_kind(kind)
    if scope == "global" or scope_ref is None:
        return resolve_vault_credentials(db, kind)
    return resolve_vault_credentials(db, kind, device_id=scope_ref)


def try_credentials_in_order(db: Session, kind: str, attempt,
                             scope: str = "global", scope_ref=None,
                             username: str | None = None):
    """Try each credential for `kind` in order until `attempt`
    succeeds. ``attempt(secret, cred)`` returns a truthy result on
    success, a falsy/None result on failure (it may raise — a
    raised attempt counts as a failure for that credential and the
    next one is tried). Returns (cred, result) for the credential
    that worked, or (None, None) when none worked.

    Every use is audit-logged (credential name + kind only — never
    the secret, never its fingerprint in the description) and the
    winning row records last_used_at/last_used_ok. A run in flight
    keeps the decrypted value transiently; it is never persisted
    on a run row."""
    from .audit import write_audit

    creds = select_credentials(db, kind, scope=scope, scope_ref=scope_ref)
    last_error: str | None = None
    for cred in creds:
        secret = decrypt_credential(cred)
        if secret is None:
            last_error = f"credential '{cred.name}' cannot be decrypted"
            cred.last_used_ok = False
            continue
        try:
            result = attempt(secret, cred)
        except Exception as e:
            last_error = str(e)[:200]
            result = None
        if result:
            cred.last_used_at = datetime.utcnow()
            cred.last_used_ok = True
            db.commit()
            try:
                write_audit(db, action="credential_used",
                            component="discovery_credentials",
                            description=(f"Discovery credential "
                                         f"'{cred.name}' used ({kind})"),
                            username=username or "system")
            except Exception:
                pass
            return cred, result
        cred.last_used_ok = False
        db.commit()
    return None, None


def _device_id_for_host(db: Session, host: str | None):
    """The inventory device id for a run target, or None.

    The target may carry a port (``192.168.1.23:2222``); the match
    is on the bare host against the device IP, then its hostname.
    Needed because a scoped vault row's ``scope_ref`` is a device
    UUID (``engine_credentials.scope_ref`` is a UUID column) — a
    host string can never match it directly.
    """
    if not host:
        return None
    bare = str(host).strip().split(":")[0].strip().lower()
    if not bare:
        return None
    try:
        from ..models import Device
        for field in (Device.ip, Device.hostname):
            row = db.query(Device.id).filter(field == bare).first()
            if row is not None:
                return row[0]
    except Exception:
        return None
    return None


def select_ssh_credential_row(db: Session, *, credential_id=None,
                              host: str | None = None,
                              host_credentials: dict | None = None):
    """The ssh_password vault row for one host (1.28.0, Q8):
    per-host override first (``host_credentials`` maps host ->
    vault row id), then the run form's global ``credential_id``,
    then the vault's scoped rows in precedence order — device,
    then group (a tag on the host's device), then engine
    ('ssh'), then the vault's global ssh_password default
    (oldest first). A device-scoped row auto-applies, so a
    different login per machine needs no per-run mapping.
    Returns the row or None — the caller decides what 'none'
    means (the runner fails the run loudly; the run form
    refuses to start). Only the row is returned; the secret
    stays encrypted until decrypt_credential is called for
    the attempt itself."""
    import uuid as _uuid
    wanted = None
    if host_credentials and host is not None:
        wanted = host_credentials.get(host)
    if not wanted:
        wanted = credential_id
    if wanted:
        try:
            row = db.query(EngineCredential).filter(
                EngineCredential.id == _uuid.UUID(str(wanted))).first()
        except (ValueError, TypeError, AttributeError):
            row = None
        if row is not None:
            if row.kind != "ssh_password":
                raise ValueError(
                    f"credential '{row.name}' is kind '{row.kind}', not "
                    f"'ssh_password' — pick an SSH password credential")
            return row
    device_id = _device_id_for_host(db, host) if host is not None else None
    rows = resolve_vault_credentials(db, "ssh_password",
                                     device_id=device_id, engine="ssh")
    return rows[0] if rows else None


def create_discovery_credential(db: Session, *, name: str, kind: str,
                                secret: str, identifiers: dict | None = None,
                                scope: str = "global", scope_ref=None,
                                scope_ref_text: str | None = None,
                                provider: str | None = None,
                                created_by=None) -> EngineCredential:
    """Create a discovery vault row (Fernet-encrypted, fingerprint
    only for display/dedup). The secret is never stored in plaintext
    and never returned by any read. Scope must be one of
    CREDENTIAL_SCOPES: device/group need scope_ref (a Device id /
    a Tag id), engine needs scope_ref_text (an ENGINE_SPECS slug),
    global needs neither."""
    kind = validate_discovery_kind(kind)
    name = (name or "").strip()
    if not name:
        raise ValueError("name is required")
    if not secret or secret == MASKED:
        raise ValueError("secret is required")
    scope = (scope or "global").strip().lower()
    if scope not in CREDENTIAL_SCOPES:
        raise ValueError(
            f"unknown credential scope: {scope!r} "
            f"(one of: {', '.join(CREDENTIAL_SCOPES)})")
    if scope in ("device", "group") and scope_ref is None:
        raise ValueError(f"{scope}-scoped credential needs scope_ref")
    if scope == "engine":
        if not str(scope_ref_text or "").strip():
            raise ValueError("engine-scoped credential needs scope_ref_text "
                             "(the engine slug)")
        from ..engines import ENGINE_SPECS
        if str(scope_ref_text).strip() not in ENGINE_SPECS:
            raise ValueError(
                f"unknown engine slug: {scope_ref_text!r}")
    identifiers = dict(identifiers or {})
    missing = [k for k in KIND_IDENTIFIERS[kind]
               if not str(identifiers.get(k) or "").strip()]
    if missing:
        raise ValueError(
            f"missing identifier(s) for {kind}: {', '.join(missing)}")
    if db.query(EngineCredential).filter(
            EngineCredential.name == name).first():
        raise ValueError(f"a credential named '{name}' already exists")
    cred = EngineCredential(
        name=name, kind=kind, provider=provider or kind,
        identifiers=identifiers,
        secret_encrypted=encrypt_secret(secret),
        fingerprint=secret_fingerprint(secret),
        created_by=created_by)
    if hasattr(cred, "scope"):
        cred.scope = scope
    if hasattr(cred, "scope_ref") and scope_ref is not None:
        cred.scope_ref = (scope_ref if isinstance(scope_ref, uuid.UUID)
                          else uuid.UUID(str(scope_ref)))
    if hasattr(cred, "scope_ref_text") and scope_ref_text is not None:
        cred.scope_ref_text = str(scope_ref_text).strip() or None
    db.add(cred)
    db.commit()
    db.refresh(cred)
    return cred
