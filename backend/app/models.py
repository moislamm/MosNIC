"""All SQLAlchemy models for MosNIC."""
from __future__ import annotations

import enum
import uuid
from datetime import datetime

# UUID below is the generic Uuid, NOT
# sqlalchemy.dialects.postgresql.UUID: both compile to native UUID
# on Postgres and bind/return uuid.UUID objects, but the PG type's
# SQLite DDL name is literally "UUID", which SQLite gives NUMERIC
# affinity — a UUID whose 32 hex chars are all digits was silently
# stored as a REAL (float) and then crashed result processing
# ('float' object has no attribute 'replace', seen in traffic
# aggregation). Generic Uuid compiles to CHAR(32) on SQLite (TEXT
# affinity), storing the same 32-char hex losslessly.
from sqlalchemy import (
    BigInteger, Boolean, Column, DateTime, Enum, Float, ForeignKey, Index, Integer, JSON, String, Text,
    UniqueConstraint, Uuid as UUID,
)
from sqlalchemy.orm import relationship

from .database import Base


def _uuid():
    return uuid.uuid4()


class LegacyRole(str, enum.Enum):
    """Pre-RBAC role enum (admin / network_admin / readonly).

    Kept ONLY as a reference for the 000X migration mapping. The live
    role is the `Role` table below; never use this as a column type
    again — role names and permissions are plain strings, never a
    Postgres ENUM (the 0002 enum-label trap)."""

    ADMIN = "admin"
    NETWORK_ADMIN = "network_admin"
    READONLY = "readonly"


class Role(Base):
    """A customisable role: a name plus the list of permission keys it
    grants (plain JSON list of strings — never a Postgres ENUM).

    Built-in roles (junior / senior / manager / superadmin, is_builtin)
    are seeded by the 000X migration and by ensure_builtin_roles() on
    startup; their name/description/permissions are editable but they
    cannot be deleted. Custom roles are created via the Roles API.
    """

    __tablename__ = "roles"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    is_builtin = Column(Boolean, default=False, nullable=False)
    permissions = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    users = relationship("User", back_populates="role")


class ScanStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanType(str, enum.Enum):
    QUICK = "quick"
    STANDARD = "standard"
    FULL = "full"
    UDP = "udp"
    SERVICE = "service"
    OS = "os"
    COMPREHENSIVE = "comprehensive"
    VULN = "vuln"
    VULNERABILITY = "vulnerability"  # alias the frontend sometimes sends; normalised to "vuln" on create
    CUSTOM = "custom"
    MASSCAN = "masscan"  # 1.10.0: masscan reuses the scans table (see masscan brief §5)
    ZMAP = "zmap"  # 1.10.0: zmap reuses the scans table (same pattern)


class ScheduleType(str, enum.Enum):
    ONCE = "once"
    HOURLY = "hourly"
    DAILY = "daily"
    WEEKLY = "weekly"
    MONTHLY = "monthly"
    INTERVAL = "interval"  # every interval_minutes minutes
    CRON = "cron"  # cron_expression, validated with croniter
    CUSTOM = "custom"  # legacy alias for cron_expression schedules


class User(Base):
    __tablename__ = "users"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    username = Column(String(100), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    hashed_password = Column(String(255), nullable=False)  # Argon2id; no plaintext/default ever
    # RBAC (Alembic 000X): the user's role is a row in the `roles`
    # table, not an enum. role_id is NOT NULL post-migration; every
    # creation path assigns a role (setup -> superadmin, Users API ->
    # role_id / role name default junior, RADIUS provisioning ->
    # resolved role, default junior).
    role_id = Column(UUID(as_uuid=True), ForeignKey("roles.id"), nullable=False)
    role = relationship("Role", back_populates="users")
    is_active = Column(Boolean, default=True, nullable=False)
    # How the account signs in / was provisioned (Alembic 0055):
    # local | radius | tacacs | sso. Refreshed on external logins;
    # never demotes/promotes admin/superadmin (auth.py rule).
    auth_source = Column(String(20), default="local", nullable=False,
                         server_default="local")
    failed_logins = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    last_login_at = Column(DateTime, nullable=True)

    @property
    def permissions(self) -> list:
        """Permission keys granted by the user's current role (empty
        when the user has no role). Used by UserOut and has_permission();
        require_permission() re-reads the Role row from the DB instead,
        so role changes apply without re-login."""
        if self.role is None:
            return []
        return list(self.role.permissions or [])
    # TOTP two-factor (Alembic 0015). OFF by default for every user.
    # totp_secret_encrypted holds the Fernet-encrypted base32 secret
    # (see backend/app/services/totp.py for the key-derivation
    # mechanism); totp_backup_codes is a JSON list of SHA-256 hex
    # digests of the 10 backup codes — plaintext codes are never stored.
    totp_enabled = Column(Boolean, default=False, nullable=False)
    totp_secret_encrypted = Column(Text, nullable=True)
    totp_backup_codes = Column(JSON, nullable=True)
    totp_enabled_at = Column(DateTime, nullable=True)
    # Dashboard widgets + profile (Alembic 0033, 1.13.0): display name
    # shown in the header in place of the username when set (not
    # unique, not an identity); avatar_path is the stored filename
    # only (e.g. avatar-<user-uuid>.png) — never a full path.
    display_name = Column(String(100), nullable=True)
    avatar_path = Column(String(255), nullable=True)


class Scan(Base):
    __tablename__ = "scans"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    scan_type = Column(String(50), nullable=False, default=ScanType.STANDARD.value)
    targets = Column(JSON, nullable=False, default=list)
    exclude = Column(JSON, nullable=True, default=list)
    ports = Column(String(255), nullable=True)
    profile_id = Column(UUID(as_uuid=True), ForeignKey("scan_profiles.id"), nullable=True)
    status = Column(Enum(ScanStatus), nullable=False, default=ScanStatus.PENDING, index=True)
    stage = Column(String(100), nullable=True)
    progress_note = Column(Text, nullable=True)
    hosts_discovered = Column(Integer, default=0, nullable=False)
    ports_found = Column(Integer, default=0, nullable=False)
    # Nuclei stage: when True the scan runs a Nuclei vulnerability stage
    # after Nmap (see scanner/nuclei_runner.py). Scan type "vuln" /
    # "vulnerability" implies True at creation time (schemas.ScanCreate).
    # Added by Alembic 0003; plain Boolean — no enum involved.
    vulnerability_scan = Column(Boolean, default=False, nullable=False)
    # Nuclei Full mode (1.33.1, Alembic 0051): per-scan opt-in only,
    # never inherited from a profile/schedule/Master Scan.
    nuclei_full_mode = Column(Boolean, default=False, nullable=False)
    nuclei_full_confirmed = Column(Boolean, default=False, nullable=False)
    # ZAP stage (scanner/zap_runner.py) + Metasploit stage (plumbing in
    # scanner/nmap_runner.py; runner added by a later worker). Added by
    # Alembic 0004. metasploit_mode is 'check'|'prove'|'full' (default
    # 'check'; see scanner/metasploit_policy.py for tier enforcement).
    # metasploit_confirmed + metasploit_confirm_target are the
    # confirmation gate: 'prove'/'full' are rejected 422 without them.
    zap_scan = Column(Boolean, default=False, nullable=False)
    metasploit_checks = Column(Boolean, default=False, nullable=False)
    # Default-credential stage (scanner/default_creds.py, Alembic 0014):
    # when True the scan tries the curated default logins on discovered
    # services after Nmap. Resolved at creation (schemas.ScanCreate):
    # ON by default for vulnerability scans, OFF otherwise — an explicit
    # value is always respected.
    default_creds_check = Column(Boolean, default=False, nullable=False)
    # Seed discovery (scanner/seed_discovery.py, Alembic 0022): per-protocol
    # toggles for the post-Nmap seed-discovery stage. ALL default OFF —
    # a protocol is only probed when its toggle is on for this scan
    # (explicitly, or inherited from the scan's profile at creation).
    # SNMP reads sysDescr/sysName via read-only SNMPv2c GET; CDP/LLDP
    # read neighbour tables via SNMP (see the runner for why raw L2
    # frames are not observable from the Docker bridge network); WMI
    # queries Windows hosts but ONLY when WMI credentials are configured
    # in Settings (without them it probes nothing).
    snmp_discovery = Column(Boolean, default=False, nullable=False)
    cdp_discovery = Column(Boolean, default=False, nullable=False)
    lldp_discovery = Column(Boolean, default=False, nullable=False)
    wmi_discovery = Column(Boolean, default=False, nullable=False)
    metasploit_mode = Column(String(20), default="check", nullable=False)
    metasploit_confirmed = Column(Boolean, default=False, nullable=False)
    metasploit_confirm_target = Column(String(255), nullable=True)
    # Scanning scope (Alembic 0006): whether the public targets in this
    # scan were explicitly confirmed at creation time. The runner's
    # re-validation at execution time reads this — without it a
    # confirmed public scan would be rejected at run time.
    public_confirmed = Column(Boolean, default=False, nullable=False)
    # Name targets (Alembic 0026): the EXPANDED, nmap-ready target
    # list stored at creation time (CIDR/range verbatim, name entries
    # replaced by their resolved IPs). The runner scans this list —
    # see the design decision in backend/app/services/scope.py. NULL
    # on pre-0026 rows and on scheduled-scan rows (re-expanded from
    # the stored NAME form on every run).
    expanded_targets = Column(JSON, nullable=True)
    # Masscan / ZMap (Alembic 0027, 1.10.0): both reuse the scans
    # table. masscan_rate is the --rate actually used (NULL = stock
    # default omitted); masscan_banners is the --banners flag;
    # masscan_output holds the -oJ / -O json file contents (NULL when
    # the file is large — the file at raw_output_path is the source
    # of truth then). zmap rows reuse masscan_rate for -r and
    # masscan_banners stays False.
    masscan_rate = Column(Float, nullable=True)
    masscan_banners = Column(Boolean, default=False, nullable=False)
    masscan_output = Column(Text, nullable=True)
    start_time = Column(DateTime, nullable=True)
    end_time = Column(DateTime, nullable=True)
    elapsed_seconds = Column(Float, nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    raw_output_path = Column(String(500), nullable=True)
    xml_output = Column(Text, nullable=True)
    live_output = Column(Text, nullable=True, default="")
    # Celery task id for THIS scan's run_scan task (Alembic 0017).
    # Stored at enqueue time so POST /scans/{id}/cancel can revoke a
    # still-queued task. Revoke is best-effort only: a task that has
    # already started is stopped by the runner's status check (see
    # scanner/nmap_runner._require_not_cancelled), never by revoke.
    celery_task_id = Column(String(255), nullable=True)
    # worker_pid is the nmap PID *inside the scanner container's own
    # PID namespace* (the Celery scans worker spawns nmap in-process).
    # It is informational ONLY: the backend must NEVER os.kill() it —
    # the number means nothing in the backend container's namespace
    # and killing it once killed the backend itself (2026-11-28,
    # scan 96484f96 — see backend/app/api/v1/scans.py cancel_scan).
    worker_pid = Column(Integer, nullable=True)
    error = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    # Lifecycle (Alembic 0005): archive hides the row from default lists
    # (see api/v1/* `archived` filters); purge permanently deletes it.
    archived = Column(Boolean, default=False, nullable=False)
    archived_at = Column(DateTime, nullable=True)
    profile = relationship("ScanProfile")
    findings = relationship("VulnerabilityFinding", back_populates="scan")


# --- 1.30.11 Master Scan (Alembic 0048) -------------------------------------
# A master run is a CONTAINER of heterogeneous stage runs that already
# live in many different tables (engine run tables + scans) — it is
# deliberately NOT a Scan row (one scan_type / one stage string /
# one celery_task_id cannot hold a chain). Plain VARCHAR/JSON/Boolean/
# DateTime only — NEVER a Postgres ENUM (the 0002 trap). Statuses are
# plain strings validated in the service, not the DB.
class MasterRun(Base):
    """One master scan: the frozen plan + lifecycle (brief §1.1).

    `plan` is frozen at creation (engines, order/groups, handoff
    toggles, per-engine options) — a later Settings change must not
    rewrite a running plan. `locked_until` is the poller's guard
    (§1.2): set by check_master_scans, expired after 120 s, so a
    crashed poller cannot wedge a run forever.
    """
    __tablename__ = "master_runs"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(255), nullable=True)
    targets = Column(JSON, nullable=False, default=list)
    expanded_targets = Column(JSON, nullable=True)
    mode = Column(String(20), nullable=False, default="smart")
    status = Column(String(20), nullable=False, default="pending", index=True)
    stage = Column(String(100), nullable=True)
    progress_note = Column(Text, nullable=True)
    plan = Column(JSON, nullable=False, default=dict)
    options = Column(JSON, nullable=False, default=dict)
    has_failures = Column(Boolean, default=False, nullable=False)
    warnings = Column(JSON, nullable=False, default=list)
    error = Column(Text, nullable=True)
    celery_task_id = Column(String(255), nullable=True)
    locked_until = Column(DateTime, nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    started_at = Column(DateTime, nullable=True)
    ended_at = Column(DateTime, nullable=True)
    elapsed_seconds = Column(Float, nullable=True)
    archived = Column(Boolean, default=False, nullable=False)
    archived_at = Column(DateTime, nullable=True)
    stages = relationship("MasterStage", back_populates="master_run",
                          cascade="all, delete-orphan",
                          order_by="MasterStage.seq")


class MasterStage(Base):
    """One stage of a master run (brief §1.1).

    `run_id` / `scan_id` carry NO FK — the same deliberate choice as
    Report.engine_run_id: the id lives in one of many tables. `kind`
    is "table" (own run table) or "scan" (scans table). `targets` is
    the stage's own targets (NULL = deferred: resolved at start time
    from an earlier stage's results, e.g. the masscan stage after
    OSINT — the R2 handoff); `trigger` is the rule id that created
    the stage ("plan" for a planned stage) and `trigger_detail` the
    exact data the rule passed, plus `depends_on_seq` when the stage
    depends on an earlier stage's output. `result_counts` is the
    denormalised counts copied from the stage run at completion —
    the funnel (§7.1) reads these, never recomputed summaries.
    """
    __tablename__ = "master_stages"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    master_run_id = Column(UUID(as_uuid=True),
                           ForeignKey("master_runs.id", ondelete="CASCADE"),
                           nullable=False, index=True)
    seq = Column(Integer, nullable=False)
    engine = Column(String(50), nullable=False)
    kind = Column(String(20), nullable=False, default="table")
    run_id = Column(UUID(as_uuid=True), nullable=True)
    scan_id = Column(UUID(as_uuid=True), nullable=True)
    status = Column(String(20), nullable=False, default="pending", index=True)
    stage = Column(String(100), nullable=True)
    targets = Column(JSON, nullable=True)
    trigger = Column(String(100), nullable=True)
    trigger_detail = Column(JSON, nullable=True)
    depends_on_seq = Column(Integer, nullable=True)
    error = Column(Text, nullable=True)
    result_counts = Column(JSON, nullable=True)
    celery_task_id = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    started_at = Column(DateTime, nullable=True)
    ended_at = Column(DateTime, nullable=True)
    elapsed_seconds = Column(Float, nullable=True)
    master_run = relationship("MasterRun", back_populates="stages")


class Device(Base):
    __tablename__ = "devices"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    ip = Column(String(45), unique=True, nullable=False, index=True)
    hostname = Column(String(255), nullable=True, index=True)
    mac_address = Column(String(17), nullable=True, index=True)
    mac_vendor = Column(String(255), nullable=True)
    os_name = Column(String(255), nullable=True)
    os_confidence = Column(Integer, nullable=True)
    status = Column(String(20), default="active", nullable=False)  # active | inactive | unknown
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    last_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    notes = Column(Text, nullable=True)
    tags = Column(JSON, nullable=True, default=list)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    # Rogue device alerts (Alembic 0011, WS-A): False until an admin or
    # network admin marks the device trusted. New devices discovered by
    # the scanner start untrusted (default False) and raise a
    # `rogue_device` notification when rogue_alerts_enabled is true.
    # The 0011 migration backfills trusted=True for every device that
    # already existed, so the live inventory does not all alert at once.
    trusted = Column(Boolean, default=False, nullable=False)
    # Seed discovery (Alembic 0022): data recorded by the seed-discovery
    # stage (scanner/seed_discovery.py). NULL = never discovered via
    # that protocol. snmp_sysdescr is the device's own description
    # string (often vendor/model/OS); wmi_os_name/wmi_hostname come
    # from a WMI query (credentials required — see Settings).
    snmp_sysdescr = Column(Text, nullable=True)
    snmp_sysname = Column(String(255), nullable=True)
    snmp_sysobjectid = Column(String(255), nullable=True)
    wmi_os_name = Column(String(255), nullable=True)
    wmi_hostname = Column(String(255), nullable=True)
    # 1.28.0 authenticated deep scan (Q3=yes): the Windows build
    # number the WMI runner already collected, promoted to a column
    # so the matching engine can judge Windows patch state.
    wmi_os_build = Column(String(255), nullable=True)
    # Deep Discovery (Alembic 0038): per-field source attribution
    # summary cache — {field: [methods]}. The authoritative record is
    # device_field_provenance; this is the list-view cache. NULL/empty
    # = pre-Deep-Discovery row.
    device_sources = Column(JSON, nullable=True, default=dict)
    last_discovery_at = Column(DateTime, nullable=True)
    # Summary flag derived from correlation_conflicts: clean |
    # conflict | unverified (default unverified).
    correlation_status = Column(String(20), nullable=True)
    # Lifecycle (Alembic 0005) — see Scan.
    archived = Column(Boolean, default=False, nullable=False)
    archived_at = Column(DateTime, nullable=True)
    # Device type (Alembic 0020, A6 enterprise inventory): free-form
    # short label, e.g. server / workstation / network / printer /
    # iot / mobile / vm / other (see DEVICE_TYPES in
    # services/inventory_grouping.py). NULL = Unclassified. Set by a
    # user via PATCH /devices/{id}; the scanner never guesses it, so
    # a wrong auto-classification can never pollute the grouping.
    device_type = Column(String(50), nullable=True)
    # Asset classification (Alembic 0023, A10): one class per device
    # (FK to asset_classes; NULL = unclassified) + how it got there.
    # classification_source: 'auto' (scan ingest, apply mode) or
    # 'manual' (a user set it — apply mode never overrides it).
    # suggested_* is what the classifier would have picked in
    # suggest-only mode (the default): the class is NOT changed, the
    # suggestion is recorded for a user to accept. Distinct from
    # device_type above (A6's free-form manual label, scanner never
    # guesses); asset_class is the classifier's output, overridable.
    asset_class_id = Column(UUID(as_uuid=True),
                            ForeignKey("asset_classes.id", ondelete="SET NULL"),
                            nullable=True, index=True)
    classification_source = Column(String(20), nullable=True)
    classification_confidence = Column(Float, nullable=True)
    suggested_asset_class_id = Column(UUID(as_uuid=True),
                                      ForeignKey("asset_classes.id", ondelete="SET NULL"),
                                      nullable=True)
    suggested_confidence = Column(Float, nullable=True)
    suggested_at = Column(DateTime, nullable=True)
    classified_at = Column(DateTime, nullable=True)
    asset_class = relationship("AssetClass", foreign_keys=[asset_class_id])
    suggested_asset_class = relationship("AssetClass", foreign_keys=[suggested_asset_class_id])
    tag_links = relationship("DeviceTag", back_populates="device",
                             cascade="all, delete-orphan")
    ports = relationship("Port", back_populates="device", cascade="all, delete-orphan")
    history = relationship("DeviceHistory", back_populates="device", cascade="all, delete-orphan")


class AssetClass(Base):
    """One asset class (Alembic 0023, A10). A device has at most one.
    Seeded defaults are is_builtin=True: they can be renamed but not
    deleted. Custom classes are created via the API; deleting one
    unclassifies its devices (FK ON DELETE SET NULL)."""
    __tablename__ = "asset_classes"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    is_builtin = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class Tag(Base):
    """One free-form tag (Alembic 0023, A10). Names are unique; the API
    dedupes case-insensitively and keeps the name as first typed.
    Devices link via device_tags (many-to-many)."""
    __tablename__ = "tags"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(100), unique=True, nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    device_links = relationship("DeviceTag", back_populates="tag",
                                cascade="all, delete-orphan")


class DeviceTag(Base):
    """One (device, tag) link (Alembic 0023, A10). Both FKs cascade:
    deleting a device or a tag drops its links."""
    __tablename__ = "device_tags"
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"),
                       primary_key=True)
    tag_id = Column(UUID(as_uuid=True), ForeignKey("tags.id", ondelete="CASCADE"),
                    primary_key=True)
    device = relationship("Device", back_populates="tag_links")
    tag = relationship("Tag", back_populates="device_links")


class InventoryView(Base):
    """A saved inventory view (Alembic 0020, A6): one user's named
    filter set + display preferences for the Inventory page. Filters
    are stored as JSON with the same keys GET /devices accepts
    (search/status/os_name/vendor/subnet/trusted/device_type/
    group_by/subgroup_by/group); columns is the visible-column list;
    density is comfortable|compact; page_size is 10|25|50|100.
    Per-user: (user_id, name) is unique, and the API only ever
    returns / deletes the caller's own rows."""
    __tablename__ = "inventory_views"
    __table_args__ = (UniqueConstraint("user_id", "name", name="uq_inventory_views_user_name"),)
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(100), nullable=False)
    filters = Column(JSON, nullable=False, default=dict)
    columns = Column(JSON, nullable=True, default=list)
    density = Column(String(20), nullable=False, default="comfortable")
    page_size = Column(Integer, nullable=False, default=25)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class Port(Base):
    __tablename__ = "ports"
    # 1.35.3 (0054): open-port counts + topology scope by device+state.
    __table_args__ = (Index("ix_ports_device_state", "device_id", "state"),)
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    port = Column(Integer, nullable=False, index=True)
    protocol = Column(String(10), default="tcp", nullable=False)
    state = Column(String(20), default="open", nullable=False)
    service_name = Column(String(100), nullable=True, index=True)
    service_product = Column(String(255), nullable=True)
    service_version = Column(String(255), nullable=True)
    banner = Column(Text, nullable=True)
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    last_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    device = relationship("Device", back_populates="ports")


class DeviceHistory(Base):
    __tablename__ = "device_history"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    event_type = Column(String(100), nullable=False)  # new_device (was new_host pre-0011; both are read as "new device"), host_lost, port_opened, port_closed, service_changed, os_changed
    description = Column(Text, nullable=True)
    old_value = Column(Text, nullable=True)
    new_value = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    device = relationship("Device", back_populates="history")


class DeviceNeighbour(Base):
    """One observed neighbour advertisement for a device (Alembic 0022).

    Written by the seed-discovery stage (scanner/seed_discovery.py)
    when CDP or LLDP neighbour tables are read from a device via SNMP.
    neighbour_ip may be None (some advertisements carry only a name);
    when it matches a known device the topology can link the two.
    Rows are per-scan (scan_id) and accumulate — the neighbours API
    returns the latest per (protocol, neighbour) so the UI shows the
    current picture, not every historical sighting. Deleted with the
    device (ON DELETE CASCADE).
    """
    __tablename__ = "device_neighbours"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    neighbour_ip = Column(String(45), nullable=True)
    neighbour_name = Column(String(255), nullable=True)
    neighbour_port = Column(String(100), nullable=True)
    local_port = Column(String(100), nullable=True)
    protocol = Column(String(10), nullable=False)  # 'cdp' | 'lldp'
    scan_id = Column(UUID(as_uuid=True), ForeignKey("scans.id"), nullable=True)
    discovered_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    # Deep Discovery (Alembic 0038): link confidence + source. CDP/LLDP
    # rows are advertisements, so link_type defaults 'confirmed'.
    # Backfill: existing rows get confirmed/snmp.
    link_type = Column(String(20), default="confirmed", nullable=False)
    source = Column(String(20), default="snmp", nullable=False)
    run_id = Column(UUID(as_uuid=True), nullable=True)


class ScanProfile(Base):
    __tablename__ = "scan_profiles"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(255), unique=True, nullable=False)
    description = Column(Text, nullable=True)
    scan_type = Column(String(50), nullable=False, default=ScanType.STANDARD.value)
    ports = Column(String(255), nullable=True)
    timing = Column(String(10), nullable=True, default="T3")
    service_detection = Column(Boolean, default=False, nullable=False)
    os_detection = Column(Boolean, default=False, nullable=False)
    traceroute = Column(Boolean, default=False, nullable=False)
    dns_resolution = Column(Boolean, default=True, nullable=False)
    nse_scripts = Column(JSON, nullable=True, default=list)
    extra_args = Column(JSON, nullable=True, default=list)
    # Seed discovery defaults (Alembic 0022): the per-protocol toggles
    # a scan created from this profile inherits when the scan does not
    # set them explicitly. All OFF by default.
    snmp_discovery = Column(Boolean, default=False, nullable=False)
    cdp_discovery = Column(Boolean, default=False, nullable=False)
    lldp_discovery = Column(Boolean, default=False, nullable=False)
    wmi_discovery = Column(Boolean, default=False, nullable=False)
    is_builtin = Column(Boolean, default=False, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    # Lifecycle (Alembic 0005) — see Scan.
    archived = Column(Boolean, default=False, nullable=False)
    archived_at = Column(DateTime, nullable=True)


class ScheduledScan(Base):
    __tablename__ = "scheduled_scans"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(255), nullable=False)
    targets = Column(JSON, nullable=False, default=list)
    profile_id = Column(UUID(as_uuid=True), ForeignKey("scan_profiles.id"), nullable=True)
    schedule_type = Column(Enum(ScheduleType), nullable=False, default=ScheduleType.DAILY)
    cron_expression = Column(String(100), nullable=True)
    interval_minutes = Column(Integer, nullable=True)  # used when schedule_type == "interval"
    # Time-of-day (A2, Alembic 0019): "HH:MM" local time + IANA timezone
    # (default Europe/London) for daily/weekly/monthly/once schedules.
    # next_run is still stored in UTC; the timezone only decides which
    # UTC instant a local HH:MM means. NULL run_time = pre-A2 behaviour
    # (daily +24h, weekly +7d, monthly +30d from creation/last run).
    run_time = Column(String(5), nullable=True)
    timezone = Column(String(64), nullable=True, default="Europe/London")
    enabled = Column(Boolean, default=True, nullable=False)
    allow_overlap = Column(Boolean, default=False, nullable=False)
    # Scanning scope (Alembic 0006): whether the public targets in this
    # schedule were explicitly confirmed at creation time. The
    # scheduler/worker re-validation at run time reads this.
    public_confirmed = Column(Boolean, default=False, nullable=False)
    # Seed discovery (Alembic 0022): per-protocol toggles copied onto
    # every scan this schedule creates (the worker copies them at run
    # time; see worker/tasks.py run_scheduled_scan). All OFF by default.
    snmp_discovery = Column(Boolean, default=False, nullable=False)
    cdp_discovery = Column(Boolean, default=False, nullable=False)
    lldp_discovery = Column(Boolean, default=False, nullable=False)
    wmi_discovery = Column(Boolean, default=False, nullable=False)
    # Nuclei Full mode (1.33.1): schedules are Safe-only in v1; the
    # column records that explicitly and defaults False everywhere.
    nuclei_full_mode = Column(Boolean, default=False, nullable=False)
    next_run = Column(DateTime, nullable=True)
    last_run = Column(DateTime, nullable=True)
    last_status = Column(String(50), nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    # Lifecycle (Alembic 0005) — see Scan.
    archived = Column(Boolean, default=False, nullable=False)
    archived_at = Column(DateTime, nullable=True)
    profile = relationship("ScanProfile")


class Report(Base):
    __tablename__ = "reports"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    title = Column(String(255), nullable=False)
    report_type = Column(String(100), nullable=False, default="scan_summary")
    scan_id = Column(UUID(as_uuid=True), ForeignKey("scans.id"), nullable=True)
    # Engine scope (Alembic 0028, 1.10.1): which engine run this
    # report covers, when it is an engine report. `engine` is the
    # engine slug (harvester/amass/whatweb/nikto/gobuster/ffuf/snmp/
    # masscan/zmap); `engine_run_id` is the run row's id — for the
    # masscan/zmap scan-engines it IS the scans-table row id (and
    # scan_id is set to the same value so the existing scan linkage
    # works). There is deliberately NO FK on engine_run_id: the id
    # lives in one of eight different tables, so no single FK can
    # point at it; existence is validated at creation time (API +
    # scheduled reports) and re-checked at generation time.
    engine = Column(String(50), nullable=True)
    engine_run_id = Column(UUID(as_uuid=True), nullable=True)
    # 1.30.11 Master Scan (Alembic 0048): the master run this report
    # was generated from (NULL for every other report type). No FK —
    # the same polymorphic pattern as engine_run_id. Deleting a
    # master run nulls this (it never deletes the report).
    master_run_id = Column(UUID(as_uuid=True), nullable=True)
    format = Column(String(20), nullable=False, default="pdf")  # pdf|csv only (xlsx/json/xml removed 2026-11-28)
    status = Column(String(20), default="pending", nullable=False)  # pending|generating|completed|failed
    file_path = Column(String(500), nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    # Lifecycle (Alembic 0005) — see Scan.
    archived = Column(Boolean, default=False, nullable=False)
    archived_at = Column(DateTime, nullable=True)
    # Branding template (1.26.0, Alembic 0037): which template this
    # report was generated with. NULL on legacy rows is backfilled to
    # the Default by the migration; a report keeps its template even
    # when the template is later edited (the PDF on disk never
    # changes), and a template with reports cannot be deleted.
    template_id = Column(UUID(as_uuid=True),
                         ForeignKey("report_branding_templates.id"),
                         nullable=True)


class ReportBrandingTemplate(Base):
    """One report look (1.26.0, report-branding-templates-brief.md):
    the six branding fields that exist today (org name, header text,
    footer text, accent colour, per-type sections, logo) as a record
    instead of six global settings keys. Exactly one row has
    is_default=True — the Default, seeded by migration 0037 from the
    branding_* settings keys, and the source of truth for them (the
    keys are mirrored from it, one-way). Logos live per-template on
    the reports volume at branding/templates/<id>/logo.<ext>.
    MAX_TEMPLATES (services/branding.py) caps the table at 3 rows in
    v1: Default + two user-created."""
    __tablename__ = "report_branding_templates"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(100), nullable=False, unique=True)
    org_name = Column(String(100), nullable=False, default="MosNIC")
    header_text = Column(String(500), nullable=False, default="")
    footer_text = Column(String(500), nullable=False,
                         default="MosNIC network report")
    accent_color = Column(String(7), nullable=False, default="#1f2937")
    sections = Column(Text, nullable=False, default="{}")
    logo_path = Column(String(500), nullable=True)
    is_default = Column(Boolean, default=False, nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"),
                        nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False,
                        onupdate=datetime.utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    username = Column(String(100), nullable=True)
    action = Column(String(100), nullable=False, index=True)
    component = Column(String(100), nullable=True)
    severity = Column(String(20), default="info", nullable=False)
    description = Column(Text, nullable=True)
    ip_address = Column(String(45), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)


class NotificationSetting(Base):
    __tablename__ = "notification_settings"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    channel = Column(String(50), nullable=False)  # email|telegram|webhook
    event_type = Column(String(100), nullable=False, default="scan_completed")
    enabled = Column(Boolean, default=True, nullable=False)
    config = Column(JSON, nullable=True, default=dict)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    # Lifecycle (Alembic 0005) — see Scan.
    archived = Column(Boolean, default=False, nullable=False)
    archived_at = Column(DateTime, nullable=True)


class Setting(Base):
    __tablename__ = "settings"
    key = Column(String(100), primary_key=True)
    value = Column(Text, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class UserSetting(Base):
    """One per-user setting (Alembic 0025).

    Same key/value shape as the global ``settings`` table, but scoped
    to one user: (user_id, key) is the primary key, so each user has
    at most one value per key. Rows die with the user (ON DELETE
    CASCADE). The API (api/v1/my_settings.py) only ever reads/writes
    the caller's own rows — even a superadmin gets 403 on another
    user's rows. Secrets (netbox_token) follow the existing settings
    pattern: stored as-is like smtp_password / radius_secret, never
    returned by GET (shown as "********"), PUT keeps the stored value
    when sent the mask or an empty string.

    Keys (see services/user_settings.py USER_SETTING_KEYS):
      telegram_chat_id, telegram_enabled, notifications_enabled,
      report_email, report_default_tier, report_default_sections,
      netbox_url, netbox_token, dashboard_layout,
      dashboard_custom_widgets, dashboard_range.
    """
    __tablename__ = "user_settings"
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
                     primary_key=True)
    key = Column(String(100), primary_key=True)
    value = Column(Text, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


# Deliberately NOT a Postgres ENUM for severity. The 0002 enum-label trap
# (SQLAlchemy Enum stores member NAMES in Postgres, so adding lowercase
# values 500'd every insert — found live 2026-11-28) is avoided by
# storing severity as a plain VARCHAR(20) validated in the Nuclei parser
# (scanner/nuclei_runner.py) and the API filter (api/v1/findings.py).
SEVERITIES = ("critical", "high", "medium", "low", "info")

# Finding source discriminator — plain strings, NOT a Postgres ENUM
# (same 0002 trap as severity). Added by Alembic 0004; existing rows
# backfilled to 'nuclei'. 'metasploit' rows are written by the later
# Metasploit worker via the shared _store_findings() helper. 'nse' rows
# are written by the Nmap stage itself (scanner/nmap_runner.py parses
# --script vuln <script> output into findings — added 2026-11-28).
FINDING_SOURCES = ("nuclei", "zap", "metasploit", "nse", "default-creds",
                   "whatweb", "nikto", "gobuster", "ffuf", "snmp",
                   "misp-ioc",
                   # 1.27.0 Deep Discovery (Alembic 0038).
                   "snmp-deep", "neighbours", "wmi", "sweep", "zeroconf",
                   "banner", "flow", "firewall-rules", "firewall-nat",
                   "firewall-vpn", "correlation")


class VulnerabilityFinding(Base):
    """One Nuclei template match. Added by Alembic 0003.

    A finding belongs to the scan that produced it (scan_id) and, when
    its host matches a known device, to that device (device_id). Both
    are nullable: a finding's host may not be in the inventory (yet),
    and findings are kept even if the scan/device row is later removed.

    Alembic 0004 added the shared pen-test fields: `source` (which
    tool produced it), `plain_summary` (what was proven, in plain
    words), `module` (the producing module — Nuclei template id lives
    in template_id; ZAP pluginId; msf module path), and `session_id`
    (the Metasploit session that PROVED the finding, NULL otherwise).
    """
    __tablename__ = "vulnerability_findings"
    # 1.35.3 (0054): topology/posture aggregate by device+archived.
    __table_args__ = (Index("ix_vuln_findings_device_archived",
                            "device_id", "archived"),)
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    scan_id = Column(UUID(as_uuid=True), ForeignKey("scans.id"), nullable=True, index=True)
    # Alembic 0017: ON DELETE SET NULL — a finding is kept even when
    # its device is removed (see the class docstring); the device
    # delete must not be blocked by the FK.
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True)
    host = Column(String(255), nullable=False, index=True)  # IP of the matched host
    port = Column(Integer, nullable=True)
    protocol = Column(String(20), default="tcp", nullable=False)
    template_id = Column(String(255), nullable=False, index=True)  # e.g. http/technologies/nginx-detect
    name = Column(String(500), nullable=False)
    severity = Column(String(20), nullable=False, default="info", index=True)
    description = Column(Text, nullable=True)
    matched_at = Column(String(1000), nullable=True)  # matched URL/line from Nuclei
    reference = Column(Text, nullable=True)  # CVE/CWE/URL, comma-joined when several
    remediation = Column(Text, nullable=True)
    # Alembic 0004 — shared pen-test discriminator + proof fields.
    source = Column(String(20), nullable=False, default="nuclei", index=True)
    # Nuclei Full mode marker (1.33.1, Alembic 0051).
    full_mode = Column(Boolean, default=False, nullable=False)
    plain_summary = Column(Text, nullable=True)
    module = Column(String(255), nullable=True)
    session_id = Column(Integer, nullable=True)
    # 1.30.11 Master Scan (Alembic 0048): the engine run row that
    # produced this finding, for the polymorphic run-link pattern
    # (same as Report.engine_run_id — no FK, the id lives in one of
    # many run tables). store_findings_for_engine() fills it; a
    # master vulnerability section selects by it (+ scan_id for
    # Nmap stages). NULL for pre-0048 rows and for findings with no
    # engine run (Nuclei/ZAP/Metasploit via a scan, MISP IOC).
    engine_run_id = Column(UUID(as_uuid=True), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    # Lifecycle (Alembic 0005) — see Scan.
    archived = Column(Boolean, default=False, nullable=False)
    archived_at = Column(DateTime, nullable=True)
    scan = relationship("Scan", back_populates="findings")
    device = relationship("Device")


class PostureHistory(Base):
    """One recorded posture score. device_id NULL = whole-network score.
    Added by Alembic 0012 (WS-B). Written whenever a scan completes and
    whenever findings are stored; read by GET /posture and
    GET /devices/{id}/posture. breakdown is a JSON list of
    {points, reason} — the same shape compute_device_score returns."""
    __tablename__ = "posture_history"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    # Alembic 0017: ON DELETE CASCADE — posture rows are derived from
    # the device and die with it; without this, deleting a device
    # failed with posture_history_device_id_fkey once any completed
    # scan had written posture rows (found live 2026-11-28).
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=True, index=True)
    score = Column(Integer, nullable=False)
    computed_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    breakdown = Column(JSON, nullable=True, default=list)
    device = relationship("Device")


class MetasploitSession(Base):
    """One session a Metasploit run opened — PROOF, not just detection.
    Added by Alembic 0004. A finding whose session_id is set points at
    the session that proved it (same scan, same host). opened_at is
    when msfrpc reported the session; closed_at is set when the session
    ends (NULL while still open). Written by the Metasploit runner via
    scanner/nmap_runner.record_metasploit_session().
    """
    __tablename__ = "metasploit_sessions"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    scan_id = Column(UUID(as_uuid=True), ForeignKey("scans.id"), nullable=True, index=True)
    # Alembic 0017: ON DELETE SET NULL — a session is proof of a run
    # (kept with its scan link) and must not block deleting a device.
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True)
    host = Column(String(255), nullable=False, index=True)
    session_id = Column(Integer, nullable=True)  # msf session id (int)
    session_type = Column(String(100), nullable=True)  # e.g. meterpreter | shell
    opened_at = Column(DateTime, nullable=True)
    closed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    scan = relationship("Scan")


# --- WS-C (Alembic 0013): scheduled emailed reports, API keys, webhooks.
# All new fields are plain VARCHAR/text/JSON/Boolean/DateTime — NEVER a
# Postgres ENUM (the 0002 enum-label trap). tier / schedule_type /
# format / status are validated in the API schemas, not the DB.

class ScheduledReport(Base):
    """A report emailed on a weekly/monthly cadence (Alembic 0013).

    Weekly: day_of_week 0=Mon..6=Sun, sent ~08:00 UTC. Monthly:
    day_of_month 1..31 (clamped to the month's last day). recipients is
    a JSON list of email addresses. last_run/last_status record the
    most recent attempt (sent|failed), whatever the outcome.
    """
    __tablename__ = "scheduled_reports"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(255), nullable=False)
    report_type = Column(String(100), nullable=False, default="inventory")
    tier = Column(String(20), nullable=False, default="senior")
    schedule_type = Column(String(20), nullable=False, default="weekly")
    day_of_week = Column(Integer, nullable=True)
    day_of_month = Column(Integer, nullable=True)
    recipients = Column(JSON, nullable=False, default=list)
    format = Column(String(20), nullable=False, default="pdf")  # pdf|csv
    # Report sections for this schedule (Alembic 0025): a JSON list
    # drawn from services.reports.ALL_SECTIONS, or NULL = the owner's
    # per-user report_default_sections, or the type+tier defaults when
    # the owner set none. Passed into the report options sidecar at
    # run time (services/scheduled_reports.run_scheduled_report).
    sections = Column(JSON, nullable=True, default=None)
    # Engine scope (Alembic 0028, 1.10.1): same meaning as on Report
    # (see there) — a scheduled report may cover one engine run, and
    # every run of the schedule generates the same engine content.
    # No FK on engine_run_id, for the same polymorphic reason.
    engine = Column(String(50), nullable=True)
    engine_run_id = Column(UUID(as_uuid=True), nullable=True)
    # 1.30.11 Master Scan (Alembic 0048): same meaning as on Report —
    # the master run this schedule reports on. NULL = "latest-master"
    # for a master-type schedule (generate from the most recent
    # completed master run at run time); a set value pins one run.
    master_run_id = Column(UUID(as_uuid=True), nullable=True)
    enabled = Column(Boolean, default=True, nullable=False)
    last_run = Column(DateTime, nullable=True)
    last_status = Column(String(50), nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class ReportDelivery(Base):
    """One attempted send of a scheduled report (Alembic 0013). A failed
    send is logged here with its error — never claimed as sent."""
    __tablename__ = "report_deliveries"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    scheduled_report_id = Column(UUID(as_uuid=True),
                                 ForeignKey("scheduled_reports.id", ondelete="CASCADE"),
                                 nullable=False, index=True)
    report_id = Column(UUID(as_uuid=True), ForeignKey("reports.id"), nullable=True)
    sent_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    status = Column(String(20), nullable=False, default="sent")  # sent|failed
    error = Column(Text, nullable=True)
    recipients = Column(JSON, nullable=True, default=list)


class ApiKey(Base):
    """An API key for programmatic access (Alembic 0013). Only the
    SHA-256 hash is stored — the full key is shown once at creation and
    never again. prefix is the first 8 chars of the secret part (for
    display only). scopes is a JSON list of permission names; an empty
    list means "all permissions of the owning user's role". revoked /
    expired keys authenticate as nothing (401)."""
    __tablename__ = "api_keys"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    user_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"),
                     nullable=False)
    name = Column(String(255), nullable=False)
    key_hash = Column(String(64), unique=True, nullable=False, index=True)
    prefix = Column(String(16), nullable=False)
    scopes = Column(JSON, nullable=True, default=list)
    expires_at = Column(DateTime, nullable=True)
    last_used_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    revoked = Column(Boolean, default=False, nullable=False)
    user = relationship("User")


class Webhook(Base):
    """An outbound webhook subscription (Alembic 0013). events is a JSON
    list drawn from WEBHOOK_EVENTS. secret is a random HMAC key, stored
    so the server can sign deliveries; it is returned in full exactly
    once (at creation) and afterwards only as a masked prefix."""
    __tablename__ = "webhooks"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(255), nullable=False)
    url = Column(String(2000), nullable=False)
    events = Column(JSON, nullable=False, default=list)
    secret = Column(String(255), nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class WebhookDelivery(Base):
    """One delivery attempt to a webhook (Alembic 0013). status_code is
    None when the endpoint could not be reached at all; response is a
    snippet (first 500 chars) of the response body, never the secret."""
    __tablename__ = "webhook_deliveries"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    webhook_id = Column(UUID(as_uuid=True), ForeignKey("webhooks.id", ondelete="CASCADE"),
                        nullable=False, index=True)
    event = Column(String(100), nullable=False)
    status_code = Column(Integer, nullable=True)
    response = Column(Text, nullable=True)
    attempts = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


WEBHOOK_EVENTS = ("scan_completed", "rogue_device", "critical_finding", "pentest_finding")


# --- 1.12.0 syslog / SIEM streaming (Alembic 0032). Destinations are
# rows (like webhooks): one row per SIEM/receiver, each with its own
# host, port, protocol, format and facility. Plain VARCHAR/Integer/
# Boolean/JSON/DateTime only — NEVER a Postgres ENUM.

SYSLOG_PROTOCOLS = ("udp", "tcp", "tls")
SYSLOG_FORMATS = ("rfc3164", "rfc5424", "cef", "json")
SYSLOG_CHANNELS = ("events", "audit")
# Categories a destination can subscribe to (§1.2 of the brief):
# event categories are the event catalogue's own names; audit rows
# are bucketed by action prefix at format time (auth/config/scans/
# inventory/users/system). An empty categories list = all.
SYSLOG_CATEGORIES = ("event", "audit", "auth", "config", "scans",
                     "inventory", "users", "system")
SYSLOG_TLS_MODES = ("verify", "verify_custom_ca", "insecure")
SYSLOG_EVENT_TYPES = (
    "scan_completed", "scan_failed", "scheduled_scan_failed",
    "engine_run_completed", "engine_run_failed",
    "vulnerability_found", "critical_finding", "pentest_finding",
    "rogue_device", "syslog_test",
)


class SyslogDestination(Base):
    """One SIEM/syslog receiver (Alembic 0032). `host` is a hostname or
    IP — never a URL (syslog has no scheme). `tls_ca_cert` is a PEM CA
    bundle for `verify_custom_ca`, stored like other secrets: masked
    on read, never returned in full. `channels` is ["events",
    "audit"] (either or both); `categories` is a list drawn from
    SYSLOG_CATEGORIES, empty = all. Syslog has no authentication —
    trust comes from the network (TLS + a private receiver), not a
    password, so there is no credential column at all."""
    __tablename__ = "syslog_destinations"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(255), nullable=False)
    host = Column(String(255), nullable=False)
    port = Column(Integer, nullable=False, default=514)
    protocol = Column(String(10), nullable=False, default="tcp")
    format = Column(String(10), nullable=False, default="rfc5424")
    facility = Column(Integer, nullable=False, default=16)
    tls_verify = Column(String(20), nullable=False, default="verify")
    tls_ca_cert = Column(Text, nullable=True)
    channels = Column(JSON, nullable=False, default=list)
    categories = Column(JSON, nullable=False, default=list)
    enabled = Column(Boolean, default=True, nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class SyslogDelivery(Base):
    """One syslog delivery (Alembic 0032), mirroring WebhookDelivery
    plus a `queued` state: dispatch writes the row as queued (that is
    what the 10,000-message queue cap counts), and the Celery task
    updates it to sent/failed with the attempt count and error
    snippet. `status` is queued|sent|failed. `error` is a short
    snippet (first 500 chars) — never a full message, never a
    secret. A row whose destination was deleted keeps its
    destination_id (no FK) so history survives the destination."""
    __tablename__ = "syslog_deliveries"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    destination_id = Column(UUID(as_uuid=True), nullable=False, index=True)
    event = Column(String(100), nullable=False)
    format = Column(String(10), nullable=True)
    transport = Column(String(10), nullable=True)
    status = Column(String(20), nullable=False, default="queued", index=True)
    attempts = Column(Integer, nullable=False, default=0)
    error = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)


# --- 1.18.0 syslog ingest (Alembic 0036): inbound log collection.
# Eight tables (brief §9.1). Plain VARCHAR/JSON/Boolean/DateTime/UUID
# only — NEVER a Postgres ENUM. source_id/device_id have NO FK (the
# 0028 pattern) — deleting a source never cascades in the DB; the API
# deletes a source's rollups explicitly and says so in the UI.
SYSLOG_INGEST_SOURCE_KINDS = (
    "opnsense", "generic", "pfsense", "suricata", "aegis", "unbound",
    "cisco-ios", "cisco-nxos", "cisco-asa", "paloalto", "fortigate",
    "juniper", "checkpoint", "sophos", "meraki", "aruba", "vmware",
    "windows", "linux")
SYSLOG_INGEST_PROTOCOLS = ("udp", "tcp", "tls")
SYSLOG_INGEST_FORMATS = ("auto", "rfc3164", "rfc5424", "cef", "json")
SYSLOG_INGEST_OWNERSHIPS = ("owned", "external", "unknown", "blocked")


class SyslogIngestSource(Base):
    """One log source: a device/appliance that sends syslogs TO MosNIC
    (Alembic 0036). `host` is the source's address for display;
    `allowed_sender` is the IP or CIDR the receiver actually trusts
    (the sender gate — §8.2). `owned_networks` is JSON, null = inherit
    the global `syslog_ingest_owned_networks` setting (§5.2). No secret
    lives on this row (§8.2) — the only secret material is the
    receiver's TLS private key on the named volume."""
    __tablename__ = "syslog_sources"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(255), unique=True, nullable=False, index=True)
    kind = Column(String(50), nullable=False, default="generic")
    host = Column(String(255), nullable=False)
    allowed_sender = Column(String(255), nullable=False)
    protocol = Column(String(20), nullable=False, default="udp")
    format = Column(String(20), nullable=False, default="auto")
    owned_networks = Column(JSON, nullable=True)
    tls_client_fingerprint = Column(String(255), nullable=True)
    # 1.30.1 D5: rate_cap_override was deleted (Mo 2026-12-05) —
    # the per-source cap was never enforced (rsyslog 8.2302.0 has
    # no per-action rate limiting); only the global cap applies.
    # Migration 0043 drops the column.
    enabled = Column(Boolean, default=True, nullable=False)
    status = Column(String(20), default="never", nullable=False)  # ok | silent | throttled | quarantined | never
    last_seen_at = Column(DateTime, nullable=True)
    messages_received = Column(Integer, default=0, nullable=False)
    last_error = Column(Text, nullable=True)  # plain language, never a secret
    created_by = Column(String(100), nullable=True)  # username
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class SyslogEventRaw(Base):
    """One staged raw line, written by rsyslog via ompgsql (Alembic
    0036). `parsed` is set by the aggregator; `processed` marks the
    row consumed by aggregation (the watermark, §3.2). Ring-purged on
    every aggregation (24 h or 500k rows, §3.3)."""
    __tablename__ = "syslog_events_raw"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    source_id = Column(UUID(as_uuid=True), nullable=False, index=True)
    received_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    sender_ip = Column(String(45), nullable=False)
    facility = Column(Integer, nullable=True)
    severity = Column(Integer, nullable=True)
    program = Column(String(255), nullable=True)
    message = Column(Text, nullable=False)
    parsed = Column(Boolean, default=False, nullable=False)
    processed = Column(Boolean, default=False, nullable=False, index=True)


class SyslogMinuteRollup(Base):
    """One minute of one (source, src, dst, port, action, protocol)
    combination (Alembic 0036). Counts add on conflict; first/last
    seen advance. `extra` holds parsed extras (e.g. Suricata
    signature, Unbound qname) as JSON; `imported` marks rows that came
    from a file import rather than live ingestion."""
    __tablename__ = "syslog_minute_rollups"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    source_id = Column(UUID(as_uuid=True), nullable=False, index=True)
    minute = Column(DateTime, nullable=False, index=True)
    src_ip = Column(String(45), nullable=False, index=True)
    dst_ip = Column(String(45), nullable=True)
    dst_port = Column(Integer, nullable=True)
    action = Column(String(50), nullable=True)
    protocol = Column(String(20), nullable=True)
    ownership = Column(String(20), nullable=False, default="unknown")
    device_id = Column(UUID(as_uuid=True), nullable=True)
    count = Column(Integer, nullable=False, default=0)
    bytes = Column(Integer, nullable=True)
    first_seen = Column(DateTime, nullable=False)
    last_seen = Column(DateTime, nullable=False)
    sample_msg = Column(Text, nullable=True)
    extra = Column(JSON, nullable=True)
    imported = Column(Boolean, default=False, nullable=False)
    # The rollup key is unique with NULLs NOT DISTINCT (Postgres 15+):
    # two rows with dst_ip NULL are the same key, so the aggregator's
    # ON CONFLICT upsert matches them instead of inserting duplicates.
    __table_args__ = (
        UniqueConstraint("source_id", "minute", "src_ip", "dst_ip",
                         "dst_port", "action", "protocol",
                         postgresql_nulls_not_distinct=True),
        # 1.35.3 (0054): overview range + top-talkers grouping.
        Index("ix_syslog_minute_rollups_minute_src", "minute", "src_ip"),
    )


class SyslogHourlyRollup(Base):
    """Same shape as the minute rollup at hour grain (Alembic 0036),
    built from the minute table, never from raw (§3.2)."""
    __tablename__ = "syslog_hourly_rollups"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    source_id = Column(UUID(as_uuid=True), nullable=False, index=True)
    hour = Column(DateTime, nullable=False, index=True)
    src_ip = Column(String(45), nullable=False, index=True)
    dst_ip = Column(String(45), nullable=True)
    dst_port = Column(Integer, nullable=True)
    action = Column(String(50), nullable=True)
    protocol = Column(String(20), nullable=True)
    ownership = Column(String(20), nullable=False, default="unknown")
    device_id = Column(UUID(as_uuid=True), nullable=True)
    count = Column(Integer, nullable=False, default=0)
    bytes = Column(Integer, nullable=True)
    first_seen = Column(DateTime, nullable=False)
    last_seen = Column(DateTime, nullable=False)
    sample_msg = Column(Text, nullable=True)
    extra = Column(JSON, nullable=True)
    imported = Column(Boolean, default=False, nullable=False)
    __table_args__ = (
        UniqueConstraint("source_id", "hour", "src_ip", "dst_ip",
                         "dst_port", "action", "protocol",
                         postgresql_nulls_not_distinct=True),
    )


class SyslogDnsCache(Base):
    """One cached DNS/ASN answer (Alembic 0036). `ip` is the PK.
    rDNS TTL 24 h, ASN TTL 7 d, cap 10,000 entries, oldest evicted
    first (§6)."""
    __tablename__ = "syslog_dns_cache"
    ip = Column(String(45), primary_key=True)
    ptr = Column(String(255), nullable=True)
    asn = Column(String(20), nullable=True)
    asn_org = Column(String(255), nullable=True)
    prefix = Column(String(45), nullable=True)
    country = Column(String(10), nullable=True)
    resolved_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    ttl_seconds = Column(Integer, nullable=False, default=86400)


class SyslogAlert(Base):
    """One alert (Alembic 0036). `kind` is rate|flood|silent|
    parse_failures|receiver_down. Cooldown is enforced via
    `notified_at` — an alert firing during cooldown updates the row
    (observed count rises) instead of sending again (§7.2)."""
    __tablename__ = "syslog_alerts"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    source_id = Column(UUID(as_uuid=True), nullable=True)
    kind = Column(String(30), nullable=False)
    src_ip = Column(String(45), nullable=True)
    threshold = Column(Integer, nullable=True)
    observed = Column(Integer, nullable=False, default=0)
    started_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    ended_at = Column(DateTime, nullable=True)
    notified_at = Column(DateTime, nullable=True)
    status = Column(String(20), nullable=False, default="active")  # active | acknowledged | resolved
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class SyslogReview(Base):
    """One classification conflict to review (Alembic 0036). `kind` is
    owned_no_device|external_in_owned_range|trusted_device_hammering.
    Resolving never rewrites rollups or the owned list (§5.3)."""
    __tablename__ = "syslog_reviews"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    kind = Column(String(50), nullable=False)
    src_ip = Column(String(45), nullable=False, index=True)
    detail = Column(JSON, nullable=True)
    status = Column(String(20), nullable=False, default="pending")  # pending | accepted | dismissed
    decided_by = Column(String(100), nullable=True)
    decided_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class SyslogIngestMeta(Base):
    """Key/value store for the ingest engine (Alembic 0036): watermark,
    last aggregation (rows, seconds, parse failures), config_version,
    receiver heartbeat (alive, listeners, received, dropped, queue
    depth), disk-guard state."""
    __tablename__ = "syslog_ingest_meta"
    key = Column(String(100), primary_key=True)
    value = Column(JSON, nullable=True)


# --- 1.13.0 dashboard widgets (Alembic 0033): RSS feed cache.
# One row per feed widget: the last fetched items, so the widget can
# serve a stale cache with an error badge when the feed is unreachable.
# widget_id is the custom widget's server-generated id (TEXT, no FK —
# the widget lives in a user_settings JSON row, not a table). The row
# is deleted with its widget; orphaned rows are ignored by the feed
# endpoint. Plain VARCHAR/JSON/DateTime only — NEVER a Postgres ENUM.

class DashboardFeedCache(Base):
    """Cached RSS items for one feed widget (Alembic 0033)."""
    __tablename__ = "dashboard_feed_cache"
    widget_id = Column(String(100), primary_key=True)
    fetched_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    status = Column(String(20), nullable=False, default="ok")  # ok | error
    items_json = Column(JSON, nullable=True, default=list)
    error = Column(Text, nullable=True)


# --- WS-D (Alembic 0014): external exposure checks. Plain
# VARCHAR/Integer/Boolean/DateTime only — NEVER a Postgres ENUM.

class ExposureCheck(Base):
    """One port result from one external-exposure check (Alembic 0014).

    Each check looks up the user's OWN public IP (see
    backend/app/services/exposure.py) and tries to connect to it on
    each checked port from the MosNIC host. One row per port, so the
    history of a check is the set of rows sharing a checked_at value.
    `reachable` means the port answered from inside the network via
    the internet connection — the UI carries the caveat that a port
    showing closed here can still be open to the outside. scan_id is
    set only when a check was run as part of a scan (currently always
    NULL — checks are run on demand from the Exposure page).
    """
    __tablename__ = "exposure_checks"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    public_ip = Column(String(45), nullable=False, index=True)
    port = Column(Integer, nullable=False, index=True)
    protocol = Column(String(10), default="tcp", nullable=False)
    reachable = Column(Boolean, default=False, nullable=False)
    checked_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    scan_id = Column(UUID(as_uuid=True), ForeignKey("scans.id"), nullable=True, index=True)


# --- Safe upgrades (Alembic 0016, workstream 1). Plain VARCHAR/JSON/
# Boolean/DateTime only — NEVER a Postgres ENUM (the 0002 trap).
# Statuses are validated in the API/service layer, not the DB.

UPGRADE_STATUSES = ("started", "succeeded", "failed", "rolled_back", "auto_rolled_back")


class AppSnapshot(Base):
    """One pre-upgrade snapshot (Alembic 0016).

    backup_path points at the snapshot archive (project
    snapshots/<id>.tar.gz, written by scripts/snapshot.sh — see
    UPGRADER_CONTRACT.md §5). manifest holds image tags/digests,
    compose hash, env KEYS present (NEVER values), DB row counts and
    created_by. verified is True only after the archive lists cleanly
    and its db.sql is non-empty (snapshot service check).
    """
    __tablename__ = "app_snapshots"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(255), nullable=True)
    label = Column(String(255), nullable=True)
    app_version = Column(String(50), nullable=False, default="unknown")
    alembic_revision = Column(String(100), nullable=True)
    backup_path = Column(String(500), nullable=False)
    manifest = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    verified = Column(Boolean, default=False, nullable=False)
    verified_at = Column(DateTime, nullable=True)
    notes = Column(Text, nullable=True)


class UpgradeHistory(Base):
    """One upgrade/rollback attempt (Alembic 0016).

    status is one of started / succeeded / failed / rolled_back /
    auto_rolled_back. log is the step-by-step text log; error holds
    the failure detail (never a secret).
    """
    __tablename__ = "upgrade_history"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    from_version = Column(String(50), nullable=True)
    to_version = Column(String(50), nullable=True)
    snapshot_id = Column(UUID(as_uuid=True), ForeignKey("app_snapshots.id"), nullable=True)
    status = Column(String(30), nullable=False, default="started")
    initiated_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    started_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    finished_at = Column(DateTime, nullable=True)
    log = Column(Text, nullable=True)
    error = Column(Text, nullable=True)


# --- Scanning scope (Alembic 0006): target presets. A named, reusable
# target list. Targets are validated against the CURRENT scope at
# creation time (api/v1/target_presets.py) and re-validated at scan
# time when a scan is created from the preset (api/v1/scans.py) — a
# preset that has gone out of scope fails scan creation, never at run
# time. Plain strings/JSON only — never a Postgres ENUM.

class TargetPreset(Base):
    """A named target list (Alembic 0006)."""
    __tablename__ = "target_presets"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(255), unique=True, nullable=False)
    targets = Column(JSON, nullable=False, default=list)
    description = Column(Text, nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


# --- 1.10.0 engines (Alembic 0027). One run+result table pair per
# table-engine (harvester, amass, whatweb, nikto, gobuster, ffuf,
# snmp), following the harvester brief §1 schema pattern. Masscan and
# ZMap reuse the scans table instead (see Scan.masscan_* columns).
#
# The pairs are generated by one factory so the seven engines share
# exactly the same shape: plain VARCHAR/JSON/Boolean/DateTime only —
# NEVER a Postgres ENUM (the 0002 trap). Status reuses the ScanStatus
# VALUES (pending/running/completed/failed/cancelled) as a plain
# String(20), not the Enum type, so engine tables never inherit
# scan-table enum coupling. Results carry a (run_id, kind, value,
# source) unique constraint; engine-specific detail lives in the
# `extra` JSON column (port, status, size, ip, url, ...).
#
# Run columns: target (the queried domain / URL / host, verbatim),
# options (the run's settings as JSON), stage/progress_note (mirrors
# Scan), celery_task_id (same cancel pattern as Scan), raw_output_path
# (file under SCAN_OUTPUT_DIR), error, counts denormalised for list
# views (emails/hosts/ips found + results_count), created_by,
# created_at/started_at/ended_at/elapsed_seconds, archived/archived_at.

ENGINE_RUN_MODELS: dict[str, type] = {}
ENGINE_RESULT_MODELS: dict[str, type] = {}


def _make_engine_models(slug: str, run_table: str, result_table: str):
    run_name = f"{slug.capitalize()}Run"
    result_name = f"{slug.capitalize()}Result"
    run_cls = type(run_name, (Base,), {
        "__tablename__": run_table,
        "__module__": __name__,
        "id": Column(UUID(as_uuid=True), primary_key=True, default=_uuid),
        # Text, not String(500) (1.14.1): the subfinder→massdns handoff
        # joins all subdomains into one target (~5,000 chars for 246
        # hosts) and direct massdns runs take up to 10,000 names — a
        # 500-char cap truncated both with StringDataRightTruncation.
        "target": Column(Text, nullable=False),
        "options": Column(JSON, nullable=False, default=dict),
        "status": Column(String(20), default="pending", nullable=False, index=True),
        "stage": Column(String(100), nullable=True),
        "progress_note": Column(Text, nullable=True),
        "celery_task_id": Column(String(255), nullable=True),
        "raw_output_path": Column(String(500), nullable=True),
        "error": Column(Text, nullable=True),
        "emails_found": Column(Integer, default=0, nullable=False),
        "hosts_found": Column(Integer, default=0, nullable=False),
        "ips_found": Column(Integer, default=0, nullable=False),
        "results_count": Column(Integer, default=0, nullable=False),
        "created_by": Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True),
        "started_at": Column(DateTime, nullable=True),
        "ended_at": Column(DateTime, nullable=True),
        "elapsed_seconds": Column(Float, nullable=True),
        "created_at": Column(DateTime, default=datetime.utcnow, nullable=False, index=True),
        "archived": Column(Boolean, default=False, nullable=False),
        "archived_at": Column(DateTime, nullable=True),
    })
    result_cls = type(result_name, (Base,), {
        "__tablename__": result_table,
        "__module__": __name__,
        "__table_args__": (UniqueConstraint(
            "run_id", "kind", "value", "source",
            name=f"uq_{result_table}_run_kind_value_source"),),
        "id": Column(UUID(as_uuid=True), primary_key=True, default=_uuid),
        "run_id": Column(UUID(as_uuid=True),
                         ForeignKey(f"{run_table}.id", ondelete="CASCADE"),
                         nullable=False, index=True),
        "kind": Column(String(20), nullable=False, index=True),
        "value": Column(String(500), nullable=False, index=True),
        "source": Column(String(100), nullable=True, index=True),
        "extra": Column(JSON, nullable=True, default=dict),
        "created_at": Column(DateTime, default=datetime.utcnow, nullable=False),
    })
    ENGINE_RUN_MODELS[slug] = run_cls
    ENGINE_RESULT_MODELS[slug] = result_cls
    globals()[run_name] = run_cls
    globals()[result_name] = result_cls
    return run_cls, result_cls


for _slug, _run_table, _result_table in (
    ("harvester", "harvester_runs", "harvester_results"),
    ("amass", "amass_runs", "amass_subdomains"),
    ("whatweb", "whatweb_runs", "whatweb_results"),
    ("nikto", "nikto_runs", "nikto_results"),
    ("gobuster", "gobuster_runs", "gobuster_results"),
    ("ffuf", "ffuf_runs", "ffuf_results"),
    ("snmp", "snmp_runs", "snmp_results"),
    # 1.14.0 engine pack (Alembic 0034): Prowler, massdns, subfinder.
    ("prowler", "prowler_runs", "prowler_results"),
    ("massdns", "massdns_runs", "massdns_results"),
    ("subfinder", "subfinder_runs", "subfinder_results"),
    # 1.27.0 Deep Discovery (Alembic 0038): neighbours, wmi, sweep,
    # zeroconf, banner, firewall. Flow is a listener and correlation
    # is a service — neither gets run/result tables.
    ("neighbours", "neighbour_runs", "neighbour_results"),
    ("wmi", "wmi_runs", "wmi_results"),
    ("sweep", "sweep_runs", "sweep_results"),
    ("zeroconf", "zeroconf_runs", "zeroconf_results"),
    ("banner", "banner_runs", "banner_results"),
    ("firewall", "firewall_runs", "firewall_results"),
    # 1.28.0 authenticated deep scan (Alembic 0039): ssh.
    ("ssh", "ssh_runs", "ssh_results"),
    # 1.32.0 NetExec (Alembic 0049).
    ("netexec", "netexec_runs", "netexec_results"),
    # 1.33.0 BloodHound CE (Alembic 0050).
    ("bloodhound", "bloodhound_runs", "bloodhound_results"),
    # 1.34.0 Traceroute (Alembic 0052).
    ("traceroute", "traceroute_runs", "traceroute_hops"),
):
    _make_engine_models(_slug, _run_table, _result_table)
del _slug, _run_table, _result_table


def engine_run_model(slug: str):
    """The run-table model class for a table engine (KeyError if unknown)."""
    return ENGINE_RUN_MODELS[slug]


def engine_result_model(slug: str):
    """The result-table model class for a table engine (KeyError if unknown)."""
    return ENGINE_RESULT_MODELS[slug]


# --- 1.14.0 engine pack (Alembic 0034): engine credentials vault.
# One row = one credential set for Prowler (AWS/Azure/GCP) or one
# provider API key for subfinder. Secrets live ONLY in
# secret_encrypted, Fernet-encrypted via services/secrets.py (the
# single app-wide key derivation, ex-totp — see services/secrets.py);
# they are NEVER returned by any GET (responses carry the masked
# placeholder "********" instead, the UserSetting pattern).
#   * identifiers (access key id, tenant/client/subscription ids,
#     provider name) are plaintext — they identify the credential,
#     they do not authenticate with it.
#   * the secret itself (AWS secret key / Azure client secret / the
#     whole GCP service-account JSON / a subfinder provider key) is
#     ONE encrypted blob in secret_encrypted, whatever its shape.
#   * fingerprint is sha256[:12] of the secret, for display/dedup.
# Runs reference a credential by id only (options.credential_set_id);
# the runner decrypts inside the scanner container from the DB row.
# Deleting a credential never cascades into runs — a run that
# references a deleted credential fails loudly at creation (400
# naming the missing credential). Plain VARCHAR/JSON/Boolean/
# DateTime only — NEVER a Postgres ENUM (the 0002 trap).
class EngineCredential(Base):
    """One engine credential set (Prowler cloud identity or one
    subfinder provider API key)."""
    __tablename__ = "engine_credentials"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(255), unique=True, nullable=False, index=True)
    kind = Column(String(50), nullable=False)  # prowler_aws | prowler_azure | prowler_gcp | subfinder
    # 1.27.0 Deep Discovery: snmp_v1v2c | snmp_v3 | wmi | ssh | firewall_api
    provider = Column(String(50), nullable=False)  # aws | azure | gcp | <subfinder source>
    identifiers = Column(JSON, nullable=False, default=dict)  # plaintext identifiers (see above)
    secret_encrypted = Column(Text, nullable=True)
    fingerprint = Column(String(12), nullable=True)
    # 1.27.0 Deep Discovery (Alembic 0038): credential scope —
    # global | site | device (+ scope_ref UUID when scoped).
    # 1.30.1 D4: the four scopes are global | device | group |
    # engine. device → scope_ref is the inventory Device id;
    # group → scope_ref is the Tag id (tags are the only
    # user-managed device grouping in this codebase — there is NO
    # device-group entity; see services/credentials.py). engine →
    # scope_ref_text is the engine slug (a slug is not a UUID, so
    # it cannot live in scope_ref — Alembic 0044). global → both
    # NULL. Precedence most-specific-wins: device > group >
    # engine > global (services/credentials.resolve_*).
    scope = Column(String(20), default="global", nullable=False)
    scope_ref = Column(UUID(as_uuid=True), nullable=True)
    scope_ref_text = Column(String(100), nullable=True)
    last_used_at = Column(DateTime, nullable=True)
    last_used_ok = Column(Boolean, nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


# --- 1.33.0 BloodHound CE (Alembic 0050): the domains table.
# One row = one AD domain MosNIC may collect (brief §4). The graph
# itself lives in Neo4j + the CE app DB, never here; deleting a
# domain row does NOT purge the graph (a separate confirmed action)
# and does not delete run/result history. credential_set_id points
# at an engine_credentials vault row of kind 'bloodhound'.
class BloodhoundDomain(Base):
    __tablename__ = "bloodhound_domains"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    domain = Column(String(255), unique=True, nullable=False, index=True)
    dc_host = Column(String(255), nullable=True)
    dc_ip = Column(String(45), nullable=True)
    scope_default = Column(String(20), default="dc_only", nullable=False)
    schedule = Column(String(20), default="off", nullable=False)
    credential_set_id = Column(
        UUID(as_uuid=True), ForeignKey("engine_credentials.id"),
        nullable=True)
    last_collect_at = Column(DateTime, nullable=True)
    last_object_count = Column(Integer, default=0, nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"),
                        nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow,
                        nullable=False)


# --- 1.27.0 Deep Discovery (Alembic 0038). Hand-written tables (§4.2).
# Plain VARCHAR/JSON/Boolean/DateTime/UUID only — NEVER a Postgres
# ENUM (the 0002 trap). Run/result tables for the six table engines
# are generated by _make_engine_models above; these are the rest.
class DeviceInterface(Base):
    """One interface on one device, upserted by SNMP polling."""
    __tablename__ = "device_interfaces"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    if_index = Column(Integer, nullable=True)
    name = Column(String(100), nullable=True)
    description = Column(String(500), nullable=True)
    mac_address = Column(String(17), nullable=True)
    ip_addresses = Column(JSON, nullable=True, default=list)
    speed = Column(BigInteger, nullable=True)
    duplex = Column(String(20), nullable=True)
    mtu = Column(Integer, nullable=True)
    status = Column(String(20), nullable=True)  # up | down | testing
    vlan_id = Column(Integer, nullable=True)
    poe_status = Column(String(20), nullable=True)
    poe_watts = Column(Float, nullable=True)
    in_octets = Column(BigInteger, nullable=True)
    out_octets = Column(BigInteger, nullable=True)
    in_errors = Column(BigInteger, nullable=True)
    out_errors = Column(BigInteger, nullable=True)
    last_polled_at = Column(DateTime, nullable=True)


class DeviceVlan(Base):
    """VLAN membership per device."""
    __tablename__ = "device_vlans"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    vlan_id = Column(Integer, nullable=False)
    name = Column(String(100), nullable=True)
    ports = Column(JSON, nullable=True, default=list)
    status = Column(String(20), nullable=True)
    last_seen_at = Column(DateTime, nullable=True)


class DeviceRoute(Base):
    """One routing-table entry. Netmask stored AS REPORTED by the
    device (dotted quad + prefix) — never forced to /24 (the another service
    bug, brief §15.1)."""
    __tablename__ = "device_routes"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    destination = Column(String(45), nullable=False)
    netmask = Column(String(45), nullable=True)
    gateway = Column(String(45), nullable=True)
    interface = Column(String(100), nullable=True)
    protocol = Column(String(20), nullable=True)  # static | ospf | bgp | connected
    metric = Column(Integer, nullable=True)
    last_seen_at = Column(DateTime, nullable=True)


class DeviceWireless(Base):
    """Best-effort controller/AP data. Empty is normal when the
    controller exposes nothing."""
    __tablename__ = "device_wireless"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    ssid = Column(String(100), nullable=True)
    bssid = Column(String(17), nullable=True)
    channel = Column(Integer, nullable=True)
    clients = Column(Integer, nullable=True)
    last_seen_at = Column(DateTime, nullable=True)


class DiscoveryChange(Base):
    """One detected change (§6) — a timeline event and an alert."""
    __tablename__ = "discovery_changes"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True)
    change_type = Column(String(50), nullable=False)
    description = Column(Text, nullable=False)
    old_value = Column(Text, nullable=True)
    new_value = Column(Text, nullable=True)
    run_id = Column(UUID(as_uuid=True), nullable=True)  # no FK — 0028 pattern
    severity = Column(String(20), nullable=True)
    acknowledged = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)


class DeviceFieldProvenance(Base):
    """The authoritative provenance record (§5.4): one row per
    (device, field, source) that supplied a value."""
    __tablename__ = "device_field_provenance"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    field = Column(String(50), nullable=False)
    value = Column(Text, nullable=True)
    source_engine = Column(String(50), nullable=False)
    source_run_id = Column(UUID(as_uuid=True), nullable=True)  # no FK — 0028 pattern
    confidence = Column(String(20), nullable=False)  # high | medium | low
    first_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class CorrelationConflict(Base):
    """One disagreement in the review queue (§5.4). Resolving one
    never deletes provenance rows. Auto-resolve is OFF in v1."""
    __tablename__ = "correlation_conflicts"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True)
    conflict_type = Column(String(50), nullable=False)
    field = Column(String(50), nullable=True)
    values = Column(JSON, nullable=True, default=dict)
    sources = Column(JSON, nullable=True, default=list)
    severity = Column(String(20), nullable=True)
    status = Column(String(20), default="open", nullable=False, index=True)
    resolution = Column(JSON, nullable=True, default=dict)
    resolved_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    correlation_run_id = Column(UUID(as_uuid=True), nullable=True)  # no FK


class CorrelationRun(Base):
    """One correlation pass (§5.4)."""
    __tablename__ = "correlation_runs"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    trigger = Column(String(30), nullable=False)  # ingest | manual | standalone | poll | schedule
    devices_checked = Column(Integer, default=0, nullable=False)
    fields_merged = Column(Integer, default=0, nullable=False)
    devices_merged = Column(Integer, default=0, nullable=False)
    conflicts_opened = Column(Integer, default=0, nullable=False)
    conflicts_resolved_auto = Column(Integer, default=0, nullable=False)
    started_at = Column(DateTime, nullable=True)
    ended_at = Column(DateTime, nullable=True)
    status = Column(String(20), default="running", nullable=False)
    notes = Column(Text, nullable=True)


class FirewallRule(Base):
    """Current rule set per firewall, upserted by each firewall run.
    Rule order is data (order_index), not insertion order."""
    __tablename__ = "firewall_rules"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    rule_uuid = Column(String(100), nullable=True)
    order_index = Column(Integer, nullable=True)
    source = Column(String(255), nullable=True)
    destination = Column(String(255), nullable=True)
    service = Column(String(100), nullable=True)
    port = Column(String(100), nullable=True)
    protocol = Column(String(20), nullable=True)
    action = Column(String(20), nullable=True)  # allow | deny | reject
    enabled = Column(Boolean, nullable=True)
    log = Column(Boolean, nullable=True)
    hit_count = Column(Integer, nullable=True)
    last_hit_at = Column(DateTime, nullable=True)
    description = Column(Text, nullable=True)
    vendor = Column(String(50), nullable=True)
    last_seen_at = Column(DateTime, nullable=True)


class FirewallNat(Base):
    __tablename__ = "firewall_nat"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    nat_id = Column(String(100), nullable=True)
    kind = Column(String(20), nullable=True)  # snat | dnat | port-forward | hairpin | 1:1
    source = Column(String(255), nullable=True)
    destination = Column(String(255), nullable=True)
    translated = Column(String(255), nullable=True)
    port = Column(String(100), nullable=True)
    enabled = Column(Boolean, nullable=True)
    last_seen_at = Column(DateTime, nullable=True)


class FirewallObject(Base):
    __tablename__ = "firewall_objects"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    kind = Column(String(50), nullable=True)  # alias | address-group | service-group
    name = Column(String(255), nullable=True)
    members = Column(JSON, nullable=True, default=list)
    last_seen_at = Column(DateTime, nullable=True)


class FirewallVpn(Base):
    """VPN tunnels per firewall. A tunnel going down is a change (§6)."""
    __tablename__ = "firewall_vpn"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, index=True)
    tunnel_id = Column(String(100), nullable=True)
    kind = Column(String(20), nullable=True)  # ipsec | wireguard | openvpn
    peer = Column(String(255), nullable=True)
    status = Column(String(20), nullable=True)  # up | down
    uptime_seconds = Column(BigInteger, nullable=True)
    bytes_in = Column(BigInteger, nullable=True)
    bytes_out = Column(BigInteger, nullable=True)
    last_seen_at = Column(DateTime, nullable=True)


class FlowSession(Base):
    """The flow listener has sessions, not runs (§2.7)."""
    __tablename__ = "flow_sessions"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    status = Column(String(20), default="stopped", nullable=False)
    ports = Column(JSON, nullable=True, default=dict)
    started_at = Column(DateTime, nullable=True)
    stopped_at = Column(DateTime, nullable=True)
    records_received = Column(Integer, default=0, nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class FlowRecord(Base):
    """One flow record. Bounded ring — retention enforced by a
    cleanup task (§2.7). Flows NEVER create devices or upgrade links."""
    __tablename__ = "flow_records"
    # 1.35.3 (0054): topology distinct known-pair aggregate.
    __table_args__ = (Index("ix_flow_records_src_dst", "src_ip", "dst_ip"),)
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    src_ip = Column(String(45), nullable=False, index=True)
    dst_ip = Column(String(45), nullable=False, index=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(Integer, nullable=True)
    bytes = Column(BigInteger, nullable=True)
    packets = Column(BigInteger, nullable=True)
    start_time = Column(DateTime, nullable=True)
    end_time = Column(DateTime, nullable=True)
    exporter_ip = Column(String(45), nullable=True)
    flow_version = Column(String(20), nullable=True)  # netflow5 | netflow9 | sflow | ipfix
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)


# --- 1.30.5 NetFlow traffic analysis (Alembic 0046, netflow-brief.md
# Rev. 2). The raw store is the EXISTING flow_records table — no
# traffic_flows_raw table is created (it would duplicate a live
# table). New tables are the four below only.
#
# The 5-minute rollup key (§3.2): (collector_id, bucket_5m, src_ip,
# dst_ip, dst_port, protocol, src_device_id, ownership, app_label,
# domain). Ownership / device match / app label / domain are computed
# at aggregation and stored on the row, never recomputed at query
# time. src_device_id / dst_device_id carry NO FK (the 0028 pattern
# — deleting a device never cascades into rollups). collector_id is
# a UUID with no FK either: deleting a collector never deletes its
# rollups (the brief §3.4 delete discipline — a collector's data is
# removed only through the explicit delete endpoints).
#
# The unique constraint uses NULLS NOT DISTINCT on Postgres (the
# syslog 0036 pattern): two rows with dst_ip NULL are the same key,
# so the aggregator's ON CONFLICT upsert matches them instead of
# inserting duplicates. SQLite (the test suite) treats NULLs as
# distinct in a unique index, so an ICMP (NULL dst_ip) upsert can
# duplicate there — the live DB is Postgres; the upsert tests use
# non-NULL keys and the limitation is recorded, not hidden.
#
# The unidentified-devices review list (§5.2) is DERIVED from the
# 5-minute rollups (distinct src IPs with no inventory device) — it
# is not a fifth table. Review decisions (ignored IPs) live in
# traffic_meta as JSON lists under the "ignored_ips" key.

class TrafficRollup5m(Base):
    """One 5-minute bucket of one flow key (Alembic 0046). The
    dataset — every Traffic view reads rollups, never raw rows."""
    __tablename__ = "traffic_rollups_5m"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    collector_id = Column(UUID(as_uuid=True), nullable=True, index=True)
    bucket_5m = Column(DateTime, nullable=False, index=True)
    src_ip = Column(String(45), nullable=False, index=True)
    dst_ip = Column(String(45), nullable=True, index=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(Integer, nullable=True)  # IP protocol number (6 TCP, 17 UDP, 1 ICMP)
    src_device_id = Column(UUID(as_uuid=True), nullable=True, index=True)
    dst_device_id = Column(UUID(as_uuid=True), nullable=True, index=True)
    ownership = Column(String(20), nullable=False, default="unknown")  # internal | outbound | inbound | unknown
    app_label = Column(String(255), nullable=True, index=True)  # "HTTPS (port guess)" / "observed (Suricata: TLS)" / "Unknown"
    app_source = Column(String(20), nullable=True)  # port_guess | suricata | dns (which tier labelled it)
    domain = Column(String(255), nullable=True, index=True)
    domain_source = Column(String(20), nullable=True)  # dns | sni (how the domain was learned)
    bytes = Column(BigInteger, nullable=False, default=0)
    packets = Column(BigInteger, nullable=False, default=0)
    flow_count = Column(Integer, nullable=False, default=0)
    first_seen = Column(DateTime, nullable=False)
    last_seen = Column(DateTime, nullable=False)
    __table_args__ = (
        UniqueConstraint("collector_id", "bucket_5m", "src_ip", "dst_ip",
                         "dst_port", "protocol", "src_device_id",
                         "ownership", "app_label", "domain",
                         postgresql_nulls_not_distinct=True),
        # 1.35.3 (0054): overview/unidentified range+src grouping
        # (the unique key starts with collector_id, not bucket).
        Index("ix_traffic_rollups_5m_bucket_src", "bucket_5m", "src_ip"),
    )


class TrafficRollupHourly(Base):
    """Same shape as the 5-minute rollup at hour grain (Alembic
    0046), built from the 5-minute table, never from raw (§3.2)."""
    __tablename__ = "traffic_rollups_hourly"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    collector_id = Column(UUID(as_uuid=True), nullable=True, index=True)
    hour = Column(DateTime, nullable=False, index=True)
    src_ip = Column(String(45), nullable=False, index=True)
    dst_ip = Column(String(45), nullable=True, index=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(Integer, nullable=True)
    src_device_id = Column(UUID(as_uuid=True), nullable=True, index=True)
    dst_device_id = Column(UUID(as_uuid=True), nullable=True, index=True)
    ownership = Column(String(20), nullable=False, default="unknown")
    app_label = Column(String(255), nullable=True, index=True)
    app_source = Column(String(20), nullable=True)
    domain = Column(String(255), nullable=True, index=True)
    domain_source = Column(String(20), nullable=True)
    bytes = Column(BigInteger, nullable=False, default=0)
    packets = Column(BigInteger, nullable=False, default=0)
    flow_count = Column(Integer, nullable=False, default=0)
    first_seen = Column(DateTime, nullable=False)
    last_seen = Column(DateTime, nullable=False)
    __table_args__ = (
        UniqueConstraint("collector_id", "hour", "src_ip", "dst_ip",
                         "dst_port", "protocol", "src_device_id",
                         "ownership", "app_label", "domain",
                         postgresql_nulls_not_distinct=True),
    )


class TrafficCollector(Base):
    """One flow collector (Alembic 0046): the local OPNsense export,
    a future remote node, or a future agent feed. token_hash is the
    SHA-256 of the per-collector token (generated in Settings, shown
    once, rotatable — the MISP blocklist-token pattern, never a
    MosNIC user login). The token itself is never stored. kind is
    opnsense | node | agent. status is active | silent | disabled."""
    __tablename__ = "traffic_collectors"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(255), unique=True, nullable=False, index=True)
    kind = Column(String(50), nullable=False, default="opnsense")
    token_hash = Column(String(64), nullable=True)  # sha256 hex; NULL = no token yet
    last_seen_at = Column(DateTime, nullable=True)
    flows_received = Column(BigInteger, nullable=False, default=0)
    status = Column(String(20), default="active", nullable=False)
    created_by = Column(String(100), nullable=True)  # username
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class TrafficMeta(Base):
    """Key/value store for the traffic engine (Alembic 0046): the
    aggregator watermark, last aggregation run (rows, seconds),
    disk-guard state, and the unidentified-device ignore list
    ("ignored_ips" — a JSON list of IPs the design chose to ignore). The
    syslog_ingest_meta pattern."""
    __tablename__ = "traffic_meta"
    key = Column(String(100), primary_key=True)
    value = Column(JSON, nullable=True)


class SnmpTrap(Base):
    """SNMP trap/inform received by the trap listener (§2.1).
    Informational in v1 — timeline events, not findings."""
    __tablename__ = "snmp_traps"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_ip = Column(String(45), nullable=False)
    version = Column(String(10), nullable=True)
    trap_oid = Column(String(255), nullable=True)
    variables = Column(JSON, nullable=True, default=dict)
    received_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    acknowledged = Column(Boolean, default=False, nullable=False)


class DiscoverySchedule(Base):
    """Scheduled discovery runs (one-off cadence), driven by the beat
    poller on the check_schedules pattern (§8.5)."""
    __tablename__ = "discovery_schedules"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    method = Column(String(50), nullable=False)
    targets = Column(JSON, nullable=False, default=list)
    options = Column(JSON, nullable=False, default=dict)
    interval_minutes = Column(Integer, default=60, nullable=False)
    next_run_at = Column(DateTime, nullable=True)
    enabled = Column(Boolean, default=True, nullable=False)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


# --- 1.10.7 ARP sync (Alembic 0031). Multi-VLAN MAC acquisition from
# router/firewall ARP tables (OPNsense + Cisco). Plain VARCHAR/JSON/
# Boolean/DateTime only — NEVER a Postgres ENUM (the 0002 trap).
#
# One source row = one device + one method. Secrets live ONLY on the
# source row, Fernet-encrypted via services/secrets.py (the single
# app-wide key derivation, ex-totp); they are NEVER returned by any
# GET — responses carry the masked placeholder "********" instead.
#   * secret_encrypted — the primary credential: OPNsense API secret,
#     SSH password, SNMP v2c community, or SNMPv3 auth password.
#   * ssh_key_encrypted — the second credential: the SSH private key
#     (method ssh, key auth) or the SNMPv3 priv password (method
#     snmp, security_level authPriv). One column, one credential at a
#     time — the two passwords of an SNMPv3 pair never share a field.
#   * api_key (OPNsense) is a username, not a secret, but is treated
#     as sensitive anyway: masked in API responses, never in logs.
# Run/result linkage follows the 0028 no-FK pattern: source_id is a
# UUID with no foreign key, so deleting a source never cascades into
# the inventory — devices.mac_address/mac_vendor values that came
# from a sync STAY (they are inventory now, not the source's
# property). arp_entries.conflict_status is the conflict record
# (brief §4.2 rule 3): pending = awaiting review, accepted = the
# user took the new MAC, kept = the user kept the stored MAC.
# NO changes to the devices table.

class ArpSource(Base):
    """One ARP source: a router/firewall + one access method."""
    __tablename__ = "arp_sources"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(255), unique=True, nullable=False, index=True)
    kind = Column(String(50), nullable=False)  # opnsense | cisco-ios | cisco-asa | cisco-nxos | cisco-catalyst
    method = Column(String(20), nullable=False)  # api | ssh | snmp
    host = Column(String(255), nullable=False)
    port = Column(Integer, nullable=True)
    username = Column(String(255), nullable=True)
    api_key = Column(String(255), nullable=True)
    secret_encrypted = Column(Text, nullable=True)
    auth_protocol = Column(String(20), nullable=True)  # SNMPv3: MD5/SHA/SHA-224/256/384/512
    priv_protocol = Column(String(20), nullable=True)  # SNMPv3: DES/3DES/AES-128/192/256
    security_level = Column(String(20), nullable=True)  # SNMPv3: noAuthNoPriv/authNoPriv/authPriv
    context = Column(String(255), nullable=True)  # SNMPv3 context
    engine_id = Column(String(255), nullable=True)  # SNMPv3 engine id
    ssh_key_encrypted = Column(Text, nullable=True)
    tls_fingerprint = Column(String(255), nullable=True)  # OPNsense API cert pin
    enabled = Column(Boolean, default=True, nullable=False)
    priority = Column(Integer, default=0, nullable=False)
    interval_minutes = Column(Integer, nullable=True)  # override the global default; min 5
    last_sync_at = Column(DateTime, nullable=True)
    last_sync_status = Column(String(20), default="never", nullable=False)  # ok | failed | never
    last_sync_rows = Column(Integer, default=0, nullable=False)
    last_error = Column(Text, nullable=True)  # plain language, never a secret
    created_by = Column(String(100), nullable=True)  # username
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class ArpSyncRun(Base):
    """One sync attempt for one source (source_id has NO FK — the
    0028 pattern; a deleted source's run rows are removed by the API,
    never by cascade)."""
    __tablename__ = "arp_sync_runs"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    source_id = Column(UUID(as_uuid=True), nullable=False, index=True)
    status = Column(String(20), default="running", nullable=False, index=True)  # running | completed | failed
    started_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    ended_at = Column(DateTime, nullable=True)
    rows_seen = Column(Integer, default=0, nullable=False)
    rows_new_mac = Column(Integer, default=0, nullable=False)
    rows_updated = Column(Integer, default=0, nullable=False)
    rows_conflicted = Column(Integer, default=0, nullable=False)
    rows_skipped = Column(Integer, default=0, nullable=False)
    error = Column(Text, nullable=True)  # plain language, never a secret


class ArpEntry(Base):
    """One synced ARP row: one IP per source (source_id has NO FK —
    the 0028 pattern). A row going stale is not a deletion — only
    last_seen_at stops advancing (brief §4.2 rule 6)."""
    __tablename__ = "arp_entries"
    # 1.35.3 (0054): latest-ARP-per-IP max join.
    __table_args__ = (Index("ix_arp_entries_ip_last_seen",
                            "ip", "last_seen_at"),)
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    ip = Column(String(45), nullable=False, index=True)
    mac = Column(String(17), nullable=False, index=True)  # normalised uppercase colon form
    source_id = Column(UUID(as_uuid=True), nullable=False, index=True)
    interface = Column(String(255), nullable=True)  # VLAN/interface name as reported
    hostname = Column(String(255), nullable=True)  # DHCP enrichment only
    first_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    conflict_status = Column(String(20), nullable=True)  # pending | accepted | kept (NULL = no conflict)

# --- 1.29.0 Config drift (Alembic 0041, config-drift-brief.md §5.1).
# Three data tables from the brief, plus three supporting rows the
# brief's behaviour needs but its table list does not name (recorded
# in the phase-1 report, not silent):
#   * ConfigDriftRun — the already-running guard (§4.2, the ARP-sync
#     pattern: a beat tick overlapping a slow run returns the running
#     run instead of queueing a second one). Needs a DB row because
#     the beat task and the API run in different processes; an
#     in-memory lock cannot span them.
#   * ConfigCredential — §5.4 Option A (preferred): dedicated
#     config-credential rows, separate from the ssh_password vault
#     rows (Mo's Q14 answer).
#   * ConfigDriftAssignment — the per-device collector pick (Q13,
#     decided 2026-12-04 ~20:05: Mo picks per box in Settings; no
#     auto-assign; unpicked boxes get no collector). A Device column
#     was NOT added — the task forbids changes to Device.
#   * ConfigDriftFinding.created_by — the brief's table has no owner
#     column, but 1.21.0 owner-scoping needs one: nightly findings
#     carry created_by NULL (superadmin-only, Mo's Q11 answer);
#     manual-run findings carry the user who ran them.
#   * DeviceConfig.normaliser_version — §6.1 requires the strip-list
#     version recorded on each row, so a hash computed under an old
#     strip-list is never compared to one under a new one.


class DeviceConfig(Base):
    """One collection per device (the history; nothing is overwritten).
    raw_config / clean_config are Fernet-encrypted at rest — a config
    contains secrets (SNMP strings, hashes, PSKs), so it is treated
    as a secret, never as plain text (§6.5)."""
    __tablename__ = "device_configs"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"),
                       nullable=False, index=True)
    collector_family = Column(String(50), nullable=False)  # registry key, e.g. cisco_ios, opnsense
    collected_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    raw_config = Column(Text, nullable=True)  # Fernet-encrypted, exactly as received
    clean_config = Column(Text, nullable=True)  # Fernet-encrypted, after normalisation
    config_hash = Column(String(64), nullable=True, index=True)  # SHA-256 of the clean config
    normaliser_version = Column(Integer, nullable=False, default=1)  # strip-list version (§6.1)
    collection_status = Column(String(20), default="ok", nullable=False)  # ok | failed | partial
    collection_error = Column(Text, nullable=True)  # plain language, never a secret
    source_scope = Column(String(255), nullable=True)  # org/network (Meraki), project (cloud), controller


class ConfigBaseline(Base):
    """One row per device per baseline type (at most two rows per
    device: one `golden`, one `last_known_good`)."""
    __tablename__ = "config_baselines"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"),
                       nullable=False, index=True)
    baseline_type = Column(String(20), nullable=False)  # golden | last_known_good
    baseline_hash = Column(String(64), nullable=False)
    baseline_config = Column(Text, nullable=True)  # Fernet-encrypted; golden = template text
    approved_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    approved_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    golden_rule_set = Column(String(50), nullable=True)  # e.g. cisco_ios_access_switch; NULL for last_known_good

    __table_args__ = (UniqueConstraint("device_id", "baseline_type", name="uq_config_baseline_device_type"),)


class ConfigDriftFinding(Base):
    """One row per drift event (not per line — one row per device per
    night per change set, with the line diff inside it). A drift that
    persists across nights updates last_seen, it does not create a
    new row each night. NOT a VulnerabilityFinding row (brief D1):
    drift never feeds the posture score and never double-counts an
    engine's finding."""
    __tablename__ = "config_drift_findings"
    # 1.35.3 (0054): topology/devices open-drift by device.
    __table_args__ = (Index("ix_config_drift_status_device",
                            "status", "device_id"),)
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="SET NULL"),
                       nullable=True, index=True)
    device_config_id = Column(UUID(as_uuid=True), ForeignKey("device_configs.id"),
                              nullable=True)
    severity = Column(String(20), nullable=False, index=True)  # critical | high | medium | low | info
    change_summary = Column(String(500), nullable=False)  # plain words, never a secret value
    diff_text = Column(Text, nullable=True)  # Fernet-encrypted line/field diff
    scored_parts = Column(JSON, nullable=True)  # parsed structures that scored it (§6.3)
    status = Column(String(20), default="open", nullable=False, index=True)  # open | approved | dismissed
    dismiss_reason = Column(Text, nullable=True)  # required when dismissed
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)  # NULL = nightly (superadmin-only)


class ConfigCredential(Base):
    """One dedicated config-collection credential (§5.4 Option A):
    separate from the ssh_password vault rows the SSH collector uses
    (Mo's Q14 answer) and from the firewall_api kind (reused by the
    phase-2 OPNsense collector, not duplicated here). The secret is
    Fernet-encrypted; only its fingerprint is ever shown."""
    __tablename__ = "config_credentials"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(255), unique=True, nullable=False, index=True)
    kind = Column(String(50), nullable=False)  # ssh | api_key | api_key_secret | cloud
    family = Column(String(50), nullable=True)  # collector family this credential is for (NULL = any)
    scope = Column(String(255), nullable=True)  # organisation / controller / device IP it applies to
    username = Column(String(255), nullable=True)
    secret_encrypted = Column(Text, nullable=True)  # Fernet-encrypted password / API secret
    fingerprint = Column(String(12), nullable=True)  # sha256 hex, first 12 chars
    last_used_at = Column(DateTime, nullable=True)
    last_failed_at = Column(DateTime, nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class ConfigDriftRun(Base):
    """One collection run (nightly or manual, one device or all).
    The already-running guard lives here: a new run while one is
    `running` returns the running row instead of starting a second
    collection (§4.2, the ARP-sync pattern)."""
    __tablename__ = "config_drift_runs"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    status = Column(String(20), default="running", nullable=False, index=True)  # running | completed | failed
    triggered_by = Column(String(20), nullable=False)  # beat | manual | api
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="SET NULL"),
                       nullable=True)  # NULL = all devices
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)  # NULL = nightly
    started_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    ended_at = Column(DateTime, nullable=True)
    devices_checked = Column(Integer, default=0, nullable=False)
    devices_drifted = Column(Integer, default=0, nullable=False)
    devices_failed = Column(Integer, default=0, nullable=False)
    findings_created = Column(Integer, default=0, nullable=False)
    note = Column(Text, nullable=True)  # e.g. strip-list re-baseline notice; never a secret
    error = Column(Text, nullable=True)  # plain language, never a secret


class ConfigDriftAssignment(Base):
    """Per-device collector assignment (Q13, decided 2026-12-04
    ~20:05): Mo picks the collector kind per box in Settings. This
    row IS the pick — there is no auto-assign default. A device with
    no row gets NO collector until he sets one. The auto-guess from
    discovery data is only a suggestion the Settings UI pre-fills;
    it is never stored or used as a collection decision on its own.
    One row per device; collector_family "none" = never collect."""
    __tablename__ = "config_drift_assignments"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="CASCADE"),
                       nullable=False, unique=True, index=True)
    collector_family = Column(String(50), nullable=False)  # registry key, or "none" = never collect
    method = Column(String(20), nullable=True)  # ssh | api | cloud (NULL = the collector's default)
    updated_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, nullable=False)


# --- 1.35.0 NetBox write-back (Alembic 0053) -------------------------------
# Durable sync state for the separately-gated write path. The read-only
# NetBox browser above is unchanged; these rows record dry-run/apply
# runs, per-object diff/unresolved items, stored NetBox object IDs and
# operator mapping rules. No token is ever stored in these tables.

class NetBoxSyncRun(Base):
    """One dry-run or apply of NetBox write-back."""
    __tablename__ = "netbox_sync_runs"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    mode = Column(String(20), nullable=False, default="review")  # review|assisted|strict
    status = Column(String(20), nullable=False, default="dry_run", index=True)
    # dry_run | applied | partial | failed
    diff_hash = Column(String(64), nullable=True, index=True)
    config_snapshot = Column(JSON, nullable=True, default=dict)  # never a token
    counts = Column(JSON, nullable=True, default=dict)
    actor_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"),
                      nullable=True)
    error = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    applied_at = Column(DateTime, nullable=True)
    ended_at = Column(DateTime, nullable=True)


class NetBoxSyncItem(Base):
    """One planned/applied/unresolved object in a sync run.

    Unresolved/conflict rows carry a stable queue_key and are upserted
    across runs, so the unresolved queue is durable and idempotent
    rather than growing a duplicate per dry-run."""
    __tablename__ = "netbox_sync_items"
    __table_args__ = (UniqueConstraint("queue_key", name="uq_netbox_sync_items_queue_key"),)
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    run_id = Column(UUID(as_uuid=True),
                    ForeignKey("netbox_sync_runs.id", ondelete="CASCADE"),
                    nullable=True, index=True)
    queue_key = Column(String(500), nullable=True)
    object_type = Column(String(50), nullable=False, index=True)
    mosnic_key = Column(String(500), nullable=False, index=True)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="SET NULL"),
                       nullable=True, index=True)
    action = Column(String(20), nullable=False, index=True)
    # create | update | noop | unresolved | conflict | held | failed
    status = Column(String(20), nullable=False, default="planned", index=True)
    # planned | applied | open | resolved | ignored | failed
    name = Column(String(500), nullable=True)
    reason = Column(Text, nullable=True)
    reason_code = Column(String(100), nullable=True, index=True)
    actions = Column(JSON, nullable=True, default=list)
    candidates = Column(JSON, nullable=True, default=list)
    evidence = Column(JSON, nullable=True, default=dict)
    payload = Column(JSON, nullable=True, default=dict)
    field_changes = Column(JSON, nullable=True, default=list)
    netbox_id = Column(Integer, nullable=True)
    resolution = Column(JSON, nullable=True, default=dict)
    resolved_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"),
                         nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow,
                        nullable=False)


class NetBoxObjectLink(Base):
    """Stored MosNIC -> NetBox object identity, scoped to the NetBox
    base URL (profile_key) so IDs from one instance are never reused
    against another."""
    __tablename__ = "netbox_object_links"
    __table_args__ = (UniqueConstraint(
        "profile_key", "object_type", "mosnic_key",
        name="uq_netbox_object_links_profile_type_key"),)
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    profile_key = Column(String(500), nullable=False, index=True)
    object_type = Column(String(50), nullable=False, index=True)
    mosnic_key = Column(String(500), nullable=False, index=True)
    device_id = Column(UUID(as_uuid=True), ForeignKey("devices.id", ondelete="SET NULL"),
                       nullable=True, index=True)
    netbox_id = Column(Integer, nullable=False)
    last_hash = Column(String(64), nullable=True)
    managed = Column(JSON, nullable=True, default=dict)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow,
                        nullable=False)
    last_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class NetBoxMappingRule(Base):
    """Operator mapping rule: subnet/hostname/sysLocation -> site,
    tenant or role. First match by priority wins; the matched rule is
    recorded in the sync item evidence."""
    __tablename__ = "netbox_mapping_rules"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    kind = Column(String(20), nullable=False, index=True)  # site|tenant|role
    match_type = Column(String(30), nullable=False)
    # cidr | hostname_suffix | hostname_contains | syslocation_contains
    pattern = Column(String(500), nullable=False)
    target_name = Column(String(255), nullable=False)
    target_slug = Column(String(255), nullable=False)
    priority = Column(Integer, nullable=False, default=100)
    enabled = Column(Boolean, nullable=False, default=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"),
                        nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow,
                        nullable=False)


# ---------------------------------------------------------------------------
# RADIUS server (FreeRADIUS), 1.37.0 (queued after TACACS+/Entra SSO). Default OFF: no rows seeded, no
# ports published. Secrets are Fernet-encrypted (services/secrets.py),
# masked on read, never logged. RADIUS users are separate from MosNIC
# login users; MosNIC Argon2 passwords are never reused here.
# ---------------------------------------------------------------------------

class RadiusServiceState(Base):
    """Singleton desired/running state for the managed FreeRADIUS service."""
    __tablename__ = "radius_service_state"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    key = Column(String(50), unique=True, nullable=False, default="default")
    enabled = Column(Boolean, nullable=False, default=False)
    # Desired vs running are separate: enabling in MosNIC does not by
    # itself publish ports (compose profile + recreate, see brief §2.1).
    running_state = Column(String(30), nullable=False, default="not_started")
    # pap | mschapv2_peap | eap_tls | chap_legacy | eap_ttls_pap toggles
    auth_methods = Column(JSON, nullable=False, default=dict)
    accounting_retention_days = Column(Integer, nullable=False, default=90)
    current_config_version_id = Column(
        UUID(as_uuid=True), ForeignKey("radius_config_versions.id",
                                      ondelete="SET NULL"), nullable=True)
    current_config_hash = Column(String(64), nullable=True)
    last_validation_status = Column(String(50), nullable=True)
    last_validation_at = Column(DateTime, nullable=True)
    last_promoted_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class RadiusClient(Base):
    """A NAS / authenticator (OPNsense, Omada, switch, AP, VPN, generic)."""
    __tablename__ = "radius_clients"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(128), unique=True, nullable=False, index=True)
    ip_or_cidr = Column(String(64), nullable=False)
    client_type = Column(String(30), nullable=False, default="generic")
    # Fernet ciphertext only; plaintext shown once at create/rotate.
    secret_encrypted = Column(Text, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    radsec_enabled = Column(Boolean, nullable=False, default=False)
    description = Column(Text, nullable=True)
    break_glass_confirmed = Column(Boolean, nullable=False, default=False)
    last_seen_at = Column(DateTime, nullable=True)
    last_auth_result = Column(String(20), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class RadiusGroup(Base):
    __tablename__ = "radius_groups"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(128), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    reply_attributes = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class RadiusUser(Base):
    """Network user (separate from MosNIC login users).

    Credential material is protocol-aware: PAP/CHAP need reversible
    material, MS-CHAPv2/PEAP need the NT hash. Both are stored only
    Fernet-encrypted; the UI must warn about this (brief §2.2).
    """
    __tablename__ = "radius_users"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    username = Column(String(128), unique=True, nullable=False, index=True)
    display_name = Column(String(255), nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    expires_at = Column(DateTime, nullable=True)
    credential_type = Column(String(40), nullable=False, default="none")
    # none | reversible_encrypted+nt_hash_encrypted | certificate
    password_encrypted = Column(Text, nullable=True)
    nt_hash_encrypted = Column(Text, nullable=True)
    certificate_id = Column(UUID(as_uuid=True),
                            ForeignKey("radius_certificates.id",
                                       ondelete="SET NULL"), nullable=True)
    last_auth_at = Column(DateTime, nullable=True)
    last_auth_result = Column(String(20), nullable=True)
    failure_count = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class RadiusGroupMember(Base):
    __tablename__ = "radius_group_members"
    __table_args__ = (UniqueConstraint(
        "group_id", "user_id", name="uq_radius_group_members_group_user"),)
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    group_id = Column(UUID(as_uuid=True),
                      ForeignKey("radius_groups.id", ondelete="CASCADE"),
                      nullable=False, index=True)
    user_id = Column(UUID(as_uuid=True),
                     ForeignKey("radius_users.id", ondelete="CASCADE"),
                     nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class RadiusPolicy(Base):
    """Ordered first-match policy; default outcome is reject."""
    __tablename__ = "radius_policies"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(128), unique=True, nullable=False, index=True)
    priority = Column(Integer, nullable=False, default=100, index=True)
    enabled = Column(Boolean, nullable=False, default=True)
    match_username = Column(String(128), nullable=True)
    match_group_id = Column(UUID(as_uuid=True),
                            ForeignKey("radius_groups.id",
                                       ondelete="SET NULL"), nullable=True)
    match_client_id = Column(UUID(as_uuid=True),
                             ForeignKey("radius_clients.id",
                                        ondelete="SET NULL"), nullable=True)
    match_client_type = Column(String(30), nullable=True)
    match_ssid = Column(String(128), nullable=True)
    match_mac = Column(String(32), nullable=True)
    match_auth_type = Column(String(30), nullable=True)
    time_start = Column(String(5), nullable=True)  # HH:MM local
    time_end = Column(String(5), nullable=True)
    outcome = Column(String(10), nullable=False, default="reject")
    vlan_id = Column(Integer, nullable=True)
    vlan_name = Column(String(64), nullable=True)
    filter_id = Column(String(128), nullable=True)
    session_timeout = Column(Integer, nullable=True)
    idle_timeout = Column(Integer, nullable=True)
    reply_attributes = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class RadiusCertificate(Base):
    """CA / server / client certificate metadata. Private keys are
    Fernet-encrypted and never returned by the API after creation."""
    __tablename__ = "radius_certificates"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(128), unique=True, nullable=False, index=True)
    cert_type = Column(String(20), nullable=False)  # ca|server|client
    subject = Column(String(512), nullable=True)
    issuer = Column(String(512), nullable=True)
    san = Column(JSON, nullable=False, default=list)
    serial_number = Column(String(64), nullable=True)
    fingerprint_sha256 = Column(String(64), nullable=True, index=True)
    not_before = Column(DateTime, nullable=True)
    not_after = Column(DateTime, nullable=True)
    certificate_pem = Column(Text, nullable=True)  # public cert only
    private_key_encrypted = Column(Text, nullable=True)
    issuer_certificate_id = Column(
        UUID(as_uuid=True), ForeignKey("radius_certificates.id",
                                       ondelete="SET NULL"), nullable=True)
    status = Column(String(20), nullable=False, default="active")
    # active | revoked | expired (expired also derived from not_after)
    revoked_at = Column(DateTime, nullable=True)
    revocation_reason = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class RadiusAccountingSession(Base):
    __tablename__ = "radius_accounting_sessions"
    __table_args__ = (UniqueConstraint(
        "nas_identifier", "session_id",
        name="uq_radius_acct_sessions_nas_session"),)
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    nas_identifier = Column(String(255), nullable=False, index=True)
    session_id = Column(String(255), nullable=False, index=True)
    username = Column(String(128), nullable=True, index=True)
    client_id = Column(UUID(as_uuid=True),
                       ForeignKey("radius_clients.id", ondelete="SET NULL"),
                       nullable=True)
    calling_station_id = Column(String(64), nullable=True)   # MAC
    called_station_id = Column(String(255), nullable=True)   # SSID/BSSID
    framed_ip = Column(String(64), nullable=True)
    status = Column(String(20), nullable=False, default="active")
    started_at = Column(DateTime, nullable=True)
    last_event_at = Column(DateTime, nullable=True)
    stopped_at = Column(DateTime, nullable=True)
    input_octets = Column(BigInteger, nullable=False, default=0)
    output_octets = Column(BigInteger, nullable=False, default=0)
    input_packets = Column(BigInteger, nullable=False, default=0)
    output_packets = Column(BigInteger, nullable=False, default=0)
    terminate_cause = Column(String(100), nullable=True)
    policy_result = Column(String(100), nullable=True)
    source = Column(String(50), nullable=False, default="radius_accounting")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class RadiusAccountingEvent(Base):
    """Idempotent ingest ledger: dedupe_key is unique, so re-delivery
    of the same start/interim/stop record is a no-op."""
    __tablename__ = "radius_accounting_events"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    dedupe_key = Column(String(64), unique=True, nullable=False, index=True)
    session_ref_id = Column(UUID(as_uuid=True),
                            ForeignKey("radius_accounting_sessions.id",
                                       ondelete="CASCADE"),
                            nullable=True, index=True)
    record_type = Column(String(20), nullable=False)  # start|interim|stop
    event_time = Column(DateTime, nullable=False)
    raw = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class RadiusConfigVersion(Base):
    __tablename__ = "radius_config_versions"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    bundle_hash = Column(String(64), nullable=False, index=True)
    status = Column(String(30), nullable=False, default="staged")
    # staged | validated | promoted | validation_failed | rolled_back
    validation_status = Column(String(50), nullable=True)
    validation_detail = Column(Text, nullable=True)
    # Redacted file listing only — never secret-bearing content.
    redacted_files = Column(JSON, nullable=False, default=dict)
    created_by = Column(UUID(as_uuid=True),
                        ForeignKey("users.id", ondelete="SET NULL"),
                        nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    promoted_at = Column(DateTime, nullable=True)


class RadiusAuthEvent(Base):
    """Test-auth / harness results (never passwords or secrets)."""
    __tablename__ = "radius_auth_events"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    username = Column(String(128), nullable=True, index=True)
    client_name = Column(String(128), nullable=True)
    auth_type = Column(String(30), nullable=False, default="pap")
    result = Column(String(20), nullable=False)  # accept|reject
    reason = Column(String(255), nullable=True)
    source = Column(String(30), nullable=False, default="local_harness")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False,
                        index=True)

# ---------------------------------------------------------------------------
# TACACS+ server (managed tac_plus-ng) — 1.38.0/migration,
# renumber at rebase (queued after RADIUS server). Default OFF: no rows
# seeded, no listener published. Device-client shared secrets are
# Fernet-encrypted; user passwords are one-way SHA512-crypt hashes the
# daemon verifies natively (never cleartext, never MosNIC web passwords).
# ---------------------------------------------------------------------------

class TacacsServiceState(Base):
    __tablename__ = "tacacs_service_state"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    key = Column(String(50), unique=True, nullable=False, default="default")
    enabled = Column(Boolean, nullable=False, default=False)
    running_state = Column(String(30), nullable=False, default="not_started")
    bind_address = Column(String(64), nullable=True)  # HOST_LAN_IP at deploy
    port = Column(Integer, nullable=False, default=49)
    accounting_retention_days = Column(Integer, nullable=False, default=90)
    break_glass_checklist = Column(JSON, nullable=False, default=dict)
    current_config_version_id = Column(
        UUID(as_uuid=True), ForeignKey("tacacs_config_versions.id",
                                      ondelete="SET NULL"), nullable=True)
    current_config_hash = Column(String(64), nullable=True)
    last_validation_status = Column(String(50), nullable=True)
    last_validation_at = Column(DateTime, nullable=True)
    last_promoted_at = Column(DateTime, nullable=True)
    last_accounting_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class TacacsAvProfile(Base):
    __tablename__ = "tacacs_av_profiles"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(128), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    privilege_level = Column(Integer, nullable=False, default=1)
    # [{name, value, mandatory}] validated against allowlist/custom rules
    av_pairs = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class TacacsCommandPolicy(Base):
    __tablename__ = "tacacs_command_policies"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(128), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    default_action = Column(String(10), nullable=False, default="deny")
    # Ordered [{action: allow|deny, command: regex, args: regex|None,
    #           description}] — deny wins on overlap (see service).
    rules = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class TacacsGroup(Base):
    __tablename__ = "tacacs_groups"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(128), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    privilege_level = Column(Integer, nullable=True)
    av_profile_id = Column(UUID(as_uuid=True),
                           ForeignKey("tacacs_av_profiles.id",
                                      ondelete="SET NULL"), nullable=True)
    command_policy_id = Column(UUID(as_uuid=True),
                               ForeignKey("tacacs_command_policies.id",
                                          ondelete="SET NULL"), nullable=True)
    allowed_client_group_ids = Column(JSON, nullable=False, default=list)
    session_timeout = Column(Integer, nullable=True)
    idle_timeout = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class TacacsUser(Base):
    __tablename__ = "tacacs_users"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    username = Column(String(128), unique=True, nullable=False, index=True)
    display_name = Column(String(255), nullable=True)
    description = Column(Text, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    # SHA512-crypt ($6$) one-way hash; masked in API, never returned.
    password_hash = Column(Text, nullable=True)
    enable_password_hash = Column(Text, nullable=True)
    primary_group_id = Column(UUID(as_uuid=True),
                              ForeignKey("tacacs_groups.id",
                                         ondelete="SET NULL"), nullable=True)
    privilege_level = Column(Integer, nullable=True)  # override
    av_profile_id = Column(UUID(as_uuid=True),
                           ForeignKey("tacacs_av_profiles.id",
                                      ondelete="SET NULL"), nullable=True)
    command_policy_id = Column(UUID(as_uuid=True),
                               ForeignKey("tacacs_command_policies.id",
                                          ondelete="SET NULL"), nullable=True)
    valid_from = Column(DateTime, nullable=True)
    valid_until = Column(DateTime, nullable=True)
    linked_mosnic_user_id = Column(UUID(as_uuid=True),
                                   ForeignKey("users.id", ondelete="SET NULL"),
                                   nullable=True)
    last_auth_at = Column(DateTime, nullable=True)
    last_auth_result = Column(String(20), nullable=True)
    failure_count = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class TacacsUserGroup(Base):
    __tablename__ = "tacacs_user_groups"
    __table_args__ = (UniqueConstraint(
        "group_id", "user_id", name="uq_tacacs_user_groups_group_user"),)
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    group_id = Column(UUID(as_uuid=True),
                      ForeignKey("tacacs_groups.id", ondelete="CASCADE"),
                      nullable=False, index=True)
    user_id = Column(UUID(as_uuid=True),
                     ForeignKey("tacacs_users.id", ondelete="CASCADE"),
                     nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class TacacsClientGroup(Base):
    __tablename__ = "tacacs_client_groups"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(128), unique=True, nullable=False, index=True)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class TacacsClient(Base):
    """A network device (or tight subnet) allowed to speak TACACS+."""
    __tablename__ = "tacacs_clients"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    name = Column(String(128), unique=True, nullable=False, index=True)
    ip_or_cidr = Column(String(64), nullable=False)
    description = Column(Text, nullable=True)
    secret_encrypted = Column(Text, nullable=True)  # Fernet only
    secret_rotated_at = Column(DateTime, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    client_group_id = Column(UUID(as_uuid=True),
                             ForeignKey("tacacs_client_groups.id",
                                        ondelete="SET NULL"), nullable=True)
    inventory_device_id = Column(UUID(as_uuid=True), nullable=True)
    allowed_group_ids = Column(JSON, nullable=False, default=list)
    break_glass_confirmed = Column(Boolean, nullable=False, default=False)
    last_seen_at = Column(DateTime, nullable=True)
    last_auth_result = Column(String(20), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow,
                        onupdate=datetime.utcnow, nullable=False)


class TacacsConfigVersion(Base):
    __tablename__ = "tacacs_config_versions"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    config_hash = Column(String(64), nullable=False, index=True)
    status = Column(String(30), nullable=False, default="staged")
    validation_status = Column(String(50), nullable=True)
    validation_detail = Column(Text, nullable=True)
    redacted_summary = Column(JSON, nullable=False, default=dict)
    created_by = Column(UUID(as_uuid=True),
                        ForeignKey("users.id", ondelete="SET NULL"),
                        nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    promoted_at = Column(DateTime, nullable=True)


class TacacsEvent(Base):
    """Authentication / authorisation / accounting event (idempotent)."""
    __tablename__ = "tacacs_events"
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    dedupe_key = Column(String(64), unique=True, nullable=False, index=True)
    event_type = Column(String(30), nullable=False, index=True)
    # auth_success|auth_failure|authz_allow|authz_deny|acct_start|
    # acct_stop|acct_command|unknown_client|config|daemon
    event_time = Column(DateTime, nullable=False, index=True)
    username = Column(String(128), nullable=True, index=True)
    client_id = Column(UUID(as_uuid=True),
                       ForeignKey("tacacs_clients.id", ondelete="SET NULL"),
                       nullable=True, index=True)
    client_name = Column(String(128), nullable=True)
    source_address = Column(String(64), nullable=True)
    session_id = Column(String(128), nullable=True, index=True)
    command = Column(Text, nullable=True)
    result = Column(String(20), nullable=True, index=True)
    reason = Column(String(255), nullable=True)
    av_pairs = Column(JSON, nullable=False, default=dict)
    source = Column(String(30), nullable=False, default="daemon_log")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
