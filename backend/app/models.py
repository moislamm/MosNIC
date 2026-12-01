"""All SQLAlchemy models for MosNIC."""
from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean, Column, DateTime, Enum, Float, ForeignKey, Integer, JSON, String, Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import UUID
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
    format = Column(String(20), nullable=False, default="pdf")  # pdf|csv only (xlsx/json/xml removed 2026-11-28)
    status = Column(String(20), default="pending", nullable=False)  # pending|generating|completed|failed
    file_path = Column(String(500), nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    # Lifecycle (Alembic 0005) — see Scan.
    archived = Column(Boolean, default=False, nullable=False)
    archived_at = Column(DateTime, nullable=True)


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
                   "whatweb", "nikto", "gobuster", "ffuf", "snmp")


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
    plain_summary = Column(Text, nullable=True)
    module = Column(String(255), nullable=True)
    session_id = Column(Integer, nullable=True)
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
    provider = Column(String(50), nullable=False)  # aws | azure | gcp | <subfinder source>
    identifiers = Column(JSON, nullable=False, default=dict)  # plaintext identifiers (see above)
    secret_encrypted = Column(Text, nullable=True)
    fingerprint = Column(String(12), nullable=True)
    last_used_at = Column(DateTime, nullable=True)
    last_used_ok = Column(Boolean, nullable=True)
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
    id = Column(UUID(as_uuid=True), primary_key=True, default=_uuid)
    ip = Column(String(45), nullable=False, index=True)
    mac = Column(String(17), nullable=False, index=True)  # normalised uppercase colon form
    source_id = Column(UUID(as_uuid=True), nullable=False, index=True)
    interface = Column(String(255), nullable=True)  # VLAN/interface name as reported
    hostname = Column(String(255), nullable=True)  # DHCP enrichment only
    first_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    conflict_status = Column(String(20), nullable=True)  # pending | accepted | kept (NULL = no conflict)
