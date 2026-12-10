"""Pydantic v2 schemas for MosNIC API."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator


def _split_targets(v):
    """Accept targets as a list OR a comma/newline-separated string.

    The web UI used to send a single string, which FastAPI rejected with a
    422 whose `detail` is a list of error objects — rendered in the UI as
    the useless "[object Object]". Accept both shapes server-side too.
    """
    if isinstance(v, str):
        return [t.strip() for t in v.replace("\n", ",").split(",") if t.strip()]
    return v


class SetupIn(BaseModel):
    username: str = Field(min_length=3, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class SetupStatus(BaseModel):
    setup_completed: bool


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class ChangePasswordIn(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8, max_length=128)


class RoleOut(BaseModel):
    """One role as returned by the Roles API and embedded in UserOut:
    {id, name} plus description, is_builtin, permissions and (on list
    responses) how many users hold it."""
    id: uuid.UUID
    name: str
    description: Optional[str] = None
    is_builtin: bool = False
    permissions: list[str] = []
    user_count: int = 0
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class RoleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: Optional[str] = None
    permissions: list[str] = []
    # Copy the permission list from this existing role (overridden by
    # an explicit `permissions` list when both are given).
    clone_from: Optional[uuid.UUID] = None


class RoleUpdate(BaseModel):
    """PUT /roles/{id}: every field optional. Built-in roles allow
    name/description/permissions edits; is_builtin can never be
    changed (there is no field for it here) and built-ins cannot be
    deleted (enforced in the endpoint)."""
    name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    description: Optional[str] = None
    permissions: Optional[list[str]] = None


class RoleCloneIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: Optional[str] = None


class UserOut(BaseModel):
    id: uuid.UUID
    username: str
    email: str
    # The user's role as an object ({id, name, ...}) plus the flat
    # permission list the frontend gates on — the /auth/me contract.
    # `role` is the Role table row (from_attributes); `permissions`
    # comes from the User.permissions property (same row's list).
    role: Optional[RoleOut] = None
    role_id: Optional[uuid.UUID] = None
    permissions: list[str] = []
    is_active: bool
    # TOTP two-factor (Alembic 0015): whether the user has it enabled.
    # The secret / backup codes are never exposed here.
    totp_enabled: bool = False
    auth_source: str = "local"
    created_at: Optional[datetime] = None
    # Last successful login (1.20.0 small UI fixes): set by all three
    # login paths (local, TOTP second step, RADIUS); None = never.
    last_login_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class TotpSetupOut(BaseModel):
    """Returned by POST /auth/totp/setup: the secret for manual entry,
    the otpauth:// URI, and a QR-code PNG as a data URI."""
    secret: str
    otpauth_uri: str
    qr_code: str


class TotpVerifySetupIn(BaseModel):
    code: str = Field(min_length=6, max_length=10)
    # Setup-required login flow (role requires TOTP but it is not
    # enabled yet): the totp_token from /auth/login, instead of a JWT.
    totp_token: Optional[str] = None


class TotpVerifySetupOut(BaseModel):
    """Backup codes are returned HERE, once, and never again."""
    totp_enabled: bool = True
    backup_codes: list[str]


class TotpDisableIn(BaseModel):
    password: str
    code: str = Field(min_length=6, max_length=10)


class TotpLoginIn(BaseModel):
    totp_token: str
    code: str = Field(min_length=6, max_length=10)


class TotpStatusOut(BaseModel):
    totp_enabled: bool
    totp_enabled_at: Optional[datetime] = None
    backup_codes_remaining: int = 0
    # True when the user's role is in the totp_required_roles setting.
    totp_required: bool = False


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=100)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    # Role by id (preferred) or by name. `role` accepts a current
    # role name (builtin or custom) or a legacy name (admin /
    # network_admin / readonly, translated). Default junior.
    role_id: Optional[uuid.UUID] = None
    role: str = "junior"


class UserUpdate(BaseModel):
    email: Optional[EmailStr] = None
    role_id: Optional[uuid.UUID] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None
    password: Optional[str] = Field(default=None, min_length=8, max_length=128)


class ScanCreate(BaseModel):
    # Targets are optional ONLY when preset_id is given (a scan from a
    # target preset uses the preset's targets — see the
    # _targets_or_preset validator below and api/v1/scans.py).
    targets: Optional[list[str]] = None
    preset_id: Optional[uuid.UUID] = None
    # Scan by tag / by class (A10, Alembic 0023): resolve to the IPs
    # of the (non-archived) devices carrying that tag / in that class.
    # Exactly one target source is allowed (targets, preset_id, tag
    # or asset_class — see _targets_or_preset). The resolved IPs go
    # through the SAME scope validation as typed targets (allowlist,
    # public toggle + confirmation, 1024 host cap) and the scan is
    # audit-logged with its selector.
    tag: Optional[str] = None
    asset_class: Optional[str] = None
    profile_id: Optional[uuid.UUID] = None
    scan_type: str = "standard"
    ports: Optional[str] = None
    timing: Optional[str] = None
    service_detection: Optional[bool] = None
    os_detection: Optional[bool] = None
    traceroute: Optional[bool] = None
    dns_resolution: Optional[bool] = None
    exclude: Optional[list[str]] = None
    nse_scripts: Optional[list[str]] = None
    extra_args: Optional[list[str]] = None
    # Public-target confirmation (scanning scope, services/scope.py):
    # INERT since 2026-11-29 (public checks removed); accepted and
    # stored on the Scan row for backward compatibility.
    public_confirmed: bool = False
    # Run the Nuclei vulnerability stage after Nmap (scanner/nuclei_runner).
    # Scan type "vuln"/"vulnerability" implies True (see validator below)
    # and keeps the existing NSE --script vuln behaviour as well.
    vulnerability_scan: bool = False
    # Nuclei Full mode (1.33.1): separate per-scan opt-in, default OFF,
    # confirmation required, never stored on a profile.
    nuclei_full_mode: bool = False
    nuclei_full_confirmed: bool = False
    # Default-credential stage after Nmap (scanner/default_creds.py):
    # tries the curated default logins (max 3 attempts per service) on
    # services THIS scan discovered open. None = not specified: resolved
    # by _default_creds_default below — ON for vulnerability scans,
    # OFF otherwise. An explicit True/False is always respected.
    default_creds_check: Optional[bool] = None
    # OWASP ZAP stage after Nmap (scanner/zap_runner.py): spider + safe
    # active scan of this scan's discovered web targets only.
    zap_scan: bool = False
    # Seed discovery (scanner/seed_discovery.py, Alembic 0022): per-protocol
    # toggles for the post-Nmap seed-discovery stage. All default OFF —
    # a protocol is only probed when its toggle is on. None = not set:
    # resolved at creation against the scan's profile (profile value
    # wins when the scan does not set it explicitly), else False.
    snmp_discovery: Optional[bool] = None
    cdp_discovery: Optional[bool] = None
    lldp_discovery: Optional[bool] = None
    wmi_discovery: Optional[bool] = None
    # Metasploit stage (runner added by a later worker; the stage hook
    # in scanner/nmap_runner.py already calls it when this is True).
    # Opt-in, off by default. metasploit_mode is the intensity tier —
    # 'check' (auxiliary/check only, default) | 'prove' (exploit allowed,
    # non-destructive, sessions permitted as proof) | 'full' (full
    # exploitation incl. post-exploitation gathering). See
    # scanner/metasploit_policy.py for the server-side enforcement.
    metasploit_checks: bool = False
    metasploit_mode: str = "check"
    # Confirmation gate (server-side): 'prove'/'full' REQUIRE
    # metasploit_confirmed=True AND metasploit_confirm_target naming one
    # of the scan's targets — otherwise the request is rejected 422
    # (see _metasploit_gate validator below). 'check' needs neither.
    metasploit_confirmed: bool = False
    metasploit_confirm_target: Optional[str] = None
    # Sent by the web UI; not stored on Scan (no column) — accepted so the
    # request is not rejected for unknown fields.
    name: Optional[str] = None
    udp_scan: Optional[bool] = None

    _targets_split = field_validator("targets", mode="before")(_split_targets)
    _exclude_split = field_validator("exclude", mode="before")(_split_targets)

    @field_validator("scan_type", mode="before")
    @classmethod
    def _normalise_scan_type(cls, v):
        # The UI sends "vulnerability" in some places and "vuln" in others;
        # both mean the NSE vuln scan — store the canonical "vuln".
        if isinstance(v, str) and v.strip().lower() == "vulnerability":
            return "vuln"
        return v

    @model_validator(mode="after")
    def _vuln_type_implies_nuclei(self):
        # A vulnerability scan runs BOTH the NSE --script vuln pass (kept
        # in build_nmap_args) AND the Nuclei stage after Nmap.
        if self.scan_type in ("vuln", "vulnerability"):
            self.vulnerability_scan = True
        return self

    @model_validator(mode="after")
    def _nuclei_full_gate(self):
        if self.nuclei_full_mode:
            if not self.vulnerability_scan:
                raise ValueError(
                    "nuclei_full_mode requires vulnerability_scan "
                    "(or scan_type 'vuln')")
            if not self.nuclei_full_confirmed:
                raise ValueError(
                    "nuclei_full_mode requires nuclei_full_confirmed=true")
        return self

    @model_validator(mode="after")
    def _default_creds_default(self):
        # Default credential check: ON by default for vulnerability
        # scans, OFF otherwise — unless the caller said explicitly.
        # Runs AFTER _vuln_type_implies_nuclei, so a "vuln" scan_type
        # (which implies vulnerability_scan) also implies this.
        if self.default_creds_check is None:
            self.default_creds_check = bool(self.vulnerability_scan)
        return self

    @model_validator(mode="after")
    def _metasploit_gate(self):
        # Server-side confirmation gate + tier validation (same rules as
        # scanner/metasploit_policy.validate_metasploit_request, which
        # the pipeline re-checks at execution time). A ValueError here
        # becomes a 422 from FastAPI — an unconfirmed prove/full scan is
        # rejected before any row is created or packet sent.
        from scanner.metasploit_policy import validate_metasploit_request
        validate_metasploit_request(
            mode=self.metasploit_mode, confirmed=self.metasploit_confirmed,
            confirm_target=self.metasploit_confirm_target,
            targets=self.targets or [],
            metasploit_checks=self.metasploit_checks)
        return self

    @model_validator(mode="after")
    def _targets_or_preset(self):
        # Exactly one source of targets: an explicit list, a preset,
        # a tag, or an asset class. (A ValueError here becomes a 422 —
        # same as the old `targets: list[str] = Field(min_length=1)`
        # requirement when none is given.)
        sources = [bool(self.targets), self.preset_id is not None,
                   bool(self.tag and self.tag.strip()),
                   bool(self.asset_class and self.asset_class.strip())]
        if sum(sources) > 1:
            raise ValueError("Provide only one of targets, preset_id, tag or asset_class")
        if sum(sources) == 0:
            raise ValueError("targets is required unless preset_id, tag or asset_class is given")
        return self


class ScanOut(BaseModel):
    id: uuid.UUID
    scan_type: str
    targets: list[str]
    exclude: Optional[list[str]] = None
    ports: Optional[str] = None
    profile_id: Optional[uuid.UUID] = None
    status: str
    stage: Optional[str] = None
    progress_note: Optional[str] = None
    hosts_discovered: int = 0
    ports_found: int = 0
    vulnerability_scan: bool = False
    nuclei_full_mode: bool = False
    nuclei_full_confirmed: bool = False
    default_creds_check: bool = False
    zap_scan: bool = False
    # Seed discovery toggles (Alembic 0022) — echoed as stored.
    snmp_discovery: bool = False
    cdp_discovery: bool = False
    lldp_discovery: bool = False
    wmi_discovery: bool = False
    metasploit_checks: bool = False
    metasploit_mode: str = "check"
    metasploit_confirmed: bool = False
    metasploit_confirm_target: Optional[str] = None
    # Scanning scope (Alembic 0006): stored public confirmation —
    # INERT since 2026-11-29 (public checks removed).
    public_confirmed: bool = False
    # Name targets (Alembic 0026): the EXPANDED, nmap-ready target
    # list stored at creation time (CIDR/range verbatim, name entries
    # replaced by their resolved IPs). The runner scans this list —
    # never re-resolves names at run time. None on rows created
    # before 0026 (legacy) and on scheduled-scan rows, whose
    # expansion is computed at run time from the stored NAME form.
    expanded_targets: Optional[list[str]] = None
    # Masscan / ZMap (Alembic 0027, 1.10.0).
    masscan_rate: Optional[float] = None
    masscan_banners: bool = False
    masscan_output: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    elapsed_seconds: Optional[float] = None
    error: Optional[str] = None
    created_at: Optional[datetime] = None
    # Lifecycle (Alembic 0005): archived rows are hidden from default lists.
    archived: bool = False
    archived_at: Optional[datetime] = None
    # Per-user visibility (1.21.0): who ran the scan, and the owner's
    # display name (set by the endpoint; "—" for NULL, "deleted user"
    # where the id no longer resolves).
    created_by: Optional[uuid.UUID] = None
    owner_username: Optional[str] = None

    model_config = {"from_attributes": True}


class FindingOut(BaseModel):
    """One Nuclei finding (see backend/app/models.py VulnerabilityFinding).
    Severity is a plain string (critical|high|medium|low|info) — NOT a
    Postgres ENUM, by design (see the 0002 enum-label trap in the project notes)."""
    id: uuid.UUID
    scan_id: Optional[uuid.UUID] = None
    device_id: Optional[uuid.UUID] = None
    host: str
    port: Optional[int] = None
    protocol: str = "tcp"
    template_id: str
    name: str
    severity: str
    description: Optional[str] = None
    matched_at: Optional[str] = None
    reference: Optional[str] = None
    remediation: Optional[str] = None
    # Alembic 0004 — shared pen-test fields. `source` is which tool
    # produced the finding ('nuclei' | 'zap' | 'metasploit' | 'nse');
    # `plain_summary` is what was proven, in plain words;
    # `module` is the producing module (msf path for Metasploit);
    # `session_id` is the Metasploit session that proved it (else None).
    source: str = "nuclei"
    full_mode: bool = False
    plain_summary: Optional[str] = None
    module: Optional[str] = None
    session_id: Optional[int] = None
    created_at: Optional[datetime] = None
    # Lifecycle (Alembic 0005).
    archived: bool = False
    archived_at: Optional[datetime] = None
    # CVE/CVSS enrichment (2026-11-28, services/cvss.py — no new
    # columns; computed at read time from reference + the Port join +
    # the file-based NVD cache). cvss_score is None when the finding
    # has no CVE or NVD has no score — never invented. remediation is
    # the vendor text when present, else generic guidance labelled by
    # remediation_source ('vendor' | 'general').
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None
    cve_ids: list[str] = []
    affected_software: Optional[str] = None
    remediation_links: list[str] = []
    remediation_source: Optional[str] = None
    # CISA KEV (1.7.0, services/cvss.py): True when ANY of the
    # finding's CVEs is in the cached KEV feed. False also covers
    # "no KEV cache yet" — the badge is only shown when True.
    kev_exploited: bool = False

    model_config = {"from_attributes": True}


class MetasploitSessionOut(BaseModel):
    """One Metasploit session (proof a host was actually exploited —
    see backend/app/models.py MetasploitSession). No dedicated API
    route yet; the frontend worker may add GET /scans/{id}/sessions
    on this shape."""
    id: uuid.UUID
    scan_id: Optional[uuid.UUID] = None
    device_id: Optional[uuid.UUID] = None
    host: str
    session_id: Optional[int] = None
    session_type: Optional[str] = None
    opened_at: Optional[datetime] = None
    closed_at: Optional[datetime] = None
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class DeviceOut(BaseModel):
    id: uuid.UUID
    ip: str
    hostname: Optional[str] = None
    mac_address: Optional[str] = None
    mac_vendor: Optional[str] = None
    os_name: Optional[str] = None
    os_confidence: Optional[int] = None
    status: str
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    notes: Optional[str] = None
    tags: Optional[list[str]] = None
    # Count of currently-open ports for this device (computed by the API
    # from one aggregate query, not per-device). 0 when no ports are open.
    open_ports: int = 0
    # Rogue device alerts (Alembic 0011): False until an admin or
    # network admin marks the device trusted. Newly discovered devices
    # start untrusted.
    trusted: bool = False
    # Device type (Alembic 0020, A6): NULL = Unclassified.
    device_type: Optional[str] = None
    # Seed discovery (Alembic 0022): data recorded by the seed-discovery
    # stage; None = never discovered via that protocol.
    snmp_sysdescr: Optional[str] = None
    snmp_sysname: Optional[str] = None
    snmp_sysobjectid: Optional[str] = None
    wmi_os_name: Optional[str] = None
    wmi_hostname: Optional[str] = None
    # Asset classification (Alembic 0023, A10). asset_class is the
    # class NAME (null = unclassified); classification_source is
    # 'auto' | 'manual' | null; suggested_* is the classifier's
    # suggestion in suggest-only mode (the default) — the class it
    # would have picked, with its confidence, without changing the
    # device. Distinct from device_type (A6's free-form manual label).
    asset_class_id: Optional[uuid.UUID] = None
    asset_class: Optional[str] = None
    classification_source: Optional[str] = None
    classification_confidence: Optional[float] = None
    suggested_asset_class_id: Optional[uuid.UUID] = None
    suggested_asset_class: Optional[str] = None
    suggested_confidence: Optional[float] = None
    suggested_at: Optional[datetime] = None
    classified_at: Optional[datetime] = None
    # Lifecycle (Alembic 0005).
    archived: bool = False
    archived_at: Optional[datetime] = None
    # Inventory columns (1.17.12, §6.2): the latest ARP entry for the
    # device's IP, bulk-joined in _to_device_out — null when no entry
    # has ever synced for this IP.
    arp_source: Optional[str] = None
    arp_last_seen: Optional[datetime] = None
    arp_interface: Optional[str] = None
    # Patch state (1.30.0 audit G1): the device's worst patch state
    # ("vulnerable-kev" | "vulnerable" | "ok" | "unknown" |
    # "not-covered"), bulk-computed in _to_device_out for callers who
    # hold patch.view — null when the caller may not see patch data
    # (the Inventory page then shows no chip, never a wrong one).
    # Computed, never stored: a nightly NVD refresh changes it
    # without touching a device row.
    patch_state: Optional[str] = None

    model_config = {"from_attributes": True}

    @field_validator("asset_class", "suggested_asset_class", mode="before")
    @classmethod
    def _class_name(cls, v):
        """The ORM relationship yields an AssetClass row, not a name —
        accept either (the API's _to_device_out overwrites with the
        bulk-loaded name anyway)."""
        if v is None or isinstance(v, str):
            return v
        return getattr(v, "name", None)

# --- Asset classification + tagging (Alembic 0023, A10) ------------------

class AssetClassIn(BaseModel):
    """Create an asset class. Names are lowercase slugs
    ([a-z][a-z0-9_-]*); the API lowercases + validates."""
    name: str = Field(min_length=1, max_length=100)
    description: Optional[str] = None


class AssetClassUpdate(BaseModel):
    """Rename / re-describe a class. Built-ins can be renamed but not
    deleted (enforced in the endpoint)."""
    name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    description: Optional[str] = None


class AssetClassOut(BaseModel):
    id: uuid.UUID
    name: str
    description: Optional[str] = None
    is_builtin: bool = False
    device_count: int = 0
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class TagIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)


class TagRenameIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)


class TagMergeIn(BaseModel):
    """Merge this tag INTO another tag: every device carrying this tag
    gets the target tag instead (deduped), then this tag is deleted."""
    into_tag_id: uuid.UUID


class TagOut(BaseModel):
    id: uuid.UUID
    name: str
    device_count: int = 0
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class BulkClassifyIn(BaseModel):
    """Bulk edit class/tags for selected devices (the selection state
    comes from the Inventory page — this endpoint only applies the
    change). asset_class_id / clear_class change the class (setting
    it marks it 'manual'); add_tags / remove_tags / set_tags change
    tags (set_tags replaces all tags; add/remove adjust them)."""
    ids: list[uuid.UUID] = []
    asset_class_id: Optional[uuid.UUID] = None
    asset_class: Optional[str] = None
    clear_asset_class: bool = False
    add_tags: Optional[list[str]] = None
    remove_tags: Optional[list[str]] = None
    set_tags: Optional[list[str]] = None


class ScanResolveOut(BaseModel):
    """GET /scans/resolve-targets: the IPs a tag/class selector
    resolves to (still subject to the normal scope rules when the
    scan is created — this endpoint only resolves, it validates
    nothing and creates no scan)."""
    tag: Optional[str] = None
    asset_class: Optional[str] = None
    targets: list[str] = []
    device_count: int = 0


class DeviceNeighbourOut(BaseModel):
    """One observed CDP/LLDP neighbour (Alembic 0022). neighbour_ip may
    be None (some advertisements carry only a name); neighbour_device_id
    is set when the neighbour IP matches a known device."""
    id: uuid.UUID
    device_id: uuid.UUID
    neighbour_ip: Optional[str] = None
    neighbour_name: Optional[str] = None
    neighbour_port: Optional[str] = None
    local_port: Optional[str] = None
    protocol: str  # 'cdp' | 'lldp'
    scan_id: Optional[uuid.UUID] = None
    discovered_at: Optional[datetime] = None
    neighbour_device_id: Optional[uuid.UUID] = None

    model_config = {"from_attributes": True}


class DevicePatch(BaseModel):
    notes: Optional[str] = None
    tags: Optional[list[str]] = None
    # A6: set the device type (short label, e.g. "server"); empty
    # string clears it back to Unclassified.
    device_type: Optional[str] = None
    # A10: set the asset class by id or by name (asset_class_id wins
    # when both are given); clear_asset_class=True clears it. Setting
    # a class marks it 'manual' — scan ingest in apply mode never
    # overrides it. Tags are tag NAMES (created when new).
    asset_class_id: Optional[uuid.UUID] = None
    asset_class: Optional[str] = None
    clear_asset_class: bool = False


class InventoryViewIn(BaseModel):
    """Create a saved inventory view (A6). `filters` keys are the
    GET /devices query keys; anything else is rejected (400) so a
    saved view can never carry a filter the list endpoint ignores."""
    name: str = Field(..., min_length=1, max_length=100)
    filters: dict[str, Any] = Field(default_factory=dict)
    columns: Optional[list[str]] = None
    density: str = "comfortable"
    page_size: int = 25


class InventoryViewOut(BaseModel):
    id: uuid.UUID
    name: str
    filters: dict[str, Any] = {}
    columns: Optional[list[str]] = None
    density: str
    page_size: int
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class PortOut(BaseModel):
    id: uuid.UUID
    device_id: uuid.UUID
    port: int
    protocol: str
    state: str
    service_name: Optional[str] = None
    service_product: Optional[str] = None
    service_version: Optional[str] = None
    banner: Optional[str] = None

    model_config = {"from_attributes": True}


class ProfileIn(BaseModel):
    name: str
    description: Optional[str] = None
    scan_type: str = "standard"
    ports: Optional[str] = None
    timing: Optional[str] = "T3"
    service_detection: bool = False
    os_detection: bool = False
    traceroute: bool = False
    dns_resolution: bool = True
    nse_scripts: Optional[list[str]] = None
    extra_args: Optional[list[str]] = None
    # Seed discovery defaults (Alembic 0022): scans created from this
    # profile inherit these when they do not set the toggles explicitly.
    snmp_discovery: bool = False
    cdp_discovery: bool = False
    lldp_discovery: bool = False
    wmi_discovery: bool = False
    is_active: bool = True


class ProfileOut(ProfileIn):
    id: uuid.UUID
    is_builtin: bool = False
    # Lifecycle (Alembic 0005).
    archived: bool = False
    archived_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class ScheduleIn(BaseModel):
    name: str
    targets: list[str] = Field(min_length=1)
    profile_id: Optional[uuid.UUID] = None
    schedule_type: str = "daily"
    cron_expression: Optional[str] = None
    interval_minutes: Optional[int] = Field(default=None, ge=1, le=10080)
    # Time-of-day (A2): "HH:MM" + IANA timezone for daily/weekly/
    # monthly/once. Default timezone Europe/London when run_time is set
    # and no timezone is given.
    run_time: Optional[str] = None
    timezone: Optional[str] = None
    enabled: bool = True
    allow_overlap: bool = False
    # Public-target confirmation (scanning scope, services/scope.py):
    # INERT since 2026-11-29 (public checks removed); accepted and
    # stored for backward compatibility, like ScanCreate.public_confirmed.
    public_confirmed: bool = False
    # Seed discovery (Alembic 0022): per-protocol toggles copied onto
    # every scan this schedule creates. All OFF by default.
    snmp_discovery: bool = False
    cdp_discovery: bool = False
    lldp_discovery: bool = False
    wmi_discovery: bool = False
    # Schedules are Safe-only in v1 (1.33.1): accepted only as False.
    nuclei_full_mode: bool = False

    _targets_split = field_validator("targets", mode="before")(_split_targets)

    @field_validator("nuclei_full_mode")
    @classmethod
    def _nuclei_full_safe_only(cls, v):
        if v:
            raise ValueError(
                "Scheduled scans are Safe Nuclei only; Nuclei Full mode "
                "must be confirmed per scan")
        return False

    @field_validator("schedule_type")
    @classmethod
    def _validate_schedule_type(cls, v):
        allowed = {"once", "hourly", "daily", "weekly", "monthly", "interval", "cron", "custom"}
        if v not in allowed:
            raise ValueError(f"schedule_type must be one of {sorted(allowed)}")
        return v

    @model_validator(mode="after")
    def _validate_schedule_params(self):
        if self.schedule_type == "interval" and self.interval_minutes is None:
            self.interval_minutes = 60
        if self.schedule_type == "cron" and not (self.cron_expression or "").strip():
            raise ValueError("cron_expression is required for schedule_type 'cron'")
        # Time-of-day (A2): only daily/weekly/monthly/once take a
        # run_time; hourly/interval/cron already have their own cadence
        # and a run_time would be silently ignored, so reject it loudly.
        if self.run_time is not None and self.schedule_type in ("hourly", "interval", "cron", "custom"):
            raise ValueError(f"run_time is only supported for daily/weekly/monthly/once schedules, not {self.schedule_type!r}")
        try:
            from backend.app.services.schedule_time import validate_run_time, validate_timezone
        except ImportError:  # pragma: no cover - sys.path fallback for tests
            from app.services.schedule_time import validate_run_time, validate_timezone  # type: ignore
        self.run_time = validate_run_time(self.run_time)
        # A timezone without a run_time is stored as given (it only
        # affects display); a run_time without one defaults to London.
        self.timezone = validate_timezone(self.timezone) if self.timezone is not None else (
            "Europe/London" if self.run_time else None)
        if self.cron_expression:
            # croniter is a declared backend dependency; import lazily so a
            # missing install degrades to a clear error, not an import crash.
            try:
                from croniter import croniter
                croniter(self.cron_expression.strip())
            except ImportError:
                raise ValueError("cron validation unavailable (croniter not installed)")
            except Exception:
                raise ValueError(f"Invalid cron expression: {self.cron_expression!r}")
            self.cron_expression = self.cron_expression.strip()
        return self


class ScheduleOut(BaseModel):
    id: uuid.UUID
    name: str
    targets: list[str]
    profile_id: Optional[uuid.UUID] = None
    schedule_type: str
    cron_expression: Optional[str] = None
    interval_minutes: Optional[int] = None
    # Time-of-day (A2): local run time + timezone, and next_run rendered
    # in that timezone for display (next_run itself stays UTC).
    run_time: Optional[str] = None
    timezone: Optional[str] = None
    enabled: bool
    allow_overlap: bool
    # Scanning scope (Alembic 0006): stored public confirmation —
    # INERT since 2026-11-29 (public checks removed).
    public_confirmed: bool = False
    # Seed discovery (Alembic 0022) — echoed as stored.
    snmp_discovery: bool = False
    cdp_discovery: bool = False
    lldp_discovery: bool = False
    wmi_discovery: bool = False
    nuclei_full_mode: bool = False
    next_run: Optional[datetime] = None
    # Same instant as next_run, rendered in the schedule's timezone
    # (ISO-8601 with offset) for display; None when next_run is None.
    next_run_local: Optional[str] = None
    last_run: Optional[datetime] = None
    last_status: Optional[str] = None
    created_at: Optional[datetime] = None
    # Lifecycle (Alembic 0005).
    archived: bool = False
    archived_at: Optional[datetime] = None

    model_config = {"from_attributes": True}

    @model_validator(mode="after")
    def _fill_next_run_local(self):
        if self.next_run is not None and self.next_run_local is None:
            try:
                from backend.app.services.schedule_time import next_run_local_iso
            except ImportError:  # pragma: no cover - sys.path fallback
                from app.services.schedule_time import next_run_local_iso  # type: ignore
            self.next_run_local = next_run_local_iso(self.next_run, self.timezone)
        return self


class TargetPresetCreate(BaseModel):
    """Create a target preset. Targets are validated against the CURRENT
    scope at creation time (api/v1/target_presets.py) — blocked ranges
    and the host cap only, since the public checks were removed
    2026-11-29. `public_confirmed` is accepted and ignored."""
    name: str = Field(min_length=1, max_length=255)
    targets: list[str] = Field(min_length=1)
    description: Optional[str] = None
    public_confirmed: bool = False

    _targets_split = field_validator("targets", mode="before")(_split_targets)


class TargetPresetUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    targets: Optional[list[str]] = None
    description: Optional[str] = None
    public_confirmed: bool = False

    _targets_split = field_validator("targets", mode="before")(_split_targets)


class TargetPresetOut(BaseModel):
    id: uuid.UUID
    name: str
    targets: list[str]
    description: Optional[str] = None
    created_by: Optional[uuid.UUID] = None
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class ScanValidateIn(BaseModel):
    """Dry-run validation (POST /api/v1/scans/validate): sends no
    packets, so any authenticated role may call it."""
    targets: list[str] = Field(min_length=1)
    exclude: Optional[list[str]] = None
    public_confirmed: bool = False

    _targets_split = field_validator("targets", mode="before")(_split_targets)
    _exclude_split = field_validator("exclude", mode="before")(_split_targets)


class ScanValidateEntryOut(BaseModel):
    input: str
    kind: str  # cidr | ip | range | pqdn | fqdn | domain | wildcard | invalid
    classification: str  # private | public | cgnat | blocked
    resolved: list[str] = []
    hosts: int = 0
    # Name targets (2026-11-28): the DNS names that resolved, the
    # names tried that did not resolve, and notes (e.g. apex did not
    # resolve, CT lookup failed). The dry-run shows the expansion.
    expanded_names: list[str] = []
    failed_names: list[str] = []
    notes: list[str] = []


class ScanValidateOut(BaseModel):
    entries: list[ScanValidateEntryOut] = []
    total_hosts: int = 0
    allowed: bool = False
    errors: list[str] = []
    requires_public_confirmation: bool = False
    out_of_scope: list[str] = []


REPORT_TYPES = {"inventory", "scan", "scan_summary", "vulnerability", "executive",
                "ports", "port-changes", "port_changes",
                "arp-inventory", "arp-changes", "arp-conflicts", "arp-sources",
                "syslog",
                # 1.30.5 NetFlow traffic analysis — keep in sync with
                # backend/app/services/reports.py REPORT_TYPES.
                "traffic",
                # 1.27.0 Deep Discovery (brief §7) — keep in sync with
                # backend/app/services/reports.py REPORT_TYPES.
                "topology", "device-detail", "change", "correlation",
                "firewall-rules", "firewall-nat", "firewall-security",
                # 1.28.0 patch tracking.
                "patch",
                # 1.29.0 Config drift.
                "config_drift",
                # 1.30.11 Master Scan — keep in sync with
                # backend/app/services/reports.py REPORT_TYPES.
                "master"}
REPORT_TIERS = {"executive", "senior", "junior"}
REPORT_SECTIONS = {"summary", "devices", "ports", "services", "vulnerabilities",
                   "port_changes", "recommendations", "risks", "changes", "trends",
                   "engine_results",
                   "arp_entries", "arp_changes", "arp_conflicts", "arp_sources",
                   "arp_vendors",
                   # Report charts (1.17.16): chart keys are sections, so
                   # an explicit sections list may name one.
                   "chart_severity", "chart_posture", "chart_services",
                   "chart_outcome", "chart_os", "chart_class", "chart_cvss",
                   "chart_source", "chart_hosts", "chart_ports",
                   "chart_changes", "chart_trend", "chart_vendors",
                   "chart_interfaces", "chart_arp_changes",
                   "chart_arp_sources", "chart_arp_change_sources",
                   "chart_conflicts", "chart_age", "chart_runs",
                   # 1.27.0 Deep Discovery sections.
                   "topology_summary", "topology_neighbours",
                   "device_detail", "discovery_changes",
                   "correlation_conflicts", "firewall_rules",
                   "firewall_nat", "firewall_security",
                   # 1.28.0 patch tracking sections.
                   "patch_summary", "patch_devices", "patch_unknown",
                   "patch_cves",
                   # 1.29.0 Config drift sections.
                   "config_drift_summary", "config_drift_devices",
                   # 1.18.0 syslog ingest sections — missing here
                   # until the 1.30.1 post-deploy fix: "log_ingest"
                   # is the executive tier's "Log ingest" summary
                   # (§10.2) and the syslog_* keys are the syslog
                   # report's own sections. Without them no API
                   # caller could explicitly request a Log ingest
                   # block at all (422 "unknown report sections").
                   "syslog_summary", "syslog_talkers", "syslog_alerts",
                   "syslog_reviews", "log_ingest",
                   # 1.30.1 D7 (executive roll-up): the flow summary
                   # section. Same 422 gap as log_ingest above.
                   "flow_summary",
                   # 1.30.5 NetFlow traffic analysis: the Traffic
                   # report's own sections.
                   "traffic_summary", "traffic_talkers", "traffic_apps",
                   "traffic_domains", "traffic_unidentified",
                   "traffic_ioc",
                   # 1.30.11 Master Scan sections.
                   "master_funnel", "master_stages"}
REPORT_SEVERITIES = ("critical", "high", "medium", "low", "info")


class ReportIn(BaseModel):
    scan_id: Optional[uuid.UUID] = None
    report_type: str = "scan_summary"
    format: str = "pdf"
    title: Optional[str] = None
    # Reporting-engine options (2026-11-28 rework). All optional; every
    # one changes the generated output (see services/reports.py).
    # tier: executive = leadership summary, senior = team-lead detail,
    # junior = full engineering detail. scope: "all" | "scan" | "device"
    # (scan uses scan_id, device uses device_id); date_from/date_to
    # further narrow by last-seen / finding / history date. sections:
    # only the listed sections appear (None = all sections relevant to
    # the type + tier). min_severity: findings below it are excluded.
    # format is validated by the API endpoint (pdf|csv only — 400 for
    # xlsx/json/xml), not here, so the 400 message stays explicit.
    tier: str = "senior"
    scope: str = "all"
    device_id: Optional[uuid.UUID] = None
    # Engine scope (1.10.1, Alembic 0028): scope "engine" covers one
    # engine run — engine is the slug (see backend/app/engines.py
    # ALL_ENGINES) and engine_run_id is that run's id. For masscan /
    # zmap the run id IS the scans-table row id. Paired with scope
    # "engine" only; see _validate_scope_ids.
    engine: Optional[str] = None
    engine_run_id: Optional[uuid.UUID] = None
    # Master Scan scope (1.30.11, Alembic 0048): the master run this
    # report covers. Required when report_type is "master", refused
    # for every other type (same misuse rule as the engine scope).
    master_run_id: Optional[uuid.UUID] = None
    # Asset classification (A10, Alembic 0023): limit the report's
    # devices/findings to one class and/or tag (names; combined = AND).
    asset_class: Optional[str] = None
    tag: Optional[str] = None
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None
    sections: Optional[list[str]] = None
    min_severity: Optional[str] = None
    # ARP scope (1.16.0, arp-reports-brief.md §5.3): source ids (None =
    # all enabled sources), interface/VLAN filter, stale threshold in
    # days, the two inventory-only checkboxes, and the grouping /
    # sorting choices. Unknown values fall back to the defaults in
    # services.reports.load_report_options — never fail the report.
    arp_source_ids: Optional[list[str]] = None
    arp_interface: Optional[str] = None
    arp_stale_days: Optional[int] = None
    arp_no_mac_only: Optional[bool] = None
    arp_unknown_vendor_only: Optional[bool] = None
    arp_group_by: Optional[str] = None
    arp_sort_by: Optional[str] = None
    # Syslog ingest scope (1.18.0, §10.1): source ids (None = all
    # enabled sources). The range reuses date_from / date_to.
    syslog_source_ids: Optional[list[str]] = None
    # Branding template (1.26.0): which template the report is
    # generated with. None = the Default. An unknown id is a 400 at
    # the API (the endpoint resolves it); the report keeps its
    # template even when the template is later edited.
    template_id: Optional[uuid.UUID] = None

    @field_validator("tier")
    @classmethod
    def _validate_tier(cls, v):
        if v not in REPORT_TIERS:
            raise ValueError(f"tier must be one of {sorted(REPORT_TIERS)}")
        return v

    @field_validator("scope")
    @classmethod
    def _validate_scope(cls, v):
        if v not in ("all", "scan", "device", "engine", "syslog"):
            raise ValueError("scope must be one of 'all', 'scan', 'device', 'engine', 'syslog'")
        return v

    @field_validator("engine")
    @classmethod
    def _validate_engine(cls, v):
        if v is None:
            return v
        from backend.app.engines import ALL_ENGINES
        if v not in ALL_ENGINES:
            raise ValueError(f"engine must be one of {sorted(ALL_ENGINES)}")
        return v

    @field_validator("sections")
    @classmethod
    def _validate_sections(cls, v):
        if v is None:
            return v
        bad = sorted(set(v) - REPORT_SECTIONS)
        if bad:
            raise ValueError(f"unknown report sections: {bad} (allowed: {sorted(REPORT_SECTIONS)})")
        return v

    @field_validator("min_severity")
    @classmethod
    def _validate_min_severity(cls, v):
        if v is not None and v not in REPORT_SEVERITIES:
            raise ValueError(f"min_severity must be one of {list(REPORT_SEVERITIES)}")
        return v

    @model_validator(mode="after")
    def _validate_scope_ids(self):
        if self.scope == "scan" and not self.scan_id:
            raise ValueError("scope 'scan' requires scan_id")
        if self.scope == "device" and not self.device_id:
            raise ValueError("scope 'device' requires device_id")
        if self.scope == "engine":
            if not self.engine or not self.engine_run_id:
                raise ValueError("scope 'engine' requires engine and engine_run_id")
            if self.scan_id is not None:
                raise ValueError("scope 'engine' must not set scan_id — "
                                 "the engine run id is the scan id for masscan/zmap")
        if (self.engine is None) != (self.engine_run_id is None):
            raise ValueError("engine and engine_run_id must be given together")
        if self.engine is not None and self.scope != "engine":
            raise ValueError("engine/engine_run_id require scope 'engine'")
        if self.report_type == "master" and self.master_run_id is None:
            raise ValueError("report_type 'master' requires master_run_id")
        if self.report_type != "master" and self.master_run_id is not None:
            raise ValueError("master_run_id is only for report_type 'master'")
        if self.report_type == "master" and self.engine is not None:
            raise ValueError("a master report takes master_run_id, not an engine scope")
        if self.date_from and self.date_to and self.date_from > self.date_to:
            raise ValueError("date_from must not be after date_to")
        return self


class ReportOut(BaseModel):
    id: uuid.UUID
    title: str
    report_type: str
    scan_id: Optional[uuid.UUID] = None
    # Engine scope (1.10.1): the engine slug + run id this report
    # covers, or None for a non-engine report.
    engine: Optional[str] = None
    engine_run_id: Optional[uuid.UUID] = None
    # Master Scan scope (1.30.11): the master run this report covers.
    master_run_id: Optional[uuid.UUID] = None
    format: str
    status: str
    created_at: Optional[datetime] = None
    # Branding template (1.26.0): the template this report was
    # generated with (the Default when none was picked).
    template_id: Optional[uuid.UUID] = None
    # Lifecycle (Alembic 0005).
    archived: bool = False
    archived_at: Optional[datetime] = None
    # Per-user visibility (1.21.0): who generated the report, and the
    # owner's display name (set by the endpoint; "—" for NULL,
    # "deleted user" where the id no longer resolves).
    created_by: Optional[uuid.UUID] = None
    owner_username: Optional[str] = None

    model_config = {"from_attributes": True}


class NotificationSettingIn(BaseModel):
    channel: str
    event_type: str = "scan_completed"
    enabled: bool = True
    config: Optional[dict[str, Any]] = None


class NotificationSettingUpdate(BaseModel):
    """Partial update for PUT /notifications/settings/{id}: every field is
    optional, only provided fields change. (The old PUT reused the full
    NotificationSettingIn, so toggling just `enabled` 422'd on the missing
    `channel` — found live 2026-11-28, Pass 2.)"""
    channel: Optional[str] = None
    event_type: Optional[str] = None
    enabled: Optional[bool] = None
    config: Optional[dict[str, Any]] = None


class NotificationSettingOut(NotificationSettingIn):
    id: uuid.UUID
    # Lifecycle (Alembic 0005).
    archived: bool = False
    archived_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class AuditLogOut(BaseModel):
    id: uuid.UUID
    username: Optional[str] = None
    action: str
    component: Optional[str] = None
    severity: str
    description: Optional[str] = None
    ip_address: Optional[str] = None
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


# --- Archive / delete / purge lifecycle (Alembic 0005) --------------------

class BulkIdsIn(BaseModel):
    """POST /{entity}/bulk-archive and /{entity}/bulk-delete body.

    Items that cannot be processed (not found, or blocked by a per-item
    guard such as a running scan or a built-in profile) go in the
    response's `skipped` list — the batch never fails as a whole."""
    ids: list[uuid.UUID] = []


class BulkActionIn(BaseModel):
    """Bulk archive/delete body (Round 2, workstream A1).

    Two scopes, exactly one per call:
    - `ids`: the explicit rows to act on (the existing shape).
    - `filter`: delete/archive every row matching the list endpoint's
      filter params, e.g. {"search": "192.168.99.", "archived": false}
      for devices. An empty filter, or one that only says
      archived=false, is an unscoped delete-all and is rejected
      server-side (see services/bulk.py) — a filter must name at least
      one selective key, or archived=true.
    Confirmation tokens (defence in depth behind the UI's type-to-
    confirm dialog): delete needs confirmation="DELETE" in either
    mode; filter-mode archive needs confirmation="ARCHIVE". Ids-mode
    archive needs no token (back-compat with the existing UI/tests).
    An empty call (no ids, no filter) is a no-op returning zero counts
    and needs no token."""
    ids: list[uuid.UUID] = []
    confirmation: Optional[str] = None
    filter: Optional[dict[str, Any]] = None


class ScanPurgeIn(BaseModel):
    older_than_days: Optional[int] = Field(default=None, ge=0)
    status: Optional[str] = None
    archived_only: bool = False


class ArpPurgeIn(BaseModel):
    """1.17.11 (arp-sync-controls-brief.md §4.1): one shared payload
    for the two ARP purge endpoints. Fields that do not apply to an
    endpoint are ignored by it. At least one scope must be present —
    an unscoped purge is a 400 (brief §4.2), never a typed-confirm
    delete-everything."""
    source_id: Optional[str] = None
    older_than_days: Optional[int] = Field(default=None, ge=0)
    stale_only: bool = False
    filter: Optional[dict] = None
    run_ids: Optional[list[str]] = None
    entry_ids: Optional[list[str]] = None


class ReportPurgeIn(BaseModel):
    older_than_days: Optional[int] = Field(default=None, ge=0)
    archived_only: bool = False


class DevicePurgeIn(BaseModel):
    """older_than_days is measured against last_seen."""
    older_than_days: Optional[int] = Field(default=None, ge=0)
    archived_only: bool = False


class FindingPurgeIn(BaseModel):
    older_than_days: Optional[int] = Field(default=None, ge=0)
    severity: Optional[str] = None
    archived_only: bool = False


class NotificationPurgeIn(BaseModel):
    older_than_days: Optional[int] = Field(default=None, ge=0)
    archived_only: bool = False


class LogsPurgeIn(BaseModel):
    """Purge audit_log rows. older_than_days is REQUIRED (ge=1): purging
    logs with no age bound would wipe the whole audit trail."""
    older_than_days: int = Field(ge=1)


# --- WS-C (Alembic 0013): scheduled emailed reports, API keys, webhooks ---

SCHEDULED_REPORT_TIERS = {"executive", "senior", "junior"}
SCHEDULED_REPORT_FORMATS = {"pdf", "csv"}
WEBHOOK_EVENTS = ("scan_completed", "rogue_device", "critical_finding", "pentest_finding")

# 1.12.0 syslog / SIEM: categories a destination can subscribe to
# (mirrors backend.app.models.SYSLOG_CATEGORIES — kept in sync by
# the test asserting both lists are equal).
SYSLOG_CATEGORIES = ("event", "audit", "auth", "config", "scans",
                     "inventory", "users", "system")


class ScheduledReportIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    report_type: str = "inventory"
    # tier / recipients are optional at creation (Alembic 0025): when
    # omitted they default to the OWNER's per-user settings —
    # report_default_tier and report_email (else the owner's account
    # email) — so a scheduled report a user creates is addressed to
    # THEM unless they say otherwise. Explicit values always win.
    tier: Optional[str] = None
    schedule_type: str = "weekly"
    day_of_week: Optional[int] = None  # 0=Mon..6=Sun, weekly only
    day_of_month: Optional[int] = None  # 1..31, monthly only
    recipients: Optional[list[str]] = None
    format: str = "pdf"
    # Sections for this schedule (services.reports.ALL_SECTIONS);
    # None = the owner's per-user report_default_sections, else the
    # type+tier defaults.
    sections: Optional[list[str]] = None
    # Engine scope (1.10.1, Alembic 0028): same meaning as ReportIn —
    # engine slug + run id, given together or not at all. A scheduled
    # report with an engine scope generates that run's content on
    # every run of the schedule.
    engine: Optional[str] = None
    engine_run_id: Optional[uuid.UUID] = None
    # Master Scan scope (1.30.11, Alembic 0048): the master run a
    # master-type schedule reports on. NULL = "latest-master" (the
    # most recent completed master run at run time); a set value
    # pins one run. Refused for non-master types.
    master_run_id: Optional[uuid.UUID] = None

    @field_validator("report_type")
    @classmethod
    def _validate_report_type(cls, v):
        if v not in REPORT_TYPES:
            raise ValueError(f"report_type must be one of {sorted(REPORT_TYPES)}")
        return v

    @field_validator("tier")
    @classmethod
    def _validate_tier(cls, v):
        if v is None:
            return v
        if v not in SCHEDULED_REPORT_TIERS:
            raise ValueError(f"tier must be one of {sorted(SCHEDULED_REPORT_TIERS)}")
        return v

    @field_validator("schedule_type")
    @classmethod
    def _validate_schedule_type(cls, v):
        if v not in ("weekly", "monthly"):
            raise ValueError("schedule_type must be 'weekly' or 'monthly'")
        return v

    @field_validator("format")
    @classmethod
    def _validate_format(cls, v):
        if v.lower() not in SCHEDULED_REPORT_FORMATS:
            raise ValueError(f"format must be one of {sorted(SCHEDULED_REPORT_FORMATS)}")
        return v.lower()

    @field_validator("recipients")
    @classmethod
    def _validate_recipients(cls, v):
        if v is None:
            return v
        bad = [r for r in v if "@" not in str(r)]
        if bad:
            raise ValueError(f"recipients must be email addresses: {bad}")
        return [str(r).strip() for r in v]

    @field_validator("sections")
    @classmethod
    def _validate_sections(cls, v):
        if v is None:
            return v
        from backend.app.services.reports import ALL_SECTIONS
        bad = sorted(set(str(s) for s in v) - set(ALL_SECTIONS))
        if bad:
            raise ValueError(f"sections: unknown section(s) {bad} "
                             f"(valid: {', '.join(ALL_SECTIONS)})")
        return [str(s) for s in v]

    @field_validator("engine")
    @classmethod
    def _validate_engine(cls, v):
        if v is None:
            return v
        from backend.app.engines import ALL_ENGINES
        if v not in ALL_ENGINES:
            raise ValueError(f"engine must be one of {sorted(ALL_ENGINES)}")
        return v

    @model_validator(mode="after")
    def _validate_engine_pair(self):
        if (self.engine is None) != (self.engine_run_id is None):
            raise ValueError("engine and engine_run_id must be given together")
        if self.report_type != "master" and self.master_run_id is not None:
            raise ValueError("master_run_id is only for report_type 'master'")
        if self.report_type == "master" and self.engine is not None:
            raise ValueError("a master schedule takes master_run_id, not an engine scope")
        return self

    @model_validator(mode="after")
    def _validate_day(self):
        if self.schedule_type == "weekly":
            if self.day_of_week is None or not 0 <= self.day_of_week <= 6:
                raise ValueError("weekly reports need day_of_week 0 (Mon) .. 6 (Sun)")
        else:
            if self.day_of_month is None or not 1 <= self.day_of_month <= 31:
                raise ValueError("monthly reports need day_of_month 1..31")
        return self


class ScheduledReportUpdate(BaseModel):
    """Partial update: only provided fields change."""
    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    report_type: Optional[str] = None
    tier: Optional[str] = None
    schedule_type: Optional[str] = None
    day_of_week: Optional[int] = None
    day_of_month: Optional[int] = None
    recipients: Optional[list[str]] = None
    format: Optional[str] = None
    sections: Optional[list[str]] = None
    enabled: Optional[bool] = None
    # Engine scope (1.10.1): engine slug + run id, given together.
    # Clear the scope by sending both as null; sending only one half
    # of the pair is a 400 (validated in the API against the merged row).
    engine: Optional[str] = None
    engine_run_id: Optional[uuid.UUID] = None
    # Master Scan scope (1.30.11): pin one master run, or null for
    # "latest-master".
    master_run_id: Optional[uuid.UUID] = None


class ScheduledReportOut(BaseModel):
    id: uuid.UUID
    name: str
    report_type: str
    tier: str
    schedule_type: str
    day_of_week: Optional[int] = None
    day_of_month: Optional[int] = None
    recipients: list[str] = []
    format: str
    sections: Optional[list[str]] = None
    # Engine scope (1.10.1): the engine slug + run id this schedule
    # covers, or None for a non-engine schedule.
    engine: Optional[str] = None
    engine_run_id: Optional[uuid.UUID] = None
    # Master Scan scope (1.30.11): the pinned master run, or None for
    # "latest-master" (master-type schedules only).
    master_run_id: Optional[uuid.UUID] = None
    enabled: bool
    last_run: Optional[datetime] = None
    last_status: Optional[str] = None
    # The owning user (Alembic 0025: scheduled reports are per-owner;
    # the list endpoint only ever returns the caller's own rows).
    created_by: Optional[uuid.UUID] = None
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class ReportDeliveryOut(BaseModel):
    id: uuid.UUID
    scheduled_report_id: uuid.UUID
    report_id: Optional[uuid.UUID] = None
    sent_at: Optional[datetime] = None
    status: str
    error: Optional[str] = None
    recipients: list[str] = []

    model_config = {"from_attributes": True}


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    scopes: Optional[list[str]] = None  # [] / omitted = owner's full role permissions
    expires_at: Optional[datetime] = None


class ApiKeyOut(BaseModel):
    """What GET /api-keys returns: prefix only, NEVER the hash or the
    full key (the full key exists only in the create response)."""
    id: uuid.UUID
    name: str
    prefix: str
    scopes: list[str] = []
    expires_at: Optional[datetime] = None
    last_used_at: Optional[datetime] = None
    created_at: Optional[datetime] = None
    revoked: bool = False

    model_config = {"from_attributes": True}


class ApiKeyCreatedOut(ApiKeyOut):
    """POST /api-keys response: the ONLY place the full key ever
    appears. The frontend shows it once and cannot fetch it again."""
    api_key: str


class WebhookIn(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    url: str = Field(min_length=1, max_length=2000)
    events: list[str] = Field(min_length=1)
    enabled: bool = True

    @field_validator("events")
    @classmethod
    def _validate_events(cls, v):
        bad = sorted(set(v) - set(WEBHOOK_EVENTS))
        if bad:
            raise ValueError(f"unknown webhook events: {bad} (allowed: {list(WEBHOOK_EVENTS)})")
        return list(dict.fromkeys(v))


class WebhookUpdate(BaseModel):
    """Partial update: only provided fields change. The secret is never
    updatable here — there is no rotate endpoint in v1; delete + create
    a new webhook instead."""
    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    url: Optional[str] = None
    events: Optional[list[str]] = None
    enabled: Optional[bool] = None


class WebhookOut(BaseModel):
    """What GET /webhooks returns: the secret only as a masked prefix
    (first 4 chars + '…'), never in full."""
    id: uuid.UUID
    name: str
    url: str
    events: list[str] = []
    secret_prefix: str = ""
    enabled: bool
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class WebhookCreatedOut(WebhookOut):
    """POST /webhooks response: the ONLY place the full secret ever
    appears. The frontend shows it once and cannot fetch it again."""
    secret: str


class WebhookDeliveryOut(BaseModel):
    id: uuid.UUID
    webhook_id: uuid.UUID
    event: str
    status_code: Optional[int] = None
    response: Optional[str] = None
    attempts: int = 1
    created_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


# --- 1.12.0 syslog / SIEM streaming (Alembic 0032) ---

class SyslogDestinationIn(BaseModel):
    """POST /syslog/destinations body. `host` is a hostname or IP —
    never a URL (syslog has no scheme). `channels` is ["events",
    "audit"] (either or both); `categories` is a list drawn from
    SYSLOG_CATEGORIES, empty = all. `tls_ca_cert` is a PEM bundle
    for tls_verify=verify_custom_ca; it is masked on read, never
    returned in full."""
    name: str = Field(min_length=1, max_length=255)
    host: str = Field(min_length=1, max_length=255)
    port: int = Field(default=514, ge=1, le=65535)
    protocol: str = "tcp"
    format: str = "rfc5424"
    facility: int = Field(default=16, ge=16, le=23)
    tls_verify: str = "verify"
    tls_ca_cert: Optional[str] = None
    channels: list[str] = Field(default_factory=lambda: ["events", "audit"])
    categories: list[str] = Field(default_factory=list)
    enabled: bool = True

    @field_validator("protocol")
    @classmethod
    def _validate_protocol(cls, v):
        if v not in ("udp", "tcp", "tls"):
            raise ValueError("protocol must be udp, tcp or tls")
        return v

    @field_validator("format")
    @classmethod
    def _validate_format(cls, v):
        if v not in ("rfc3164", "rfc5424", "cef", "json"):
            raise ValueError("format must be rfc3164, rfc5424, cef or json")
        return v

    @field_validator("tls_verify")
    @classmethod
    def _validate_tls(cls, v):
        if v not in ("verify", "verify_custom_ca", "insecure"):
            raise ValueError("tls_verify must be verify, verify_custom_ca or insecure")
        return v

    @field_validator("channels")
    @classmethod
    def _validate_channels(cls, v):
        bad = sorted(set(v) - {"events", "audit"})
        if bad:
            raise ValueError(f"unknown syslog channels: {bad}")
        if not v:
            raise ValueError("channels must not be empty")
        return list(dict.fromkeys(v))

    @field_validator("categories")
    @classmethod
    def _validate_categories(cls, v):
        bad = sorted(set(v) - set(SYSLOG_CATEGORIES))
        if bad:
            raise ValueError(f"unknown syslog categories: {bad} "
                             f"(allowed: {list(SYSLOG_CATEGORIES)})")
        return list(dict.fromkeys(v))


class SyslogDestinationUpdate(BaseModel):
    """Partial update: only provided fields change. tls_ca_cert is
    only overwritten with a non-empty, non-masked value (same
    convention as the other stored secrets)."""
    name: Optional[str] = Field(default=None, min_length=1, max_length=255)
    host: Optional[str] = Field(default=None, min_length=1, max_length=255)
    port: Optional[int] = Field(default=None, ge=1, le=65535)
    protocol: Optional[str] = None
    format: Optional[str] = None
    facility: Optional[int] = Field(default=None, ge=16, le=23)
    tls_verify: Optional[str] = None
    tls_ca_cert: Optional[str] = None
    channels: Optional[list[str]] = None
    categories: Optional[list[str]] = None
    enabled: Optional[bool] = None


class SyslogDestinationOut(BaseModel):
    """What GET /syslog/destinations returns: the CA bundle only as
    a masked flag (has_ca_cert), never in full."""
    id: uuid.UUID
    name: str
    host: str
    port: int
    protocol: str
    format: str
    facility: int
    tls_verify: str
    has_ca_cert: bool = False
    channels: list[str] = []
    categories: list[str] = []
    enabled: bool
    created_at: Optional[datetime] = None
    status: Optional[dict] = None

    model_config = {"from_attributes": True}


class SyslogDeliveryOut(BaseModel):
    id: uuid.UUID
    destination_id: uuid.UUID
    event: str
    format: Optional[str] = None
    transport: Optional[str] = None
    status: str = "queued"
    attempts: int = 0
    error: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


# --- WS-D (Alembic 0014): external exposure checks ---

class ExposureCheckIn(BaseModel):
    """POST /exposure/check body. `ports`: the user's explicit list
    (omitted/empty = check the ports MosNIC already knows are open on
    the LAN). `ip`/`host`: accepted only so a request naming an
    address can be REJECTED 400 unless it IS the looked-up public IP
    (see api/v1/exposure.py) — the check never targets anything else."""
    ports: Optional[list[int]] = None
    ip: Optional[str] = None
    host: Optional[str] = None


class ExposurePortResult(BaseModel):
    port: int
    protocol: str = "tcp"
    reachable: bool
    known_on_lan: bool = False
    risky: bool = False
    service: Optional[str] = None


class ExposureCheckOut(BaseModel):
    public_ip: str
    checked_at: datetime
    results: list[ExposurePortResult] = []
    warnings: list[str] = []
    caveat: str


class ExposureLatestOut(BaseModel):
    """GET /exposure: the latest stored check (if any) plus the
    current public IP looked up live (best-effort). has_check False
    means no check has ever run — results is then empty."""
    public_ip: Optional[str] = None
    checked_at: Optional[datetime] = None
    results: list[ExposurePortResult] = []
    warnings: list[str] = []
    caveat: str = ""
    has_check: bool = False


# --- Scan-list upload + external watchlist (2026-11-28, SCAN-INPUT) ------

class WatchlistRejectedLine(BaseModel):
    """One rejected line from an uploaded list / watchlist: the 1-based
    line number, the token as written, and the scope engine's reason."""
    line: int
    input: str
    reason: str


class TargetListResult(BaseModel):
    """Shared result of validating a target list (upload + watchlist
    refresh). `accepted` are the targets that passed the SAME scope
    rules as typed targets; `total_hosts` counts accepted targets
    only; `allowed` is False when anything was rejected or the host
    cap is exceeded. `requires_public_confirmation` is always False
    (public checks removed 2026-11-29)."""
    accepted: list[str] = []
    rejected: list[WatchlistRejectedLine] = []
    total_hosts: int = 0
    requires_public_confirmation: bool = False
    allowed: bool = False
    errors: list[str] = []
    over_limit: bool = False


class ScanListUploadOut(TargetListResult):
    filename: str = ""
    lines_read: int = 0


class WatchlistRefreshIn(BaseModel):
    """POST /watchlist/refresh body. source: auto (URL if set, else
    file), url, or file. public_confirmed is accepted and ignored
    (public checks removed 2026-11-29)."""
    source: str = "auto"
    public_confirmed: bool = False

    @field_validator("source")
    @classmethod
    def _validate_source(cls, v):
        if v not in ("auto", "url", "file"):
            raise ValueError("source must be 'auto', 'url' or 'file'")
        return v


class WatchlistRefreshOut(TargetListResult):
    source: str = ""
    fetched_at: Optional[str] = None
    lines_read: int = 0
    success: bool = True


class WatchlistStatusOut(BaseModel):
    """GET /watchlist: configured sources + last-fetch metadata + the
    cached last validated accepted targets (no re-fetch on read)."""
    url: str = ""
    file_path: str = ""
    last_source: str = ""
    last_fetched: Optional[str] = None
    last_accepted: int = 0
    last_rejected: int = 0
    last_error: str = ""
    targets: list[str] = []
