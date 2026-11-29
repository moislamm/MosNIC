"""Customisable roles (RBAC) — the permission catalogue, the four
built-in roles, and the FastAPI dependencies that enforce them.

Design notes (see also backend/app/models.py Role):
- Role names and permissions are plain strings — NEVER a Postgres ENUM
  (the 0002 enum-label trap: SQLAlchemy Enum stores member NAMES, so
  adding values 500s inserts).
- Permissions are resolved from the DATABASE on every request
  (require_permission re-reads the caller's Role row and refreshes it),
  never from the JWT — the token carries only the username, so a role
  change applies to the very next request without re-login.
- The catalogue below is the fixed contract the frontend builds
  against (34 keys), PLUS two keys adopted from the WS-C API-keys work
  (auth.py KNOWN_PERMISSIONS): reports.schedule and integrations.manage.
  No contract key preserves the old ADMIN + NETWORK_ADMIN access level
  for scheduled reports / webhooks management, so they are adopted here
  as senior-level permissions (senior, manager and superadmin hold
  them); the frontend fallback catalogue should gain them too.
"""
from __future__ import annotations

from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session

from .database import get_db
from .models import Role, User

# Old role names -> new role names (Alembic 000X migration mapping).
# Used by the Users API (legacy `role` field), RADIUS, and settings
# validation. The only place old role names may still appear in app code.
LEGACY_ROLE_MAP = {
    "admin": "superadmin",
    "network_admin": "senior",
    "readonly": "junior",
}

# Permission catalogue: ordered groups of {key, label, description}.
# Labels are the fixed contract wording; descriptions are short
# explanations shown in the role editor.
PERMISSION_GROUPS = [
    {
        "group": "Dashboard & System",
        "permissions": [
            {"key": "dashboard.view", "label": "View the dashboard",
             "description": "See dashboard statistics and recent activity."},
            {"key": "system.view", "label": "View system health and status",
             "description": "See system health, disk, CPU and memory."},
            {"key": "audit.view", "label": "View the audit log",
             "description": "Read the audit log of who did what and when."},
        ],
    },
    {
        "group": "Scans",
        "permissions": [
            {"key": "scans.view", "label": "View scans and scan history",
             "description": "List scans and view scan details and output."},
            {"key": "scans.create", "label": "Start new scans",
             "description": "Create and start new network scans."},
            {"key": "scans.cancel", "label": "Cancel a running scan",
             "description": "Cancel a pending or running scan."},
            {"key": "scans.restart", "label": "Restart a finished scan",
             "description": "Re-run a finished, failed or cancelled scan."},
            {"key": "scans.archive", "label": "Archive scans",
             "description": "Archive (and restore) scans."},
            {"key": "scans.delete", "label": "Delete scans",
             "description": "Permanently delete scans."},
            {"key": "scans.purge", "label": "Purge old scans in bulk",
             "description": "Bulk-purge scans by age or status."},
        ],
    },
    {
        "group": "Inventory",
        "permissions": [
            {"key": "inventory.view", "label": "View devices, ports and services",
             "description": "Browse the device inventory, ports and services."},
            {"key": "inventory.edit", "label": "Edit device notes and tags",
             "description": "Change a device's notes and tags."},
            {"key": "inventory.rescan", "label": "Rescan a device",
             "description": "Re-scan a single device from the inventory."},
            {"key": "inventory.archive", "label": "Archive devices",
             "description": "Archive (and restore) devices."},
            {"key": "inventory.delete", "label": "Delete devices",
             "description": "Permanently delete devices."},
        ],
    },
    {
        "group": "Vulnerabilities & pen testing",
        "permissions": [
            {"key": "findings.view", "label": "View vulnerability findings",
             "description": "Browse vulnerability findings from all tools."},
            {"key": "vuln.run", "label": "Run vulnerability scans (Nuclei and Nmap scripts)",
             "description": "Run Nuclei / NSE vulnerability scan stages."},
            {"key": "pentest.zap", "label": "Run web pen tests (OWASP ZAP)",
             "description": "Run OWASP ZAP web scans as part of a scan."},
            {"key": "pentest.metasploit.check", "label": "Run Metasploit safe checks",
             "description": "Run Metasploit check-only (auxiliary) modules."},
            {"key": "pentest.metasploit.prove", "label": "Run Metasploit prove-it tests",
             "description": "Run Metasploit prove-it exploits (non-destructive, needs confirmation)."},
            {"key": "pentest.metasploit.full", "label": "Run full Metasploit exploitation",
             "description": "Run full Metasploit exploitation (needs confirmation)."},
        ],
    },
    {
        "group": "Reports",
        "permissions": [
            {"key": "reports.view", "label": "View reports",
             "description": "List reports and download generated files."},
            {"key": "reports.generate", "label": "Generate reports (PDF and CSV)",
             "description": "Generate new PDF / CSV reports."},
            {"key": "reports.archive", "label": "Archive reports",
             "description": "Archive (and restore) reports."},
            {"key": "reports.delete", "label": "Delete reports",
             "description": "Permanently delete reports."},
            {"key": "reports.schedule", "label": "Schedule recurring reports",
             "description": "Create and manage scheduled emailed reports."},
        ],
    },
    {
        "group": "Integrations",
        "permissions": [
            {"key": "integrations.manage", "label": "Manage integrations (webhooks)",
             "description": "Create and manage webhooks and other integrations."},
        ],
    },
    {
        "group": "Schedules & profiles",
        "permissions": [
            {"key": "schedules.manage", "label": "Manage scheduled scans",
             "description": "Create, edit, delete and run scheduled scans."},
            {"key": "profiles.manage", "label": "Manage scan profiles",
             "description": "Create, edit and delete scan profiles."},
        ],
    },
    {
        "group": "Notifications",
        "permissions": [
            {"key": "notifications.manage", "label": "Manage notification settings",
             "description": "Manage notification settings and send test notifications."},
        ],
    },
    {
        "group": "Settings",
        "permissions": [
            {"key": "settings.view", "label": "View settings",
             "description": "Read application settings (secrets stay masked)."},
            {"key": "settings.edit", "label": "Change settings (including RADIUS and email)",
             "description": "Change application settings, including RADIUS and email."},
        ],
    },
    {
        "group": "Users & roles",
        "permissions": [
            {"key": "users.view", "label": "View users",
             "description": "List users and view user details."},
            {"key": "users.manage", "label": "Manage users (create, edit, delete)",
             "description": "Create, edit, delete users and change their roles."},
            {"key": "roles.manage", "label": "Manage roles and permissions",
             "description": "Create, edit and delete roles and their permissions."},
            {"key": "purge.run", "label": "Purge data in bulk (admin action)",
             "description": "Bulk-purge devices, reports, findings and audit logs."},
        ],
    },
]

ALL_PERMISSIONS: list[str] = [
    p["key"] for g in PERMISSION_GROUPS for p in g["permissions"]
]

PERMISSION_LABELS: dict[str, str] = {
    p["key"]: p["label"] for g in PERMISSION_GROUPS for p in g["permissions"]
}

# Default permission sets for the four built-in roles. senior/manager
# are defined as junior/senior plus the listed extras, mirroring the
# contract; superadmin is every permission in the catalogue.
_JUNIOR = [
    "dashboard.view", "system.view", "scans.view", "scans.create",
    "scans.cancel", "findings.view", "reports.view", "reports.generate",
    "inventory.view",
]
_SENIOR_EXTRA = [
    "scans.restart", "scans.archive", "scans.delete", "inventory.edit",
    "inventory.rescan", "inventory.archive", "reports.archive", "vuln.run",
    "pentest.zap", "pentest.metasploit.check", "schedules.manage",
    "profiles.manage", "reports.schedule", "integrations.manage",
]
_MANAGER_EXTRA = [
    "reports.delete", "inventory.delete", "notifications.manage",
    "users.view", "users.manage", "purge.run", "scans.purge",
    "pentest.metasploit.prove", "pentest.metasploit.full", "settings.view",
]

BASE_ROLES: dict[str, dict] = {
    "junior": {
        "description": "Junior operator — view the dashboard and inventory, "
                       "run basic scans, view findings and generate reports.",
        "permissions": list(_JUNIOR),
    },
    "senior": {
        "description": "Senior operator — everything a junior can do, plus "
                       "managing scans, inventory, schedules, profiles and "
                       "vulnerability scans.",
        "permissions": list(_JUNIOR) + list(_SENIOR_EXTRA),
    },
    "manager": {
        "description": "Manager — everything a senior can do, plus user "
                       "management, purge actions and the advanced "
                       "Metasploit tiers.",
        "permissions": list(_JUNIOR) + list(_SENIOR_EXTRA) + list(_MANAGER_EXTRA),
    },
    "superadmin": {
        "description": "Super admin — every permission, including settings "
                       "and role management.",
        "permissions": list(ALL_PERMISSIONS),
    },
}

# Sanity: the default sets must only reference catalogue keys.
for _name, _spec in BASE_ROLES.items():
    _unknown = sorted(set(_spec["permissions"]) - set(ALL_PERMISSIONS))
    assert not _unknown, f"role {_name} references unknown permissions: {_unknown}"


def canonical_role_name(name: str | None) -> str | None:
    """Map a role name to its current (post-RBAC) name: legacy names are
    translated, current built-in names pass through unchanged. Returns
    None for anything else (callers decide the fallback)."""
    if not name:
        return None
    name = str(name).strip()
    if name in LEGACY_ROLE_MAP:
        return LEGACY_ROLE_MAP[name]
    if name in BASE_ROLES:
        return name
    return None


def user_permissions(user: User | None) -> list[str]:
    """The permission keys granted to a user via their current role
    (empty when the user has no role). Reads the loaded relationship;
    use require_permission / refresh_role_permissions for a guaranteed
    fresh DB read inside a request."""
    if user is None:
        return []
    role = getattr(user, "role", None)
    if role is None:
        return []
    return list(getattr(role, "permissions", None) or [])


def has_permission(user: User | None, key: str) -> bool:
    """True when the user's current role grants `key`."""
    return key in user_permissions(user)


def refresh_role_permissions(db: Session, user: User) -> list[str]:
    """Re-read the user's Role row from the DB (bypassing any cached
    relationship) and return its current permissions. This is what
    makes role changes apply immediately, without re-login."""
    if not getattr(user, "role_id", None):
        return []
    role = db.query(Role).filter(Role.id == user.role_id).first()
    if role is None:
        return []
    db.refresh(role)
    return list(role.permissions or [])


def require_permission(*keys: str, any_of: bool = False, scope: str | None = None):
    """FastAPI dependency: the caller must hold the given permission(s).

    All keys are required by default; pass any_of=True to accept any
    one of them. The 403 names the missing permission, e.g.
    "Requires permission 'scans.delete'". The Role row is re-read and
    refreshed from the DB on every request, so role edits apply
    immediately (the JWT carries only the username, never permissions).

    `scope` is for the WS-C API-key model only: when the caller
    authenticated with an API key, the key must additionally carry that
    scope (e.g. "reports.schedule" / "integrations.manage"). JWT
    callers are never scope-checked. Only the routers that used the
    old role-plus-scope helper pass a scope.
    """
    unknown = [k for k in keys if k not in ALL_PERMISSIONS]
    if unknown:
        raise ValueError(f"require_permission: unknown permission key(s): {unknown}")
    if not keys:
        raise ValueError("require_permission: at least one permission key is required")
    if scope is not None and scope not in ALL_PERMISSIONS:
        raise ValueError(f"require_permission: unknown scope: {scope!r}")

    # Local import: auth.py imports this module's catalogue at its top
    # level (KNOWN_PERMISSIONS), so importing get_current_user here
    # would be a cycle.
    from .auth import get_current_user

    def _dep(db: Session = Depends(get_db),
             user: User = Depends(get_current_user)) -> User:
        granted = set(refresh_role_permissions(db, user))
        missing = [k for k in keys if k not in granted]
        if any_of:
            if len(missing) == len(keys):
                detail = " or ".join(f"'{k}'" for k in keys)
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                    detail=f"Requires permission {detail}")
        elif missing:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail=f"Requires permission '{missing[0]}'")
        scopes = getattr(user, "_api_key_scopes", None)
        if scopes is not None and scope is not None and scope not in scopes:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail=f"API key lacks required scope: {scope}")
        return user

    return _dep


def require_any_permission(*keys: str):
    """FastAPI dependency: the caller must hold at least one of `keys`."""
    return require_permission(*keys, any_of=True)


def ensure_builtin_roles(db: Session) -> int:
    """Insert any missing built-in role (junior/senior/manager/
    superadmin) with its default permission set. Existing roles are
    never overwritten — an admin's edits to a built-in role survive a
    restart. Called from main.py startup (fresh-install create_all
    path) and defensively wherever a role is looked up by name.
    Returns the number of roles inserted."""
    inserted = 0
    for name, spec in BASE_ROLES.items():
        existing = db.query(Role).filter(Role.name == name).first()
        if existing is None:
            db.add(Role(name=name, description=spec["description"],
                        is_builtin=True, permissions=list(spec["permissions"])))
            inserted += 1
    if inserted:
        db.commit()
    return inserted


def get_role_by_name(db: Session, name: str) -> Role | None:
    """Look a role up by (current) name, seeding the built-ins first
    when the name is a built-in that is missing. Returns None when no
    such role exists (e.g. a deleted custom role)."""
    role = db.query(Role).filter(Role.name == name).first()
    if role is None and name in BASE_ROLES:
        ensure_builtin_roles(db)
        role = db.query(Role).filter(Role.name == name).first()
    return role
