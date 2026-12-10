"""Per-user settings (Alembic 0025).

The global ``settings`` table stays system-level (superadmin-only):
SMTP server config, the Telegram bot token, scanning scope, RADIUS,
roles, backups/updates. This module is the per-user counterpart: one
``user_settings`` row per (user, key), readable/writable only by that
user — see api/v1/my_settings.py, which enforces ownership (even a
superadmin gets 403 on another user's rows).

Keys and defaults (effective value = stored row, else the default
below; report_email defaults to the user's own account email):
  telegram_chat_id        "" — the user's own Telegram chat id; the
                          bot token is the SYSTEM setting
                          telegram_bot_token, never per-user.
  telegram_enabled        "true" — per-user Telegram kill-switch.
  notifications_enabled   "true" — per-user kill-switch; when false,
                          the dispatcher skips that user's rows.
  report_email            "" (= user's account email) — default
                          recipient for the user's scheduled reports.
  report_default_tier     "senior" — default tier for reports the
                          user schedules (executive|senior|junior).
  report_default_sections "[]" — JSON list of report section names
                          (services.reports.ALL_SECTIONS); [] = the
                          type+tier defaults.
  netbox_url              "" — the user's own NetBox base URL.
  netbox_token            "" — the user's own NetBox API token.
  theme                   "mosnic-current" — the user's named UI
                          theme (1.27.0; frontend/src/theme.ts
                          THEME_IDS). Written by the Appearance
                          picker and the header light/dark toggle.
  topology_icon_set       "standard" — the user's topology stencil
                          set (standard|cisco|graphic; theme.ts
                          ICON_SETS). Written by the Appearance
                          picker alongside `theme`.
  cve_watch_last_read     "" — when the user last read the CVE watch
                          feed (ISO-8601 UTC; 1.30.13). Written by
                          POST /ioc/cve-watch/read.
  cve_watch_filter_defaults "" — the user's saved CVE watch filter
                          defaults as JSON (1.35.6). Written by
                          PUT /ioc/cve-watch/filter-defaults.
  topology_display_defaults JSON — flexible Topology labels,
                          badges, layers, colour/group dimensions,
                          filters and presets (1.35.11). Validated by
                          services.topology_display; presentation only.
  topology_map_defaults   JSON {"range_preset": "today",
                          "min_bytes": 1048576} — the topology map's
                          saved default range + minimum-traffic
                          threshold (1.30.14). Written by
                          POST /topology/map/defaults; defaults are
                          implicit, bad stored values drop back to
                          them (parse_topology_map_defaults).
                          SECRET: same pattern as the global
                          smtp_password / radius_secret / netbox_token
                          — stored as-is, never returned by GET
                          (shown as "********"), PUT keeps the stored
                          value when sent the mask or "".

Resolution order for NetBox (services/netbox.load_netbox_config):
per-user rows > global settings rows > env vars. The global rows are
the system default for users who never connected their own NetBox.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from ..models import Setting, UserSetting
from .dashboard_widgets import default_layout

MASKED_SECRET = "********"

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Report tiers / sections are validated against the report service's
# own vocabularies so a per-user default can never name a tier or
# section the generator does not understand.
REPORT_TIERS = ("executive", "senior", "junior")

# Appearance vocabularies — mirror frontend/src/theme.ts (THEME_IDS /
# ICON_SETS) exactly; a value outside these is a 400, never stored.
THEME_IDS = ("mosnic-current", "midnight-teal", "daylight",
             "graphite-violet")
DEFAULT_THEME = "mosnic-current"
TOPOLOGY_ICON_SETS = ("standard", "cisco", "graphic")
DEFAULT_TOPOLOGY_ICON_SET = "standard"

USER_SETTING_KEYS = (
    "telegram_chat_id",
    "telegram_enabled",
    "notifications_enabled",
    "report_email",
    "report_default_tier",
    "report_default_sections",
    "netbox_url",
    "netbox_token",
    # Dashboard widgets + range (Alembic 0033, 1.13.0): one layout
    # object (hidden + sizes + labels), the user's own custom widgets,
    # and the per-user date range. Validated in validate_user_setting
    # against the widget registry (§2.1/§7.1).
    "dashboard_layout",
    "dashboard_custom_widgets",
    "dashboard_range",
    # Dashboard tabs (1.17.7, multi-dashboard-tabs-brief.md): which
    # tab is active, each engine tab's own layout + range, and the
    # last-seen timestamp per tab (for the unread-critical badge).
    # No migration — one more per-user key, validated the same way.
    "dashboard_tabs",
    # Columns per breakpoint (1.17.4, brief §3.3): how many grid
    # columns the card grid uses on a wide screen, a tablet and a
    # phone. Validated in validate_user_setting, 1–12 each.
    "dashboard_columns",
    # Columns per dashboard page (1.26.0): the desktop column count
    # for one tab, {"global": 6, "nmap": 4, ...} — the choice is made
    # on the page itself, so it lives per tab, not per breakpoint.
    # Tablet/phone keep the dashboard_columns values; a tab with no
    # entry here falls back to dashboard_columns.desktop. Validated
    # in validate_user_setting: an unknown tab or a bad count is
    # dropped, never a whole-save 400.
    "dashboard_columns_by_tab",
    # Inventory columns (1.17.12, inventory-columns-brief.md §3):
    # the user's chosen columns in display order, {"columns": [...]}.
    # Validated in validate_user_setting against the column registry.
    "inventory_columns",
    # Appearance (1.27.0): the named UI theme + topology stencil set.
    # The frontend has PUT these to /my-settings since 1.27.0, but they
    # were missing from this allowlist, so every save 400'd as an
    # "unknown per-user setting key" (fixed 1.35.7). Validated against
    # THEME_IDS / TOPOLOGY_ICON_SETS below, mirroring theme.ts.
    "theme",
    "topology_icon_set",
    # CVE watch read state (1.30.13): the user's feed last-read
    # timestamp, for the unread badge. No migration — one more
    # per-user key, validated as an ISO-8601 timestamp below.
    "cve_watch_last_read",
    "cve_watch_selection",
    # CVE watch saved filter defaults (1.35.6): written by
    # PUT /ioc/cve-watch/filter-defaults; listed here too so GET
    # /my-settings returns it and a whole-object PUT echo cannot 400.
    "cve_watch_filter_defaults",
    # Topology map defaults (1.30.14, topology-map-brief.md D9): the
    # saved default time range + minimum-traffic threshold for the
    # map view. No migration — one more per-user key; bad values are
    # dropped to the defaults, never a whole-save 400.
    "topology_map_defaults",
    # Flexible Topology display (1.35.11): labels/badges/layers,
    # colour/group dimensions, filters and presets. No migration.
    "topology_display_defaults",
)

# Topology map saved defaults (1.30.14): range preset + minimum
# traffic threshold in bytes. The threshold default (1 MiB) hides the
# long tail of tiny flows so the map stays readable (brief D9).
TOPOLOGY_MAP_RANGE_PRESETS = ("today", "7d", "30d", "all")
TOPOLOGY_MAP_DEFAULTS = {"range_preset": "today", "min_bytes": 1048576}
TOPOLOGY_MAP_MAX_MIN_BYTES = 2 ** 40


def parse_topology_map_defaults(value) -> dict:
    """Effective topology-map defaults from a stored value (JSON
    string, dict, or anything else). A bad preset or threshold drops
    back to the default for that field only; unknown keys are
    dropped. Never raises — a corrupt stored row must not break the
    map."""
    raw = value
    if isinstance(raw, str):
        try:
            raw = json.loads(raw) if raw.strip() else {}
        except ValueError:
            raw = {}
    if not isinstance(raw, dict):
        raw = {}
    preset = raw.get("range_preset")
    if preset not in TOPOLOGY_MAP_RANGE_PRESETS:
        preset = TOPOLOGY_MAP_DEFAULTS["range_preset"]
    min_bytes = raw.get("min_bytes")
    if (isinstance(min_bytes, bool) or not isinstance(min_bytes, int)
            or min_bytes < 0 or min_bytes > TOPOLOGY_MAP_MAX_MIN_BYTES):
        min_bytes = TOPOLOGY_MAP_DEFAULTS["min_bytes"]
    return {"range_preset": preset, "min_bytes": min_bytes}

# Secrets among the per-user keys: never returned by GET, kept on a
# masked/empty PUT (same convention as the global secrets).
SECRET_KEYS = frozenset({"netbox_token"})


def _default(key: str, user=None) -> str:
    if key == "telegram_enabled":
        return "true"
    if key == "notifications_enabled":
        return "true"
    if key == "report_email":
        return (getattr(user, "email", None) or "") if user is not None else ""
    if key == "report_default_tier":
        return "senior"
    if key == "report_default_sections":
        return "[]"
    if key == "dashboard_layout":
        # 1.15.0 (§2.6): the empty default — every registered widget
        # hidden. Computed from the registry at runtime, so a 35th
        # widget stays hidden for no-row users too.
        return json.dumps(default_layout(), sort_keys=True)
    if key == "dashboard_custom_widgets":
        return "[]"
    if key == "dashboard_range":
        return '{"from": null, "preset": "24h", "to": null}'
    if key == "dashboard_tabs":
        # 1.17.7: Global active, no per-tab entries yet (every tab
        # starts EMPTY), nothing seen yet.
        return '{"active": "global", "seen": {}, "tabs": {}}'
    if key == "dashboard_columns":
        # 1.17.4 (§3.3): the card grid is 6 columns wide on a desktop,
        # 3 on a tablet, 1 on a phone unless the user changed it.
        return '{"desktop": 6, "phone": 1, "tablet": 3}'
    if key == "dashboard_columns_by_tab":
        # 1.26.0: no per-tab override yet — every tab uses
        # dashboard_columns.desktop.
        return '{}'
    if key == "inventory_columns":
        # 1.17.12 (§2/D14): today's 11 columns mapped through the
        # `mac` split — the default renders identically to today.
        from .inventory_columns import default_columns
        return json.dumps({"columns": default_columns()}, sort_keys=True)
    if key in ("theme", "topology_icon_set"):
        # Unset serialises as "" (not the effective default) so the
        # frontend can tell "never saved" from an explicit choice and
        # keep the browser's local appearance instead of overriding
        # it with mosnic-current/standard on login. The frontend's
        # normaliseTheme/normaliseIconSet supply the defaults.
        return ""
    if key == "cve_watch_selection":
        return '{"catalogue": [], "configured": false, "custom": []}'
    if key == "topology_map_defaults":
        return json.dumps(TOPOLOGY_MAP_DEFAULTS, sort_keys=True)
    if key == "topology_display_defaults":
        from .topology_display import TOPOLOGY_DISPLAY_DEFAULTS
        return json.dumps(TOPOLOGY_DISPLAY_DEFAULTS, sort_keys=True)
    return ""


def get_user_setting(db: Session | None, user_id, key: str, user=None) -> str:
    """Effective value for one per-user key: stored row, else default."""
    if db is not None and user_id is not None:
        try:
            row = (db.query(UserSetting)
                   .filter(UserSetting.user_id == user_id,
                           UserSetting.key == key).first())
            if row is not None and row.value is not None:
                return row.value
        except Exception:
            pass
    return _default(key, user)


def get_user_settings(db: Session | None, user) -> dict:
    """All per-user keys for `user`, defaults merged over stored rows.
    Secrets are returned masked (or "" when nothing is stored)."""
    out = {k: _default(k, user) for k in USER_SETTING_KEYS}
    if db is not None and user is not None:
        try:
            rows = (db.query(UserSetting)
                    .filter(UserSetting.user_id == user.id).all())
            for r in rows:
                if r.key in out and r.value is not None:
                    out[r.key] = r.value
        except Exception:
            pass
    for k in SECRET_KEYS:
        out[k] = MASKED_SECRET if out.get(k) else ""
    return out


def load_telegram_bot_token(db: Session | None = None, rows: dict | None = None) -> str:
    """The SYSTEM Telegram bot token: settings row telegram_bot_token,
    env TELEGRAM_BOT_TOKEN as fallback. Per-user rows never hold a bot
    token (the API rejects one in a notification row's config)."""
    if rows is not None:
        if rows.get("telegram_bot_token"):
            return rows["telegram_bot_token"]
    elif db is not None:
        try:
            row = (db.query(Setting)
                   .filter(Setting.key == "telegram_bot_token").first())
            if row is not None and row.value:
                return row.value
        except Exception:
            pass
    return (os.environ.get("TELEGRAM_BOT_TOKEN") or "").strip()


def resolve_telegram(db: Session | None, config: dict | None,
                     user_id=None) -> tuple[str | None, str | None]:
    """(bot_token, chat_id) for a Telegram delivery.

    Token: a real (unmasked) bot_token in the row's config — legacy
    rows written before 0025 still carry one — else the system bot
    token. Chat: the row's config chat_id, else the row owner's
    per-user telegram_chat_id. Either may be None (caller skips).
    """
    cfg = config or {}
    token = cfg.get("bot_token")
    if not token or token == MASKED_SECRET:
        token = None
    if not token:
        token = load_telegram_bot_token(db) or None
    chat = cfg.get("chat_id") or None
    if not chat and user_id is not None:
        chat = get_user_setting(db, user_id, "telegram_chat_id") or None
    return token, (str(chat) if chat is not None else None)


def validate_user_setting(key: str, value, user=None, permissions=None) -> str:
    """Validate one per-user value; returns the canonical string to
    store. Raises ValueError on any bad value (the API turns it into
    a 400). `permissions` is the caller's permission keys (used only
    by dashboard_layout's save-time gating, §7.1); when omitted it is
    read from the user's role."""
    if key not in USER_SETTING_KEYS:
        raise ValueError(f"Unknown per-user setting: {key!r}")
    if key in ("dashboard_layout", "dashboard_custom_widgets", "dashboard_range",
               "dashboard_tabs"):
        # Late import: the widget registry is the authority, and
        # importing it here avoids a module-level cycle.
        from .dashboard_widgets import (
            validate_custom_widgets, validate_dashboard_tabs,
            validate_layout, validate_range)
        if key == "dashboard_layout":
            if permissions is None:
                permissions = list(getattr(getattr(user, "role", None),
                                           "permissions", None) or [])
            return validate_layout(value, permissions)
        if key == "dashboard_custom_widgets":
            return validate_custom_widgets(value)
        if key == "dashboard_tabs":
            if permissions is None:
                permissions = list(getattr(getattr(user, "role", None),
                                           "permissions", None) or [])
            return validate_dashboard_tabs(value, permissions)
        return validate_range(value)
    if key == "dashboard_columns":
        # 1.17.4 (§3.3): {desktop, tablet, phone}, each 1–12. A bad
        # value is a 400 naming the range — never silently clamped.
        raw = value
        if isinstance(raw, str):
            try:
                raw = json.loads(raw) if raw.strip() else {}
            except ValueError:
                raise ValueError(
                    "dashboard_columns must be an object of desktop/tablet/phone to a column count")
        if not isinstance(raw, dict):
            raise ValueError(
                "dashboard_columns must be an object of desktop/tablet/phone to a column count")
        unknown = sorted(set(raw) - {"desktop", "tablet", "phone"})
        if unknown:
            raise ValueError(
                f"dashboard_columns has unknown field(s): {', '.join(unknown)} "
                f"(allowed: desktop, tablet, phone)")
        defaults = {"desktop": 6, "tablet": 3, "phone": 1}
        out = {}
        for bp, default in defaults.items():
            v = raw.get(bp, default)
            if isinstance(v, bool) or not isinstance(v, int):
                raise ValueError(
                    f"dashboard_columns.{bp} must be a whole number from 1 to 12")
            if v < 1 or v > 12:
                raise ValueError(
                    f"dashboard_columns.{bp} must be from 1 to 12 (got {v})")
            out[bp] = v
        return json.dumps(out, sort_keys=True)
    if key == "dashboard_columns_by_tab":
        # 1.26.0: {"global": 6, "nmap": 4, ...} — one desktop column
        # count per dashboard tab. Unlike dashboard_columns, a bad
        # entry is DROPPED, never a whole-save 400 (the layout rule):
        # an unknown tab slug or a count outside 1–12 simply does not
        # survive, and that tab falls back to dashboard_columns.
        # A non-object top level is still a 400 — that is a broken
        # client, not a bad value.
        raw = value
        if isinstance(raw, str):
            try:
                raw = json.loads(raw) if raw.strip() else {}
            except ValueError:
                raise ValueError(
                    "dashboard_columns_by_tab must be an object of "
                    "dashboard tab to a column count")
        if not isinstance(raw, dict):
            raise ValueError(
                "dashboard_columns_by_tab must be an object of "
                "dashboard tab to a column count")
        from .dashboard_widgets import TAB_ORDER
        known = {"global", *TAB_ORDER}
        out = {}
        for slug, v in raw.items():
            if slug not in known:
                continue
            if isinstance(v, bool) or not isinstance(v, int):
                continue
            if v < 1 or v > 12:
                continue
            out[slug] = v
        return json.dumps(out, sort_keys=True)
    if key == "inventory_columns":
        # 1.17.12 (§3.1): {"columns": [...]} in display order,
        # validated against the column registry — one validation path,
        # shared by PUT /my-settings and any future caller. The
        # caller's permissions gate which columns may be saved (§7);
        # the inventory.customise save-time gate itself lives in
        # api/v1/my_settings.py (a 403, not a 400).
        from .inventory_columns import validate_columns
        if permissions is None:
            permissions = list(getattr(getattr(user, "role", None),
                                       "permissions", None) or [])
        return json.dumps({"columns": validate_columns(value, permissions)},
                          sort_keys=True)
    if key in ("telegram_enabled", "notifications_enabled"):
        if isinstance(value, bool):
            return "true" if value else "false"
        if str(value).lower() in ("true", "false"):
            return str(value).lower()
        raise ValueError(f"{key} must be true or false")
    if key == "telegram_chat_id":
        chat = str(value or "").strip()
        if len(chat) > 64:
            raise ValueError("telegram_chat_id is too long")
        if chat and not re.fullmatch(r"[+-]?\d+", chat):
            raise ValueError("telegram_chat_id must be a numeric chat id "
                             "(e.g. 1537591525 or -1001234567890)")
        return chat
    if key == "report_email":
        addr = str(value or "").strip()
        if not addr:
            return ""
        if len(addr) > 255 or not _EMAIL_RE.match(addr):
            raise ValueError("report_email must be a valid email address")
        return addr
    if key == "report_default_tier":
        tier = str(value or "").strip().lower()
        if tier not in REPORT_TIERS:
            raise ValueError("report_default_tier must be executive, senior or junior")
        return tier
    if key == "report_default_sections":
        if isinstance(value, (list, tuple)):
            sections = [str(s).strip() for s in value if str(s).strip()]
        elif isinstance(value, str):
            try:
                parsed = json.loads(value) if value.strip() else []
            except ValueError:
                raise ValueError("report_default_sections must be a JSON list of section names")
            if not isinstance(parsed, list):
                raise ValueError("report_default_sections must be a JSON list of section names")
            sections = [str(s).strip() for s in parsed if str(s).strip()]
        else:
            raise ValueError("report_default_sections must be a JSON list of section names")
        # Late import: the report service is the authority on section
        # names; an unknown name is a 400, never silently dropped.
        from .reports import ALL_SECTIONS
        bad = sorted(set(sections) - set(ALL_SECTIONS))
        if bad:
            raise ValueError(f"report_default_sections: unknown section(s) {bad} "
                             f"(valid: {', '.join(ALL_SECTIONS)})")
        if len(sections) > len(ALL_SECTIONS):
            raise ValueError("report_default_sections has too many entries")
        return json.dumps(sections, sort_keys=True)
    if key == "netbox_url":
        url = str(value or "").strip().rstrip("/")
        if not url:
            return ""
        if len(url) > 255:
            raise ValueError("netbox_url is too long")
        if not url.startswith(("http://", "https://")):
            raise ValueError("netbox_url must start with http:// or https://")
        return url
    if key == "netbox_token":
        token = str(value or "")
        if len(token) > 512:
            raise ValueError("netbox_token is too long")
        return token
    if key == "theme":
        theme = str(value or "").strip().lower()
        if theme not in THEME_IDS:
            raise ValueError(
                f"theme must be one of: {', '.join(THEME_IDS)}")
        return theme
    if key == "topology_icon_set":
        icon_set = str(value or "").strip().lower()
        if icon_set not in TOPOLOGY_ICON_SETS:
            raise ValueError(
                "topology_icon_set must be one of: "
                f"{', '.join(TOPOLOGY_ICON_SETS)}")
        return icon_set
    if key == "cve_watch_last_read":
        # "" = never read. Otherwise an ISO-8601 timestamp, stored
        # canonicalised to UTC so feed comparisons are exact.
        if value is None or (isinstance(value, str) and not value.strip()):
            return ""
        if not isinstance(value, str):
            raise ValueError(
                "cve_watch_last_read must be an ISO-8601 timestamp")
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            raise ValueError(
                "cve_watch_last_read must be an ISO-8601 timestamp")
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat()
    if key == "cve_watch_selection":
        from .ioc import parse_cve_watch_selection
        return json.dumps(parse_cve_watch_selection(value), sort_keys=True)
    if key == "cve_watch_filter_defaults":
        # "" = no saved defaults (the clear path). Otherwise the same
        # strict parse PUT /ioc/cve-watch/filter-defaults applies.
        if value is None or (isinstance(value, str) and not value.strip()):
            return ""
        from .ioc import parse_cve_watch_filters
        return json.dumps(parse_cve_watch_filters(value), sort_keys=True)
    if key == "topology_map_defaults":
        # 1.30.14: bad values drop to the defaults (the layout rule),
        # never a whole-save 400 — POST /topology/map/defaults is the
        # strict path that names a bad preset/threshold.
        return json.dumps(parse_topology_map_defaults(value),
                          sort_keys=True)
    if key == "topology_display_defaults":
        from .topology_display import validate_topology_display_defaults
        return json.dumps(validate_topology_display_defaults(value),
                          sort_keys=True)
    raise ValueError(f"Unknown per-user setting: {key!r}")


def report_email_for(db: Session | None, user) -> str:
    """The default report recipient for `user`: their per-user
    report_email, else their account email, else ""."""
    if user is None:
        return ""
    email = get_user_setting(db, user.id, "report_email", user=user)
    return email or (getattr(user, "email", None) or "")
