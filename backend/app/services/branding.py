"""Report branding / customisation (Round 2 workstream A7, 2026-11-28).

Storage: settings-table rows (``branding_*``) — NO Alembic migration,
the same pattern as the watchlist / SMTP / NetBox settings. The logo is
a FILE on the shared reports volume (``REPORTS_DIR/branding/logo.<ext>``),
never a DB blob, so the Celery worker — which generates the PDFs —
reads the same file as the backend with no DB round-trip.

Defaults render exactly as before: organisation "MosNIC", no header
text, footer "MosNIC network report", accent #1f2937 (the old
table-header colour), no logo, and the default sections per report
type. A report created with explicit ``sections`` always wins over the
branding defaults; the executive tier still drops raw-detail sections
(see services/reports.py ``_resolve_sections``).

Logo formats: PNG and JPG embed in the PDF (reportlab Image) and show
on screen. SVG is accepted, stored and shown on screen (browsers
render it natively), but reportlab cannot draw SVG without svglib,
which is not a dependency — an SVG logo is therefore omitted from the
PDF (the organisation name / header text still render) rather than
failing the report. The GET /branding response says so in
``logo_pdf_supported`` so the UI can warn.

Validation (all raise ValueError; API layers turn it into a 400):
logo files are type-checked by magic bytes, not by extension alone,
capped at 1 MB, and dimension-checked (raster via Pillow, SVG via its
width/height attributes when present, max 4000 px either side).
"""
from __future__ import annotations

import io
import json
import os
import re
import xml.etree.ElementTree as ET

from ..config import get_settings

settings = get_settings()

# Settings-table keys (also registered in api/v1/settings.py
# DEFAULT_SETTINGS so PUT /settings accepts them with the same
# validation — the dedicated /branding endpoints are the UI's route,
# PUT /settings is the API equivalent).
BRANDING_KEYS = (
    "branding_org_name",
    "branding_header_text",
    "branding_footer_text",
    "branding_accent_color",
    "branding_sections",
    "branding_logo",
)

BRANDING_DEFAULTS = {
    "branding_org_name": "MosNIC",
    "branding_header_text": "",
    "branding_footer_text": "MosNIC network report",
    "branding_accent_color": "#1f2937",
    "branding_sections": "{}",
    "branding_logo": "",
}

DEFAULT_ORG_NAME = "MosNIC"
DEFAULT_FOOTER_TEXT = "MosNIC network report"
DEFAULT_ACCENT_COLOR = "#1f2937"

# Kept in sync with services/reports.py ALL_SECTIONS / _TYPE_SECTIONS
# (defined here so reports.py can import branding without a cycle).
BRANDING_REPORT_TYPES = (
    "inventory", "scan", "scan_summary", "vulnerability", "executive",
    "ports", "port-changes", "port_changes",
)
BRANDING_ALL_SECTIONS = (
    "summary", "devices", "ports", "services", "vulnerabilities",
    "port_changes", "recommendations", "risks", "changes", "trends",
    # 1.18.0 syslog ingest: "log_ingest" is the executive tier's
    # "Log ingest" summary section (§10.2) — it was never added
    # here, so no template could list it.
    "log_ingest",
    # 1.30.1 D7 (executive roll-up): the three roll-up sections.
    # They were missing here too, so a branding template could
    # not list them — and the live Default template pins
    # executive to ["recommendations", "summary"], which is why
    # the 1.30.1 deploy's default executive report rendered no
    # roll-up even though the code computes it. With these in the
    # allowlist, the template's executive list can include them.
    "config_drift_summary", "patch_summary", "flow_summary",
    "netexec_summary", "bloodhound_summary", "traceroute_summary",
    "netbox_writeback_summary", "radius_server_summary",
    "tacacs_server_summary",
    # Report charts (1.17.16): chart sections are sections, so a
    # branded per-type default can include one without the branding
    # validation rejecting it.
    "chart_severity", "chart_posture", "chart_services", "chart_outcome",
    "chart_os", "chart_class", "chart_cvss", "chart_source", "chart_hosts",
    "chart_ports", "chart_changes", "chart_trend", "chart_vendors",
    "chart_interfaces", "chart_arp_changes", "chart_arp_sources",
    "chart_arp_change_sources", "chart_conflicts", "chart_age",
    "chart_runs",
)

MAX_LOGO_BYTES = 1_048_576  # 1 MB
MAX_LOGO_DIMENSION = 4000  # px, either side
LOGO_EXTENSIONS = (".png", ".jpg", ".jpeg", ".svg")
LOGO_PDF_EXTENSIONS = (".png", ".jpg", ".jpeg")  # SVG: on-screen only, see module docstring
LOGO_MEDIA_TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".svg": "image/svg+xml",
}
_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_LOGO_FILENAME_RE = re.compile(r"^logo\.(png|jpg|jpeg|svg)$")


def branding_dir() -> str:
    return os.path.join(settings.REPORTS_DIR, "branding")


def logo_file_path(filename: str) -> str:
    return os.path.join(branding_dir(), filename)


# --------------------------------------------------------------------------
# Validation (pure: ValueError on bad input, canonical string on success)
# --------------------------------------------------------------------------

def validate_branding_value(key: str, value) -> str:
    """Validate one branding setting; returns the canonical string to
    store. Raises ValueError with a plain-language message."""
    if key == "branding_org_name":
        text = str(value or "").strip()
        if len(text) > 100:
            raise ValueError("branding_org_name must be at most 100 characters")
        return text
    if key in ("branding_header_text", "branding_footer_text"):
        text = str(value or "").strip()
        if len(text) > 500:
            raise ValueError(f"{key} must be at most 500 characters")
        return text
    if key == "branding_accent_color":
        colour = str(value or "").strip()
        if not _HEX_COLOR_RE.match(colour):
            raise ValueError(
                "branding_accent_color must be a hex colour like #1f2937")
        return colour.lower()
    if key == "branding_sections":
        # JSON object: report type -> list of section names, e.g.
        # {"inventory": ["summary", "devices"], "scan": ["summary"]}.
        # Unknown types / sections are rejected (a typo must not
        # silently drop a whole report section); an empty list for a
        # type means "use the defaults for that type".
        if isinstance(value, dict):
            mapping = value
        elif isinstance(value, str):
            try:
                mapping = json.loads(value) if value.strip() else {}
            except ValueError:
                raise ValueError(
                    "branding_sections must be a JSON object mapping report "
                    "type to a list of section names")
        else:
            raise ValueError(
                "branding_sections must be a JSON object mapping report "
                "type to a list of section names")
        if not isinstance(mapping, dict):
            raise ValueError("branding_sections must be a JSON object")
        clean: dict[str, list[str]] = {}
        for rtype, sections in mapping.items():
            rt = str(rtype).strip().lower()
            if rt not in BRANDING_REPORT_TYPES:
                raise ValueError(
                    f"branding_sections: unknown report type {rtype!r} "
                    f"(valid: {', '.join(BRANDING_REPORT_TYPES)})")
            if not isinstance(sections, (list, tuple)):
                raise ValueError(
                    f"branding_sections: sections for {rt!r} must be a list")
            bad = [s for s in sections if str(s) not in BRANDING_ALL_SECTIONS]
            if bad:
                raise ValueError(
                    f"branding_sections: unknown section(s) {bad} for {rt!r} "
                    f"(valid: {', '.join(BRANDING_ALL_SECTIONS)})")
            # De-duplicate, keep order.
            seen: list[str] = []
            for s in sections:
                if str(s) not in seen:
                    seen.append(str(s))
            clean[rt] = seen
        return json.dumps(clean, sort_keys=True)
    if key == "branding_logo":
        # Managed by the logo upload/delete endpoints, not typed in by
        # hand: only "" (no logo) or the exact stored filename.
        name = str(value or "").strip()
        if not name:
            return ""
        if not _LOGO_FILENAME_RE.match(name):
            raise ValueError(
                "branding_logo must be empty or a stored logo filename "
                "(logo.png / logo.jpg / logo.jpeg / logo.svg)")
        return name
    raise ValueError(f"Unknown branding setting: {key!r}")


def validate_logo_bytes(data: bytes, filename: str) -> tuple[str, int | None, int | None]:
    """Validate an uploaded logo. Returns (extension, width, height)
    — width/height are None for SVG without explicit dimensions.
    Raises ValueError with a plain-language message."""
    if len(data) > MAX_LOGO_BYTES:
        raise ValueError("Logo is larger than the 1 MB limit")
    if not data:
        raise ValueError("Logo file is empty")
    ext = os.path.splitext(filename or "")[1].lower()
    if ext not in LOGO_EXTENSIONS:
        raise ValueError(
            f"Logo must be a PNG, JPG or SVG file (got {filename!r})")
    if ext == ".png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("File is not a PNG image (extension says .png)")
    elif ext in (".jpg", ".jpeg"):
        if not data.startswith(b"\xff\xd8\xff"):
            raise ValueError("File is not a JPEG image (extension says .jpg)")
    else:  # .svg — must be well-formed XML with an <svg> root
        try:
            root = ET.fromstring(data.decode("utf-8"))
        except (UnicodeDecodeError, ET.ParseError):
            raise ValueError("File is not a valid SVG document")
        if root.tag.split("}")[-1].lower() != "svg":
            raise ValueError("File is not an SVG document (no <svg> root element)")
        width = height = None
        for attr in ("width", "height"):
            raw = (root.get(attr) or "").strip().rstrip("px")
            if raw:
                try:
                    val = float(raw)
                except ValueError:
                    raise ValueError(
                        f"SVG {attr} {raw!r} is not a number")
                if val <= 0 or val > MAX_LOGO_DIMENSION:
                    raise ValueError(
                        f"SVG {attr} must be between 1 and "
                        f"{MAX_LOGO_DIMENSION} px")
                if attr == "width":
                    width = int(val)
                else:
                    height = int(val)
        return ext, width, height
    # Raster: Pillow reads the real dimensions (reportlab ships Pillow,
    # so it is present in every Python image).
    try:
        from PIL import Image
        with Image.open(io.BytesIO(data)) as img:
            img.verify()
        with Image.open(io.BytesIO(data)) as img:
            width, height = img.size
    except Exception:
        raise ValueError("File could not be read as an image")
    if width <= 0 or height <= 0:
        raise ValueError("Logo image has no size")
    if width > MAX_LOGO_DIMENSION or height > MAX_LOGO_DIMENSION:
        raise ValueError(
            f"Logo is {width}x{height} px — the maximum is "
            f"{MAX_LOGO_DIMENSION} px on either side")
    return ext, width, height


# --------------------------------------------------------------------------
# Load / store
# --------------------------------------------------------------------------

def load_branding(db) -> dict:
    """Effective branding: stored settings rows merged over the
    defaults. ``logo`` is the stored filename ("" when none);
    ``logo_path`` is the absolute file path when the file actually
    exists on the shared reports volume (None otherwise — a stale row
    never breaks a report); ``logo_pdf_supported`` is False for SVG
    (see module docstring)."""
    from ..models import Setting

    stored = {r.key: r.value for r in db.query(Setting).all()
              if r.key in BRANDING_DEFAULTS}
    merged = dict(BRANDING_DEFAULTS)
    merged.update(stored)
    try:
        sections = json.loads(merged["branding_sections"] or "{}")
        if not isinstance(sections, dict):
            sections = {}
    except ValueError:
        sections = {}
    logo = merged["branding_logo"] or ""
    logo_path = None
    if logo and _LOGO_FILENAME_RE.match(logo):
        candidate = logo_file_path(logo)
        if os.path.exists(candidate):
            logo_path = candidate
        else:
            logo = ""  # stale row: file gone — behave as no logo
    org_name = (merged["branding_org_name"] or "").strip() or DEFAULT_ORG_NAME
    footer_text = (merged["branding_footer_text"] or "").strip() or DEFAULT_FOOTER_TEXT
    accent = merged["branding_accent_color"] or DEFAULT_ACCENT_COLOR
    if not _HEX_COLOR_RE.match(accent):
        accent = DEFAULT_ACCENT_COLOR
    ext = os.path.splitext(logo)[1].lower() if logo else ""
    return {
        "org_name": org_name,
        "header_text": (merged["branding_header_text"] or "").strip(),
        "footer_text": footer_text,
        "accent_color": accent.lower(),
        "sections": sections,
        "logo": logo,
        "logo_path": logo_path,
        "logo_url": "/api/v1/branding/logo" if logo_path else None,
        "logo_pdf_supported": bool(logo_path) and ext in LOGO_PDF_EXTENSIONS,
    }


def pdf_logo_path(branding: dict) -> str | None:
    """Filesystem path of a logo that can be embedded in a PDF
    (PNG/JPG only), or None."""
    if not branding.get("logo_pdf_supported"):
        return None
    return branding.get("logo_path")


def store_branding_value(db, key: str, value: str) -> None:
    """Upsert one branding settings row (caller validates first)."""
    from ..models import Setting

    row = db.query(Setting).filter(Setting.key == key).first()
    if row:
        row.value = value
    else:
        db.add(Setting(key=key, value=value))


def clear_branding(db) -> None:
    """Delete every branding_* settings row (reset to defaults)."""
    from ..models import Setting

    db.query(Setting).filter(Setting.key.in_(list(BRANDING_KEYS))).delete(
        synchronize_session=False)


def save_logo_file(data: bytes, ext: str) -> str:
    """Write the logo atomically into the branding directory and
    remove any previous logo file with a different extension.
    Returns the stored filename."""
    os.makedirs(branding_dir(), exist_ok=True)
    filename = f"logo{ext}"
    tmp_path = os.path.join(branding_dir(), f".logo{ext}.tmp")
    with open(tmp_path, "wb") as f:
        f.write(data)
    os.replace(tmp_path, logo_file_path(filename))
    for other in LOGO_EXTENSIONS:
        other_name = f"logo{other}"
        if other_name != filename:
            try:
                os.remove(logo_file_path(other_name))
            except OSError:
                pass
    return filename


def delete_logo_file(filename: str | None = None) -> None:
    """Remove logo file(s) from the branding directory."""
    if filename:
        try:
            os.remove(logo_file_path(filename))
        except OSError:
            pass
        return
    for ext in LOGO_EXTENSIONS:
        try:
            os.remove(logo_file_path(f"logo{ext}"))
        except OSError:
            pass


# --------------------------------------------------------------------------
# Branding templates (1.26.0, report-branding-templates-brief.md)
# --------------------------------------------------------------------------

# v1 cap (brief §3 D1): the Default + two user-created templates.
# One constant, not a redesign — raising it is a one-line change.
MAX_TEMPLATES = 3
DEFAULT_TEMPLATE_NAME = "Default"


def template_dir(template_id) -> str:
    """Per-template folder on the shared reports volume."""
    return os.path.join(branding_dir(), "templates", str(template_id))


def template_logo_file_path(template_id, filename: str) -> str:
    return os.path.join(template_dir(template_id), filename)


def get_default_template(db):
    """The row with is_default=True, or None when the migration has
    not run / the table is empty (a fresh test DB built from the
    models, which has no Alembic seed)."""
    from ..models import ReportBrandingTemplate

    return (db.query(ReportBrandingTemplate)
            .filter(ReportBrandingTemplate.is_default == True)  # noqa: E712
            .first())


def ensure_default_template(db):
    """The Default row, creating it from the six branding_* settings
    keys (or the stock defaults) when it does not exist yet. The
    migration seeds it for real installs; this is the safety net for
    fresh DBs and tests, where Alembic never ran."""
    from ..models import ReportBrandingTemplate

    default = get_default_template(db)
    if default is not None:
        return default
    branding = load_branding(db)
    default = ReportBrandingTemplate(
        name=DEFAULT_TEMPLATE_NAME,
        org_name=branding["org_name"],
        header_text=branding["header_text"],
        footer_text=branding["footer_text"],
        accent_color=branding["accent_color"],
        sections=json.dumps(branding["sections"], sort_keys=True),
        logo_path=branding["logo"] or None,
        is_default=True)
    db.add(default)
    db.commit()
    db.refresh(default)
    return default


def template_to_branding(template, template_id=None) -> dict:
    """One template row as a load_branding-shaped dict — the same
    keys build_report_context and the PDF/CSV writers already read,
    so a template plugs in where the global branding used to."""
    try:
        sections = json.loads(template.sections or "{}")
        if not isinstance(sections, dict):
            sections = {}
    except ValueError:
        sections = {}
    logo = (template.logo_path or "").strip()
    logo_path = None
    if logo:
        candidate = template_logo_file_path(template.id, logo)
        if os.path.exists(candidate):
            logo_path = candidate
        else:
            logo = ""  # stale row: file gone — behave as no logo
    ext = os.path.splitext(logo)[1].lower() if logo else ""
    return {
        "org_name": (template.org_name or "").strip() or DEFAULT_ORG_NAME,
        "header_text": (template.header_text or "").strip(),
        "footer_text": (template.footer_text or "").strip()
                       or DEFAULT_FOOTER_TEXT,
        "accent_color": (template.accent_color or DEFAULT_ACCENT_COLOR).lower()
                        if _HEX_COLOR_RE.match(template.accent_color or "")
                        else DEFAULT_ACCENT_COLOR,
        "sections": sections,
        "logo": logo,
        "logo_path": logo_path,
        # The Default IS today's branding (1.26.0 §3 D4): its logo
        # URL stays the legacy /api/v1/branding/logo — the file is
        # kept in both places (template folder AND legacy path), and
        # GET /branding + the old tests + the old frontend all read
        # that URL. Non-default templates use their scoped URL.
        "logo_url": ("/api/v1/branding/logo" if template.is_default
                     else f"/api/v1/branding/templates/{template.id}/logo")
        if logo_path else None,
        "logo_pdf_supported": bool(logo_path) and ext in LOGO_PDF_EXTENSIONS,
        "template_id": str(template.id),
        "template_name": template.name,
    }


def load_template_branding(db, template_id=None) -> dict:
    """Branding for one report: the template the report names, the
    Default when none is named, and the Default again (with a log
    line) when the named template is gone — a report never fails
    because its template was deleted. Returns the
    template_to_branding dict, which carries template_id/name."""
    from ..models import ReportBrandingTemplate

    import logging
    if template_id:
        try:
            import uuid as _uuid
            row = (db.query(ReportBrandingTemplate)
                   .filter(ReportBrandingTemplate.id == _uuid.UUID(str(template_id)))
                   .first())
        except (ValueError, AttributeError, TypeError):
            row = None
        if row is not None:
            return template_to_branding(row)
        logging.getLogger("mosnic.reports").warning(
            "Report template %s missing, fell back to Default", template_id)
    default = ensure_default_template(db)
    return template_to_branding(default)


def load_branding_for_report(db, report, options: dict | None = None) -> dict:
    """The branding build_report_context uses for one report: the
    template id from the report row first, then the generation
    options (the sidecar), then the Default. A report keeps its look
    even when its template is later edited — the PDF already written
    never changes, and a regeneration re-reads the same template."""
    template_id = getattr(report, "template_id", None)
    if template_id is None and options:
        template_id = options.get("template_id")
    return load_template_branding(db, template_id)


def mirror_default_to_settings(db, template) -> None:
    """Write the Default row's six values back into the branding_*
    settings keys (one-way, Default → keys). GET /branding and any
    existing consumer keep working; the keys are the mirror, not a
    second source of truth."""
    values = {
        "branding_org_name": (template.org_name or "").strip(),
        "branding_header_text": (template.header_text or "").strip(),
        "branding_footer_text": (template.footer_text or "").strip(),
        "branding_accent_color": (template.accent_color or "").strip().lower(),
        "branding_sections": template.sections or "{}",
        "branding_logo": (template.logo_path or "").strip(),
    }
    for key, value in values.items():
        store_branding_value(db, key, validate_branding_value(key, value))


def validate_template_fields(payload: dict, partial: bool = False) -> dict:
    """Validate template create/update fields; returns the cleaned
    values to store. `partial` is a PUT: only the fields present are
    validated and returned. Name is required on create (≤100 chars,
    non-empty); the six branding fields reuse validate_branding_value
    so a template can never hold a value the global branding could
    not. Raises ValueError with a plain-language message."""
    if not isinstance(payload, dict):
        raise ValueError("Template payload must be a JSON object")
    allowed = {"name", "org_name", "header_text", "footer_text",
               "accent_color", "sections"}
    unknown = sorted(set(payload) - allowed)
    if unknown:
        raise ValueError(
            f"Unknown template field(s): {', '.join(unknown)}. "
            f"Accepted fields: {', '.join(sorted(allowed))}")
    clean: dict = {}
    if "name" in payload or not partial:
        name = str(payload.get("name") or "").strip()
        if not name:
            raise ValueError("Template name is required")
        if len(name) > 100:
            raise ValueError("Template name must be at most 100 characters")
        clean["name"] = name
    for key, setting_key in (
            ("org_name", "branding_org_name"),
            ("header_text", "branding_header_text"),
            ("footer_text", "branding_footer_text"),
            ("accent_color", "branding_accent_color"),
            ("sections", "branding_sections")):
        if key not in payload:
            continue
        value = payload[key]
        if key == "sections" and isinstance(value, dict):
            # The API takes the parsed object; the validator takes a
            # JSON string — serialise so one validation path serves both.
            value = json.dumps(value)
        try:
            clean[key] = validate_branding_value(setting_key, value)
        except ValueError as e:
            raise ValueError(str(e))
    if "sections" in clean:
        # Stored as the canonical JSON string on the row.
        clean["sections"] = clean["sections"]
    return clean


def save_template_logo_file(template_id, data: bytes, ext: str) -> str:
    """Write a template's logo atomically into its folder and remove
    any previous logo file with a different extension. Returns the
    stored filename."""
    folder = template_dir(template_id)
    os.makedirs(folder, exist_ok=True)
    filename = f"logo{ext}"
    tmp_path = os.path.join(folder, f".logo{ext}.tmp")
    with open(tmp_path, "wb") as f:
        f.write(data)
    os.replace(tmp_path, template_logo_file_path(template_id, filename))
    for other in LOGO_EXTENSIONS:
        other_name = f"logo{other}"
        if other_name != filename:
            try:
                os.remove(template_logo_file_path(template_id, other_name))
            except OSError:
                pass
    return filename


def delete_template_logo_file(template_id, filename: str | None = None) -> None:
    """Remove a template's logo file(s)."""
    if filename:
        try:
            os.remove(template_logo_file_path(template_id, filename))
        except OSError:
            pass
        return
    for ext in LOGO_EXTENSIONS:
        try:
            os.remove(template_logo_file_path(template_id, f"logo{ext}"))
        except OSError:
            pass
