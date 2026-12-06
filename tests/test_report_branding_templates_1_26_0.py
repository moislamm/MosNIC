"""MosNIC 1.26.0 — dashboard patch (numeric text sizes, per-tab columns,
freeform mouse resize) + report branding templates.

Part 1 (patch): text sizes are now numbers 10/12/14/16/18/20 (14 the
default); legacy S/M/L layouts map (S→12, M→14, L→16) and re-store as
numbers, never a whole-save 400. Per-tab desktop column counts live in
the `dashboard_columns_by_tab` per-user key (bad entries dropped, never
a whole-save 400; non-object top level is still a 400). The resize
handle and Columns control are frontend-only, proven in the browser
pass; here they are pinned by source assertions.

Part 2 (branding templates): three templates in v1, Default is today's
branding, `settings.edit` gates create/edit/delete, `reports.generate`
gates use, no new RBAC key, migration 0037. A report keeps the look it
was generated with; regenerating uses the template as it is now.
"""
import io
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

import pytest

from backend.app.database import SessionLocal
from backend.app.models import Device, Port

ROOT = Path(__file__).resolve().parents[1]
pdftotext = shutil.which("pdftotext")
needs_pdf_tools = pytest.mark.skipif(
    not pdftotext, reason="pdftotext not available")


def _pdf_text(pdf: bytes) -> str:
    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f:
        f.write(pdf)
        path = f.name
    return subprocess.run([pdftotext, path, "-"], capture_output=True,
                          check=True).stdout.decode()


def _png_bytes(width=200, height=80, colour=(30, 120, 200)):
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (width, height), colour).save(buf, format="PNG")
    return buf.getvalue()


def _seed_device():
    db = SessionLocal()
    try:
        dev = Device(ip="192.168.1.17", hostname="brand-host",
                     os_name="Linux", status="active")
        db.add(dev)
        db.flush()
        db.add(Port(device_id=dev.id, port=22, protocol="tcp",
                    state="open", service_name="ssh"))
        db.commit()
    finally:
        db.close()


def _junior_headers(client, auth_headers):
    r = client.post("/api/v1/users", json={
        "username": "tpl_junior", "email": "tj@example.com",
        "password": "Str0ngPass!", "role": "junior"}, headers=auth_headers)
    assert r.status_code in (200, 201), r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": "tpl_junior", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _create_template(client, auth_headers, name, **fields):
    payload = {"name": name}
    payload.update(fields)
    r = client.post("/api/v1/branding/templates", json=payload,
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    return r.json()


def _report_from_list(client, headers, rid):
    """One report row via GET /reports (no single-report endpoint exists)."""
    r = client.get("/api/v1/reports", params={"limit": 500},
                   headers=headers)
    assert r.status_code == 200, r.text
    rows = [row for row in r.json() if row["id"] == rid]
    assert rows, f"report {rid} not in list"
    return rows[0]


def _create_report(client, auth_headers, payload):
    r = client.post("/api/v1/reports", json=payload, headers=auth_headers)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    r = client.get(f"/api/v1/reports/{rid}/download", headers=auth_headers)
    assert r.status_code == 200, r.text
    return rid, r.content


# --- Migration + Default seed ------------------------------------------------

def test_migration_0037_creates_templates_table():
    migs = sorted((ROOT / "backend/alembic/versions").glob("0037_*.py"))
    assert len(migs) == 1, f"want exactly one 0037 migration, got {migs}"
    text = migs[0].read_text(encoding="utf-8")
    assert 'revision = "0037"' in text
    assert 'down_revision = "0036"' in text
    assert "report_branding_templates" in text
    assert "template_id" in text


def test_default_template_is_seeded_and_is_todays_branding(client, auth_headers):
    r = client.get("/api/v1/branding/templates", headers=auth_headers)
    assert r.status_code == 200, r.text
    templates = r.json()
    assert len(templates) == 1
    default = templates[0]
    assert default["is_default"] is True
    assert default["name"] == "Default"
    assert default["org_name"] == "MosNIC"  # stock branding default
    assert default["report_count"] == 0


# --- Template CRUD + limit ---------------------------------------------------

def test_create_two_templates_then_limit_three(client, auth_headers):
    _create_template(client, auth_headers, "Acme Division",
                     org_name="Acme Division")
    _create_template(client, auth_headers, "Quiet",
                     org_name="Quiet Org")
    r = client.post("/api/v1/branding/templates",
                    json={"name": "Third"}, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "3" in r.text  # the limit is named, not a bare 400
    r = client.get("/api/v1/branding/templates", headers=auth_headers)
    assert len(r.json()) == 3


def test_create_template_name_must_be_unique(client, auth_headers):
    _create_template(client, auth_headers, "Acme Division")
    r = client.post("/api/v1/branding/templates",
                    json={"name": "Acme Division"}, headers=auth_headers)
    assert r.status_code == 400, r.text


def test_create_template_fields_default_from_default(client, auth_headers):
    tpl = _create_template(client, auth_headers, "Copy-ish")
    assert tpl["org_name"] == "MosNIC"  # copied from the Default
    assert tpl["accent_color"] == "#1f2937"
    assert tpl["is_default"] is False


def test_template_validation_rejects_bad_accent_and_long_name(client, auth_headers):
    r = client.post("/api/v1/branding/templates",
                    json={"name": "Bad", "accent_color": "red"},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.post("/api/v1/branding/templates",
                    json={"name": "x" * 101}, headers=auth_headers)
    assert r.status_code == 400, r.text


def test_delete_default_is_400(client, auth_headers):
    r = client.get("/api/v1/branding/templates", headers=auth_headers)
    default_id = [t for t in r.json() if t["is_default"]][0]["id"]
    r = client.delete(f"/api/v1/branding/templates/{default_id}",
                      headers=auth_headers)
    assert r.status_code == 400, r.text


def test_duplicate_copies_fields_and_logo(client, auth_headers):
    tpl = _create_template(client, auth_headers, "Original",
                           org_name="Original Org",
                           accent_color="#b91c1c")
    r = client.post(f"/api/v1/branding/templates/{tpl['id']}/logo",
                    files={"file": ("logo.png", _png_bytes(), "image/png")},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.post(f"/api/v1/branding/templates/{tpl['id']}/duplicate",
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    copy = r.json()
    assert copy["name"].startswith("Copy of Original")
    assert copy["org_name"] == "Original Org"
    assert copy["accent_color"] == "#b91c1c"
    assert copy["logo_url"]  # the logo file was copied too


def test_delete_guard_counts_reports_then_reassign_frees_it(client, auth_headers):
    from backend.app.services.branding import template_dir
    _seed_device()
    tpl = _create_template(client, auth_headers, "Acme Division",
                           org_name="Acme Division")
    rid, _ = _create_report(client, auth_headers,
                            {"title": "guarded", "report_type": "inventory",
                             "format": "pdf", "template_id": tpl["id"]})
    r = client.delete(f"/api/v1/branding/templates/{tpl['id']}",
                      headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "1 report" in r.text  # the count wording from the brief
    # Reassign the report to the Default, then delete succeeds and the
    # template's folder (and any logo in it) is gone.
    r = client.get("/api/v1/branding/templates", headers=auth_headers)
    default_id = [t for t in r.json() if t["is_default"]][0]["id"]
    r = client.post(f"/api/v1/branding/templates/{tpl['id']}/reassign",
                    json={"target_template_id": default_id},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["reassigned"] == 1
    assert _report_from_list(client, auth_headers, rid)["template_id"] == default_id
    r = client.delete(f"/api/v1/branding/templates/{tpl['id']}",
                      headers=auth_headers)
    assert r.status_code == 200, r.text
    assert not Path(template_dir(uuid.UUID(tpl["id"]))).exists()


def test_reassign_rejects_missing_and_self_target(client, auth_headers):
    tpl = _create_template(client, auth_headers, "Acme Division")
    # A target that does not exist is a 404 (same as an unknown
    # template id on POST /reports); the self-target is a 400.
    r = client.post(f"/api/v1/branding/templates/{tpl['id']}/reassign",
                    json={"target_template_id": str(uuid.uuid4())},
                    headers=auth_headers)
    assert r.status_code == 404, r.text
    r = client.post(f"/api/v1/branding/templates/{tpl['id']}/reassign",
                    json={"target_template_id": tpl["id"]},
                    headers=auth_headers)
    assert r.status_code == 400, r.text


# --- Gating ------------------------------------------------------------------

def test_junior_cannot_manage_templates_but_can_use_them(client, auth_headers):
    junior = _junior_headers(client, auth_headers)
    tpl = _create_template(client, auth_headers, "Acme Division",
                           org_name="Acme Division")
    r = client.post("/api/v1/branding/templates", json={"name": "Nope"},
                    headers=junior)
    assert r.status_code == 403, r.text
    r = client.put(f"/api/v1/branding/templates/{tpl['id']}",
                   json={"org_name": "Nope"}, headers=junior)
    assert r.status_code == 403, r.text
    r = client.delete(f"/api/v1/branding/templates/{tpl['id']}",
                      headers=junior)
    assert r.status_code == 403, r.text
    # ... but a junior CAN generate a report with a template.
    _seed_device()
    rid, _ = _create_report(client, junior,
                            {"title": "junior branded",
                             "report_type": "inventory", "format": "pdf",
                             "template_id": tpl["id"]})
    assert _report_from_list(client, junior, rid)["template_id"] == tpl["id"]


def test_report_with_unknown_template_id_is_404(client, auth_headers):
    r = client.post("/api/v1/reports",
                    json={"title": "ghost", "report_type": "inventory",
                          "format": "pdf",
                          "template_id": str(uuid.uuid4())},
                    headers=auth_headers)
    assert r.status_code == 404, r.text
    assert "Template not found" in r.text


# --- Reports keep their look; regenerating uses the template as-is -----------

@needs_pdf_tools
def test_pdf_keeps_look_after_template_edit_and_regenerates_new_look(
        client, auth_headers):
    _seed_device()
    tpl = _create_template(client, auth_headers, "Acme Division",
                           org_name="Acme Division",
                           header_text="ACME CONFIDENTIAL",
                           footer_text="Acme footer line",
                           accent_color="#b91c1c")
    rid, pdf_before = _create_report(
        client, auth_headers,
        {"title": "acme one", "report_type": "inventory", "format": "pdf",
         "template_id": tpl["id"]})
    text = _pdf_text(pdf_before)
    assert "Acme Division" in text
    assert "ACME CONFIDENTIAL" in text
    assert "Acme footer line" in text
    # A Default report does not carry the Acme look.
    _, pdf_default = _create_report(
        client, auth_headers,
        {"title": "plain one", "report_type": "inventory", "format": "pdf"})
    assert "Acme Division" not in _pdf_text(pdf_default)
    # Edit the template: the already-generated PDF does not change.
    r = client.put(f"/api/v1/branding/templates/{tpl['id']}",
                   json={"org_name": "Changed Org"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get(f"/api/v1/reports/{rid}/download", headers=auth_headers)
    assert r.content == pdf_before
    assert "Changed Org" not in _pdf_text(r.content)
    # Regenerating under the same template uses the template as it is now.
    _, pdf_after = _create_report(
        client, auth_headers,
        {"title": "acme two", "report_type": "inventory", "format": "pdf",
         "template_id": tpl["id"]})
    assert "Changed Org" in _pdf_text(pdf_after)


def test_chart_colours_follow_template_accent(client, auth_headers):
    _seed_device()
    tpl = _create_template(client, auth_headers, "Acme Division",
                           accent_color="#b91c1c")
    rid, _ = _create_report(client, auth_headers,
                            {"title": "charts", "report_type": "inventory",
                             "format": "pdf", "template_id": tpl["id"]})
    r = client.get(f"/api/v1/reports/{rid}/charts", headers=auth_headers)
    assert r.status_code == 200, r.text
    colour_lists = [c["colours"] for c in r.json()["charts"]
                    if c.get("colours")]
    assert colour_lists, "no chart carried colours"
    assert any(lst[0] == "#b91c1c" for lst in colour_lists), (
        f"accent #b91c1c not first in any chart palette: {colour_lists}")
    # The Default accent is the old palette head, so Default charts
    # are unchanged.
    rid2, _ = _create_report(client, auth_headers,
                             {"title": "charts default",
                              "report_type": "inventory", "format": "pdf"})
    r = client.get(f"/api/v1/reports/{rid2}/charts", headers=auth_headers)
    colour_lists = [c["colours"] for c in r.json()["charts"]
                    if c.get("colours")]
    assert any(lst[0] == "#1f2937" for lst in colour_lists)


def test_csv_carries_template_org_not_default_org(client, auth_headers):
    _seed_device()
    tpl = _create_template(client, auth_headers, "Acme Division",
                           org_name="Acme Division",
                           header_text="ACME CONFIDENTIAL")
    _, csv_tpl = _create_report(client, auth_headers,
                                {"title": "csv acme",
                                 "report_type": "inventory", "format": "csv",
                                 "template_id": tpl["id"]})
    _, csv_default = _create_report(client, auth_headers,
                                    {"title": "csv plain",
                                     "report_type": "inventory",
                                     "format": "csv"})
    assert "Acme Division" in csv_tpl.decode()
    assert "ACME CONFIDENTIAL" in csv_tpl.decode()
    assert "Acme Division" not in csv_default.decode()
    # Deliberately NOT byte-identical: the CSV meta block carries the
    # template's org name and header text (1.26.0 brief drift, §6).
    assert csv_tpl != csv_default


def test_report_out_carries_template_id(client, auth_headers):
    tpl = _create_template(client, auth_headers, "Acme Division")
    r = client.post("/api/v1/reports",
                    json={"title": "id check", "report_type": "inventory",
                          "format": "pdf", "template_id": tpl["id"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert r.json()["template_id"] == tpl["id"]
    rid = r.json()["id"]
    assert _report_from_list(client, auth_headers, rid)["template_id"] == tpl["id"]


# --- /branding and /settings still edit the Default, mirrored ----------------

def test_branding_endpoints_edit_default_and_mirror_to_settings(
        client, auth_headers):
    r = client.put("/api/v1/branding",
                   json={"branding_org_name": "Mirrored Org"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/branding/templates", headers=auth_headers)
    default = [t for t in r.json() if t["is_default"]][0]
    assert default["org_name"] == "Mirrored Org"
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.json()["branding_org_name"] == "Mirrored Org"


def test_settings_branding_key_updates_default_row(client, auth_headers):
    r = client.put("/api/v1/settings",
                   json={"branding_header_text": "Via settings"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/branding/templates", headers=auth_headers)
    default = [t for t in r.json() if t["is_default"]][0]
    assert default["header_text"] == "Via settings"


# --- Dashboard patch: per-tab columns ----------------------------------------

def test_columns_by_tab_round_trips_and_drops_bad_entries(
        client, auth_headers):
    r = client.put("/api/v1/my-settings", json={
        "dashboard_columns_by_tab": {
            "global": 4, "nmap": 12, "bogus-tab": 6,
            "masscan": 99, "zmap": "6", "nikto": True}},
        headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/my-settings", headers=auth_headers)
    import json as _json
    stored = _json.loads(r.json()["dashboard_columns_by_tab"])
    assert stored == {"global": 4, "nmap": 12}


def test_columns_by_tab_non_object_is_400(client, auth_headers):
    r = client.put("/api/v1/my-settings",
                   json={"dashboard_columns_by_tab": "6"},
                   headers=auth_headers)
    assert r.status_code == 400, r.text


# --- Dashboard patch: numeric text sizes -------------------------------------

def test_validate_layout_numeric_sizes_and_legacy_map():
    from backend.app.services.dashboard_widgets import (
        parse_layout, validate_layout)
    from backend.app.permissions import ALL_PERMISSIONS
    base = {"hidden": [], "sizes": {}, "labels": {}, "order": []}
    out = validate_layout({**base, "text_size": {
        "chart-os": 20, "posture": 9, "chart-top-ports": 21,
        "kpi-scans": True, "vuln-summary": 14.0}},
        ALL_PERMISSIONS)
    import json as _json
    out = _json.loads(out)
    # 20 kept; 9/21 out of range, True, and 14.0 (not an int) dropped —
    # and the default 14 is implicit, never stored.
    assert out["text_size"] == {"chart-os": 20}
    parsed = parse_layout({**base, "text_size": {
        "chart-os": "large", "posture": "small", "chart-top-ports": "medium"}})
    assert parsed["text_size"] == {"chart-os": 16, "posture": 12}


# --- Frontend pins: resize handle, Columns control, numeric sizes -------------

def test_frontend_resize_handle_columns_control_and_numeric_sizes():
    dash_ts = (ROOT / "frontend/src/api/dashboard.ts").read_text()
    assert "10 | 12 | 14 | 16 | 18 | 20" in dash_ts
    assert "COLUMN_OPTIONS" in dash_ts
    card = (ROOT / "frontend/src/components/WidgetCard.tsx").read_text()
    assert "Drag to resize" in card
    assert "cursor-nwse-resize" in card
    dashboard = (ROOT / "frontend/src/pages/Dashboard.tsx").read_text()
    assert "Columns" in dashboard
    assert "columnsForTab" in dashboard
    css = (ROOT / "frontend/src/index.css").read_text()
    assert ".widget-text-20" in css
    assert ".widget-text-10" in css
    assert ".widget-text-small" not in css  # the S/M/L classes are gone
    templates_page = (
        ROOT / "frontend/src/pages/ReportBrandingTemplates.tsx").read_text()
    assert "Branding template" in templates_page or "template" in templates_page
    reports = (ROOT / "frontend/src/pages/Reports.tsx").read_text()
    assert "Branding template" in reports
    app = (ROOT / "frontend/src/App.tsx").read_text()
    assert "/reports/branding/templates" in app
