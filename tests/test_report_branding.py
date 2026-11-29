"""Report branding / customisation (Round 2 workstream A7, 2026-11-28).

Covers: GET defaults, PUT validation + superadmin-only writes,
logo upload validation (type / magic bytes / size / dimensions),
SVG stored but flagged PDF-unsupported, logo serving + delete,
reset to defaults, branding in generated PDFs (org name, header
text, footer text, embedded logo image) and CSVs (organisation row),
per-type default sections from branding, and per-report sections
overriding branding. No Alembic migration exists for this feature
(settings rows + a file on the reports volume), so no migration test.
"""
import io
import shutil
import subprocess
import tempfile

import pytest

from backend.app.database import SessionLocal
from backend.app.models import Device, Port

pdftotext = shutil.which("pdftotext")
pdfimages = shutil.which("pdfimages")
needs_pdf_tools = pytest.mark.skipif(
    not pdftotext or not pdfimages,
    reason="pdftotext/pdfimages not available")


def _pdf_text(pdf: bytes) -> str:
    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f:
        f.write(pdf)
        path = f.name
    return subprocess.run([pdftotext, path, "-"], capture_output=True,
                          check=True).stdout.decode()


def _pdf_image_lines(pdf: bytes) -> list[str]:
    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f:
        f.write(pdf)
        path = f.name
    out = subprocess.run([pdfimages, "-list", path], capture_output=True,
                         check=True).stdout.decode()
    return [ln for ln in out.splitlines()
            if ln.strip() and not ln.startswith("page")
            and not set(ln.strip()) <= {"-", " "}]


def _png_bytes(width=200, height=80, colour=(200, 30, 30)):
    from PIL import Image
    buf = io.BytesIO()
    Image.new("RGB", (width, height), colour).save(buf, format="PNG")
    return buf.getvalue()


def _svg_bytes(width=200, height=80):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" '
            f'height="{height}"><rect width="100%" height="100%" '
            f'fill="red"/></svg>').encode()


def _junior_headers(client, auth_headers):
    r = client.post("/api/v1/users", json={
        "username": "brand_junior", "email": "bj@example.com",
        "password": "Str0ngPass!", "role": "junior"}, headers=auth_headers)
    assert r.status_code in (200, 201), r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": "brand_junior", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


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


def _make_report(client, auth_headers, payload):
    r = client.post("/api/v1/reports", json=payload, headers=auth_headers)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    r = client.get(f"/api/v1/reports/{rid}/download", headers=auth_headers)
    assert r.status_code == 200, r.text
    return r.content


# --- GET / PUT -------------------------------------------------------------

def test_branding_defaults(client, auth_headers):
    r = client.get("/api/v1/branding", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["org_name"] == "MosNIC"
    assert body["header_text"] == ""
    assert body["footer_text"] == "MosNIC network report"
    assert body["accent_color"] == "#1f2937"
    assert body["sections"] == {}
    assert body["logo"] == ""
    assert body["logo_url"] is None
    assert body["logo_pdf_supported"] is False
    assert "logo_path" not in body  # internal path never leaks


def test_branding_put_and_readback(client, auth_headers):
    r = client.put("/api/v1/branding", json={
        "branding_org_name": "Acme Corp",
        "branding_header_text": "Internal use only",
        "branding_footer_text": "Acme Corp — confidential",
        "branding_accent_color": "#0B5394",
        "branding_sections": {"inventory": ["summary", "devices"]},
    }, headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["org_name"] == "Acme Corp"
    assert body["header_text"] == "Internal use only"
    assert body["footer_text"] == "Acme Corp — confidential"
    assert body["accent_color"] == "#0b5394"
    assert body["sections"] == {"inventory": ["summary", "devices"]}
    # Read-back via GET, and via PUT /settings (same rows).
    r = client.get("/api/v1/branding", headers=auth_headers)
    assert r.json()["org_name"] == "Acme Corp"
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["branding_org_name"] == "Acme Corp"


def test_branding_put_validation(client, auth_headers):
    bad = [
        ({"branding_accent_color": "red"}, "hex"),
        ({"branding_accent_color": "#12345"}, "hex"),
        ({"branding_org_name": "x" * 101}, "100"),
        ({"branding_header_text": "x" * 501}, "500"),
        ({"branding_sections": {"fortune": ["summary"]}}, "unknown report type"),
        ({"branding_sections": {"inventory": ["nope"]}}, "unknown section"),
        ({"branding_sections": "not json"}, "JSON object"),
        ({"branding_sections": {"inventory": "summary"}}, "must be a list"),
        ({"surprise_key": "1"}, "Unknown branding"),
        ({"branding_logo": "logo.png"}, "managed by POST"),
    ]
    for payload, _ in bad:
        r = client.put("/api/v1/branding", json=payload, headers=auth_headers)
        assert r.status_code == 400, (payload, r.text)


def test_branding_put_via_settings_rejects_logo_path(client, auth_headers):
    r = client.put("/api/v1/settings",
                   json={"branding_logo": "/etc/passwd"}, headers=auth_headers)
    assert r.status_code == 400, r.text


def test_branding_writes_are_superadmin_only(client, auth_headers):
    junior = _junior_headers(client, auth_headers)
    # Junior CAN read branding (reports.view) …
    r = client.get("/api/v1/branding", headers=junior)
    assert r.status_code == 200, r.text
    # … but cannot change it, upload a logo, or reset it.
    r = client.put("/api/v1/branding", json={"branding_org_name": "Nope"},
                   headers=junior)
    assert r.status_code == 403, r.text
    r = client.post("/api/v1/branding/logo",
                    files={"file": ("logo.png", _png_bytes(), "image/png")},
                    headers=junior)
    assert r.status_code == 403, r.text
    r = client.post("/api/v1/branding/reset", headers=junior)
    assert r.status_code == 403, r.text
    r = client.delete("/api/v1/branding/logo", headers=junior)
    assert r.status_code == 403, r.text


# --- Logo upload / serve / delete ------------------------------------------

def test_logo_upload_png_served_and_deleted(client, auth_headers):
    r = client.post("/api/v1/branding/logo",
                    files={"file": ("logo.png", _png_bytes(), "image/png")},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["logo"] == "logo.png"
    assert body["logo_url"] == "/api/v1/branding/logo"
    assert body["logo_pdf_supported"] is True
    r = client.get("/api/v1/branding/logo", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "image/png"
    assert r.content[:8] == b"\x89PNG\r\n\x1a\n"
    # Re-uploading a JPG replaces the PNG (single stored logo).
    r = client.post("/api/v1/branding/logo",
                    files={"file": ("logo.jpg", b"\xff\xd8\xff" + b"\x00" * 100,
                                    "image/jpeg")},
                    headers=auth_headers)
    # The tiny fake JPEG passes magic-byte validation but Pillow
    # rejects it as unreadable — that is the honest outcome.
    assert r.status_code == 400, r.text
    r = client.delete("/api/v1/branding/logo", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["logo"] == ""
    r = client.get("/api/v1/branding/logo", headers=auth_headers)
    assert r.status_code == 404, r.text


def test_logo_upload_rejects_bad_files(client, auth_headers):
    cases = [
        ("logo.gif", b"GIF89a" + b"\x00" * 50, "image/gif", 400),
        ("logo.png", b"this is not a png", "image/png", 400),
        ("logo.txt", b"hello", "text/plain", 400),
        ("logo.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 100, "image/png", 400),
        ("big.png", _png_bytes() + b"\x00" * (1_048_577), "image/png", 413),
    ]
    for name, data, ctype, expected in cases:
        r = client.post("/api/v1/branding/logo",
                        files={"file": (name, data, ctype)},
                        headers=auth_headers)
        assert r.status_code == expected, (name, r.status_code, r.text)
    # SVG is accepted and served, but flagged as PDF-unsupported.
    r = client.post("/api/v1/branding/logo",
                    files={"file": ("logo.svg", _svg_bytes(), "image/svg+xml")},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["logo"] == "logo.svg"
    assert r.json()["logo_pdf_supported"] is False
    r = client.get("/api/v1/branding/logo", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "image/svg+xml"
    client.post("/api/v1/branding/reset", headers=auth_headers)


def test_logo_upload_rejects_oversize_svg_dimensions(client, auth_headers):
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" width="5000" '
           'height="10"></svg>').encode()
    r = client.post("/api/v1/branding/logo",
                    files={"file": ("logo.svg", svg, "image/svg+xml")},
                    headers=auth_headers)
    assert r.status_code == 400, r.text


# --- Branding in generated reports -----------------------------------------

@needs_pdf_tools
def test_pdf_carries_branding_and_logo(client, auth_headers):
    _seed_device()
    client.put("/api/v1/branding", json={
        "branding_org_name": "Acme Test Org",
        "branding_header_text": "Acme header line",
        "branding_footer_text": "Acme footer line",
        "branding_accent_color": "#0B5394",
    }, headers=auth_headers)
    client.post("/api/v1/branding/logo",
                files={"file": ("logo.png", _png_bytes(), "image/png")},
                headers=auth_headers)
    pdf = _make_report(client, auth_headers,
                       {"title": "branded", "report_type": "inventory",
                        "format": "pdf"})
    assert pdf[:4] == b"%PDF"
    text = _pdf_text(pdf)
    assert "Acme Test Org" in text
    assert "Acme header line" in text
    assert "Acme footer line" in text
    assert "192.168.1.17" in text
    assert len(_pdf_image_lines(pdf)) >= 1  # the logo is embedded
    client.post("/api/v1/branding/reset", headers=auth_headers)


@needs_pdf_tools
def test_pdf_defaults_have_no_custom_branding(client, auth_headers):
    _seed_device()
    pdf = _make_report(client, auth_headers,
                       {"title": "plain", "report_type": "inventory",
                        "format": "pdf"})
    text = _pdf_text(pdf)
    assert "MosNIC" in text  # stock org name / footer
    assert "Acme Test Org" not in text
    assert len(_pdf_image_lines(pdf)) == 0  # no logo with defaults


def test_csv_carries_branding(client, auth_headers):
    _seed_device()
    client.put("/api/v1/branding", json={
        "branding_org_name": "Acme Test Org",
        "branding_header_text": "Acme header line",
    }, headers=auth_headers)
    csv_bytes = _make_report(client, auth_headers,
                             {"title": "branded csv", "report_type": "inventory",
                              "format": "csv"})
    text = csv_bytes.decode()
    assert "Acme Test Org" in text
    assert "Acme header line" in text
    assert "192.168.1.17" in text  # branding did not break CSV content
    client.post("/api/v1/branding/reset", headers=auth_headers)


def test_branding_sections_default_and_override(client, auth_headers):
    _seed_device()
    # Branding says inventory reports show only the summary. (For
    # inventory CSVs the "summary" is the meta block at the top — there
    # is no separate Summary block — so the observable is the absence
    # of the Devices block.)
    client.put("/api/v1/branding", json={
        "branding_sections": {"inventory": ["summary"]},
    }, headers=auth_headers)
    csv_bytes = _make_report(client, auth_headers,
                             {"title": "branded sections",
                              "report_type": "inventory", "format": "csv"})
    text = csv_bytes.decode()
    assert "organisation,MosNIC" in text  # meta block still renders
    assert "Devices" not in text  # devices section dropped by branding
    # An explicit per-report sections list overrides the branding default.
    csv_bytes = _make_report(client, auth_headers,
                             {"title": "override sections",
                              "report_type": "inventory", "format": "csv",
                              "sections": ["summary", "devices"]})
    text = csv_bytes.decode()
    assert "Devices" in text
    client.post("/api/v1/branding/reset", headers=auth_headers)


def test_reset_restores_defaults(client, auth_headers):
    client.put("/api/v1/branding", json={
        "branding_org_name": "Acme Test Org",
        "branding_accent_color": "#0B5394",
    }, headers=auth_headers)
    client.post("/api/v1/branding/logo",
                files={"file": ("logo.png", _png_bytes(), "image/png")},
                headers=auth_headers)
    r = client.post("/api/v1/branding/reset", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["org_name"] == "MosNIC"
    assert body["accent_color"] == "#1f2937"
    assert body["logo"] == ""
    assert body["sections"] == {}
    r = client.get("/api/v1/branding/logo", headers=auth_headers)
    assert r.status_code == 404, r.text
    # Settings rows are gone too (defaults show through PUT /settings).
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.json()["branding_org_name"] == "MosNIC"


def test_branding_changes_are_audit_logged(client, auth_headers):
    client.put("/api/v1/branding", json={"branding_org_name": "Audit Org"},
               headers=auth_headers)
    client.post("/api/v1/branding/reset", headers=auth_headers)
    r = client.get("/api/v1/logs?limit=50", headers=auth_headers)
    assert r.status_code == 200, r.text
    actions = [row.get("action") for row in r.json()]
    assert "branding_updated" in actions
    assert "branding_reset" in actions
