"""Regression tests for PDF report truncation (fixed 2026-11-28).

Live reproduction (2026-11-28, 23 devices): the old PDF
* had NO column widths, so ReportLab sized the table wider than the A4
  page and centred it — the entire IP column fell off the left edge
  (0 of 23 IPs in the extracted text) and hostnames were clipped
  ("ostname");
* hard-sliced the Ports cell to 120 chars (``r["ports"][:120]``), dropping
  e.g. ports 8081/8200/9000 on 192.168.11.254 (184-char ports string);
* used raw-string cells that never wrap, so over-long values overflowed
  their column instead of flowing to the next line;
* had no page numbers.

These tests generate real PDFs through the API and extract their text
with pdftotext (skipped where the binary is unavailable).
"""
import re
import shutil
import subprocess

import pytest

from backend.app.database import SessionLocal
from backend.app.models import Device, Port

pdftotext = shutil.which("pdftotext")
pdfinfo = shutil.which("pdfinfo")
needs_tools = pytest.mark.skipif(not pdftotext or not pdfinfo,
                                 reason="pdftotext/pdfinfo not available")

# The exact 11-port string from live device 192.168.11.254 (184 chars) —
# the old code cut it to 120 chars, losing 8081/8200/9000.
LIVE_254_PORTS = (
    "21/tcp ftp, 22/tcp ssh, 80/tcp http, 111/tcp rpcbind, 443/tcp https, "
    "4443/tcp pharos, 8000/tcp http-alt, 8010/tcp xmpp, "
    "8081/tcp blackice-icecap, 8200/tcp trivnet1, 9000/tcp cslistener"
)


def _seed(devices):
    """devices: list of (ip, hostname, os_name, [(port, service), ...])."""
    db = SessionLocal()
    try:
        for ip, hostname, os_name, ports in devices:
            dev = Device(ip=ip, hostname=hostname, os_name=os_name, status="active")
            db.add(dev)
            db.flush()
            for port, service in ports:
                db.add(Port(device_id=dev.id, port=port, protocol="tcp",
                            state="open", service_name=service))
        db.commit()
    finally:
        db.close()


def _make_pdf(client, auth_headers, title="pdf truncation test"):
    r = client.post("/api/v1/reports",
                    json={"title": title, "report_type": "inventory", "format": "pdf"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    dl = client.get(f"/api/v1/reports/{r.json()['id']}/download", headers=auth_headers)
    assert dl.status_code == 200, dl.text
    assert dl.content.startswith(b"%PDF")
    return dl.content


def _pdf_text(pdf_bytes):
    return subprocess.run([pdftotext, "-", "-"], input=pdf_bytes,
                          capture_output=True, check=True).stdout.decode()


def _pdf_pages(pdf_bytes):
    out = subprocess.run([pdfinfo, "-"], input=pdf_bytes,
                         capture_output=True, check=True).stdout.decode()
    return int([ln for ln in out.splitlines() if ln.startswith("Pages:")][0].split(":")[1])


def _present(needle, text):
    """True if needle appears in text modulo line-wrap newlines/whitespace.

    Wrapped Paragraph values are split across visual lines; in content
    order the fragments are adjacent, separated only by newlines.
    """
    flat_nl = text.replace("\n", "")
    flat_ws = re.sub(r"\s+", "", text)
    return needle in flat_nl or re.sub(r"\s+", "", needle) in flat_ws


@needs_tools
def test_pdf_contains_every_ip_hostname_and_port(client, auth_headers):
    _seed([
        ("192.168.11.254", None, None,
         [(21, "ftp"), (22, "ssh"), (80, "http"), (111, "rpcbind"), (443, "https"),
          (4443, "pharos"), (8000, "http-alt"), (8010, "xmpp"),
          (8081, "blackice-icecap"), (8200, "trivnet1"), (9000, "cslistener")]),
        ("192.168.11.60", "nas & backup <unit>", None,
         [(21, "ftp"), (22, "ssh"), (23, "telnet"), (80, "http"), (111, "rpcbind"),
          (445, "microsoft-ds"), (2049, "nfs"), (8001, "vcom-tunnel"),
          (8002, "teradataordbms")]),
        ("192.168.11.62", "very-long-hostname-number-062.corp.example", "Linux 5.4 - 5.10",
         [(443, "https"), (554, "rtsp"), (1024, "kdm"), (2020, "xinupageserver"),
          (8443, "https-alt"), (8800, "sunwebadmin")]),
    ])
    pdf = _make_pdf(client, auth_headers)
    text = _pdf_text(pdf)
    for ip in ("192.168.11.254", "192.168.11.60", "192.168.11.62"):
        assert _present(ip, text), f"IP missing from PDF: {ip}"
    assert _present("nas & backup <unit>", text)  # XML-special chars escaped, not lost
    assert _present("very-long-hostname-number-062.corp.example", text)
    for token in ("8081/tcp", "8200/tcp", "9000/tcp", "8002/tcp", "teradataordbms"):
        assert _present(token, text), f"port token missing from PDF: {token}"
    assert _present(LIVE_254_PORTS, text)  # full 184-char string, not the old [:120] slice
    # The PDF gained sections after the 2026-11-28 reports rework
    # (Summary / Top risks / Trends / Open ports / Services / Findings /
    # Port changes), so it is no longer a 1-page document — check the
    # numbering is coherent instead of asserting a fixed page count.
    pages = _pdf_pages(pdf)
    assert f"Page 1 of {pages}" in text
    assert f"Page {pages} of {pages}" in text


@needs_tools
def test_pdf_paginates_large_dataset_with_repeated_header(client, auth_headers):
    services = ["ftp", "ssh", "telnet", "http", "rpcbind", "https", "pharos",
                "http-alt", "xmpp", "blackice-icecap", "trivnet1", "cslistener"]
    devices = []
    for i in range(60):
        ports = [((21 + j * 37) % 65535 or 1000, services[j % len(services)])
                 for j in range(12)]
        devices.append((f"10.0.{i // 256}.{i % 256}",
                        f"very-long-hostname-number-{i:03d}.corp.example",
                        "Linux 5.4 - 5.10" if i % 3 else "Windows Server 2022 Datacenter",
                        ports))
    _seed(devices)
    pdf = _make_pdf(client, auth_headers, title="large pdf test")
    pages = _pdf_pages(pdf)
    assert pages >= 2, f"expected multi-page PDF, got {pages} page(s)"
    text = _pdf_text(pdf)
    for i in range(60):
        assert _present(f"10.0.{i // 256}.{i % 256}", text), f"device {i} IP missing"
        assert _present(f"very-long-hostname-number-{i:03d}.corp.example", text)
    assert f"Page 1 of {pages}" in text
    assert "Table continued on next page" in text
    # The device-table header repeats on every page OF THE DEVICE TABLE
    # (repeatRows=1). Later pages hold the other sections added by the
    # reports rework (Open ports / Services / Findings / Port changes),
    # which have their own headers — so count device-header pages
    # instead of requiring IP/Hostname on every page of the document.
    header_pages = 0
    for page in range(1, pages + 1):
        page_text = subprocess.run(
            [pdftotext, "-f", str(page), "-l", str(page), "-", "-"],
            input=pdf, capture_output=True, check=True).stdout.decode()
        if "IP" in page_text and "Hostname" in page_text:
            header_pages += 1
    assert header_pages >= 2, (
        f"device-table header repeats on only {header_pages} page(s) "
        f"of {pages} — repeatRows is not working")


def test_csv_report_keeps_full_ports_string(client, auth_headers):
    _seed([("192.168.11.254", None, None,
            [(21, "ftp"), (22, "ssh"), (80, "http"), (111, "rpcbind"), (443, "https"),
             (4443, "pharos"), (8000, "http-alt"), (8010, "xmpp"),
             (8081, "blackice-icecap"), (8200, "trivnet1"), (9000, "cslistener")])])
    r = client.post("/api/v1/reports",
                    json={"title": "csv check", "report_type": "inventory", "format": "csv"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    dl = client.get(f"/api/v1/reports/{r.json()['id']}/download", headers=auth_headers)
    assert dl.status_code == 200
    assert LIVE_254_PORTS in dl.content.decode()
