"""Nikto HTTPS fix (1.17.15) — the scanner image never installed
Net::SSLeay or IO::Socket::SSL, so Nikto 2.6.1 had NO TLS/SSL support:
every HTTPS scan failed with "TLS/SSL support not available" and no
XML output, while HTTP scans worked fine. The bug shipped unnoticed
from 1.10.0 because a bare `nikto -Version` exits 0 even with the
warning. Both historical failures in the DB are HTTPS targets
(example.org 2026-12-01, example.com
2026-11-29). These tests pin the fix at the source level; the live
deploy proves an HTTPS Nikto scan against Home Assistant completes.

No DB, no Docker: pure file assertions + runner helper unit tests.
"""
from __future__ import annotations

from pathlib import Path

from scanner.nikto_runner import (
    build_nikto_args,
    nikto_ssl_unavailable,
)

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _uncommented_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if not ln.strip().startswith("#")]


def test_scanner_dockerfile_installs_nikto_ssl_perl_modules():
    """The 1.10.0 engines RUN must install both SSL Perl modules —
    libnet-ssleay-perl is what Nikto's LW2 needs, libio-socket-ssl-perl
    is the fallback some Nikto paths use."""
    dockerfile = _read("scanner/Dockerfile")
    lines = _uncommented_lines(dockerfile)
    install = "\n".join(ln for ln in lines if "libxml-writer-perl" in ln
                        or "libnet-ssleay-perl" in ln
                        or "libio-socket-ssl-perl" in ln)
    assert "libnet-ssleay-perl" in install, (
        "scanner/Dockerfile must install libnet-ssleay-perl for Nikto HTTPS")
    assert "libio-socket-ssl-perl" in install, (
        "scanner/Dockerfile must install libio-socket-ssl-perl for Nikto HTTPS")
    # Still on the same apt line as the other Nikto Perl deps.
    assert "libxml-writer-perl" in install
    assert "libjson-perl" in _read("scanner/Dockerfile")


def test_scanner_dockerfile_probes_nikto_ssl_support():
    """A bare `nikto -Version` probe is NOT enough — it exits 0 even
    when SSL support is missing (that is how this shipped broken).
    The build must fail loudly if Net::SSLeay does not load or if
    nikto reports TLS/SSL support as unavailable."""
    dockerfile = _read("scanner/Dockerfile")
    assert "perl -MNet::SSLeay" in dockerfile
    assert "perl -MIO::Socket::SSL" in dockerfile
    assert "TLS/SSL support not available" in dockerfile, (
        "the Dockerfile probe must grep for the SSL-unavailable marker")


def test_nikto_ssl_unavailable_detector():
    """The runner's detector recognises Nikto's SSL-missing marker
    and nothing else — the exact stderr from the live failure, a
    normal scan's output, and an empty string."""
    assert nikto_ssl_unavailable(
        "- ***** TLS/SSL support not available (see docs for SSL install) *****\n"
        "- ERROR: -ssl was specified but TLS/SSL is not available.")
    assert nikto_ssl_unavailable(
        "Use of uninitialized value $LW2::_SSL_LIBRARY in string eq "
        "at /opt/nikto/program/nikto.pl line 45.\n"
        "- ***** TLS/SSL support not available (see docs for SSL install) *****")
    assert not nikto_ssl_unavailable(
        "+ 8198 requests: 0 errors and 8 items reported on the remote host")
    assert not nikto_ssl_unavailable("")
    assert not nikto_ssl_unavailable("ERROR: host unreachable")


def test_nikto_args_pass_https_target_through():
    """The runner does not mangle HTTPS targets — Nikto itself
    decides the scheme from the URL, so an https:// target must reach
    the binary unchanged (the failure was in the image, never in the
    argv)."""
    args = build_nikto_args(url="https://192.168.1.18:8123/",
                            output_file="/tmp/n.xml")
    assert args[args.index("-h") + 1] == "https://192.168.1.18:8123/"
    assert "-Format" in args and args[args.index("-Format") + 1] == "xml"


def test_nikto_runner_docstring_records_ssl_requirement():
    """The runner's install note must name the SSL packages, so the
    next person reading it does not drop them as unneeded."""
    runner = _read("scanner/nikto_runner.py")
    assert "libnet-ssleay-perl" in runner
    assert "libio-socket-ssl-perl" in runner
    assert "nikto_ssl_unavailable" in runner
