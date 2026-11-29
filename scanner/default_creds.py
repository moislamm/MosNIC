"""Default-credential check stage — runs AFTER nmap in the scan pipeline.

Safe, read-only, non-locking by design: it only tries to LOG IN with
well-known factory defaults on services THIS scan actually discovered
open. It never brute-forces, never tries a password list, never writes
anything to a target, and never locks an account by volume (at most
three attempts per service per scan, with a pause between them).

EXACT credential list (8 pairs — the whole list, nothing else):
    admin/admin, admin/password, root/root, admin/1234,
    admin/admin123, user/user, root/password, admin/12345
Per service only the FIRST 3 pairs are tried (MAX_ATTEMPTS_PER_SERVICE),
in the order above, and trying stops at the first success. A service
that already has an open (non-archived) default-credential finding for
that host+port is skipped entirely — it is not re-tested unless the
finding is archived/deleted first (or the stage is called with
force=True).

Services covered (only when nmap found the port OPEN on the target):
    SSH 22, FTP 21, Telnet 23,
    HTTP Basic Auth on 80/443/8080/8443/8123/8000/9000 — ONLY when the
    service advertises Basic auth (an unauthenticated GET returns 401
    with a `WWW-Authenticate: Basic` header). A service that needs no
    login, or uses Digest/form auth, is not tested.
    A port NOT in that list is still tested when nmap identified the
    service on it as one of the four testable families (e.g. an HTTP
    admin panel on 18080, or SSH moved to a high port): the detected
    service name is used instead of the port number. Anything else
    (a port nmap could not identify, or a service outside the four
    families) is never probed.

Transports (stdlib where possible):
    FTP    — ftplib (real login attempt).
    Telnet — raw socket: banner + login:/Password: prompt exchange.
    HTTP   — http.client with an Authorization: Basic header.
    SSH    — paramiko IF installed (added to backend/requirements.txt,
             which the scanner image installs — see scanner/Dockerfile).
             WITHOUT paramiko there is NO full SSH login test: the
             stage only reads the SSH banner ("SSH-...") to confirm the
             service is really SSH, records the service as "not
             testable" (reason: paramiko not installed), and moves on.
             It never claims a login test it did not run.

Outcomes per service: "success" (finding stored), "auth failed"
(all attempts rejected — no finding), "not testable" (connection
refused / timeout / banner unreadable / SSH without paramiko — NEVER
a finding, NEVER a scan failure), "skipped" (open finding exists).
A single untestable service never fails the scan; only a bug in this
stage's own code raises (the caller then fails the scan loudly, like
every other post-Nmap stage — see scanner/nmap_runner.py).

Findings go through the shared scanner/nmap_runner._store_findings
helper with source="default-creds" (see backend/app/models.py
FINDING_SOURCES). Severity: "critical" when the working login is
root/admin on SSH, Telnet or an HTTP admin panel; "high" otherwise
(FTP included — file access, but no shell). Remediation always starts
"Change the default password immediately …".
"""
from __future__ import annotations

import base64
import ftplib
import http.client
import logging
import socket
import sys
import time
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from scanner.nmap_runner import validate_targets  # noqa: E402

logger = logging.getLogger("mosnic.default_creds")

# The complete credential list — exactly these 8 pairs, in this order.
# Only the first MAX_ATTEMPTS_PER_SERVICE are ever tried per service.
DEFAULT_CREDENTIALS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"),
    ("admin", "password"),
    ("root", "root"),
    ("admin", "1234"),
    ("admin", "admin123"),
    ("user", "user"),
    ("root", "password"),
    ("admin", "12345"),
)
MAX_ATTEMPTS_PER_SERVICE = 3
ATTEMPT_DELAY_SECONDS = 0.5
CONNECT_TIMEOUT_SECONDS = 5

# port -> service. Only these ports are ever tested, and only when nmap
# found them OPEN on the target in this scan. (8000/9000 are in the list
# because they are among the most common open ports on this network —
# live top-ports showed 8 hosts each — and are the usual alt-HTTP ports
# for cameras/NAS/admin panels.)
SERVICE_PORTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    80: "http",
    443: "http",
    8000: "http",
    8080: "http",
    8443: "http",
    8123: "http",
    9000: "http",
}
HTTPS_PORTS = {443, 8443}

# Detected-service fallback (build_default_creds_targets): nmap's
# service name for the port, used ONLY when the port is not in
# SERVICE_PORTS above. Only the four testable families are ever
# probed; anything else (mysql, smb, unknown, ...) is skipped.
# "https" maps to the "http" check with TLS on.
SERVICE_NAMES: dict[str, str] = {
    "http": "http",
    "https": "http",
    "ssh": "ssh",
    "ftp": "ftp",
    "telnet": "telnet",
}

# Outcome strings returned per service (also used in the stage summary).
OUTCOME_SUCCESS = "success"
OUTCOME_AUTH_FAILED = "auth_failed"
OUTCOME_NOT_TESTABLE = "not_testable"
OUTCOME_SKIPPED = "skipped"


def _ensure_project_root() -> None:
    root = str(Path(__file__).resolve().parents[1])
    if root not in sys.path:
        sys.path.insert(0, root)


def build_default_creds_targets(hosts: list[dict]) -> list[dict]:
    """Build the (host, port, service) list for this scan — ONLY open
    TCP ports from this scan's parsed-nmap host dicts. A port qualifies
    by number (SERVICE_PORTS) or, failing that, by nmap's detected
    service name on that port (SERVICE_NAMES — e.g. an HTTP admin
    panel on 18080). Nothing else is ever probed. Each target also
    carries use_tls: True/False when the detected service settled TLS
    (https), None when the port-number rule should decide (the old
    behaviour — TLS iff the port is in HTTPS_PORTS)."""
    targets: list[dict] = []
    seen: set[tuple[str, int]] = set()
    for h in hosts or []:
        ip = (h or {}).get("ip")
        if not ip:
            continue
        for p in (h.get("ports") or []):
            if p.get("state") != "open":
                continue
            if (p.get("protocol") or "tcp").lower() != "tcp":
                continue
            try:
                port = int(p["port"])
            except (TypeError, ValueError):
                continue
            service = SERVICE_PORTS.get(port)
            use_tls: bool | None = None
            if not service:
                # Fallback: nmap's detected service name for this port.
                detected = (p.get("service") or "").strip().lower()
                service = SERVICE_NAMES.get(detected)
                if not service:
                    continue
                use_tls = detected == "https"
            key = (str(ip), port)
            if key in seen:
                continue
            seen.add(key)
            targets.append({"host": str(ip), "port": port, "service": service,
                            "use_tls": use_tls})
    return targets


def _severity_for(service: str, username: str) -> str:
    """critical for a working root/admin login on SSH, Telnet or an
    HTTP admin panel (full control of the device/service); high for
    everything else (FTP, or a non-admin user)."""
    if username in ("root", "admin") and service in ("ssh", "telnet", "http"):
        return "critical"
    return "high"


def _finding_row(host: str, port: int, service: str, username: str,
                 attempts: int) -> dict:
    return {
        "template_id": f"default-creds/{service}",
        "name": f"Default credentials work on {service} ({host}:{port})",
        "severity": _severity_for(service, username),
        "host": host,
        "port": port,
        "protocol": "tcp",
        "description": (
            f"Login as {username!r} with a well-known default password "
            f"succeeded on {host}:{port} ({service}) after {attempts} "
            f"attempt(s). Anyone on the network can log in the same way."),
        "matched_at": f"{host}:{port}",
        "reference": "CWE-798: Use of Hard-coded Credentials",
        "remediation": (
            f"Change the default password immediately for {username!r} on "
            f"{service} ({host}:{port}); use a long unique password, "
            f"disable password login in favour of key-based auth where "
            f"possible, and disable the service entirely if it is not needed."),
        "plain_summary": (
            f"Logged in to {host}:{port} ({service}) with the default "
            f"{username} password — anyone on the network could do the same."),
        "module": None,
        "session_id": None,
    }


# --- Per-service login attempts -------------------------------------------
# Each _try_* returns True (login worked), False (login rejected) or
# None (not testable: connection refused / timeout / protocol error /
# no login prompt). Callers treat None as "stop this service, record
# not_testable" — never as a finding and never as a scan failure.
# They are module-level functions so tests can monkeypatch them.

def _try_ftp(host: str, port: int, username: str, password: str) -> bool | None:
    try:
        ftp = ftplib.FTP(timeout=CONNECT_TIMEOUT_SECONDS)
        ftp.connect(host, port)
        try:
            ftp.login(username, password)
        finally:
            try:
                ftp.quit()
            except Exception:
                try:
                    ftp.close()
                except Exception:
                    pass
        return True
    except ftplib.error_perm:
        return False
    except (OSError, EOFError, ftplib.Error):
        return None


def _read_until(sock: socket.socket, markers: tuple[bytes, ...],
                timeout: float = 5.0) -> bytes:
    sock.settimeout(timeout)
    buf = b""
    try:
        while True:
            chunk = sock.recv(1024)
            if not chunk:
                break
            buf += chunk
            low = buf.lower()
            if any(m in low for m in markers):
                break
            if len(buf) > 4096:
                break
    except socket.timeout:
        pass
    return buf


def _try_telnet(host: str, port: int, username: str, password: str) -> bool | None:
    try:
        sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT_SECONDS)
    except OSError:
        return None
    try:
        banner = _read_until(sock, (b"login:", b"username:", b"user:"))
        if b"login:" not in banner.lower() and b"username:" not in banner.lower() \
                and b"user:" not in banner.lower():
            return None  # No login prompt — not a password login service.
        sock.sendall(username.encode() + b"\r\n")
        pw_prompt = _read_until(sock, (b"password:",))
        if b"password:" not in pw_prompt.lower():
            return None
        sock.sendall(password.encode() + b"\r\n")
        resp = _read_until(sock, (b"# ", b"$ ", b"> ", b"login incorrect",
                                  b"login failed", b"incorrect", b"denied"))
        low = resp.lower()
        if any(bad in low for bad in (b"login incorrect", b"login failed",
                                      b"incorrect", b"denied", b"login:")):
            return False
        if any(p in low for p in (b"# ", b"$ ", b"> ")):
            return True
        return None  # Ambiguous response — do not claim success.
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _http_advertises_basic_auth(host: str, port: int, *, use_tls: bool | None = None) -> bool | None:
    """True if an unauthenticated GET gets 401 + WWW-Authenticate:
    Basic. False if the service answers without auth (or with a
    non-Basic scheme — Digest/form logins are not tested). None if the
    service cannot be reached / does not answer HTTP. use_tls=None
    means "TLS iff the port is a known HTTPS port" (the old rule)."""
    tls = (port in HTTPS_PORTS) if use_tls is None else use_tls
    conn_cls = http.client.HTTPSConnection if tls else http.client.HTTPConnection
    try:
        conn = conn_cls(host, port, timeout=CONNECT_TIMEOUT_SECONDS)
        try:
            conn.request("GET", "/")
            resp = conn.getresponse()
            resp.read()
            if resp.status == 401:
                return "basic" in (resp.getheader("WWW-Authenticate") or "").lower()
            return False
        finally:
            conn.close()
    except (OSError, http.client.HTTPException):
        return None


def _try_http_basic(host: str, port: int, username: str, password: str, *, use_tls: bool | None = None) -> bool | None:
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    tls = (port in HTTPS_PORTS) if use_tls is None else use_tls
    conn_cls = http.client.HTTPSConnection if tls else http.client.HTTPConnection
    try:
        conn = conn_cls(host, port, timeout=CONNECT_TIMEOUT_SECONDS)
        try:
            conn.request("GET", "/", headers={"Authorization": f"Basic {token}"})
            resp = conn.getresponse()
            resp.read()
            if resp.status == 401:
                return False
            if resp.status in (200, 201, 204, 301, 302, 303, 307, 308):
                return True
            return None  # Unexpected status — do not claim success.
        finally:
            conn.close()
    except (OSError, http.client.HTTPException):
        return None


def _ssh_banner(host: str, port: int) -> str | None:
    """Read the SSH version banner ("SSH-2.0-..."). None if the port
    does not speak SSH / cannot be reached."""
    try:
        sock = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT_SECONDS)
    except OSError:
        return None
    try:
        data = _read_until(sock, (b"\n",))
        text = data.decode("ascii", errors="ignore").strip()
        return text if text.startswith("SSH-") else None
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _try_ssh(host: str, port: int, username: str, password: str) -> bool | None:
    """Full SSH password-login test via paramiko when installed.
    Without paramiko: banner-only — returns None (not testable) and
    the caller records that reason honestly. NEVER claims a login
    test that did not run."""
    try:
        import paramiko  # noqa: PLC0415 — optional dependency, lazy import
    except ImportError:
        return None
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(host, port=port, username=username, password=password,
                           timeout=CONNECT_TIMEOUT_SECONDS,
                           banner_timeout=CONNECT_TIMEOUT_SECONDS,
                           auth_timeout=CONNECT_TIMEOUT_SECONDS,
                           allow_agent=False, look_for_keys=False)
        finally:
            client.close()
        return True
    except paramiko.AuthenticationException:
        return False
    except Exception:
        # Bad host key, banner error, timeout, connection drop: the
        # service is not testable by this method — not a finding.
        return None


def _paramiko_available() -> bool:
    try:
        import paramiko  # noqa: PLC0415,F401
        return True
    except ImportError:
        return False


# --- Stage -----------------------------------------------------------------

def _has_open_finding(db, host: str, port: int) -> bool:
    """True if a non-archived default-credential finding already exists
    for this host+port (any scan) — the service must not be re-tested."""
    from backend.app.models import VulnerabilityFinding

    return db.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.source == "default-creds",
        VulnerabilityFinding.host == str(host),
        VulnerabilityFinding.port == port,
        VulnerabilityFinding.archived == False,  # noqa: E712
    ).first() is not None


def check_service(host: str, port: int, service: str, *,
                  attempts: tuple[tuple[str, str], ...] | None = None,
                  use_tls: bool | None = None) -> dict:
    """Try to log in to ONE service with the curated default list.

    Returns {"outcome": "success"|"auth_failed"|"not_testable",
    "username": str|None, "attempts": int, "reason": str|None}.
    At most MAX_ATTEMPTS_PER_SERVICE pairs are tried (the first N of
    the list, in order); trying stops at the first success. A
    connection-level failure stops the service immediately (further
    pairs would fail the same way). HTTP services are only attempted
    when they advertise Basic auth; SSH without paramiko is reported
    not_testable with that reason. use_tls is passed to the HTTP
    helpers (None = the port-number rule)."""
    pairs = list(attempts if attempts is not None else DEFAULT_CREDENTIALS)
    tried = 0
    if service == "http":
        advertises = _http_advertises_basic_auth(host, port, use_tls=use_tls)
        if advertises is None:
            return {"outcome": OUTCOME_NOT_TESTABLE, "username": None,
                    "attempts": 0, "reason": "could not reach the web service"}
        if not advertises:
            return {"outcome": OUTCOME_NOT_TESTABLE, "username": None,
                    "attempts": 0,
                    "reason": "service does not advertise HTTP Basic auth"}
    if service == "ssh" and not _paramiko_available():
        banner = _ssh_banner(host, port)
        if banner is None:
            return {"outcome": OUTCOME_NOT_TESTABLE, "username": None,
                    "attempts": 0, "reason": "could not read an SSH banner"}
        return {"outcome": OUTCOME_NOT_TESTABLE, "username": None,
                "attempts": 0,
                "reason": "SSH login test needs paramiko, which is not "
                          "installed — banner only confirmed the service is SSH"}
    attempt_fn = {"ftp": _try_ftp, "telnet": _try_telnet,
                  "http": lambda h, p, u, pw: _try_http_basic(h, p, u, pw, use_tls=use_tls),
                  "ssh": _try_ssh}[service]
    for username, password in pairs[:MAX_ATTEMPTS_PER_SERVICE]:
        tried += 1
        result = attempt_fn(host, port, username, password)
        if result is True:
            return {"outcome": OUTCOME_SUCCESS, "username": username,
                    "attempts": tried, "reason": None}
        if result is None:
            return {"outcome": OUTCOME_NOT_TESTABLE, "username": None,
                    "attempts": tried,
                    "reason": "connection failed during login attempt"}
        if tried < min(MAX_ATTEMPTS_PER_SERVICE, len(pairs)):
            time.sleep(ATTEMPT_DELAY_SECONDS)
    return {"outcome": OUTCOME_AUTH_FAILED, "username": None,
            "attempts": tried, "reason": None}


def run_default_creds_stage(db, scan, hosts: list[dict], *,
                            force: bool = False) -> dict:
    """Run the default-credential stage for one scan and persist
    findings. db: SQLAlchemy session; scan: the Scan row (already
    upserted by nmap); hosts: this scan's parsed-nmap host dicts.
    Returns {"targets": n, "tested": n, "findings": n, "skipped": n,
    "not_testable": n, "progress_note": str}. Raises only on this
    stage's own errors (e.g. an out-of-allowlist target — validated
    BEFORE any login attempt); a single untestable service is recorded
    in the summary and never raises."""
    _ensure_project_root()
    targets = build_default_creds_targets(hosts)
    if not targets:
        scan.stage = "default-creds"
        scan.progress_note = ("Default credentials: no testable services "
                              "discovered — nothing to check")
        db.commit()
        return {"targets": 0, "tested": 0, "findings": 0, "skipped": 0,
                "not_testable": 0, "progress_note": scan.progress_note}
    # Scope check BEFORE any login attempt — no packet is sent for
    # a target outside the remaining scope (blocked ranges / host
    # cap). Pass the scan's validation context so a
    from backend.app.services.scope import scan_validation_kwargs
    validate_targets([t["host"] for t in targets],
                     **scan_validation_kwargs(db, scan))
    scan.stage = "default-creds"
    scan.progress_note = f"Default credentials: checking {len(targets)} service(s)"
    db.commit()

    rows: list[dict] = []
    tested = skipped = not_testable = 0
    for t in targets:
        host, port, service = t["host"], t["port"], t["service"]
        if not force and _has_open_finding(db, host, port):
            skipped += 1
            logger.info("Default creds: skipping %s:%d (%s) — open finding exists",
                        host, port, service)
            continue
        result = check_service(host, port, service, use_tls=t.get("use_tls"))
        if result["outcome"] == OUTCOME_SUCCESS:
            tested += 1
            rows.append(_finding_row(host, port, service,
                                     result["username"] or "admin",
                                     result["attempts"]))
            logger.warning("Default creds: WORKING default login %s on %s:%d (%s)",
                           result["username"], host, port, service)
        elif result["outcome"] == OUTCOME_NOT_TESTABLE:
            not_testable += 1
            logger.info("Default creds: %s:%d (%s) not testable: %s",
                        host, port, service, result.get("reason"))
        else:
            tested += 1
    from scanner.nmap_runner import _store_findings
    findings = _store_findings(db, scan, rows, source="default-creds") if rows else 0
    db.commit()
    note = (f"Default credentials: {tested} service(s) tested, "
            f"{findings} finding(s)"
            + (f", {skipped} skipped (finding already open)" if skipped else "")
            + (f", {not_testable} not testable" if not_testable else ""))
    scan.progress_note = note
    db.commit()
    logger.info("Default creds stage for scan %s: %s", scan.id, note)
    return {"targets": len(targets), "tested": tested, "findings": findings,
            "skipped": skipped, "not_testable": not_testable,
            "progress_note": note}
