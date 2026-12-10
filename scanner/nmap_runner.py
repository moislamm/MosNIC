"""Real nmap runner — the only scanner MosNIC has.

Safety rules (do not weaken):
- argv is built as a LIST and passed to subprocess without shell=True;
  user input is never concatenated into a shell string.
- Targets are validated by backend/app/services/scope.py (the scanning
  scope engine): CIDR / single IP / IP range / hostname, RFC1918 +
  public classification, always-blocked ranges (loopback, link-local,
  multicast, reserved — 127.0.0.1 is now REFUSED, see scope.py), the
  settings-table host-count cap. (The allowlist / public checks and
  the public-scan confirmation + role gate were removed 2026-11-29.)
  The settings table is the
  source of truth; env vars are only the fallback when no row exists.
- Only whitelisted NSE scripts and whitelisted extra flags are accepted.
  ``--script-args`` with shell metacharacters and any ``-o*`` output flag
  from the user are rejected (the runner supplies -oX itself).
- Runs ``nmap -oX <tmpfile> -v <args> targets``, streams stdout lines to
  a Redis channel + the DB scan.live_output (append, capped), and records
  the child PID (informational only — it lives in THIS container's PID
  namespace; the backend must never kill it, see cancel_scan).
- Cancellation: POST /scans/{id}/cancel only sets the scan row's status
  to CANCELLED (+ revokes the queued Celery task). The runner re-reads
  that status mid-run (see _require_not_cancelled) and, on seeing it,
  terminates nmap in its own namespace and returns a cancelled summary
  — the scan is never flipped to COMPLETED and no results, history or
  posture rows are written for the cancelled run.
"""
from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

# Allow importing backend.app when scanner runs standalone (worker image).
_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from .xml_parser import parse_nmap_xml  # noqa: E402

def _ensure_project_root() -> None:
    """Celery pool workers do not reliably inherit sys.path (see
    worker/tasks.py) — re-assert the project root before lazy imports
    of backend.* inside run_scan()."""
    root = str(Path(__file__).resolve().parents[1])
    if root not in sys.path:
        sys.path.insert(0, root)


_ensure_project_root()

ALLOWED_NSE_SCRIPTS = {
    "default", "banner", "http-title", "ssl-cert", "ssh-auth-methods",
    "smb-os-discovery", "vuln", "http-headers", "http-methods", "ftp-anon",
    "smtp-commands", "dns-brute", "snmp-info", "ntp-info",
}
# Vuln set is intentionally the small "vuln" category, not arbitrary scripts.
APPROVED_FLAGS = {
    "-sS", "-sT", "-sU", "-sV", "-O", "-Pn", "-n", "-sC", "-A", "-sn",
    "--traceroute", "-v", "-vv", "--version-intensity",
    "-T0", "-T1", "-T2", "-T3", "-T4", "-T5",
    "--top-ports", "-p", "--open", "-R", "--reason", "--osscan-guess",
    "--script-timeout",
}
# Flags that take a following value, with the allowed shape of that value.
_VALUE_FLAG_PATTERNS = {
    "--top-ports": r"[0-9]+",
    "-p": r"[0-9,\-]+",
    "--version-intensity": r"[0-9]+",
    "--script-timeout": r"[0-9]+[smh]?",  # e.g. 600, 10m, 5m
}
SHELL_CHARS = set(";|&$`\\\"\n\r<>")
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63}(?<!-))*$")

LIVE_OUTPUT_CAP = 200_000  # chars kept in DB per scan


class _ScanCancelled(Exception):
    """Raised internally when the runner notices the scan row was
    cancelled (POST /scans/{id}/cancel). Caught in run_scan(), which
    terminates nmap in THIS process's namespace and returns a
    cancelled summary — never COMPLETED, never writing results."""


def _is_cancelled(db, scan) -> bool:
    """Re-read the scan row's status from the DB. The runner's own
    session caches the row, so a plain attribute read would never see
    the cancel endpoint's commit — only status is expired (never the
    whole row: a full refresh would discard uncommitted live_output
    / stage assignments). Any read failure is treated as "not
    cancelled": a transient DB error must not abort a healthy run."""
    from backend.app.models import ScanStatus
    try:
        db.expire(scan, ["status"])
        return scan.status == ScanStatus.CANCELLED
    except Exception:
        return False


def _require_not_cancelled(db, scan) -> None:
    """Raise _ScanCancelled when the scan row says CANCELLED."""
    if _is_cancelled(db, scan):
        raise _ScanCancelled(str(scan.id))


def _finish_cancelled(db, scan, proc=None) -> dict:
    """Stop nmap (in this container's namespace — the ONLY place its
    PID is valid), mark the scan cancelled, and return the summary.
    The caller returns this dict immediately, so NO devices/ports/
    findings/history/posture rows are written for the cancelled run
    past this point, and the scan never flips to COMPLETED."""
    from backend.app.models import ScanStatus
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    scan.status = ScanStatus.CANCELLED
    scan.stage = "cancelled"
    scan.worker_pid = None
    scan.end_time = datetime.utcnow()
    if scan.start_time:
        scan.elapsed_seconds = (scan.end_time - scan.start_time).total_seconds()
    db.commit()
    return {"scan_id": str(scan.id), "cancelled": True,
            "hosts": 0, "ports": 0, "new_hosts": 0}


class TargetValidationError(ValueError):
    pass


def allowed_networks() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    raw = os.environ.get(
        "ALLOWED_TARGET_NETWORKS",
        "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")
    nets = []
    for part in raw.split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


def _target_ip_networks(target: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Resolve a validated target to the network(s) it covers for allowlist checks.
    Hostnames are resolved via DNS; a hostname that resolves only outside
    the allowlist is rejected."""
    try:
        return [ipaddress.ip_network(target, strict=False)]
    except ValueError:
        pass
    try:
        ip = ipaddress.ip_address(target)
        return [ipaddress.ip_network(f"{ip}/32" if ip.version == 4 else f"{ip}/128")]
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(target):
        raise TargetValidationError(f"Invalid target: {target!r}")
    import socket
    try:
        infos = socket.getaddrinfo(target, None)
    except socket.gaierror:
        raise TargetValidationError(f"Cannot resolve hostname: {target!r}")
    nets = []
    for _fam, _t, _p, _c, sockaddr in infos:
        try:
            ip = ipaddress.ip_address(sockaddr[0])
            nets.append(ipaddress.ip_network(f"{ip}/32" if ip.version == 4 else f"{ip}/128"))
        except ValueError:
            continue
    if not nets:
        raise TargetValidationError(f"Cannot resolve hostname: {target!r}")
    return nets


def _net_allowed(net, nets) -> bool:
    # IPv6 loopback ::1 is the v6 twin of 127.0.0.1 (localhost resolves to both).
    if net.version == 6 and net.network_address == ipaddress.IPv6Address("::1"):
        return True
    for a in nets:
        if a.version != net.version:
            continue  # subnet_of() raises TypeError across IP versions
        if net.subnet_of(a) or net.network_address in a:
            return True
    return False


def validate_targets(targets: list[str], exclude: list[str] | None = None,
                     *, user=None, role=None, public_confirmed: bool = False,
                     db=None) -> None:
    """Validate targets against the scanning scope (see
    backend/app/services/scope.py, which owns all parsing, classification
    and enforcement). Signature stays compatible with existing callers
    (scans.py, schedules.py, nuclei/zap/default-creds runners, run_scan).
    Since 2026-11-29 public targets are accepted like any other — the
    remaining checks are blocked ranges and the host cap. The scope is
    read from the settings table when a DB session is available, env
    vars otherwise.
    """
    _ensure_project_root()
    from backend.app.services.scope import enforce
    enforce(targets, user=user, role=role, public_confirmed=public_confirmed,
            db=db, exclude=exclude)


def _scan_ctx(db, scan) -> dict:
    """validate_targets kwargs for a stored Scan row (creator user,
    stored public confirmation, DB session). One place, used by
    run_scan, build_nmap_args and the Metasploit stage — a bare
    validate_targets() call anywhere in the run path defaults to
    "public not confirmed" and fails every confirmed public scan
    (found live 2026-11-28, scan da2164b9)."""
    from backend.app.services.scope import scan_validation_kwargs
    return scan_validation_kwargs(db, scan)


def _validate_extra_args(extra_args: list[str] | None) -> list[str]:
    out: list[str] = []
    args = list(extra_args or [])
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-o") or a in ("-oX", "-oN", "-oG", "-oA", "-oS"):
            raise TargetValidationError(f"Output flags are not allowed from users: {a!r}")
        if a.startswith("--script-args"):
            raise TargetValidationError("--script-args is not allowed (shell-injection risk)")
        if any(c in SHELL_CHARS for c in a):
            raise TargetValidationError(f"Invalid characters in argument: {a!r}")
        if a in APPROVED_FLAGS:
            out.append(a)
            # flags that take a value: --top-ports, -p, --version-intensity,
            # --script-timeout
            if a in _VALUE_FLAG_PATTERNS:
                if i + 1 >= len(args):
                    raise TargetValidationError(f"Flag {a} requires a value")
                v = args[i + 1]
                if not re.fullmatch(_VALUE_FLAG_PATTERNS[a], v):
                    raise TargetValidationError(f"Invalid value for {a}: {v!r}")
                out.append(v)
                i += 2
                continue
            i += 1
            continue
        raise TargetValidationError(f"Flag not allowed: {a!r}")
    return out


def _strip_port_flags(extra_args: list[str]) -> list[str]:
    """Drop -p/--top-ports pairs from validated extra args.

    Port selection is owned by the `ports` field (see build_nmap_args);
    a port flag hiding in extra_args would be emitted twice and nmap
    quits ("Only 1 -p option allowed"). The flag and its following
    value are removed together; every other flag passes through
    untouched. Only separate flag+value pairs occur here — the
    validator only approves those forms.
    """
    out: list[str] = []
    i = 0
    while i < len(extra_args):
        if extra_args[i] in ("-p", "--top-ports"):
            i += 2  # skip the flag and its value
            continue
        out.append(extra_args[i])
        i += 1
    return out


def _validate_nse_scripts(scripts: list[str] | None) -> list[str]:
    out = []
    for s in scripts or []:
        if s not in ALLOWED_NSE_SCRIPTS:
            raise TargetValidationError(f"NSE script not allowed: {s!r}")
        out.append(s)
    return out


def build_nmap_args(*, targets: list[str], profile: dict | None = None,
                    scan_type: str = "standard", ports: str | None = None,
                    timing: str | None = None, service_detection: bool | None = None,
                    os_detection: bool | None = None, traceroute: bool | None = None,
                    dns_resolution: bool | None = None, exclude: list[str] | None = None,
                    nse_scripts: list[str] | None = None,
                    extra_args: list[str] | None = None,
                    user=None, role=None, public_confirmed: bool = False,
                    db=None) -> list[str]:
    """Build the nmap argv (list, no shell). Profile values are defaults;
    explicit request fields override them.

    The user/role/public_confirmed/db kwargs are the scan's validation
    context (see scope.scan_validation_kwargs) — passed through to
    validate_targets for the remaining scope checks (blocked ranges,
    host cap)."""
    p = dict(profile or {})
    timing = timing or p.get("timing") or "T3"
    service_detection = p.get("service_detection", False) if service_detection is None else service_detection
    os_detection = p.get("os_detection", False) if os_detection is None else os_detection
    traceroute = p.get("traceroute", False) if traceroute is None else traceroute
    dns_resolution = p.get("dns_resolution", True) if dns_resolution is None else dns_resolution
    ports = ports or p.get("ports")
    scripts = _validate_nse_scripts(nse_scripts if nse_scripts is not None else p.get("nse_scripts"))
    extra = _validate_extra_args(extra_args if extra_args is not None else p.get("extra_args"))

    # Vulnerability scan (frontend sends scan_type "vuln", sometimes
    # "vulnerability"): run the NSE `vuln` category with service/version
    # detection so scripts have something to check, on the top 1000 ports
    # unless the caller asked for specific ports. --script-timeout bounds
    # slow scripts; the scripts are read-only probes, nothing destructive.
    is_vuln = scan_type in ("vuln", "vulnerability")
    if is_vuln:
        service_detection = True
        if not ports:
            ports = "top-1000"
        if "vuln" not in scripts:
            scripts = [*scripts, "vuln"]

    # 1.10.0: scan_type "service" IS the service-detection scan
    # (used by the masscan/zmap/harvester Nmap handoffs, which create
    # scans with no profile — without this the handoff would run
    # without -sV and fingerprint nothing).
    if scan_type == "service":
        service_detection = True

    argv: list[str] = []
    # "Quick" is a ping sweep (-sn) ONLY when no ports were requested.
    # With explicit ports the user wants a port scan: -sn + -p is an
    # nmap error ("You cannot use -F or -p when not doing a port scan"),
    # which previously produced an XML with 0 hosts that was wrongly
    # reported as a successful completed scan.
    ping_only = scan_type == "quick" and not ports
    if ping_only:
        argv += ["-sn"]
    else:
        argv += ["-sS"]
    if service_detection:
        argv.append("-sV")
    if os_detection:
        argv.append("-O")
    if traceroute:
        argv.append("--traceroute")
    if not dns_resolution:
        argv.append("-n")
    if timing and re.fullmatch(r"T[0-5]", timing):
        argv.append(f"-{timing}")
    # Port selection comes ONLY from the `ports` field (profile or
    # explicit override). `ports_emitted` records whether it produced a
    # flag, so a stale -p/--top-ports in extra_args can be dropped
    # below instead of emitted twice (nmap quits on a second -p).
    ports_emitted = False
    if ports and not ping_only:
        if ports.startswith("top-"):
            n = ports.split("-", 2)[1]
            if n.isdigit():
                argv += ["--top-ports", n]
                ports_emitted = True
        elif re.fullmatch(r"[0-9,\-]+", ports):
            argv += ["-p", ports]
            ports_emitted = True
    if scan_type == "udp":
        argv.append("-sU")
    if scripts:
        argv += ["--script", ",".join(scripts)]
    if is_vuln and "--script-timeout" not in extra:
        argv += ["--script-timeout", "10m"]
    # 1.17.1: the ports field wins. A profile whose extra_args also
    # carried -p/--top-ports (Full TCP Scan + Comprehensive Assessment
    # did: ports="1-65535" AND extra_args ["-sS"/"-A", "-p",
    # "1-65535"]) used to emit the flag twice and nmap quit with
    # "Only 1 -p option allowed". Drop any port flag (and its value)
    # from extra when the ports field already produced one — this also
    # cures profiles already stored in the DB with the duplicate,
    # which the seed fix alone cannot reach. When no port flag was
    # produced (no ports requested), extra's -p is left alone.
    if ports_emitted:
        extra = _strip_port_flags(extra)
    argv += extra
    # De-duplicate while preserving order. No flag is exempt: nmap
    # allows only one -p (and one --top-ports), so a duplicate of
    # either must collapse here rather than reach the command line.
    seen: set[str] = set()
    deduped = []
    for a in argv:
        if a not in seen:
            deduped.append(a)
        seen.add(a)
    validate_targets(targets, exclude, user=user, role=role,
                     public_confirmed=public_confirmed, db=db)
    # Scan by name (Alembic 0026): nmap receives the EXPANDED IPs,
    # never names — nmap re-resolving a name at run time could return
    # a different address than the one scope-checked at creation.
    # CIDR / IP / range entries pass through verbatim; name entries
    # (PQDN / FQDN / domain / wildcard) are replaced by their
    # resolved IPs. This re-parses (a second DNS/CT lookup for name
    # targets — the first was validate_targets above, which is kept
    # because its errors name the user's input); run_scan normally
    # passes already-expanded IPs, so this is a no-op there. A
    # transient failure here falls back to the raw targets — scope
    # was already checked above, and failing the scan on a DNS blip
    # would be worse than letting nmap resolve the name.
    from backend.app.services.scope import expand_targets as _expand_targets
    try:
        targets, _parsed = _expand_targets(targets, db=db)
    except TargetValidationError:
        pass
    expanded_exclude: list[str] = list(exclude or [])
    if exclude:
        try:
            expanded_exclude, _ = _expand_targets(list(exclude), db=db)
        except TargetValidationError:
            expanded_exclude = list(exclude)
    for ex in expanded_exclude:
        deduped += ["--exclude", ex]
    deduped += list(targets)
    return deduped


def _publish(scan_id: str, line: str) -> None:
    try:
        import redis as redis_lib
        from backend.app.config import get_settings
        r = redis_lib.Redis.from_url(get_settings().REDIS_URL, socket_connect_timeout=2)
        r.publish(f"mosnic:scan:{scan_id}", line)
    except Exception:
        pass


def _parse_ports_spec(spec: str | None, default_protocol: str = "tcp") -> set[tuple[int, str]] | None:
    """Parse a scan ports spec into the exact set of probed (port, protocol).

    Returns None when the exact set is unknowable — "top-N" profiles (nmap's
    top-ports list is not derivable here) or an unparsable spec — so the
    caller falls back to the ports nmap itself reported in the XML.
    Handles "22", "22,80,443", "1-1024", "U:53,161" / "T:22,80" prefixes.
    """
    if not spec or not spec.strip():
        return None
    s = spec.strip()
    if s.startswith("top-"):
        return None
    protocol = default_protocol
    if s[:2] in ("U:", "T:"):
        protocol = "udp" if s[0] == "U" else "tcp"
        s = s[2:]
    out: set[tuple[int, str]] = set()
    for part in s.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            try:
                lo, hi = int(a), int(b)
            except ValueError:
                return None
            if not (0 <= lo <= hi <= 65535):
                return None
            out.update((p, protocol) for p in range(lo, hi + 1))
        else:
            try:
                out.add((int(part), protocol))
            except ValueError:
                return None
    return out


def probed_ports_for_scan(scan_type: str, ports_spec: str | None, *,
                          is_udp: bool = False) -> set[tuple[int, str]] | None:
    """The (port, protocol) set a scan actually probed.

    - Empty set: the scan probed NO ports (quick ping sweep, `-sn` with no
      ports) — nothing may be marked closed on its evidence.
    - A set: the exact probed ports (explicit list / range / all ports).
    - None: the exact set is unknowable (top-N profile, or a port scan with
      no explicit spec — nmap defaults to its top 1000). Callers must then
      fall back to the ports nmap reported in the XML for that host.
    """
    if scan_type == "quick" and not ports_spec:
        return set()
    if not ports_spec:
        return None
    return _parse_ports_spec(ports_spec, "udp" if is_udp else "tcp")


def _store_findings(db, scan, rows: list[dict], source: str) -> int:
    """Shared findings writer for every pen-test stage (Nuclei, ZAP,
    Metasploit). Resolves device_id from the finding's host IP, stamps
    `source`, and persists each row. Returns the number stored.

    Finding-row dict shape (the contract every stage runner — and the
    later Metasploit worker — must produce):
      template_id: str   (required; Nuclei template id / ZAP pluginId /
                          Metasploit module path — see `module` below)
      name: str          (required; human-readable finding name)
      severity: str      ('critical'|'high'|'medium'|'low'|'info')
      host: str          (required; IP of the matched host)
      port: int | None, protocol: str ('tcp' default)
      description: str | None   (technical detail)
      matched_at: str | None   (matched URL / evidence location)
      reference: str | None    (CVE/CWE/URL, comma-joined)
      remediation: str | None  (how to fix it)
      plain_summary: str | None (REQUIRED for zap/metasploit rows:
                          what was PROVEN, in plain words, e.g.
                          "Got a Meterpreter session on 192.168.1.10
                          using MS17-010 — the host is exploitable.")
      module: str | None       (producing module: msf module path for
                          Metasploit, ZAP pluginId for ZAP; Nuclei rows
                          leave it None — template_id already holds it)
      session_id: int | None   (Metasploit session id that PROVED this
                          finding; NULL for nuclei/zap and unproven
                          checks)
    Unknown/extra keys are ignored. Severity is normalised to the five
    known values (anything else becomes 'info'), never a KeyError.
    """
    from backend.app.models import Device, VulnerabilityFinding

    _ensure_project_root()
    count = 0
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        template_id = row.get("template_id")
        host = row.get("host")
        if not template_id or not host:
            continue
        sev = str(row.get("severity") or "info").strip().lower()
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "info"
        device = db.query(Device).filter(Device.ip == str(host)).first()
        db.add(VulnerabilityFinding(
            scan_id=scan.id,
            device_id=device.id if device else None,
            host=str(host), port=row.get("port"),
            protocol=str(row.get("protocol") or "tcp").lower(),
            template_id=str(template_id), name=str(row.get("name") or template_id),
            severity=sev,
            description=row.get("description"),
            matched_at=row.get("matched_at"),
            reference=row.get("reference"),
            remediation=row.get("remediation"),
            source=source,
            full_mode=bool(row.get("full_mode", False)),
            plain_summary=row.get("plain_summary"),
            module=row.get("module"),
            session_id=row.get("session_id"),
        ))
        count += 1
    db.commit()
    # WS-B posture: record fresh scores whenever findings land. Fully
    # guarded — a posture error must never fail a scan or a stage.
    try:
        from backend.app.services.posture import record_posture_after_scan
        record_posture_after_scan(db)
    except Exception:
        import logging as _logging
        _logging.getLogger("mosnic.posture").warning(
            "posture recording after findings store failed (scan unaffected)", exc_info=True)
    return count


CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
# Script ids that belong to the NSE "vuln" category (or are well-known
# vuln probes run under --script vuln). The XML carries no category, so
# the id is the only signal — a script is only treated as a vuln probe
# when its id matches this pattern AND its output says VULNERABLE.
_VULN_SCRIPT_RE = re.compile(
    r"vuln|heartbleed|ccs-injection|poodle|drown|logjam|freak|sweet32|"
    r"shellshock|ms17-010|ms08-067|vsftpd-backdoor|cve-2017-7494", re.IGNORECASE)
# Script ids whose vulnerability is remote code execution (the script
# itself is the RCE probe). Used by the severity heuristic below.
_RCE_SCRIPT_IDS = {
    "smb-vuln-ms17-010", "smb-vuln-ms08-067", "http-shellshock",
    "ftp-vsftpd-backdoor", "smb-vuln-cve-2017-7494",
}


def nse_severity_for(script_id: str, output: str, cves: list[str]) -> str:
    """Documented NSE severity heuristic (2026-11-28, recorded in
    the project notes via the reporting rework):

    * "high" — the script output says the flaw allows remote code
      execution ("remote code execution" in the output text), or the
      script is a known RCE probe (smb-vuln-ms17-010, smb-vuln-ms08-067,
      http-shellshock, ftp-vsftpd-backdoor, smb-vuln-cve-2017-7494).
      This is the "VULNERABLE + known remote-code CVE" case: NSE
      output carries no CVE-to-impact mapping, so the RCE wording /
      the probe identity is the honest proxy for it.
    * "medium" — every other VULNERABLE script result (with or without
      a CVE id). NSE vuln output is never "low"/"info": a script only
      reports VULNERABLE when the check positively matched.
    * No finding is created at all unless the output contains
      "VULNERABLE" — a clean script result is not a finding.
    """
    text = (output or "").lower()
    if "remote code execution" in text or (script_id or "").lower() in _RCE_SCRIPT_IDS:
        return "high"
    return "medium"


def parse_nse_vuln_findings(xml_text: str) -> list[dict]:
    """Parse NSE vuln-category <script> output from nmap -oX XML into
    VulnerabilityFinding row dicts (the _store_findings() contract,
    source="nse").

    Looks at <hostscript>/<script> and <ports>/<port>/<script> elements.
    Only scripts whose id matches _VULN_SCRIPT_RE and whose output
    contains "VULNERABLE" become findings. description is the full
    script output text (never truncated — the report layer wraps it);
    reference is the comma-joined CVE ids extracted with CVE_RE;
    matched_at is "host" or "host:port". Returns [] for empty/invalid
    XML or when nothing is vulnerable — never raises for bad input
    (callers treat a parse failure as "no NSE findings", never as a
    failed scan).
    """
    import xml.etree.ElementTree as ET

    if not xml_text or not xml_text.strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    rows: list[dict] = []
    for host_el in root.findall("host"):
        ip = None
        for addr in host_el.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip = addr.get("addr")
        if not ip:
            continue
        script_els: list[tuple[object, int | None, str]] = []
        hs = host_el.find("hostscript")
        if hs is not None:
            for s in hs.findall("script"):
                script_els.append((s, None, "tcp"))
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for p in ports_el.findall("port"):
                try:
                    portid = int(p.get("portid"))
                except (TypeError, ValueError):
                    continue
                for s in p.findall("script"):
                    script_els.append((s, portid, p.get("protocol", "tcp")))
        for script_el, port, protocol in script_els:
            script_id = script_el.get("id") or ""
            output = script_el.get("output") or ""
            if not _VULN_SCRIPT_RE.search(script_id):
                continue
            if "vulnerable" not in output.lower():
                continue
            cves = sorted(set(m.upper() for m in CVE_RE.findall(output)))
            host_port = f"{ip}:{port}" if port else ip
            rows.append({
                "template_id": script_id,
                "name": f"NSE {script_id}",
                "severity": nse_severity_for(script_id, output, cves),
                "host": ip,
                "port": port,
                "protocol": protocol,
                "description": output.strip(),
                "matched_at": host_port,
                "reference": ", ".join(cves),
                "remediation": None,
                "plain_summary": (
                    f"Nmap script {script_id} reported {host_port} as "
                    f"vulnerable" + (f" ({', '.join(cves)})" if cves else "") + "."),
                "module": None,
                "session_id": None,
            })
    return rows


def record_metasploit_session(db, scan, *, host: str, session_id: int | None,
                              session_type: str | None = None,
                              opened_at=None) -> object:
    """Record one Metasploit session (proof a host was actually
    exploited). Called by the Metasploit runner when msfrpc reports a
    new session; close it later by setting closed_at on the returned
    row. Resolves device_id from the host IP. Returns the
    MetasploitSession row."""
    from datetime import datetime as _dt

    from backend.app.models import Device, MetasploitSession

    _ensure_project_root()
    device = db.query(Device).filter(Device.ip == str(host)).first()
    row = MetasploitSession(
        scan_id=scan.id,
        device_id=device.id if device else None,
        host=str(host), session_id=session_id,
        session_type=session_type, opened_at=opened_at or _dt.utcnow())
    db.add(row)
    db.commit()
    return row


def _run_post_nmap_stage(db, scan, *, stage: str, label: str,
                         start_note: str, runner, hosts: list[dict]) -> dict:
    """Generic post-Nmap stage hook — the plug-in point for every
    pen-test stage (Nuclei, ZAP, Metasploit).

    - Sets scan.stage/progress_note to plain-language status lines
      ("Trying the SMB check on 192.168.1.10…", "Got a session on…")
      as the stage runs; the runner returns {"findings": n, ...} and
      may include "progress_note" (plain words) for the completion
      line. Raw tool output stays in scan.live_output / the stage's
      own files for the detail view.
    - Any exception from the runner marks the scan FAILED with
      f"{label} stage failed: {e}" and re-raises — a stage is NEVER
      silently skipped.
    - `runner` is a callable (db, scan, hosts) -> dict. Stages run in
      the order run_scan() calls this helper: Nuclei, then ZAP, then
      Metasploit, each ONLY against this scan's discovered hosts/ports
      and ONLY after the runner re-validated targets against the
      allowlist (each runner does that itself, before any subprocess
      or network call).
    """
    # Lazy import, mirroring run_scan(): ScanStatus lives in
    # backend.app.models and is NOT module scope here — without this
    # the except path below raised NameError instead of failing the
    # scan (caught 2026-11-28 by the Nuclei loud-failure test: a
    # Nuclei exit-1 produced NameError, not "Nuclei stage failed").
    from backend.app.models import ScanStatus

    # A cancel that landed after the previous stage finished: stop
    # before starting another tool — Nuclei/ZAP/Metasploit each run
    # their own long subprocesses, and a cancelled scan must not
    # start new work.
    _require_not_cancelled(db, scan)
    scan.stage = stage
    scan.progress_note = start_note
    db.commit()
    try:
        result = runner(db, scan, hosts)
    except Exception as e:
        scan.status = ScanStatus.FAILED
        scan.stage = "failed"
        scan.error = f"{label} stage failed: {e}"
        scan.end_time = datetime.utcnow()
        db.commit()
        raise RuntimeError(scan.error)
    note = (result or {}).get("progress_note") or (
        f"{label}: {(result or {}).get('findings', 0)} finding(s)")
    scan.progress_note = note
    db.commit()
    return result or {}


def _run_metasploit_stage(db, scan, hosts: list[dict]) -> dict:
    """Metasploit stage entry point (plumbing only — the runner itself
    is added by a later worker as scanner/metasploit_runner.py).

    Enforcement, in order, before any msf call:
    1. Tier + confirmation gate re-validated from the scan row
       (scanner/metasploit_policy.validate_metasploit_request) —
       defence in depth behind the API's 422.
    2. Targets re-validated against ALLOWED_TARGET_NETWORKS.
    3. The runner module is imported lazily; if it is not installed
       yet the scan FAILS loudly with a clear message (never silently
       skipped, never a bare ImportError).

    The runner MUST implement:
        run_metasploit_stage(db, scan, hosts) -> dict
    where `scan` carries scan.metasploit_mode ('check'|'prove'|'full'),
    scan.targets, and hosts are this scan's parsed-nmap host dicts
    ({"ip": ..., "ports": [{"port","protocol","state","service"}]}).
    It MUST call scanner.metasploit_policy.check_module_allowed(mode,
    module) for EVERY module/payload before invoking msfconsole/msfrpc,
    MUST call validate_targets() on its targets first, MUST store
    findings via _store_findings(db, scan, rows, source="metasploit")
    (each row with plain_summary in plain words + session_id when a
    session proved it), MUST record sessions via
    record_metasploit_session(), and MUST raise on any failure. It
    should return {"findings": n, "sessions": n, "progress_note": str}
    with progress_note in plain words.
    """
    from scanner.metasploit_policy import validate_metasploit_request

    validate_metasploit_request(
        mode=getattr(scan, "metasploit_mode", "check") or "check",
        confirmed=bool(getattr(scan, "metasploit_confirmed", False)),
        confirm_target=getattr(scan, "metasploit_confirm_target", None),
        targets=list(scan.targets or []),
        metasploit_checks=True)
    validate_targets(list(scan.targets or []), list(scan.exclude or []),
                     **_scan_ctx(db, scan))
    try:
        from scanner.metasploit_runner import run_metasploit_stage
    except ImportError:
        raise RuntimeError(
            "Metasploit runner not installed yet "
            "(scanner/metasploit_runner.py missing) — the Metasploit "
            "worker has not landed; run the scan without "
            "metasploit_checks until it does")
    return run_metasploit_stage(db, scan, hosts)


def run_scan(scan_id: str, *, db_factory=None) -> dict:
    """Execute one scan end-to-end: run nmap, parse XML, upsert devices/ports,
    record DeviceHistory events. Returns a summary dict. Raises on failure
    (caller marks the scan failed)."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import Device, DeviceHistory, Port, Scan, ScanProfile, ScanStatus

    db = (db_factory or SessionLocal)()
    proc = None
    try:
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan is None:
            raise ValueError(f"Scan {scan_id} not found")
        # Cancelled while queued (or before the worker picked it up):
        # stop here — never flip the row back to RUNNING, never run
        # nmap, never write results.
        _require_not_cancelled(db, scan)
        profile = None
        profile_dict: dict = {}
        if scan.profile_id:
            profile = db.query(ScanProfile).filter(ScanProfile.id == scan.profile_id).first()
            if profile:
                profile_dict = {"timing": profile.timing, "service_detection": profile.service_detection,
                                "os_detection": profile.os_detection, "traceroute": profile.traceroute,
                                "dns_resolution": profile.dns_resolution, "ports": profile.ports,
                                "nse_scripts": profile.nse_scripts or [], "extra_args": profile.extra_args or []}
        # Re-validate targets at execution time (defence in depth) against
        # the CURRENT scope from the settings table — a schedule whose
        # scope later became disallowed fails here, loudly, instead of
        # scanning out-of-scope hosts. Pass the scan's stored public
        # confirmation and its creator's role: without them a confirmed
        # public scan would be rejected at run time (validate_targets
        # defaults to "public not confirmed"). The same context is
        # passed to build_nmap_args below — its bare validate_targets
        # call rejected every confirmed public scan (found live
        # 2026-11-28, scan da2164b9).
        ctx = _scan_ctx(db, scan)
        # Scan by name (Alembic 0026): the runner scans the STORED
        # expanded list when the row has one (API-created scans store
        # it at creation). Otherwise expand from the NAME form NOW and
        # store it — this is the scheduled-scan path (schedules store
        # the name form and re-expand on every run, re-validated
        # against the CURRENT scope below) and the legacy-row path
        # (pre-0026 rows have no stored expansion). Either way nmap
        # receives IPs, never names.
        from backend.app.services.scope import expand_targets as _expand_targets
        nmap_targets = list(getattr(scan, "expanded_targets", None) or [])
        if not nmap_targets:
            nmap_targets, _parsed = _expand_targets(scan.targets or [], db=db)
            scan.expanded_targets = nmap_targets
            db.commit()
        validate_targets(nmap_targets, scan.exclude or [], **ctx)
        nmap_args = build_nmap_args(targets=nmap_targets, profile=profile_dict,
                                    scan_type=scan.scan_type, ports=scan.ports,
                                    **ctx)
        nmap_bin = os.environ.get("NMAP_PATH", "nmap")
        outdir = os.environ.get("SCAN_OUTPUT_DIR", "/tmp/mosnic/scans")
        os.makedirs(outdir, exist_ok=True)
        xml_path = os.path.join(outdir, f"{scan_id}.xml")
        argv = [nmap_bin, "-oX", xml_path, "-v"] + nmap_args
        scan.status = ScanStatus.RUNNING
        scan.stage = "scanning"
        scan.start_time = datetime.utcnow()
        scan.live_output = ""
        db.commit()
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1)  # never shell=True
        scan.worker_pid = proc.pid
        db.commit()
        live_lines: list[str] = []
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.rstrip("\n")
            live_lines.append(line)
            _publish(str(scan.id), line)
            # Append to DB in chunks to avoid a commit per line.
            if len(live_lines) % 20 == 0:
                scan.live_output = ((scan.live_output or "") + "\n".join(live_lines[-20:]) + "\n")[-LIVE_OUTPUT_CAP:]
                db.commit()
                # Mid-run cancel check: the cancel endpoint only sets
                # the DB flag — this re-read is what actually stops a
                # running nmap (terminate in this container's own PID
                # namespace; see _finish_cancelled).
                _require_not_cancelled(db, scan)
        rc = proc.wait()
        # Cancelled after the last line-check (or while nmap was
        # finishing): stop BEFORE parsing/upserting anything.
        _require_not_cancelled(db, scan)
        scan.live_output = ((scan.live_output or "") + "\n".join(live_lines))[-LIVE_OUTPUT_CAP:]
        scan.worker_pid = None
        scan.end_time = datetime.utcnow()
        scan.elapsed_seconds = (scan.end_time - (scan.start_time or scan.end_time)).total_seconds()
        scan.raw_output_path = xml_path
        if rc != 0:
            # nmap exits non-zero for e.g. no hosts up in some builds; only
            # fail if no XML was produced.
            if not os.path.exists(xml_path):
                scan.status = ScanStatus.FAILED
                scan.error = f"Scanner exited {rc} with no results"
                db.commit()
                raise RuntimeError(scan.error)
        xml_text = ""
        if os.path.exists(xml_path):
            with open(xml_path) as f:
                xml_text = f.read()
        # nmap can write an XML file AND exit with an error (e.g. an
        # invalid flag combination). The old code only failed when no XML
        # existed, so such runs were wrongly marked COMPLETED with 0 hosts.
        # Fail loudly on any errormsg in the runstats instead.
        err_match = re.search(r'errormsg="([^"]+)"', xml_text or "")
        if err_match:
            scan.status = ScanStatus.FAILED
            scan.stage = "failed"
            scan.error = f"nmap error: {err_match.group(1)}"
            scan.end_time = datetime.utcnow()
            db.commit()
            raise RuntimeError(scan.error)
        scan.xml_output = xml_text
        result = parse_nmap_xml(xml_text) if xml_text else {"hosts": []}
        # Which ports did THIS scan actually probe? A narrow scan must not
        # close ports it never looked at (a port-22-only scan previously
        # closed 3001/8001/8080/8443). The effective spec is the scan's own
        # ports, falling back to its profile's ports.
        probed = probed_ports_for_scan(
            scan.scan_type, scan.ports or profile_dict.get("ports"),
            is_udp=scan.scan_type == "udp")
        summary = _upsert_results(db, scan, result, probed_ports=probed)
        scan.hosts_discovered = summary["hosts"]
        scan.ports_found = summary["ports"]
        db.commit()
        # NSE vuln findings (2026-11-28): the --script vuln pass ran as
        # part of the nmap stage above, but its <script> output was never
        # persisted — so the vulnerability report had no Nmap findings.
        # Parse it now and store rows with source="nse". Best-effort and
        # fully guarded: a parse/storage failure here must never fail
        # the scan itself (the Nuclei/ZAP/Metasploit stages below still
        # run, and the scan still completes).
        try:
            nse_rows = parse_nse_vuln_findings(xml_text)
            if nse_rows:
                _store_findings(db, scan, nse_rows, source="nse")
        except Exception:
            import logging as _logging
            _logging.getLogger("mosnic.scanner").warning(
                "NSE finding parse failed for scan %s", scan.id, exc_info=True)
        # Post-Nmap stages, in order: seed discovery, Nuclei, then ZAP,
        # then Metasploit.
        # Each runs ONLY against THIS scan's discovered hosts/ports, each
        # re-validates targets against the allowlist before any packet,
        # and each fails the scan loudly on error (see
        # _run_post_nmap_stage — never silently skipped). Scan type
        # "vuln"/"vulnerability" implies vulnerability_scan (set at
        # creation in schemas.ScanCreate); the NSE --script vuln pass
        # above already ran as part of the nmap stage.
        hosts = result.get("hosts") or []
        # Seed discovery (A9, scanner/seed_discovery.py): SNMP / CDP /
        # LLDP / WMI on the hosts THIS scan discovered. Every toggle
        # defaults OFF; with all four off the stage is never called and
        # no packets are sent for any of them (the log line below is
        # the proof — it is emitted for every scan with discovery off).
        from scanner.seed_discovery import seed_flags as _seed_flags
        _seed = _seed_flags(scan)
        if any(_seed.values()):
            from scanner.seed_discovery import run_seed_discovery_stage
            _run_post_nmap_stage(
                db, scan, stage="seed-discovery", label="Seed discovery",
                start_note="Running seed discovery (SNMP / CDP / LLDP / WMI)",
                runner=run_seed_discovery_stage, hosts=hosts)
        else:
            import logging as _logging
            _logging.getLogger("mosnic.seed_discovery").info(
                "seed discovery scan %s: snmp=off cdp=off lldp=off wmi=off "
                "— skipping, no packets sent", scan.id)
        vuln_enabled = bool(getattr(scan, "vulnerability_scan", False)) or \
            scan.scan_type in ("vuln", "vulnerability")
        if vuln_enabled:
            from scanner.nuclei_runner import run_nuclei_stage
            _full = bool(getattr(scan, "nuclei_full_mode", False))
            _run_post_nmap_stage(
                db, scan, stage="vulnerability",
                label="Nuclei (Full mode)" if _full else "Nuclei",
                start_note=("Running Nuclei vulnerability scan (Full mode)"
                            if _full else
                            "Running Nuclei vulnerability scan"),
                runner=run_nuclei_stage, hosts=hosts)
        # Default-credential stage (WS-D, scanner/default_creds.py):
        # tries the curated default logins (max 3 attempts per service)
        # on services THIS scan discovered open. Enabled when the scan
        # asked for it; rows created before the 0014 migration have
        # NULL, which falls back to the vulnerability-scan default
        # (ON for vuln scans, OFF otherwise — same rule as
        # schemas.ScanCreate._default_creds_default).
        creds_enabled = getattr(scan, "default_creds_check", None)
        if creds_enabled is None:
            creds_enabled = vuln_enabled
        if creds_enabled:
            from scanner.default_creds import run_default_creds_stage
            _run_post_nmap_stage(
                db, scan, stage="default-creds", label="Default credentials",
                start_note="Checking for default credentials on discovered services",
                runner=run_default_creds_stage, hosts=hosts)
        if bool(getattr(scan, "zap_scan", False)):
            from scanner.zap_runner import run_zap_stage
            _run_post_nmap_stage(
                db, scan, stage="zap", label="ZAP",
                start_note="Running OWASP ZAP web scan",
                runner=run_zap_stage, hosts=hosts)
        if bool(getattr(scan, "metasploit_checks", False)):
            _run_post_nmap_stage(
                db, scan, stage="metasploit", label="Metasploit",
                start_note="Running Metasploit checks",
                runner=_run_metasploit_stage, hosts=hosts)
        # A cancel that landed during the last stage (or during the
        # NSE parse above): stop before the scan can flip COMPLETED
        # and before any posture rows are recorded for this run.
        _require_not_cancelled(db, scan)
        scan.status = ScanStatus.COMPLETED
        scan.stage = "completed"
        scan.end_time = datetime.utcnow()
        scan.elapsed_seconds = (scan.end_time - (scan.start_time or scan.end_time)).total_seconds()
        db.commit()
        # WS-B posture: record per-device + network history rows now
        # the scan is complete. Guarded — must never fail the scan.
        try:
            from backend.app.services.posture import record_posture_after_scan
            record_posture_after_scan(db)
        except Exception:
            import logging as _logging
            _logging.getLogger("mosnic.posture").warning(
                "posture recording after scan failed (scan unaffected)", exc_info=True)
        return {"scan_id": str(scan.id), "hosts": summary["hosts"], "ports": summary["ports"],
                "new_hosts": summary["new_hosts"]}
    except _ScanCancelled:
        # Cancel noticed mid-run (flag set by the cancel endpoint):
        # terminate nmap in this container's namespace, leave the scan
        # CANCELLED, write nothing further for this run.
        return _finish_cancelled(db, scan, proc)
    finally:
        db.close()


def _vendor_for(mac: str | None, xml_vendor: str | None) -> str | None:
    """MAC vendor for a discovered host (A3, Round 2).

    Preference: the vendor nmap itself reported in the XML (accurate
    when present), else the bundled IEEE OUI lookup for the MAC, else
    None ("Unknown"). Never raises and never blocks the scan — a
    missing/corrupt OUI file just means Unknown.
    """
    if xml_vendor:
        return xml_vendor
    if not mac:
        return None
    try:
        from backend.app.services.oui import lookup_vendor
        return lookup_vendor(mac)
    except Exception:
        return None


def _upsert_results(db, scan, result: dict, probed_ports: set[tuple[int, str]] | None = None,
                    *, close_ports: bool = True, host_lost: bool = True) -> dict:
    """Upsert devices/ports from parsed nmap output.

    Port-closure rule (fixed 2026-11-28): a previously-open port is marked
    closed ONLY if it was within THIS scan's probed set — either the exact
    set derived from the scan/profile ports spec, or, when that set is
    unknowable (top-N profile), the ports nmap reported for that host in
    the XML (any state). A port-22-only scan therefore leaves 3001/8001/
    8080/8443 open, and a ping-only (-sn) scan closes nothing. port_closed
    / port_opened history events are only emitted for genuinely probed
    changes. Ports that were open before and were not probed stay open.

    Masscan/ZMap mode (1.10.0): those tools give NO negative evidence —
    they report only open ports and no host records for hosts with zero
    open ports — so callers pass close_ports=False, host_lost=False and
    the upsert only ADDS/confirms open ports (and refreshes last_seen).
    Without this a masscan run over a range would wrongly mark every
    previously-seen host in that range inactive.
    """
    from backend.app.models import Device, DeviceHistory, Port
    now = datetime.utcnow()
    if probed_ports is None:
        # No probed set supplied (e.g. direct call): derive it from the
        # scan row itself. May still be None (top-N / no spec) — then the
        # per-host XML-reported set is the fallback below.
        probed_ports = probed_ports_for_scan(
            getattr(scan, "scan_type", "standard"), getattr(scan, "ports", None),
            is_udp=getattr(scan, "scan_type", "") == "udp")
    seen_ips: set[str] = set()
    new_hosts = 0
    total_ports = 0
    # Hosts previously seen for these targets (for host_lost detection).
    previous = {d.ip: d for d in db.query(Device).all()}
    for h in result["hosts"]:
        ip = h["ip"]
        seen_ips.add(ip)
        dev = db.query(Device).filter(Device.ip == ip).first()
        if dev is None:
            dev = Device(ip=ip, hostname=h.get("hostname"), mac_address=h.get("mac"),
                         mac_vendor=_vendor_for(h.get("mac"), h.get("mac_vendor")), os_name=h.get("os_name"),
                         os_confidence=h.get("os_confidence"), status="active",
                         first_seen=now, last_seen=now)
            db.add(dev)
            db.flush()
            # WS-A (Alembic 0011): a first-seen device is an "unknown"
            # device until marked trusted. The history event is
            # "new_device" (legacy rows used "new_host"; the timeline
            # and reports read both as a new-device event). A rogue
            # alert fires only for untrusted devices and only when
            # rogue_alerts_enabled is true (default true) — and never
            # fails the scan (maybe_notify_rogue_device swallows
            # delivery errors). New devices are created untrusted
            # (Device.trusted defaults False); devices that already
            # existed at migration time were backfilled trusted=True.
            db.add(DeviceHistory(device_id=dev.id, event_type="new_device",
                                 description=f"New host discovered: {ip}", new_value=ip))
            new_hosts += 1
            try:
                from backend.app.services.notifications import maybe_notify_rogue_device
                maybe_notify_rogue_device(db, dev, scan_id=getattr(scan, "id", None))
            except Exception:
                import logging as _logging
                _logging.getLogger("mosnic.scanner").warning(
                    "Rogue device notification failed for %s", ip, exc_info=True)
        else:
            if dev.os_name != h.get("os_name") and h.get("os_name"):
                db.add(DeviceHistory(device_id=dev.id, event_type="os_changed",
                                     description=f"OS changed for {ip}",
                                     old_value=dev.os_name, new_value=h.get("os_name")))
            dev.hostname = h.get("hostname") or dev.hostname
            dev.mac_address = h.get("mac") or dev.mac_address
            dev.mac_vendor = (_vendor_for(dev.mac_address, h.get("mac_vendor"))
                              or dev.mac_vendor)
            dev.os_name = h.get("os_name") or dev.os_name
            dev.os_confidence = h.get("os_confidence") or dev.os_confidence
            dev.status = "active"
            dev.last_seen = now
        # Ports: upsert open ports; mark as closed ONLY ports this scan
        # actually probed (see _upsert_results docstring). `reported` is
        # every port nmap listed for this host in the XML, any state.
        current_ports = {(p["port"], p["protocol"]) for p in h["ports"] if p["state"] == "open"}
        reported_ports = {(p["port"], p["protocol"]) for p in h["ports"]}
        probed_for_host = probed_ports if probed_ports is not None else reported_ports
        for p in h["ports"]:
            if p["state"] != "open":
                continue
            total_ports += 1
            row = db.query(Port).filter(Port.device_id == dev.id, Port.port == p["port"],
                                        Port.protocol == p["protocol"]).first()
            if row is None:
                db.add(Port(device_id=dev.id, port=p["port"], protocol=p["protocol"],
                            state="open", service_name=p.get("service"),
                            service_product=p.get("product"), service_version=p.get("version"),
                            banner=p.get("banner"), first_seen=now, last_seen=now))
                db.add(DeviceHistory(device_id=dev.id, event_type="port_opened",
                                     description=f"Port {p['port']}/{p['protocol']} opened on {ip}",
                                     new_value=f"{p['port']}/{p['protocol']} {p.get('service') or ''}"))
            else:
                if row.service_name != p.get("service"):
                    db.add(DeviceHistory(device_id=dev.id, event_type="service_changed",
                                         description=f"Service on {ip}:{p['port']} changed",
                                         old_value=row.service_name, new_value=p.get("service")))
                row.state = "open"
                row.service_name = p.get("service")
                row.service_product = p.get("product")
                row.service_version = p.get("version")
                row.banner = p.get("banner")
                row.last_seen = now
        for row in db.query(Port).filter(Port.device_id == dev.id, Port.state == "open").all():
            if not close_ports:
                break
            if (row.port, row.protocol) in probed_for_host and (row.port, row.protocol) not in current_ports:
                row.state = "closed"
                db.add(DeviceHistory(device_id=dev.id, event_type="port_closed",
                                     description=f"Port {row.port}/{row.protocol} closed on {ip}",
                                     old_value=f"{row.port}/{row.protocol} open", new_value="closed"))
        db.flush()
        # 1.10.5: auto-fill device_type from the same scan evidence
        # (stored OS/vendor/hostname + this scan's open ports).
        # fill_device_type only writes when device_type is empty —
        # a manually set value is never overwritten — and leaves
        # "unknown" NULL so a later scan can still fill it. Guarded
        # like apply_classification: a failure here must never fail
        # the scan.
        try:
            from backend.app.services.device_type import fill_device_type
            open_services = [(p.get("service"), p["port"])
                             for p in h.get("ports", [])
                             if p.get("state") == "open"]
            fill_device_type(dev, open_services)
        except Exception:
            import logging as _logging
            _logging.getLogger("mosnic.scanner").warning(
                "Device-type fill failed for %s", ip, exc_info=True)
        # A10: auto-classification from the scan evidence (open ports /
        # services, OS, vendor). Suggest-only by default — the device's
        # class is never changed unless the setting says "apply", and a
        # hand-set class is never overridden. Fully guarded: a
        # classification error must never fail the scan.
        try:
            from backend.app.services.classification import apply_classification
            apply_classification(db, dev, {
                "ip": ip, "hostname": h.get("hostname"),
                "os_name": h.get("os_name"), "mac_vendor": h.get("mac_vendor"),
                "ports": h.get("ports", []),
            })
        except Exception:
            import logging as _logging
            _logging.getLogger("mosnic.scanner").warning(
                "Auto-classification failed for %s", ip, exc_info=True)
    # host_lost: previously-seen devices in the scanned target set, absent now.
    # Skipped in masscan/ZMap mode (close_ports=False callers pass
    # host_lost=False): silence is not evidence a host is gone.
    for ip, dev in previous.items():
        if not host_lost:
            break
        if ip not in seen_ips and _ip_in_targets(ip, scan.targets or []):
            if dev.status != "inactive":
                dev.status = "inactive"
                db.add(DeviceHistory(device_id=dev.id, event_type="host_lost",
                                     description=f"Host {ip} no longer seen in scan", old_value="active",
                                     new_value="inactive"))
    db.flush()
    return {"hosts": len(seen_ips), "ports": total_ports, "new_hosts": new_hosts}


def _ip_in_targets(ip: str, targets: list[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for t in targets:
        try:
            if addr in ipaddress.ip_network(t, strict=False):
                return True
        except ValueError:
            continue
    return False
