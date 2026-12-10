"""Nuclei vulnerability-scan stage — runs AFTER nmap in the scan pipeline.

Runner choice (recorded 2026-11-28, see the project notes): the nuclei BINARY is
installed into the existing nmap-scanner image (scanner/Dockerfile),
NOT a 9th compose service running projectdiscovery/nuclei. Measured
sizes (2026-11-28, public sources + measured against the real
release): official nuclei image v2.9.9 is 267.58 MB compressed on
Docker Hub and a v3 image is the same order — far too heavy for a
server with 4.7 GB free; the v3.11.1 linux/amd64 binary is 143,294,626
bytes (~137 MB) installed, from a 46,148,343-byte (~44 MB) zip whose
sha256 matches the release checksums file (verified on the build environment);
the templates working tree is 14,498 YAML files (v10.5.3). It reuses
the scanner container that already runs as root with the
nuclei-templates volume mounted. No new service, no extra container.

Template selection (home LAN, safe by default):
- Full DEFAULT template set (no -tags restriction): http/cves,
  misconfig, exposures, ssl, network, dns, technologies, etc. — the
  templates a home LAN (routers, cameras, NAS, printers, Home
  Assistant, Omada) is actually covered by.
- EXCLUDED tags (passed explicitly with -etags on every run, so the
  behaviour does not depend on whatever .nuclei-ignore ships with the
  template release):
    dos, intrusive, fuzz, bruteforce, local, txt-service, default-login
  Nuclei's own .nuclei-ignore already denies dos/fuzz/bruteforce/local/
  txt-service by default, but `intrusive` is NOT in that default deny
  list (projectdiscovery discussion #551 — it must be excluded
  explicitly) and `default-login` is not denied either. Rationale:
    dos        — can crash / DoS a device (router, camera, printer).
    intrusive  — active payloads that can disrupt services.
    fuzz       — high-volume requests; IDS noise, rate-limit trips.
    bruteforce — many login attempts; can lock accounts.
    local      — needs local filesystem access; meaningless remotely.
    txt-service— noisy enumeration templates, excluded by default.
    default-login — tries common credentials; lockout risk on LAN gear.
  No exploit templates are enabled: Nuclei templates are detection
  checks, not exploits, and the excluded tags above remove the
  disruptive ones. Safe mode never passes -itags. Full mode
  (1.33.1, separate confirmed opt-in) omits -etags and passes
  -itags with all seven tags: proven against the real v3.11.1
  binary on 2026-12-07 with disposable localhost templates —
  omitting -etags alone re-admitted only intrusive/default-login,
  while -itags re-admitted all seven.
- `-duc` (disable-update-check) on every scan run: template download
  happens only at container start (scanner/entrypoint.sh) or on the
  first run when the templates directory is empty — never in the
  per-scan path. (Pass-2 catch 2026-11-28: the older `-nut` /
  `-no-update-templates` flag does NOT exist in Nuclei v3.11.1 — the
  real binary rejects it with "flag provided but not defined: -nut",
  which would have failed every scan. Verified against the real
  `nuclei -h` output, not from memory.)

Safety / scope (same enforcement as nmap — reuse, don't reinvent):
- Targets are built ONLY from hosts/ports discovered by THIS scan
  (prefer http/https services; every discovered open port becomes a
  target) and every target is re-validated against
  the scope rules via nmap_runner.validate_targets BEFORE any
  Nuclei subprocess is started. A target outside the remaining
  scope raises
  TargetValidationError and the scan fails — no packet is ever sent.
- argv is a LIST, never shell=True; user input never reaches the shell.
- JSONL output (`-jsonl`, alias `-j` in Nuclei v3; the v2 `-json` flag
  no longer exists) is written to a file and parsed line by line;
  malformed lines are counted and skipped, never fatal.
- Nuclei exits 0 whether or not it finds anything, so a non-zero exit
  (or a missing binary, or a failed template update on first run) is
  treated as a stage failure: the scan is marked FAILED with the
  error — never silently skipped.

CLI flags verified against the REAL Nuclei v3.11.1 binary's `nuclei -h`
output (2026-11-28, binary downloaded and run on the build environment — not
from memory or web snippets):
  -l/-list, -u/-target, -jsonl/-j, -o/-output, -silent, -nc/-no-color,
  -etags/-exclude-tags, -itags/-include-tags,
  -ut/-update-templates, -ud/-update-template-dir,
  -duc/-disable-update-check, -timeout, -retries, -rate-limit/-rl,
  -omit-raw/-or, -omit-template/-ot. If the pinned version changes,
  re-run `nuclei -h` and re-verify before changing argv.
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from scanner.nmap_runner import TargetValidationError, validate_targets  # noqa: E402

logger = logging.getLogger("mosnic.nuclei")

NUCLEI_VERSION = "3.11.1"

# See module docstring for why each tag is excluded.
DEFAULT_EXCLUDE_TAGS = (
    "dos", "intrusive", "fuzz", "bruteforce", "local", "txt-service",
    "default-login",
)

SEVERITIES = ("critical", "high", "medium", "low", "info")

# Ports that are (almost) always HTTP on a home LAN, even when nmap did
# not fingerprint a service name for them.
HTTP_PORTS = {80, 443, 8000, 8001, 8008, 8080, 8081, 8443, 3000, 3001,
              5000, 7000, 8888, 9000, 9090, 10000}

# Request timeout / retries / rate limit for the Nuclei run. Bounded so
# a slow device cannot stall the scan stage forever; the hard outer
# bound is NUCLEI_TIMEOUT_SECONDS (subprocess timeout).
NUCLEI_REQUEST_TIMEOUT = 10
NUCLEI_RETRIES = 1
NUCLEI_RATE_LIMIT = 150


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def nuclei_bin() -> str:
    return _env("NUCLEI_PATH", "nuclei")


def templates_dir() -> str:
    return _env("NUCLEI_TEMPLATES_DIR", "/nuclei-templates")


def nuclei_timeout_seconds() -> int:
    try:
        return int(_env("NUCLEI_TIMEOUT_SECONDS", "1800"))
    except ValueError:
        return 1800


def _is_http(port: int, service: str | None) -> bool:
    svc = (service or "").lower()
    return port in HTTP_PORTS or "http" in svc or svc in ("ssl", "https-alt")


def build_nuclei_targets(hosts: list[dict]) -> list[str]:
    """Build Nuclei targets ONLY from this scan's discovered hosts/ports.

    hosts: parsed-nmap host dicts ({"ip": ..., "ports": [{"port": int,
    "protocol": str, "state": str, "service": str|None}, ...]}).
    Only open TCP ports become targets. HTTP-ish services/ports get an
    http:// URL (http templates need a URL); everything else gets a
    bare host:port (network/ssl/dns templates probe the socket).
    """
    targets: list[str] = []
    seen: set[str] = set()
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
            if _is_http(port, p.get("service")):
                t = f"http://{ip}:{port}"
            else:
                t = f"{ip}:{port}"
            if t not in seen:
                seen.add(t)
                targets.append(t)
    return targets


def validate_nuclei_targets(targets: list[str], **ctx) -> None:
    """Re-validate every Nuclei target BEFORE any Nuclei subprocess
    is started, using the same scope rules as nmap (blocked ranges
    and the host cap — the allowlist / public checks were removed
    2026-11-29). A target outside the remaining scope raises
    TargetValidationError and no packet is sent."""
    hosts: list[str] = []
    for t in targets:
        if "://" in t:
            host = urlparse(t).hostname
        else:
            host = t.rsplit(":", 1)[0].strip("[]")
        if not host:
            raise TargetValidationError(f"Invalid Nuclei target: {t!r}")
        hosts.append(host)
    validate_targets(hosts, **ctx)


def _as_list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return [str(value)]


def _normalise_severity(raw) -> str:
    sev = str(raw or "").strip().lower()
    return sev if sev in SEVERITIES else "info"


def parse_nuclei_jsonl_line(line: str) -> dict | None:
    """Parse one Nuclei -jsonl output line into a finding dict (or None
    if the line is malformed / has no usable template id — the caller
    counts and skips those, never crashes).

    Nuclei v3 JSONL fields used: template-id, info.{name,severity,
    description,reference,classification,remediation}, matched-at,
    host, ip, port, type. Everything is read defensively with .get()
    — template authors and Nuclei versions vary in which fields they
    emit, so missing optional fields become None/defaults, never a
    KeyError.
    """
    try:
        obj = json.loads(line)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None
    template_id = obj.get("template-id") or obj.get("templateID") or ""
    if not template_id:
        return None
    info = obj.get("info") or {}
    if not isinstance(info, dict):
        info = {}
    # Host: prefer the explicit `ip` field; fall back to the hostname
    # inside the `host` URL (e.g. http://192.168.1.1:80).
    host = obj.get("ip")
    port = obj.get("port")
    raw_host = obj.get("host") or ""
    if not host and raw_host:
        try:
            host = urlparse(raw_host if "://" in raw_host else f"//{raw_host}").hostname
        except ValueError:
            host = None
    if not host:
        return None
    try:
        port = int(port) if port is not None else None
    except (TypeError, ValueError):
        port = None
    if port is None and raw_host:
        try:
            port = urlparse(raw_host if "://" in raw_host else f"//{raw_host}").port
        except ValueError:
            port = None
    # Reference: CVE/CWE ids from the template classification plus any
    # reference URLs the template provides, comma-joined.
    classification = info.get("classification") or {}
    if not isinstance(classification, dict):
        classification = {}
    refs: list[str] = []
    for cve in _as_list(classification.get("cve-id")):
        refs.append(cve)  # values already look like "CVE-2021-44228"
    for cwe in _as_list(classification.get("cwe-id")):
        refs.append(cwe)  # values already look like "CWE-79"
    refs.extend(_as_list(info.get("reference")))
    proto = str(obj.get("type") or "tcp").lower()
    if proto not in ("tcp", "udp", "http", "https", "dns", "ssl"):
        proto = "tcp"
    return {
        "template_id": str(template_id),
        "name": str(info.get("name") or template_id),
        "severity": _normalise_severity(info.get("severity")),
        "description": info.get("description"),
        "matched_at": obj.get("matched-at") or obj.get("matched") or raw_host or None,
        "reference": ", ".join(refs) or None,
        "remediation": info.get("remediation"),
        "host": str(host),
        "port": port,
        "protocol": proto,
    }


def build_nuclei_args(*, targets_file: str, output_file: str,
                      templates: str | None = None,
                      exclude_tags: tuple[str, ...] = DEFAULT_EXCLUDE_TAGS,
                      full_mode: bool = False) -> list[str]:
    """Build the Nuclei argv (list, no shell). Flags verified against
    Nuclei v3.11.1 — see module docstring; re-verify with `nuclei -h`
    if the pinned version changes."""
    argv = [
        nuclei_bin(),
        "-l", targets_file,
        "-jsonl", "-silent", "-nc",
        "-o", output_file,
        "-ud", templates or templates_dir(),
        # Safe: explicit exclusions. Full: no -etags, and -itags is
        # required to override .nuclei-ignore (proven, see docstring).
        *(["-itags", ",".join(DEFAULT_EXCLUDE_TAGS)] if full_mode
          else ["-etags", ",".join(exclude_tags)]),
        "-timeout", str(NUCLEI_REQUEST_TIMEOUT),
        "-retries", str(NUCLEI_RETRIES),
        "-rate-limit", str(NUCLEI_RATE_LIMIT),
        "-omit-raw", "-omit-template",
        # Template updates happen at container start / first run only —
        # never let a scan re-download templates mid-run. -duc disables
        # the automatic template-update check (the old -nut flag does
        # not exist in v3.11.1 — see module docstring).
        "-duc",
    ]
    return argv


def _templates_present(directory: str) -> bool:
    d = Path(directory)
    if not d.is_dir():
        return False
    # Nuclei stores templates as *.yaml under the update directory.
    return any(d.rglob("*.yaml"))


def ensure_templates(*, timeout: int = 600) -> None:
    """Download/update Nuclei templates if the templates directory is
    empty. Called at container start (scanner/entrypoint.sh) and as a
    first-run fallback from run_nuclei_stage — never per scan when
    templates already exist. Raises RuntimeError on failure so the
    caller fails the scan loudly instead of scanning with no templates.
    """
    directory = templates_dir()
    if _templates_present(directory):
        return
    logger.info("Nuclei templates missing in %s — running nuclei -update-templates", directory)
    argv = [nuclei_bin(), "-update-templates", "-ud", directory, "-silent"]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise RuntimeError(
            f"nuclei binary not found at {nuclei_bin()!r} — is it installed "
            "in the scanner image? (see scanner/Dockerfile)")
    except subprocess.TimeoutExpired:
        raise RuntimeError("nuclei -update-templates timed out")
    if proc.returncode != 0 or not _templates_present(directory):
        tail = (proc.stderr or proc.stdout or "")[-500:]
        raise RuntimeError(f"nuclei -update-templates failed (rc={proc.returncode}): {tail}")
    logger.info("Nuclei templates updated in %s", directory)


def run_nuclei_stage(db, scan, hosts: list[dict], *,
                     outdir: str | None = None,
                     full_mode: bool | None = None) -> dict:
    """Run the Nuclei stage for one scan and persist findings.

    db: SQLAlchemy session; scan: the Scan row (already upserted by
    nmap); hosts: this scan's parsed-nmap host dicts. Sets
    scan.stage/progress_note as it runs. Returns {"targets": n,
    "findings": n, "skipped_lines": n}. Raises RuntimeError (or
    TargetValidationError) on any failure — the caller marks the scan
    FAILED; the stage is never silently skipped. A scan whose nmap
    stage found no hosts/ports returns 0 targets/findings with that
    recorded in progress_note (nothing to target is not an error).
    """
    _ensure_project_root()
    from backend.app.models import Device, VulnerabilityFinding

    if full_mode is None:
        full_mode = bool(getattr(scan, "nuclei_full_mode", False))
    targets = build_nuclei_targets(hosts)
    if not targets:
        scan.stage = "vulnerability"
        scan.progress_note = (
            "Nuclei (Full mode): no hosts/ports discovered — nothing to target"
            if full_mode else
            "Nuclei: no hosts/ports discovered — nothing to target")
        db.commit()
        return {"targets": 0, "findings": 0, "skipped_lines": 0}
    # Allowlist check BEFORE any Nuclei invocation — no packet is sent
    # for a target outside the remaining scope. Pass the scan's
    # validation context (creator + stored confirmation) so a
    from backend.app.services.scope import scan_validation_kwargs
    validate_nuclei_targets(targets, **scan_validation_kwargs(db, scan))
    if full_mode:
        # Execution-time own-LAN re-check on discovered hosts, before
        # any Nuclei packet. Never silently downgrade to Safe.
        from backend.app.services.scope import (
            enforce_private_lan_targets, ip_is_private_lan)
        discovered = sorted({str(h.get("ip")) for h in hosts or []
                             if h.get("ip")})
        bad = [ip for ip in discovered if not ip_is_private_lan(ip)]
        if bad:
            raise TargetValidationError(
                "Nuclei Full mode only runs against your own LAN; "
                f"discovered target(s) outside it: {', '.join(bad)}")
        enforce_private_lan_targets(discovered, db=db)
    ensure_templates()

    outdir = outdir or os.environ.get("SCAN_OUTPUT_DIR", "/tmp/mosnic/scans")
    os.makedirs(outdir, exist_ok=True)
    targets_file = os.path.join(outdir, f"{scan.id}.nuclei-targets.txt")
    output_file = os.path.join(outdir, f"{scan.id}.nuclei.jsonl")
    with open(targets_file, "w") as f:
        f.write("\n".join(targets) + "\n")

    scan.stage = "vulnerability"
    scan.progress_note = (
        f"Nuclei (Full mode): scanning {len(targets)} target(s)"
        if full_mode else f"Nuclei: scanning {len(targets)} target(s)")
    db.commit()

    argv = build_nuclei_args(targets_file=targets_file,
                             output_file=output_file, full_mode=full_mode)
    logger.info("Running Nuclei for scan %s: %d targets", scan.id, len(targets))
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=nuclei_timeout_seconds())
    except FileNotFoundError:
        raise RuntimeError(
            f"nuclei binary not found at {nuclei_bin()!r} — is it installed "
            "in the scanner image? (see scanner/Dockerfile)")
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"nuclei timed out after {nuclei_timeout_seconds()}s")
    # Nuclei exits 0 whether or not it finds anything — a non-zero exit
    # means the run itself failed (bad flags, no templates, crash).
    if proc.returncode != 0:
        tail = ((proc.stderr or "") + "\n" + (proc.stdout or ""))[-1000:]
        raise RuntimeError(f"nuclei exited {proc.returncode}: {tail.strip()}")

    findings = 0
    skipped = 0
    rows: list[dict] = []
    if os.path.exists(output_file):
        with open(output_file) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                parsed = parse_nuclei_jsonl_line(line)
                if parsed is None:
                    skipped += 1
                    logger.warning("Skipping malformed Nuclei output line: %.200s", line)
                    continue
                rows.append(parsed)
    # Shared writer (scanner/nmap_runner._store_findings): resolves
    # device_id from host IP and stamps source='nuclei'. Nuclei rows
    # carry no plain_summary/module/session_id (detection only — no
    # session proves a Nuclei finding).
    from scanner.nmap_runner import _store_findings
    for row in rows:
        row["full_mode"] = bool(full_mode)
    findings = _store_findings(db, scan, rows, source="nuclei")
    db.commit()
    logger.info("Nuclei stage for scan %s: %d findings (%d skipped lines)",
                scan.id, findings, skipped)
    return {"targets": len(targets), "findings": findings, "skipped_lines": skipped,
            "progress_note": (
                f"Nuclei{' (Full mode)' if full_mode else ''}: "
                f"{len(targets)} target(s), {findings} finding(s)"
                + (f", {skipped} malformed line(s) skipped" if skipped else ""))}


def _ensure_project_root() -> None:
    root = str(Path(__file__).resolve().parents[1])
    if root not in sys.path:
        sys.path.insert(0, root)
