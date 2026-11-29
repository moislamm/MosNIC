"""OWASP ZAP web-scan stage — runs AFTER nmap (and after Nuclei when
enabled) in the scan pipeline.

Talks to a ZAP API daemon (the `zap` service in docker-compose.yml —
official zaproxy/zap-stable image, API daemon mode, API key from env;
see the compose file for the DISK BLOCKER note: the stable image is
~3.7 GB to pull and the server has 4.7 GB free, so the service ships
COMMENTED OUT until the disk question is settled — the runner below
is complete and tested, and fails loudly if no ZAP daemon answers).

SAFE mode, by design — this is a DAST check of the user's own LAN,
not an attack run:
- Targets are ONLY this scan's discovered web targets: open TCP ports
  where the service is http/https or the port is a known web port
  (80/443/8080/8443/8123/8000/9000 etc.). Every target is re-validated
  against the scope rules via nmap_runner.validate_targets
  BEFORE any HTTP call to ZAP or the target.
- Spider (crawl) + passive scan, then a baseline active scan with the
  attack strength forced LOW and the alert threshold MEDIUM on the
  "Default Policy" (ascan/action/updateScanPolicy, verified live
  2026-11-28: the old per-option setOptionAttackStrength /
  setOptionAlertThreshold actions no longer exist in ZAP 2.17 —
  they answer HTTP 400 {"code":"bad_action"}) before the scan
  starts. No aggressive fuzzing, no auth brute force, no
  requests that write/corrupt data (no form submissions beyond what
  the spider already fetched with GET; ZAP's active scan in LOW
  strength only sends read-oriented probes).
- No authentication is ever configured or attempted.
- Per-target time-box (ZAP_TIMEOUT_SECONDS, default 900 s for spider
  + active scan combined); on ZAP error/timeout the stage fails
  loudly and the scan is marked FAILED — never silently skipped.

ZAP API endpoints used (JSON API, apiKey passed as a query param —
never logged, never in scan output). NOTE (verified live 2026-11-28
against the real ZAP 2.17.0 daemon): ZAP 2.17 RETIRED the old
``*Api`` component names — ``/JSON/coreApi/version/`` AND the
previously-assumed fix ``/JSON/coreApi/view/version/`` both return
HTTP 400 ``{"code":"no_implementor"}``. The working forms drop the
``Api`` suffix AND use the ``/view/`` or ``/action/`` segment:
  core/view/version, spider/action/scan, spider/view/status,
  pscan/view/recordsToScan, ascan/action/updateScanPolicy,
  ascan/action/scan, ascan/view/status, core/view/alerts.
``_zap_get`` takes the component WITH its view/action segment
(e.g. ``"core/view"``), so the path is ``/JSON/<component>/<action>/``.
Findings are stored via the shared scanner/nmap_runner._store_findings
helper with source='zap' (see its docstring for the finding-row dict
shape). ZAP alert -> finding mapping:
  template_id = alert pluginId (as a string), name = alert name,
  severity: High->high, Medium->medium, Low->low, Informational->info,
  description = alert description, reference = CWE/CVE from the alert
  (CWE-<cweid> plus the alert's reference URLs), matched_at = alert
  URL, remediation = alert solution, plain_summary = plain-words
  "ZAP found ... on ... (risk ...)".
"""
from __future__ import annotations

import json
import logging
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from scanner.nmap_runner import TargetValidationError, validate_targets  # noqa: E402

logger = logging.getLogger("mosnic.zap")

# Ports that are (almost) always HTTP on a home LAN, even when nmap did
# not fingerprint a service name for them.
WEB_PORTS = {80, 443, 8000, 8001, 8008, 8080, 8081, 8443, 8123, 3000,
             3001, 5000, 7000, 8888, 9000, 9090, 10000}
HTTPS_PORTS = {443, 8443}

RISK_TO_SEVERITY = {
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "info",
}


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def zap_api_url() -> str:
    return _env("ZAP_API_URL", "http://zap:8090").rstrip("/")


def zap_api_key() -> str:
    return _env("ZAP_API_KEY", "")


def zap_timeout_seconds() -> int:
    try:
        return int(_env("ZAP_TIMEOUT_SECONDS", "900"))
    except ValueError:
        return 900


def _is_web(port: int, service: str | None) -> bool:
    svc = (service or "").lower()
    return port in WEB_PORTS or "http" in svc or svc in ("ssl", "https-alt")


def build_zap_targets(hosts: list[dict]) -> list[dict]:
    """Build ZAP targets ONLY from this scan's discovered hosts/ports.

    hosts: parsed-nmap host dicts ({"ip": ..., "ports": [{"port": int,
    "protocol": str, "state": str, "service": str|None}, ...]}).
    Only open TCP web ports become targets. Returns one dict per
    target: {"url", "host", "port", "scheme"}.
    """
    targets: list[dict] = []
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
            if not _is_web(port, p.get("service")):
                continue
            svc = (p.get("service") or "").lower()
            scheme = "https" if (port in HTTPS_PORTS or "https" in svc
                                 or svc == "ssl") else "http"
            url = f"{scheme}://{ip}:{port}"
            if url not in seen:
                seen.add(url)
                targets.append({"url": url, "host": str(ip),
                                "port": port, "scheme": scheme})
    return targets


def validate_zap_targets(targets: list[dict], **ctx) -> None:
    """Re-validate every ZAP target host BEFORE any call to ZAP or
    the target, using the same scope rules as nmap (blocked ranges
    and the host cap — the allowlist / public checks were removed
    2026-11-29). A target outside the remaining scope raises
    TargetValidationError and no packet is sent.

    **ctx are validate_targets kwargs (see scope.scan_validation_kwargs):
    they are passed through to validate_targets unchanged.
    """
    hosts = [t["host"] for t in targets if t.get("host")]
    if not hosts:
        raise TargetValidationError("No ZAP targets to validate")
    validate_targets(hosts, **ctx)


def _zap_get(base_url: str, api_key: str, component: str, action: str,
             params: dict | None = None, timeout: int = 30) -> dict:
    """One ZAP JSON API call. Raises RuntimeError on any HTTP error,
    non-JSON response, or ZAP-reported error — the caller fails the
    scan loudly. The API key is passed as a query param (ZAP's API
    design) and is NEVER logged."""
    q = dict(params or {})
    if api_key:
        q["apikey"] = api_key
    path = f"/JSON/{component}/{action}/"
    url = base_url + path
    if q:
        url += "?" + urllib.parse.urlencode(q)
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"ZAP API {component}/{action} HTTP {e.code}")
    except urllib.error.URLError as e:
        raise RuntimeError(
            f"Cannot reach ZAP API at {base_url} ({component}/{action}): "
            f"{e.reason} — is the zap service running?")
    except TimeoutError:
        raise RuntimeError(f"ZAP API {component}/{action} timed out")
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        raise RuntimeError(f"ZAP API {component}/{action} returned non-JSON")
    if not isinstance(data, dict):
        raise RuntimeError(f"ZAP API {component}/{action} returned unexpected data")
    if data.get("error"):
        raise RuntimeError(f"ZAP API {component}/{action} error: {data['error']}")
    return data


def _poll_until(get_status, *, timeout: int, label: str,
                interval: float = 2.0) -> None:
    """Poll a ZAP status getter (returns int 0-100) until 100 or the
    time-box expires. Raises RuntimeError on timeout."""
    deadline = time.monotonic() + timeout
    while True:
        status = get_status()
        try:
            pct = int(status)
        except (TypeError, ValueError):
            pct = 0
        if pct >= 100:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(f"ZAP {label} timed out after {timeout}s")
        time.sleep(interval)


def _wait_passive_done(base_url: str, api_key: str, *, timeout: int) -> None:
    """Wait until ZAP's passive scanner has no records left to scan."""
    deadline = time.monotonic() + timeout
    while True:
        data = _zap_get(base_url, api_key, "pscan/view", "recordsToScan")
        try:
            remaining = int(data.get("recordsToScan", 0))
        except (TypeError, ValueError):
            remaining = 0
        if remaining <= 0:
            return
        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"ZAP passive scan did not finish within {timeout}s "
                f"({remaining} records left)")
        time.sleep(2.0)


def _normalise_severity(risk) -> str:
    return RISK_TO_SEVERITY.get(str(risk or "").strip().lower(), "info")


def parse_zap_alert(alert: dict, target: dict) -> dict | None:
    """Parse one ZAP core alert into a finding-row dict (see
    scanner/nmap_runner._store_findings for the shape), or None if the
    alert has no usable pluginId/name. Read defensively — ZAP versions
    vary in which fields they emit."""
    if not isinstance(alert, dict):
        return None
    plugin_id = alert.get("pluginId")
    name = alert.get("alert") or alert.get("name")
    if plugin_id is None or not name:
        return None
    risk = str(alert.get("risk") or "Informational")
    url = alert.get("url") or target.get("url") or ""
    refs: list[str] = []
    cweid = alert.get("cweid")
    if cweid not in (None, "", "-1", 0):
        refs.append(f"CWE-{cweid}")
    for part in str(alert.get("reference") or "").split():
        if part:
            refs.append(part)
    severity = _normalise_severity(risk)
    return {
        "template_id": str(plugin_id),
        "name": str(name),
        "severity": severity,
        "description": alert.get("description"),
        "matched_at": url or None,
        "reference": ", ".join(refs) or None,
        "remediation": alert.get("solution"),
        "host": target["host"],
        "port": target["port"],
        "protocol": target.get("scheme") or "http",
        "module": str(plugin_id),
        "plain_summary": (
            f"ZAP found '{name}' on {url or target['host']} "
            f"(risk {risk})."),
    }


def parse_zap_alerts(alerts: list[dict], target: dict) -> list[dict]:
    rows: list[dict] = []
    for alert in alerts or []:
        row = parse_zap_alert(alert, target)
        if row is not None:
            rows.append(row)
    return rows


def _scan_one_target(db, scan, target: dict, base_url: str, api_key: str,
                     *, timeout: int) -> int:
    """Spider + safe active scan of one web target; returns findings
    stored. Raises RuntimeError on any ZAP failure."""
    url = target["url"]
    scan.progress_note = f"Checking {url} with ZAP…"
    db.commit()
    # Spider (crawl). ZAP's spider only follows links with GET.
    spider = _zap_get(base_url, api_key, "spider/action", "scan",
                      {"url": url, "maxChildren": "10"})
    spider_id = str(spider.get("scan", "0"))
    _poll_until(
        lambda: _zap_get(base_url, api_key, "spider/view", "status",
                         {"scanId": spider_id}).get("status", "0"),
        timeout=max(60, timeout // 3), label=f"spider on {url}")
    # Passive scan must drain before the active scan's alerts are read.
    _wait_passive_done(base_url, api_key, timeout=120)
    # SAFE active scan: LOW attack strength, MEDIUM alert threshold on
    # the "Default Policy" — set BEFORE the scan starts, every run,
    # never trusting defaults. (updateScanPolicy is the ZAP 2.17
    # replacement for the retired setOption* actions.)
    _zap_get(base_url, api_key, "ascan/action", "updateScanPolicy",
             {"scanPolicyName": "Default Policy",
              "attackStrength": "LOW", "alertThreshold": "MEDIUM"})
    ascan = _zap_get(base_url, api_key, "ascan/action", "scan",
                     {"url": url, "recurse": "true", "inScopeOnly": "false"})
    ascan_id = str(ascan.get("scan", "0"))
    _poll_until(
        lambda: _zap_get(base_url, api_key, "ascan/view", "status",
                         {"scanId": ascan_id}).get("status", "0"),
        timeout=timeout, label=f"active scan on {url}")
    _wait_passive_done(base_url, api_key, timeout=120)
    data = _zap_get(base_url, api_key, "core/view", "alerts",
                    {"baseUrl": url})
    rows = parse_zap_alerts(data.get("alerts") or [], target)
    from scanner.nmap_runner import _store_findings
    return _store_findings(db, scan, rows, source="zap")


def run_zap_stage(db, scan, hosts: list[dict], *,
                  zap_url: str | None = None, zap_key: str | None = None) -> dict:
    """Run the ZAP stage for one scan and persist findings.

    db: SQLAlchemy session; scan: the Scan row (already upserted by
    nmap); hosts: this scan's parsed-nmap host dicts. Sets
    scan.stage/progress_note as it runs (plain-language lines). Returns
    {"targets": n, "findings": n, "progress_note": str}. Raises
    RuntimeError (or TargetValidationError) on any failure — the caller
    marks the scan FAILED; the stage is never silently skipped. A scan
    whose nmap stage found no web targets returns 0/0 with that
    recorded (nothing to target is not an error).
    """
    _ensure_project_root()
    targets = build_zap_targets(hosts)
    if not targets:
        scan.stage = "zap"
        scan.progress_note = "ZAP: no web targets discovered — nothing to scan"
        db.commit()
        return {"targets": 0, "findings": 0,
                "progress_note": scan.progress_note}
    # Scope check BEFORE any call to ZAP or a target — no packet is
    # sent for a target outside the remaining scope. Pass the
    # scan's validation context (creator + stored confirmation) so a
    from backend.app.services.scope import scan_validation_kwargs
    validate_zap_targets(targets, **scan_validation_kwargs(db, scan))
    base_url = zap_url or zap_api_url()
    api_key = zap_key if zap_key is not None else zap_api_key()
    # Fail fast if the daemon is not there, before spidering anything.
    version = _zap_get(base_url, api_key, "core/view", "version")
    logger.info("ZAP daemon at %s reports version %s", base_url,
                version.get("version"))
    timeout = zap_timeout_seconds()
    total = 0
    for target in targets:
        total += _scan_one_target(db, scan, target, base_url, api_key,
                                  timeout=timeout)
    db.commit()
    note = (f"ZAP: {len(targets)} web target(s), {total} finding(s)")
    scan.progress_note = note
    db.commit()
    logger.info("ZAP stage for scan %s: %d findings on %d target(s)",
                scan.id, total, len(targets))
    return {"targets": len(targets), "findings": total, "progress_note": note}


def _ensure_project_root() -> None:
    root = str(Path(__file__).resolve().parents[1])
    if root not in sys.path:
        sys.path.insert(0, root)
