"""CVE / CVSS enrichment for vulnerability findings (2026-11-28).

Data provenance (recorded for the report-back):
* CVE ids — extracted from the finding's own `reference` field (Nuclei
  puts its classification cve-id there; the NSE parser puts the CVEs
  from the script output there) with a CVE-\\d{4}-\\d+ regex, falling
  back to the description. Never guessed.
* CVSS score + severity band — from the NVD API
  (https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=...),
  preferring CVSS v3.1, then v3.0, then v2.0. Fetched LAZILY, with a
  short timeout, and NEVER on a scan path: only report generation
  fetches (and only for CVEs not already cached, capped per report);
  the findings API reads the cache only. NVD unreachable / slow /
  rate-limited -> score None and the report shows the CVE id with its
  NVD link and "score unavailable" — never a failure, never an
  invented score.
* Cache — a plain JSON file in the reports dir (shared by the worker
  and backend images via the reports volume), keyed by CVE id. No
  Alembic migration. Failures are cached for 1h so a down NVD is not
  hammered on every report. Writes are atomic (tmp file + replace).
* Public links — NVD detail URL built from the real CVE id:
  https://nvd.nist.gov/vuln/detail/CVE-... plus any http(s) URLs
  already present in the finding's reference field (vendor advisories
  Nuclei/ZAP recorded). No link is ever fabricated from a guess.
* Affected software — joined from the finding's host/port to the Port
  row (service_name / service_product / service_version). When there
  is no Port row (or no port on the finding) the field is None and the
  report says so — never guessed from the template name.
* Remediation — the finding's own `remediation` field when present
  (Nuclei/ZAP record vendor remediation there; remediation_source =
  "vendor"). Otherwise a generic mitigation for the issue class
  (remediation_source = "general"), ALWAYS labelled as general
  guidance in the output, never presented as vendor advice.
* No CVE at all (template with no CVE, ZAP/Metasploit finding) ->
  cve_ids [], cvss_score None, cvss_severity None, and the report
  says plainly "No CVE — no CVSS applies" next to the tool's own
  severity. A score is NEVER invented for a no-CVE finding.
"""
from __future__ import annotations

import json
import os
import threading
import re
import time
import urllib.request

from ..config import get_settings

settings = get_settings()

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s,;\"'<>]+", re.IGNORECASE)
NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{cve}"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
NVD_TIMEOUT_SECONDS = 3
# Bound the network work one report may do: at most this many uncached
# CVE fetches per report generation, so a report with hundreds of
# findings cannot stall behind NVD.
MAX_FETCHES_PER_REPORT = 20
# A failed/unavailable lookup is cached for 1h (score None).
UNAVAILABLE_TTL_SECONDS = 3600


def extract_cve_ids(*texts) -> list[str]:
    """CVE ids (upper-cased, de-duplicated, in first-seen order) from
    any of the given text fields."""
    found: list[str] = []
    for text in texts:
        if not text:
            continue
        for m in CVE_RE.findall(str(text)):
            cve = m.upper()
            if cve not in found:
                found.append(cve)
    return found


def nvd_link(cve_id: str) -> str:
    return NVD_DETAIL_URL.format(cve=cve_id.upper())


def cvss_band(score: float | None) -> str | None:
    """CVSS v3 severity band for a numeric score (None -> None)."""
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


# ---------------------------------------------------------------------------
# File cache (JSON in the reports dir — shared by worker + backend)
# ---------------------------------------------------------------------------

def cache_path() -> str:
    """Cache file location. CVSS_CACHE_PATH overrides it (used by the
    tests so concurrent suite runs do not share one cache file — a
    shared cache is correct in production, but a concurrent run's real
    NVD fetch would otherwise defeat a test that asserts 'unavailable')."""
    override = os.environ.get("CVSS_CACHE_PATH")
    if override:
        return override
    return os.path.join(settings.REPORTS_DIR, "cvss_cache.json")


# 1.35.1: mtime-keyed in-process cache (the KEV pattern below).
# Bulk patch evaluation used to re-read and re-parse this file for
# every device in the estate on every inventory request.
_CACHE_LOCK = threading.Lock()
_CACHE: dict | None = None  # {path, mtime_ns, size, data}


def load_cache() -> dict:
    global _CACHE
    path = cache_path()
    try:
        st = os.stat(path)
    except OSError:
        return {}
    with _CACHE_LOCK:
        cached = _CACHE
        if (cached is not None and cached["path"] == path
                and cached["mtime_ns"] == st.st_mtime_ns
                and cached["size"] == st.st_size):
            return cached["data"]
        try:
            with open(path) as f:
                data = json.load(f)
            if not isinstance(data, dict):
                data = {}
        except Exception:
            return {}
        _CACHE = {"path": path, "mtime_ns": st.st_mtime_ns,
                  "size": st.st_size, "data": data}
        return data


def save_cache(cache: dict) -> None:
    global _CACHE
    try:
        os.makedirs(settings.REPORTS_DIR, exist_ok=True)
        tmp = cache_path() + f".tmp-{os.getpid()}-{threading.get_ident()}"
        with open(tmp, "w") as f:
            json.dump(cache, f)
        os.replace(tmp, cache_path())
        st = os.stat(cache_path())
        with _CACHE_LOCK:
            _CACHE = {"path": cache_path(), "mtime_ns": st.st_mtime_ns,
                      "size": st.st_size, "data": cache}
    except Exception:
        pass  # cache write failure must never fail a report


# ---------------------------------------------------------------------------
# CISA KEV cache (JSON in the reports dir — written by the nightly
# vuln-data updater, services/vuln_updates.py; read here so findings
# can be badged. A missing/stale cache simply means no badge.)
# ---------------------------------------------------------------------------

KEV_CACHE_FILENAME = "kev_cache.json"
_KEV_CACHE: dict | None = None  # {"path": str, "mtime": float, "cves": set}
_KEV_CACHE_EMPTY: dict = {"path": None, "mtime": None, "cves": set()}


def kev_cache_path() -> str:
    """Cache file location (same reports dir as the CVSS cache)."""
    override = os.environ.get("KEV_CACHE_PATH")
    if override:
        return override
    return os.path.join(settings.REPORTS_DIR, KEV_CACHE_FILENAME)


def load_kev_cves() -> set[str]:
    """Set of CVE ids in the CISA KEV feed (empty set when the cache
    file is missing/unreadable). Module-level cache keyed by file
    mtime, so a nightly refresh is picked up without a restart."""
    global _KEV_CACHE
    path = kev_cache_path()
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return set()
    cached = _KEV_CACHE
    if cached is not None and cached.get("path") == path \
            and cached.get("mtime") == mtime:
        return cached["cves"]
    try:
        with open(path) as f:
            data = json.load(f)
        cves = {str(c).upper() for c in (data.get("cves") or [])}
    except Exception:
        cves = set()
    _KEV_CACHE = {"path": path, "mtime": mtime, "cves": cves}
    return cves


def is_kev_exploited(cve_id: str) -> bool:
    """True when the CVE is in the cached CISA KEV feed."""
    if not cve_id:
        return False
    return cve_id.upper() in load_kev_cves()


def _fetch_nvd_json(cve_id: str, api_key: str | None = None) -> dict:
    """One NVD API call. Separated out so tests can monkeypatch it.
    Raises on any failure (caller turns that into 'unavailable').
    ``api_key`` (optional user-supplied NVD API key) is sent as the
    ``apiKey`` header — authenticated NVD allows 50 req/30 s instead
    of 5 req/30 s unauthenticated. The key is never logged."""
    headers = {"User-Agent": "MosNIC/1.0 (vulnerability-reporting)"}
    if api_key:
        headers["apiKey"] = api_key
    req = urllib.request.Request(
        NVD_API_URL.format(cve=cve_id.upper()),
        headers=headers)
    with urllib.request.urlopen(req, timeout=NVD_TIMEOUT_SECONDS) as resp:
        return json.load(resp)


def _score_from_nvd(payload: dict) -> tuple[float | None, str | None]:
    """Best CVSS (score, band) from an NVD cves/2.0 payload: prefer
    v3.1, then v3.0, then v2.0 metrics."""
    try:
        vulns = payload.get("vulnerabilities") or []
        if not vulns:
            return None, None
        metrics = (vulns[0].get("cve") or {}).get("metrics") or {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if entries:
                data = entries[0].get("cvssData") or {}
                score = data.get("baseScore")
                if score is not None:
                    return float(score), cvss_band(float(score))
        return None, None
    except Exception:
        return None, None


def get_cvss(cve_id: str, *, allow_fetch: bool = False,
             fetcher=None, _budget: list | None = None,
             api_key: str | None = None) -> dict:
    """{"score": float|None, "severity": str|None, "available": bool}
    for one CVE id. Cache first; fetch only when allow_fetch is True
    (report generation) and the per-report budget (a 1-element list
    acting as a mutable counter, shared by the caller) is not spent.
    Never raises — any failure means available=False. ``api_key`` is
    an optional user-supplied NVD API key (higher rate limit)."""
    cve = (cve_id or "").upper()
    if not cve:
        return {"score": None, "severity": None, "available": False}
    cache = load_cache()
    entry = cache.get(cve)
    now = time.time()
    if isinstance(entry, dict) and entry.get("fetched_at"):
        if entry.get("score") is not None:
            return {"score": entry["score"], "severity": entry.get("severity"),
                    "available": True}
        if now - float(entry["fetched_at"]) < UNAVAILABLE_TTL_SECONDS:
            return {"score": None, "severity": None, "available": False}
    if not allow_fetch:
        return {"score": None, "severity": None, "available": False}
    if _budget is not None:
        if _budget[0] >= MAX_FETCHES_PER_REPORT:
            return {"score": None, "severity": None, "available": False}
        _budget[0] += 1
    try:
        if fetcher is not None:
            payload = fetcher(cve)
        elif api_key:
            payload = _fetch_nvd_json(cve, api_key=api_key)
        else:
            # Single-arg call: the pre-1.7.0 shape, so existing
            # monkeypatched fakes (and the real fetcher's default)
            # keep working unchanged.
            payload = _fetch_nvd_json(cve)
        score, severity = _score_from_nvd(payload)
    except Exception:
        score, severity = None, None
    cache[cve] = {"score": score, "severity": severity, "fetched_at": now}
    save_cache(cache)
    return {"score": score, "severity": severity,
            "available": score is not None}


# ---------------------------------------------------------------------------
# Per-finding enrichment
# ---------------------------------------------------------------------------

_GENERIC_MITIGATIONS = [
    (("telnet",), "Disable Telnet and use SSH instead — Telnet sends credentials in clear text."),
    (("heartbleed", "ssl", "tls"), "Update the TLS library/software to a patched version and disable weak protocols and ciphers."),
    (("smb",), "Apply the vendor's SMB patch and disable SMBv1 if it is still enabled."),
    (("ftp",), "Disable anonymous FTP access and prefer SFTP/FTPS for file transfer."),
    (("log4j",), "Upgrade Log4j2 to 2.17.0 or later."),
]
_GENERIC_DEFAULT = ("Apply the vendor's latest security patch for the affected "
                    "software, or disable the service if it is not needed, "
                    "then re-scan to confirm.")


def generic_mitigation(template_id: str, name: str, description: str) -> str:
    """General-guidance mitigation for the issue class. The caller must
    label it as general guidance (remediation_source='general')."""
    hay = " ".join([template_id or "", name or "", description or ""]).lower()
    for keywords, text in _GENERIC_MITIGATIONS:
        if any(k in hay for k in keywords):
            return text
    return _GENERIC_DEFAULT


def affected_software_for(db, host: str, port, protocol: str = "tcp") -> str | None:
    """'product version' / 'service version' / 'service' for the Port
    row matching this finding's host+port, or None when there is no
    such row (or no port). db may be None -> None. Never guesses."""
    if db is None or not host or not port:
        return None
    try:
        from ..models import Device, Port

        dev = db.query(Device).filter(Device.ip == str(host)).first()
        if dev is None:
            return None
        row = db.query(Port).filter(
            Port.device_id == dev.id, Port.port == int(port),
            Port.protocol == (protocol or "tcp")).first()
        if row is None:
            return None
        name = (row.service_product or row.service_name or "").strip()
        version = (row.service_version or "").strip()
        if not name:
            return None
        return f"{name} {version}".strip()
    except Exception:
        return None


def enrich_finding(finding: dict, db=None, *, allow_fetch: bool = False,
                   fetcher=None, _budget: list | None = None) -> dict:
    """Add the CVE/CVSS enrichment fields to a finding dict (mutates
    and returns it). Fields (also exposed on the findings API output):

    * cve_ids: list[str] — CVE ids from reference (fallback description)
    * cvss_score: float|None — NVD CVSS for the first CVE (None = no
      CVE, or NVD unavailable)
    * cvss_severity: str|None — CVSS band (critical|high|medium|low|none)
    * nvd_link: str|None — NVD detail URL for the first CVE
    * affected_software: str|None — 'product version' from the Port row
    * remediation_links: list[str] — NVD links + vendor URLs from reference
    * remediation: str — vendor remediation when present, else the
      generic mitigation
    * remediation_source: 'vendor' | 'general'
    """
    cve_ids = extract_cve_ids(finding.get("reference"), finding.get("description"))
    finding["cve_ids"] = cve_ids
    # CISA KEV badge: True when ANY of the finding's CVEs is in the
    # cached KEV feed (missing/stale cache -> False, never an error).
    try:
        finding["kev_exploited"] = any(
            is_kev_exploited(c) for c in cve_ids)
    except Exception:
        finding["kev_exploited"] = False
    # Optional user-supplied NVD API key (settings table, else
    # NVD_API_KEY env) — higher NVD rate limit for report-time fetches.
    _nvd_key: str | None = None
    try:
        _nvd_key = os.environ.get("NVD_API_KEY") or getattr(settings, "NVD_API_KEY", None) or None
        if db is not None:
            from ..models import Setting as _Setting
            _row = db.query(_Setting).filter(
                _Setting.key == "nvd_api_key").first()
            if _row is not None and _row.value:
                _nvd_key = _row.value
    except Exception:
        _nvd_key = None
    if cve_ids:
        primary = cve_ids[0]
        result = get_cvss(primary, allow_fetch=allow_fetch, fetcher=fetcher,
                          _budget=_budget, api_key=_nvd_key)
        finding["cvss_score"] = result["score"]
        finding["cvss_severity"] = result["severity"]
        finding["nvd_link"] = nvd_link(primary)
        finding["remediation_links"] = [nvd_link(c) for c in cve_ids]
    else:
        finding["cvss_score"] = None
        finding["cvss_severity"] = None
        finding["nvd_link"] = None
        finding["remediation_links"] = []
    # Vendor advisory URLs already recorded in the reference field.
    for url in URL_RE.findall(str(finding.get("reference") or "")):
        if url not in finding["remediation_links"]:
            finding["remediation_links"].append(url)
    finding["affected_software"] = affected_software_for(
        db, finding.get("host"), finding.get("port"), finding.get("protocol") or "tcp")
    vendor_remediation = (finding.get("remediation") or "").strip()
    if vendor_remediation:
        finding["remediation"] = vendor_remediation
        finding["remediation_source"] = "vendor"
    else:
        finding["remediation"] = generic_mitigation(
            finding.get("template_id") or "", finding.get("name") or "",
            finding.get("description") or "")
        finding["remediation_source"] = "general"
    return finding
