"""Patch and update tracking (MosNIC 1.28.0).

Adopts the patch-tracking brief whole (``the design notes/patch-tracking-brief.md``)
plus the authenticated-deep-scan brief §3.2–§3.4, §3.6: version parsers,
the curated product map, NVD advisory fetching + cache, per-device
status computation (on read, worst signal wins), the report builder,
and the distro-tracker join for the backport problem.

Design rules (brief §2–§3, and the Q-answers Mo gave 2026-12-04 ~08:49):

* D1 — patch status is a COMPUTED VIEW, never a finding. No function
  in this module creates a VulnerabilityFinding row. Mo's "yes" to Q4
  (patch status feeds the posture score) moves the SCORE only, via an
  optional ``patch_state`` parameter on ``posture.compute_device_score``
  — never via findings.
* D2 — the unit of judgement is one (product, version) per device,
  from the best available source. Signals carry provenance
  (``source`` wmi/ssh/snmp/nmap/whatweb + run id for SSH/WMI).
* D3 — the nightly job refreshes advisories per PRODUCT, not per
  device (one NVD query per product per night).
* D6 — silence is never safety: a device with no version signal at
  all is ``unknown``, never ``ok``.
* Parsers return None rather than a low-confidence guess. The raw
  string is always kept and shown next to the parsed version.
* "A newer version exists" means what NVD says: a CVE whose version
  range contains the device's version. The fixed version is
  ``versionEndExcluding`` when NVD states one, otherwise "no fixed
  version published in NVD data" — never an invented next version.
* Distro packages (the backport problem, §3.4): Ubuntu/Debian backport
  security fixes without bumping the upstream version, so a distro
  package is judged by the DISTRO TRACKER, not by its upstream
  version alone. When NVD and the tracker disagree, the tracker wins
  and the row says why. When only NVD data exists for a distro
  package, the state is ``unknown`` with the reason "no distro fix
  data" — never a guessed vulnerable/ok.

Distro-tracker endpoints (verified at build time, 2026-12-04):
* Query path used at runtime — OSV API (keyless, no sign-up):
  POST https://api.osv.dev/v1/query  (per package + ecosystem,
  e.g. {"package": {"name": "openssh-server",
  "ecosystem": "Ubuntu:22.04:LTS"}}). OSV's Ubuntu records are
  generated from Canonical's tracker and its Debian records from the
  Debian tracker — each record's ``database_specific.source`` names
  the tracker file it came from, so provenance is checkable per CVE.
* Authoritative trackers behind OSV (the brief's §3.4 sources):
  Ubuntu CVE tracker bulk JSON — https://ubuntu.com/security/cves.json
  (per-CVE: https://ubuntu.com/security/cves/<CVE>.json);
  Debian security tracker bulk JSON export —
  https://security-tracker.debian.org/tracker/data/json.
  The bulk files are the whole CVE database / whole tracker (multi-MB
  to tens of MB); the per-package OSV query returns exactly the
  package's data, which is why the runtime path uses OSV.
* NVD remains the source for upstream products and for CVE existence,
  severity and KEV membership (CISA KEV is joined from the cached
  ``kev_cache.json``, never re-fetched).

Cache (the cvss.py precedent): ``patch_cache.json`` in REPORTS_DIR,
atomic writes (tmp file + replace), TTL 24 h for advisory data,
failures cached 1 h. NVD spacing 6 s unauthenticated / 1 s with the
``nvd_api_key`` setting (vuln_updates.py constants, reused verbatim).
An unavailable upstream is a display state (``status: "unavailable"``,
states ``unknown`` with the reason), never a 500.

Live-inventory evidence for the product map (queried 2026-12-04 from
the live server, 80 devices): NO device carries snmp_sysdescr,
os_name or wmi_os_name today (all NULL — the OPNsense source was
deleted 2026-12-03 and no seed-discovery strings survive), so no
firmware sysDescr exists to judge and no extra firmware product
(DrayTek/Ubiquiti/...) is added. What IS live, from Port rows:
OpenSSH 10.3 (192.168.1.18), OpenSSH 9.6p1 Ubuntu 3ubuntu13.16
(192.168.1.20 — the backport case), OpenSSH 8.4p1 Debian 5+deb11u2
(192.168.1.5 — the Debian backport case), nginx 1.30.7
(192.168.1.18), Apache Tomcat 9.0.20 (192.168.1.5 — NOT in the
map: Tomcat is a later-growth candidate, honestly not-covered in v1).
wmi_runs/wmi_results exist but hold 0 rows; ssh_results does not
exist yet (parallel SSH-collector agent's table — read defensively).
"""
from __future__ import annotations

import copy
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import quote, urlparse

from ..config import get_settings
from .cvss import cvss_band, load_kev_cves, nvd_link
from .vuln_updates import (
    NVD_SPACING_SECONDS,
    NVD_SPACING_WITH_KEY_SECONDS,
    nvd_api_key,
)

settings = get_settings()

# The five patch states, worst first (§2.3). Roll-up is "worst signal
# wins" by this order; a device whose only signals are not-covered
# stays not-covered, and one whose only signals are unknown stays
# unknown (both follow from the ordering + the no-signal rule).
PATCH_STATES = ("vulnerable-kev", "vulnerable", "ok", "unknown", "not-covered")
_STATE_RANK = {s: i for i, s in enumerate(PATCH_STATES)}

CACHE_FILENAME = "patch_cache.json"
CACHE_TTL_SECONDS = 24 * 3600          # advisory data
UNAVAILABLE_TTL_SECONDS = 3600         # failures cached 1 h (cvss.py rule)
NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_TIMEOUT_SECONDS = 10
NVD_RESULTS_PER_PAGE = 2000
NVD_MAX_PAGES = 3                      # 6,000 CVEs per product, max
# Compact cache records (id + ranges + score only, no description):
# even a 6,000-CVE product stays ~1.5 MB. If patch_cache.json ever
# exceeds 5 MB the build notes it as a v2 item (WHOIS cache rule).
PATCH_CACHE_WARN_BYTES = 5 * 1024 * 1024

# OSV (distro tracker) query API — keyless, no sign-up.
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_TIMEOUT_SECONDS = 10
OSV_MAX_PACKAGES_PER_REFRESH = 12      # bound the nightly OSV queries

# Settings keys (defaults live here; no Settings-page edit needed for
# the keys to work — a missing row means the default).
PATCH_TRACKING_ENABLED_KEY = "patch_tracking_enabled"
PATCH_SCORE_ENABLED_KEY = "patch_score_enabled"

# Alert suppression file (REPORTS_DIR, same atomic-write precedent as
# the caches): [{"device_id", "cve_id", "alerted_at"}].
PATCH_ALERTS_FILENAME = "patch_alerts.json"

# A signal is only judged "vulnerable" on a High/Critical CVE (the
# five-state definition). Medium/Low matches are listed on the signal
# as lower_cves with the reason carried — they do not move the state.
VULN_BANDS = ("critical", "high")


# ---------------------------------------------------------------------------
# Settings helpers
# ---------------------------------------------------------------------------

def _setting_value(db, key: str, default: str) -> str:
    """One settings-table read, tolerant of a missing row/table/db
    (tests and fresh installs) — returns the default then."""
    if db is None:
        return default
    try:
        from ..models import Setting
        row = db.query(Setting).filter(Setting.key == key).first()
        if row is not None and row.value is not None:
            return str(row.value)
    except Exception:
        pass
    return default


def patch_tracking_enabled(db=None) -> bool:
    """Global kill-switch (default true). When false: the nightly step
    is skipped, the patch page shows the disabled wording, and
    GET /patch/* returns 403."""
    return _setting_value(db, PATCH_TRACKING_ENABLED_KEY, "true").lower() != "false"


def patch_score_enabled(db=None) -> bool:
    """Gates the patch deduction in the posture score (default true).
    When false, compute_device_score is never handed a patch state."""
    return _setting_value(db, PATCH_SCORE_ENABLED_KEY, "true").lower() != "false"


# ---------------------------------------------------------------------------
# Version comparison
# ---------------------------------------------------------------------------

def version_key(version: str) -> tuple:
    """A comparable key for an UPSTREAM version string ("8.9p1",
    "1.18.0", "1.1.1f", "10.0.19045"): runs of digits compare
    numerically, runs of letters lexically. Good enough for NVD
    range evaluation; distro packages use dpkg_compare below."""
    parts = re.findall(r"\d+|[a-zA-Z]+", str(version or ""))
    out = []
    for p in parts:
        if p.isdigit():
            out.append((0, int(p), ""))
        else:
            out.append((1, 0, p.lower()))
    return tuple(out)


def _dpkg_order(char: str) -> int:
    """Ordering of one non-digit char in dpkg version comparison:
    '~' sorts before everything (even end-of-string), letters sort
    before non-letters."""
    if char == "~":
        return -1
    if char.isalpha():
        return ord(char)
    return ord(char) + 256


def _dpkg_verrevcmp(a: str, b: str) -> int:
    """One component (upstream or revision) of dpkg --compare-versions
    semantics. The canonical dpkg algorithm: alternate non-digit and
    digit runs; longer digit run wins; first differing digit decides
    only when the runs are the same length."""
    while a or b:
        first_diff = 0
        while (a and not a[0].isdigit()) or (b and not b[0].isdigit()):
            ac = _dpkg_order(a[0]) if a else 0
            bc = _dpkg_order(b[0]) if b else 0
            if ac != bc:
                return -1 if ac < bc else 1
            a = a[1:]
            b = b[1:]
        while a.startswith("0"):
            a = a[1:]
        while b.startswith("0"):
            b = b[1:]
        while a and a[0].isdigit() and b and b[0].isdigit():
            if a[0] != b[0]:
                first_diff = -1 if a[0] < b[0] else 1
            a = a[1:]
            b = b[1:]
        if a and a[0].isdigit():
            return 1
        if b and b[0].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def dpkg_compare(a: str, b: str) -> int:
    """Debian version comparison: [epoch:]upstream[-revision].
    Returns -1 / 0 / 1. "8.9p1-3ubuntu0.1" < "8.9p1-3ubuntu0.4"
    while both share upstream "8.9p1" — the backport case."""
    def _split(v: str):
        v = str(v or "")
        epoch = 0
        if ":" in v:
            head, _, rest = v.partition(":")
            if head.isdigit():
                epoch, v = int(head), rest
        if "-" in v:
            upstream, _, revision = v.rpartition("-")
        else:
            upstream, revision = v, ""
        return epoch, upstream, revision

    ea, ua, ra = _split(a)
    eb, ub, rb = _split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _dpkg_verrevcmp(ua, ub)
    if c:
        return c
    return _dpkg_verrevcmp(ra, rb)


def upstream_of_distro_version(version: str) -> str:
    """Upstream part of a distro package version: "8.9p1-3ubuntu0.1"
    -> "8.9p1"; "1:8.9p1-3ubuntu0.4" -> "8.9p1"; "2.4.41-4ubuntu3" ->
    "2.4.41". The epoch and distro revision are stripped — the
    upstream version alone must NEVER judge a distro package."""
    v = str(version or "")
    if ":" in v:
        head, _, rest = v.partition(":")
        if head.isdigit():
            v = rest
    if "-" in v:
        v = v.rpartition("-")[0]
    return v


# ---------------------------------------------------------------------------
# Version parsers — one per product. Each returns
# (normalised_version, version_key) or None (→ unknown, never a guess).
# The raw string is always kept on the signal, next to the parse.
# ---------------------------------------------------------------------------

def parse_openssh(raw: str):
    """OpenSSH_8.9p1 Ubuntu-3ubuntu0.1 → 8.9p1; "OpenSSH_10.3" →
    10.3; a bare "8.9p1" also parses (dpkg version strings).
    1.28.2: a dpkg epoch prefix parses too — "1:9.6p1-3ubuntu13.20"
    → 9.6p1 (the epoch is stripped by upstream_of_distro_version,
    as its docstring already promises)."""
    if not raw:
        return None
    m = re.search(r"OpenSSH[_ ](\d[\w.:+-]*)", str(raw), re.IGNORECASE)
    if not m:
        m = re.match(r"^\s*(?:\d+:)?(\d+\.\d+(?:p\d+)?)\b", str(raw))
    if not m:
        return None
    upstream = upstream_of_distro_version(m.group(1))
    # The p-suffix is optional: "OpenSSH_10.3" (no p-suffix, as
    # seen on a live banner) is version 10.3, not unparseable
    # (1.28.1 minor b).
    if not re.match(r"^\d+\.\d+(p\d+)?$", upstream):
        return None
    return upstream, version_key(upstream)


def parse_nginx(raw: str):
    """nginx 1.18.0 / "1.18.0" / "nginx/1.18.0" → 1.18.0."""
    if not raw:
        return None
    m = re.search(r"(\d+\.\d+\.\d+)", str(raw))
    if not m:
        return None
    return m.group(1), version_key(m.group(1))


def parse_apache(raw: str):
    """Apache/2.4.41 (Ubuntu) → 2.4.41; "2.4.41" bare."""
    if not raw:
        return None
    m = re.search(r"Apache/(\d+\.\d+\.\d+)", str(raw), re.IGNORECASE)
    if not m:
        m = re.search(r"(\d+\.\d+\.\d+)", str(raw))
    if not m:
        return None
    return m.group(1), version_key(m.group(1))


def parse_openssl(raw: str):
    """OpenSSL 1.1.1f → 1.1.1f; "3.0.2" bare. 1.28.2: a dpkg epoch
    prefix parses too — "1:3.0.2-0ubuntu1" → 3.0.2 (same anchored-
    regex defect as parse_openssh's bare fallback)."""
    if not raw:
        return None
    m = re.search(r"OpenSSL\s+(\d+\.\d+\.\d+[a-z]?)", str(raw), re.IGNORECASE)
    if not m:
        m = re.match(r"^\s*(?:\d+:)?(\d+\.\d+\.\d+[a-z]?)\b", str(raw))
    if not m:
        return None
    return m.group(1), version_key(m.group(1))


def parse_ubuntu_os(raw: str):
    """Ubuntu 22.04 / "Ubuntu 22.04.5 LTS" → 22.04 (major.minor only
    — judged at release granularity, §2.5). A Nmap range
    ("Linux 3.10 - 4.11") never parses."""
    if not raw:
        return None
    m = re.search(r"Ubuntu\s+(\d+\.\d+)", str(raw), re.IGNORECASE)
    if not m:
        return None
    return m.group(1), version_key(m.group(1))


def parse_debian_os(raw: str):
    """Debian GNU/Linux 11 (bullseye) / "Debian 12" → 11 / 12."""
    if not raw:
        return None
    m = re.search(r"Debian(?:\s+GNU/Linux)?\s+(\d+)", str(raw), re.IGNORECASE)
    if not m:
        return None
    return m.group(1), version_key(m.group(1))


def parse_kernel(raw: str):
    """uname -r: "5.15.0-91-generic" → 5.15.0-91 (flavour suffix
    stripped — the tracker compares the kernel version, and the
    flavour is not part of the fixed-version comparison)."""
    if not raw:
        return None
    m = re.match(r"^\s*(\d+\.\d+\.\d+-\d+)", str(raw))
    if not m:
        return None
    return m.group(1), version_key(m.group(1))


def parse_windows(caption: str, build=None):
    """("Microsoft Windows 10 Pro", 19045) → ("10.0.19045", key).
    Returns (parsed, key, edition_cpe_product) or None. No build
    number → None (patch level cannot be judged without it)."""
    if not caption:
        return None
    cap = str(caption)
    edition = None
    if "Windows 11" in cap:
        edition = "windows_11"
    elif "Windows 10" in cap:
        edition = "windows_10"
    elif "Windows Server 2022" in cap:
        edition = "windows_server_2022"
    elif "Windows Server 2019" in cap:
        edition = "windows_server_2019"
    elif "Windows Server 2016" in cap:
        edition = "windows_server_2016"
    if edition is None or build is None:
        return None
    try:
        build_int = int(str(build).strip())
    except (TypeError, ValueError):
        return None
    parsed = f"10.0.{build_int}"
    return parsed, version_key(parsed), edition


def parse_opnsense(raw: str):
    """OPNsense sysDescr: "OPNsense 24.7.1 ..." → 24.7.1. A sysDescr
    with no OPNsense version token is None, never force-fitted."""
    if not raw:
        return None
    m = re.search(r"OPNsense\s+(\d+\.\d+(?:\.\d+)?)", str(raw), re.IGNORECASE)
    if not m:
        return None
    return m.group(1), version_key(m.group(1))


# ---------------------------------------------------------------------------
# The curated product map (in code, not a settings table — §3.3).
# One entry per product: key, label, CPE 2.3 patterns, parser,
# service-name matchers, distro package names for the tracker join.
# ---------------------------------------------------------------------------

PRODUCTS: dict[str, dict] = {
    "openssh": {
        "label": "OpenSSH",
        "cpes": ["cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"],
        # NVD keywordSearch phrase for the nightly fetch (1.28.1):
        # cpeName with a wildcard version answers HTTP 404, so the
        # fetch searches the keyword and _flatten_nvd_cve keeps only
        # the cpeMatch entries for this product.
        "nvd_keyword": "openssh",
        "parser": parse_openssh,
        "service_names": ("openssh",),
        "wmi_names": ("openssh",),
        "whatweb_plugins": ("openssh",),
        "distro_packages": {"ubuntu": "openssh-server", "debian": "openssh-server"},
    },
    "nginx": {
        "label": "nginx",
        "cpes": ["cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"],
        "nvd_keyword": "nginx",
        "parser": parse_nginx,
        "service_names": ("nginx",),
        "wmi_names": ("nginx",),
        "whatweb_plugins": ("nginx",),
        "distro_packages": {"ubuntu": "nginx", "debian": "nginx"},
    },
    "apache-httpd": {
        "label": "Apache HTTP Server",
        "cpes": ["cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"],
        "nvd_keyword": "Apache HTTP Server",
        "parser": parse_apache,
        "service_names": ("apache httpd", "apache"),
        "wmi_names": ("apache http server",),
        "whatweb_plugins": ("apache",),
        "distro_packages": {"ubuntu": "apache2", "debian": "apache2"},
    },
    "openssl": {
        "label": "OpenSSL",
        "cpes": ["cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"],
        "nvd_keyword": "openssl",
        "parser": parse_openssl,
        "service_names": ("openssl",),
        "wmi_names": ("openssl",),
        "whatweb_plugins": ("openssl",),
        "distro_packages": {"ubuntu": "openssl", "debian": "openssl"},
    },
    "ubuntu": {
        "label": "Ubuntu",
        "cpes": ["cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"],
        "nvd_keyword": "Ubuntu",
        "parser": parse_ubuntu_os,
        "sources": ("os_name",),
    },
    "debian": {
        "label": "Debian",
        "cpes": ["cpe:2.3:o:debian:debian_linux:*:*:*:*:*:*:*:*"],
        "nvd_keyword": "Debian",
        "parser": parse_debian_os,
        "sources": ("os_name",),
    },
    "linux-kernel": {
        "label": "Linux kernel",
        # No NVD CPEs: the kernel is distro-tracker-only by design
        # (§3.4) — an NVD upstream range alone is never a verdict.
        "cpes": [],
        "tracker_only": True,
        "parser": parse_kernel,
        "distro_packages": {"ubuntu": "linux", "debian": "linux"},
    },
    "windows": {
        "label": "Microsoft Windows",
        "cpes": [
            "cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*",
            "cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*",
            "cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*",
            "cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:*:*",
            "cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*",
        ],
        "parser": parse_windows,
        "nvd_keyword": "Microsoft Windows",
        "sources": ("wmi_os_name", "wmi"),
    },
    "opnsense": {
        "label": "OPNsense",
        "cpes": ["cpe:2.3:o:opnsense:opnsense:*:*:*:*:*:*:*:*"],
        "nvd_keyword": "OPNsense",
        "parser": parse_opnsense,
        "sources": ("snmp_sysdescr",),
    },
}

# dpkg package name -> product key (SSH collector package lists).
DISTRO_PACKAGE_TO_PRODUCT = {
    "openssh-server": "openssh", "openssh-client": "openssh",
    "nginx": "nginx", "nginx-core": "nginx", "nginx-full": "nginx",
    "apache2": "apache-httpd",
    "openssl": "openssl", "libssl3": "openssl", "libssl1.1": "openssl",
}
# RPM package name -> product key (RHEL family; tracker join is
# Ubuntu/Debian-only in v1, so an RPM signal with an NVD-affected
# upstream version is unknown with "no distro fix data").
RPM_PACKAGE_TO_PRODUCT = {
    "openssh-server": "openssh", "openssh": "openssh",
    "nginx": "nginx", "httpd": "apache-httpd", "openssl": "openssl",
    "kernel": "linux-kernel",
}

# Ubuntu release -> OSV ecosystem string (LTS releases carry ":LTS").
UBUNTU_ECOSYSTEMS = {
    "16.04": "Ubuntu:16.04:LTS", "18.04": "Ubuntu:18.04:LTS",
    "20.04": "Ubuntu:20.04:LTS", "22.04": "Ubuntu:22.04:LTS",
    "24.04": "Ubuntu:24.04:LTS", "26.04": "Ubuntu:26.04:LTS",
}
DEBIAN_ECOSYSTEMS = {
    "10": "Debian:10", "11": "Debian:11", "12": "Debian:12",
    "13": "Debian:13",
}


def distro_ecosystem(distro: str | None, release: str | None) -> str | None:
    """OSV ecosystem for a distro + release ("Ubuntu:22.04:LTS",
    "Debian:12"). None when the release is unknown — the OSV query
    then runs without an ecosystem and the matcher filters to
    Ubuntu:/Debian: entries."""
    if not distro or not release:
        return None
    if distro == "ubuntu":
        return UBUNTU_ECOSYSTEMS.get(str(release).strip())
    if distro == "debian":
        return DEBIAN_ECOSYSTEMS.get(str(release).strip())
    return None


def detect_distro_from_raw(raw: str) -> str | None:
    """'Ubuntu' / 'Debian' markers in a banner or package version
    ("OpenSSH_8.9p1 Ubuntu-3ubuntu0.1", "8.4p1 Debian 5+deb11u2")."""
    if not raw:
        return None
    low = str(raw).lower()
    if "ubuntu" in low:
        return "ubuntu"
    if "debian" in low or re.search(r"deb\d+u\d+", low):
        return "debian"
    return None


# ---------------------------------------------------------------------------
# Cache files (REPORTS_DIR — the cvss.py precedent: atomic writes,
# env overrides so tests never touch the live cache).
# ---------------------------------------------------------------------------

def cache_path() -> str:
    override = os.environ.get("PATCH_CACHE_PATH")
    if override:
        return override
    return os.path.join(settings.REPORTS_DIR, CACHE_FILENAME)


def alerts_path() -> str:
    override = os.environ.get("PATCH_ALERTS_PATH")
    if override:
        return override
    return os.path.join(settings.REPORTS_DIR, PATCH_ALERTS_FILENAME)


# 1.35.1: mtime-keyed in-process cache. compute_patch_states()
# evaluates every device, and each evaluation (plus each signal's
# ensure_* call) used to re-read/re-parse patch_cache.json — the
# inventory page paid that parse once per device per request.
_PATCH_CACHE_LOCK = threading.Lock()
_PATCH_CACHE: dict | None = None  # {path, mtime_ns, size, data}


def load_patch_cache() -> dict:
    global _PATCH_CACHE
    path = cache_path()
    try:
        st = os.stat(path)
    except OSError:
        return {}
    with _PATCH_CACHE_LOCK:
        cached = _PATCH_CACHE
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
        _PATCH_CACHE = {"path": path, "mtime_ns": st.st_mtime_ns,
                        "size": st.st_size, "data": data}
        return data


def save_patch_cache(cache: dict) -> None:
    global _PATCH_CACHE
    try:
        os.makedirs(settings.REPORTS_DIR, exist_ok=True)
        tmp = cache_path() + f".tmp-{os.getpid()}-{threading.get_ident()}"
        with open(tmp, "w") as f:
            json.dump(cache, f)
        os.replace(tmp, cache_path())
        st = os.stat(cache_path())
        with _PATCH_CACHE_LOCK:
            _PATCH_CACHE = {"path": cache_path(),
                            "mtime_ns": st.st_mtime_ns,
                            "size": st.st_size, "data": cache}
    except Exception:
        pass  # cache write failure must never fail a request


def _cache_is_fresh(entry: dict | None, ttl: int) -> bool:
    if not isinstance(entry, dict) or not entry.get("fetched_at"):
        return False
    try:
        age = time.time() - float(entry["fetched_at"])
    except (TypeError, ValueError):
        return False
    return 0 <= age < ttl


def cache_size_bytes() -> int:
    try:
        return os.path.getsize(cache_path())
    except OSError:
        return 0


# ---------------------------------------------------------------------------
# NVD advisory fetching (per product, keywordSearch query — 1.28.1)
# ---------------------------------------------------------------------------

_last_nvd_call = 0.0


def _nvd_spacing(api_key: str | None) -> float:
    return (NVD_SPACING_WITH_KEY_SECONDS if api_key
            else NVD_SPACING_SECONDS)


def _fetch_nvd_page(url: str, api_key: str | None, fetcher=None) -> dict:
    """One NVD request, spaced per the shared limits. ``fetcher`` is
    an injected (url) -> payload callable (tests). Raises on failure."""
    global _last_nvd_call
    if fetcher is not None:
        return fetcher(url)
    wait = _nvd_spacing(api_key) - (time.time() - _last_nvd_call)
    if wait > 0:
        time.sleep(wait)
    headers = {"User-Agent": "MosNIC/1.28.0 (patch-tracking)"}
    if api_key:
        headers["apiKey"] = api_key  # never logged
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=NVD_TIMEOUT_SECONDS) as resp:
            payload = json.load(resp)
    finally:
        _last_nvd_call = time.time()
    return payload


def _score_from_metrics(metrics: dict) -> tuple[float | None, str | None]:
    """Best CVSS (score, band) from one CVE's NVD metrics block:
    prefer v3.1, then v3.0, then v2.0."""
    try:
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = (metrics or {}).get(key) or []
            if entries:
                data = entries[0].get("cvssData") or {}
                score = data.get("baseScore")
                if score is not None:
                    return float(score), cvss_band(float(score))
    except Exception:
        pass
    return None, None


def _parse_cpe(cpe: str) -> tuple[str, str, str] | None:
    """cpe:2.3:<part>:<vendor>:<product>:<version>:... -> (part,
    vendor, product, version). None when unparseable."""
    try:
        bits = str(cpe or "").split(":")
        if len(bits) < 6 or bits[0] != "cpe" or bits[1] != "2.3":
            return None
        return bits[2], bits[3], bits[4], bits[5]
    except Exception:
        return None


def _cpe_matches_product(cpe: str, product_key: str, cpe_product: str | None = None) -> bool:
    """True when a cpeMatch criteria names this product. For Windows
    the edition matters (windows_10 vs windows_11), so the signal's
    edition CPE product must match; for other products the vendor +
    product from the map's first CPE is enough."""
    parsed = _parse_cpe(cpe)
    if parsed is None:
        return False
    _part, vendor, product, _version = parsed
    if cpe_product is not None:
        return product == cpe_product
    spec = PRODUCTS.get(product_key) or {}
    for pattern in spec.get("cpes") or []:
        pp = _parse_cpe(pattern)
        if pp and pp[1] == vendor and pp[2] == product:
            return True
    return False


def _flatten_nvd_cve(vuln: dict, product_key: str,
                     cpe_product: str | None = None) -> dict | None:
    """One NVD vulnerability -> compact cache record, keeping only
    the cpeMatch entries for this product: {id, published, ranges,
    score, band}. Ranges carry the versionStart/End bounds plus the
    criteria version when NVD names an exact version (no bounds).
    Returns None when the CVE has no matching cpeMatch entry."""
    try:
        cve = vuln.get("cve") or {}
        cve_id = str(cve.get("id") or "").upper()
        if not cve_id:
            return None
        ranges: list[dict] = []
        for config in (cve.get("configurations") or []):
            for node in (config.get("nodes") or []):
                for match in (node.get("cpeMatch") or []):
                    if match.get("vulnerable") is False:
                        continue
                    criteria = str(match.get("criteria") or "")
                    if not _cpe_matches_product(criteria, product_key, cpe_product):
                        continue
                    parsed = _parse_cpe(criteria)
                    entry = {"cpe": criteria,
                             "version": (parsed[3] if parsed else "*")}
                    for bound in ("versionStartIncluding", "versionStartExcluding",
                                  "versionEndIncluding", "versionEndExcluding"):
                        if match.get(bound) is not None:
                            entry[bound] = str(match[bound])
                    ranges.append(entry)
        if not ranges:
            return None
        score, band = _score_from_metrics(cve.get("metrics") or {})
        return {"id": cve_id,
                "published": cve.get("published"),
                "lastModified": cve.get("lastModified"),
                "ranges": ranges, "score": score, "band": band}
    except Exception:
        return None


def fetch_product_advisories(product_key: str, *, api_key: str | None = None,
                             fetcher=None) -> dict:
    """Fetch every CVE for one product from NVD (keywordSearch query,
    paginated, at most NVD_MAX_PAGES — one query per product per
    night, never one per device). Returns the cache entry
    {product, fetched_at, status, total_results, stored, truncated,
    cves}. Never raises for an expected failure — the entry carries
    status "unavailable" and the caller serves stale cache instead.
    A 429/403 stops the run immediately (rate limit, not a CVE with
    no score) and is NOT cached as a failure — the next attempt
    retries instead of waiting out the 1 h failure cache.

    Why keywordSearch, not cpeName (1.28.1 bug 1): NVD CVE API 2.0
    answers HTTP 404 to a cpeName query whose CPE carries a wildcard
    version (e.g. cpe:2.3:a:openbsd:openssh:*:...), so the 1.28.0
    fetch failed for every product and the cache stayed empty. The
    keyword query returns real CVE records (verified live 2026-12-04:
    keywordSearch=openssh → 207 CVEs incl. CVE-2024-6387; every
    product's keyword totals under the 6,000-record cap); the
    keyword noise is filtered out by _flatten_nvd_cve, which keeps
    only the cpeMatch entries for this product."""
    spec = PRODUCTS.get(product_key)
    if spec is None:
        raise ValueError(f"unknown product: {product_key!r}")
    now = time.time()
    entry: dict = {"product": product_key, "fetched_at": now,
                   "status": "unavailable", "total_results": 0,
                   "stored": 0, "truncated": False, "cves": []}
    if not spec.get("cpes"):
        # Tracker-only product (linux-kernel): there is nothing to
        # fetch from NVD; the entry is trivially "ok" with no CVEs.
        entry["status"] = "ok"
        return entry
    keyword = spec.get("nvd_keyword")
    if not keyword:
        # A product with CPEs but no keyword is a map bug — record
        # it in the entry rather than sending a query that cannot
        # be scoped to the product.
        entry["error"] = f"no nvd_keyword in product map for {product_key!r}"
        return entry
    by_id: dict[str, dict] = {}
    total_results = 0
    try:
        start = 0
        for _page in range(NVD_MAX_PAGES):
            url = (f"{NVD_CVE_API}?keywordSearch={quote(keyword, safe='')}"
                   f"&resultsPerPage={NVD_RESULTS_PER_PAGE}"
                   f"&startIndex={start}")
            payload = _fetch_nvd_page(url, api_key, fetcher=fetcher)
            total_results = max(total_results,
                                int(payload.get("totalResults") or 0))
            vulns = payload.get("vulnerabilities") or []
            for vuln in vulns:
                # Keep every range for the product (a CVE may
                # affect several Windows editions); the edition
                # filter happens per signal in cve_range_match.
                rec = _flatten_nvd_cve(vuln, product_key)
                if rec is None:
                    continue
                prev = by_id.get(rec["id"])
                if prev is None:
                    by_id[rec["id"]] = rec
                else:
                    # Same CVE, another CPE pattern (Windows
                    # editions): union the ranges, keep the score.
                    seen = {(r.get("cpe"), r.get("versionStartIncluding"),
                             r.get("versionEndExcluding")) for r in prev["ranges"]}
                    for r in rec["ranges"]:
                        key = (r.get("cpe"), r.get("versionStartIncluding"),
                               r.get("versionEndExcluding"))
                        if key not in seen:
                            prev["ranges"].append(r)
            if len(vulns) < NVD_RESULTS_PER_PAGE:
                break
            start += NVD_RESULTS_PER_PAGE
        else:
            entry["truncated"] = True
    except urllib.error.HTTPError as e:
        if e.code in (429, 403):
            # Rate-limited: do not cache the failure; the caller
            # retries on the next attempt instead of waiting 1 h.
            entry["error"] = f"NVD rate-limited (HTTP {e.code})"
            return entry
        entry["error"] = f"NVD HTTP {e.code}"
        return entry
    except Exception as e:
        entry["error"] = str(e)[:300]
        return entry
    entry["status"] = "ok"
    entry["total_results"] = total_results
    entry["cves"] = sorted(by_id.values(), key=lambda c: c["id"])
    entry["stored"] = len(entry["cves"])
    if total_results > len(entry["cves"]):
        entry["truncated"] = True
    return entry


def ensure_product_advisories(product_key: str, *, db=None, fetcher=None,
                              allow_fetch: bool = True) -> tuple[dict, bool]:
    """(entry, cached) for one product: fresh cache hit first; stale
    or missing warms with one NVD query (≤10 s) when allow_fetch;
    a failed fetch serves the last good entry with cached=True; with
    no cache at all the entry is status "unavailable" (never a 500).
    Failures are cached 1 h so a down NVD is not hammered."""
    cache = load_patch_cache()
    products = cache.setdefault("products", {})
    entry = products.get(product_key)
    # TTL rules: an "ok" entry is fresh for 24 h; a FAILED entry is
    # fresh only inside the 1 h failure window. The two checks must
    # not be a plain sequence — a failure older than 1 h but younger
    # than 24 h would otherwise be served as fresh by the general
    # check (found by test_cache_ttl: a 3700 s-old failure was
    # served as fresh).
    if isinstance(entry, dict) and entry.get("status") == "unavailable":
        if _cache_is_fresh(entry, UNAVAILABLE_TTL_SECONDS):
            return entry, True
    elif _cache_is_fresh(entry, CACHE_TTL_SECONDS):
        return entry, True
    if not allow_fetch:
        if isinstance(entry, dict) and entry.get("cves"):
            return entry, True
        return ({"product": product_key, "fetched_at": None,
                 "status": "unavailable", "cves": [],
                 "error": "no cached advisories and fetching is off"},
                False)
    fresh = fetch_product_advisories(
        product_key, api_key=nvd_api_key(db), fetcher=fetcher)
    if fresh.get("status") == "ok":
        products[product_key] = fresh
        save_patch_cache(cache)
        return fresh, False
    if isinstance(entry, dict) and entry.get("cves"):
        # Serve stale: the page shows "data as of <time>", never a 500.
        return entry, True
    # Cache the failure for 1 h (but NOT a 429/403 — those carry no
    # fetched_at, so the next attempt retries immediately).
    if "rate-limited" not in str(fresh.get("error") or ""):
        products[product_key] = fresh
        save_patch_cache(cache)
    return fresh, False


# ---------------------------------------------------------------------------
# Distro tracker (OSV API) — the backport verdict
# ---------------------------------------------------------------------------

def _osv_fixed_versions(vuln: dict, ecosystem: str | None) -> list[str]:
    """Fixed versions for one OSV vuln, for the ecosystem(s) in play:
    the "fixed" events of ECOSYSTEM ranges whose package ecosystem
    matches (or any Ubuntu:/Debian: entry when the ecosystem is
    unknown)."""
    fixed: list[str] = []
    for aff in (vuln.get("affected") or []):
        pkg = aff.get("package") or {}
        eco = str(pkg.get("ecosystem") or "")
        if ecosystem is not None:
            if eco != ecosystem:
                continue
        elif not (eco.startswith("Ubuntu:") or eco.startswith("Debian:")):
            continue
        for rng in (aff.get("ranges") or []):
            if rng.get("type") != "ECOSYSTEM":
                continue
            for ev in (rng.get("events") or []):
                if ev.get("fixed"):
                    fixed.append(str(ev["fixed"]))
    return fixed


def _osv_affected_versions(vuln: dict, ecosystem: str | None) -> list[str]:
    """The explicit affected-version list (fallback when a range has
    no fixed event)."""
    out: list[str] = []
    for aff in (vuln.get("affected") or []):
        pkg = aff.get("package") or {}
        eco = str(pkg.get("ecosystem") or "")
        if ecosystem is not None:
            if eco != ecosystem:
                continue
        elif not (eco.startswith("Ubuntu:") or eco.startswith("Debian:")):
            continue
        out.extend(str(v) for v in (aff.get("versions") or []))
    return out


def fetch_distro_data(package: str, ecosystem: str | None = None,
                      *, fetcher=None) -> dict:
    """One OSV query for a distro package: every CVE the tracker
    knows for that package (+ ecosystem when known), with the fixed
    version per CVE. Returns {package, ecosystem, fetched_at,
    status, vulns: [{id, upstream_cves, fixed}]}. Never raises for
    an expected failure."""
    now = time.time()
    entry: dict = {"package": package, "ecosystem": ecosystem,
                   "fetched_at": now, "status": "unavailable",
                   "vulns": []}
    if ecosystem is None:
        # OSV answers HTTP 400 to a query with no ecosystem, so the
        # query is skipped, not sent (1.28.1 minor a). The entry
        # stays "unavailable" and the caller treats the tracker as
        # down (unknown, never ok).
        entry["error"] = ("OSV query skipped — no ecosystem for this "
                          "package (OSV rejects a query without one)")
        return entry
    try:
        body: dict = {"package": {"name": package}}
        if ecosystem:
            body["package"]["ecosystem"] = ecosystem
        if fetcher is not None:
            payload = fetcher(body)
        else:
            req = urllib.request.Request(
                OSV_QUERY_URL,
                data=json.dumps(body).encode(),
                headers={"Content-Type": "application/json",
                         "User-Agent": "MosNIC/1.28.0 (patch-tracking)"})
            with urllib.request.urlopen(req, timeout=OSV_TIMEOUT_SECONDS) as resp:
                payload = json.load(resp)
        vulns = []
        for vuln in (payload.get("vulns") or []):
            upstream = [str(u).upper() for u in (vuln.get("upstream") or [])]
            fixed = _osv_fixed_versions(vuln, ecosystem)
            vulns.append({
                "id": str(vuln.get("id") or "").upper(),
                "upstream_cves": upstream,
                "fixed": fixed[0] if fixed else None,
                "fixed_all": fixed,
                "affected_versions": _osv_affected_versions(vuln, ecosystem),
            })
        entry["status"] = "ok"
        entry["vulns"] = vulns
    except Exception as e:
        entry["error"] = str(e)[:300]
    return entry


def ensure_distro_data(package: str, ecosystem: str | None = None, *,
                       fetcher=None, allow_fetch: bool = True) -> tuple[dict, bool]:
    """(entry, cached) for one (package, ecosystem) pair: same TTL
    rules as the NVD cache (24 h fresh, 1 h failure)."""
    cache = load_patch_cache()
    distro = cache.setdefault("distro", {})
    key = f"{package}|{ecosystem or ''}"
    entry = distro.get(key)
    # Same ordering as ensure_product_advisories: a failed entry is
    # fresh only inside the 1 h failure window, never via the 24 h
    # rule (else a failure older than 1 h is served as fresh).
    if isinstance(entry, dict) and entry.get("status") == "unavailable":
        if _cache_is_fresh(entry, UNAVAILABLE_TTL_SECONDS):
            return entry, True
    elif _cache_is_fresh(entry, CACHE_TTL_SECONDS):
        return entry, True
    if not allow_fetch:
        if isinstance(entry, dict) and entry.get("vulns") is not None \
                and entry.get("status") == "ok":
            return entry, True
        return ({"package": package, "ecosystem": ecosystem,
                 "fetched_at": None, "status": "unavailable", "vulns": []},
                False)
    fresh = fetch_distro_data(package, ecosystem, fetcher=fetcher)
    distro[key] = fresh
    save_patch_cache(cache)
    return fresh, False


# ---------------------------------------------------------------------------
# NVD range evaluation
# ---------------------------------------------------------------------------

def cve_range_match(cve: dict, vkey: tuple, cpe_product: str | None = None) -> tuple[bool, str | None]:
    """(affected, fixed_in) for one cached CVE against a parsed
    version key. A cpeMatch with no version bounds and a concrete
    criteria version matches exactly that version (the Ubuntu/Debian
    OS-release case). fixed_in is versionEndExcluding when NVD
    states one, else None ("no fixed version published")."""
    for r in (cve.get("ranges") or []):
        if cpe_product is not None:
            parsed = _parse_cpe(r.get("cpe") or "")
            if parsed is None or parsed[2] != cpe_product:
                continue
        version = str(r.get("version") or "*")
        lo_ok = hi_ok = True
        if r.get("versionStartIncluding") is not None:
            lo_ok = vkey >= version_key(r["versionStartIncluding"])
        if r.get("versionStartExcluding") is not None:
            lo_ok = vkey > version_key(r["versionStartExcluding"])
        if r.get("versionEndIncluding") is not None:
            hi_ok = vkey <= version_key(r["versionEndIncluding"])
        if r.get("versionEndExcluding") is not None:
            hi_ok = vkey < version_key(r["versionEndExcluding"])
        if version != "*" and not any(k in r for k in (
                "versionStartIncluding", "versionStartExcluding",
                "versionEndIncluding", "versionEndExcluding")):
            # Exact-version criteria: the CVE applies to this version
            # and only this version.
            if vkey != version_key(version):
                continue
        if lo_ok and hi_ok:
            return True, r.get("versionEndExcluding")
    return False, None


def _cve_public(cve: dict, fixed_in: str | None, kev_cves: set,
                cvss_cache: dict | None) -> dict:
    """The CVE shape the API/report carry: id, CVSS score + band
    (advisory payload first, cvss_cache.json fallback, else
    unavailable), KEV flag, fixed-in, NVD link."""
    score = cve.get("score")
    band = cve.get("band")
    if score is None and cvss_cache is not None:
        hit = (cvss_cache or {}).get(cve["id"])
        if isinstance(hit, dict) and hit.get("score") is not None:
            score, band = hit.get("score"), hit.get("severity")
    return {"id": cve["id"], "cvss": score, "band": band,
            "kev": cve["id"] in kev_cves,
            "fixed_in": fixed_in,
            "nvd": nvd_link(cve["id"])}


# ---------------------------------------------------------------------------
# Signal gathering — one (product, version) per source, per device
# ---------------------------------------------------------------------------

def _new_signal(*, product, label, raw, parsed=None, vkey=None,
                source, run_id=None, distro=None, distro_version=None,
                package=None, release=None, cpe_product=None,
                reason=None) -> dict:
    return {"product": product, "label": label, "raw": raw or "",
            "parsed": parsed, "version_key": vkey,
            "source": source, "run_id": str(run_id) if run_id else None,
            "distro": distro, "distro_version": distro_version,
            "package": package, "release": release,
            "cpe_product": cpe_product, "reason": reason,
            "state": None, "cves": [], "lower_cves": [],
            "fixed_in": None}


def _host_of_url(url: str) -> str | None:
    try:
        return urlparse(str(url or "")).hostname
    except Exception:
        return None


def _match_service_product(service_product: str | None,
                           service_version: str | None,
                           banner: str | None = None):
    """(product_key, raw) for a Port row, or (None, raw) when the
    product is not in the map — the caller still records it as a
    not-covered signal (honest, first-class)."""
    name = (service_product or "").strip().lower()
    raw = (service_version or banner or "").strip()
    if not name:
        return None, raw
    for key, spec in PRODUCTS.items():
        for matcher in spec.get("service_names") or ():
            if matcher in name:
                return key, raw
    return None, raw


def gather_device_signals(db, device, ports=None) -> list[dict]:
    """Every version signal for one device, from Device fields + its
    Port rows (service versions). Engine-run signals (WMI/SSH/
    WhatWeb) come from gather_engine_signals; the two are combined
    by compute_device_patch_state."""
    signals: list[dict] = []
    ip = getattr(device, "ip", None)

    # OS family from os_name (Ubuntu/Debian major version, §2.5).
    os_name = getattr(device, "os_name", None)
    if os_name:
        for key in ("ubuntu", "debian"):
            parsed = PRODUCTS[key]["parser"](os_name)
            if parsed:
                signals.append(_new_signal(
                    product=key, label=PRODUCTS[key]["label"], raw=os_name,
                    parsed=parsed[0], vkey=parsed[1], source="nmap"))
                break
        else:
            # An os_name that names no mapped OS is still a signal —
            # not-covered, with the raw string shown.
            if str(os_name).strip():
                signals.append(_new_signal(
                    product=None, label=str(os_name).strip()[:80],
                    raw=os_name, source="nmap"))

    # Firmware from snmp_sysdescr (OPNsense in v1).
    sysdescr = getattr(device, "snmp_sysdescr", None)
    if sysdescr and str(sysdescr).strip():
        parsed = parse_opnsense(sysdescr)
        if parsed:
            signals.append(_new_signal(
                product="opnsense", label="OPNsense", raw=sysdescr,
                parsed=parsed[0], vkey=parsed[1], source="snmp"))
        else:
            signals.append(_new_signal(
                product=None, label="SNMP sysDescr",
                raw=str(sysdescr)[:500], source="snmp"))

    # Windows from WMI caption + build (build column added by the
    # parallel agent; getattr so this works either way).
    wmi_name = getattr(device, "wmi_os_name", None)
    if wmi_name:
        build = getattr(device, "wmi_os_build", None)
        parsed = parse_windows(wmi_name, build)
        if parsed:
            signals.append(_new_signal(
                product="windows", label="Microsoft Windows",
                raw=f"{wmi_name} (build {build})",
                parsed=parsed[0], vkey=parsed[1], source="wmi",
                cpe_product=parsed[2]))
        else:
            reason = ("Windows build number not collected — patch "
                      "level cannot be judged" if build is None else
                      f"could not parse {wmi_name!r}")
            signals.append(_new_signal(
                product="windows", label="Microsoft Windows",
                raw=str(wmi_name), source="wmi", reason=reason))

    # Service versions from Port rows.
    if ports is None:
        try:
            from ..models import Port
            ports = db.query(Port).filter(
                Port.device_id == device.id).all() if db is not None else []
        except Exception:
            ports = []
    for p in (ports or []):
        product, raw = _match_service_product(
            getattr(p, "service_product", None),
            getattr(p, "service_version", None),
            getattr(p, "banner", None))
        if not raw:
            continue
        if product is None:
            label = (getattr(p, "service_product", None) or "service").strip()
            signals.append(_new_signal(
                product=None, label=label[:80], raw=raw, source="nmap"))
            continue
        spec = PRODUCTS[product]
        parsed = spec["parser"](raw)
        distro = detect_distro_from_raw(raw)
        # A distro revision in the banner ("Ubuntu-3ubuntu0.1") makes
        # this a distro-packaged signal: the tracker judges it.
        distro_version = None
        package = None
        release = None
        if distro in ("ubuntu", "debian"):
            distro_version = raw
            package = (spec.get("distro_packages") or {}).get(distro)
        if parsed:
            signals.append(_new_signal(
                product=product, label=spec["label"], raw=raw,
                parsed=parsed[0], vkey=parsed[1], source="nmap",
                distro=distro, distro_version=distro_version,
                package=package, release=release))
        else:
            signals.append(_new_signal(
                product=product, label=spec["label"], raw=raw,
                source="nmap", reason=f"could not parse {raw!r}"))
    return signals


def _latest_engine_runs(db, slug: str, hosts=None) -> dict:
    """{target_host: run} for the latest COMPLETED run per target of
    one table engine, plus {run_id: run}. 1.35.3: column-only, and
    when `hosts` is given (a page of devices) single-host runs for
    other hosts are dropped before their result rows are read —
    a device list page no longer pays for the whole estate's
    WMI/SSH/WhatWeb signals. Range/list targets (CIDR, commas)
    are kept: they cannot be proven out of scope from the target
    string alone, and their rows still match by extra.host."""
    from types import SimpleNamespace
    try:
        from ..models import engine_run_model
        run_model = engine_run_model(slug)
    except Exception:
        return {}, {}
    try:
        rows = (db.query(run_model.id, run_model.target)
                .filter(run_model.status == "completed")
                .order_by(run_model.created_at.desc()).all())
    except Exception:
        return {}, {}
    by_target: dict[str, object] = {}
    by_id: dict[str, object] = {}
    for run_id, target in rows:
        host = _host_of_url(target) or str(target or "").strip()
        host = host.split(":")[0].split("/")[0]
        if hosts is not None and host and host not in hosts:
            raw = str(target or "")
            if "/" not in raw and "," not in raw and "-" not in host:
                continue
        run = SimpleNamespace(id=run_id, target=target)
        by_id[str(run_id)] = run
        if host and host not in by_target:
            by_target[host] = run
    return by_target, by_id


def gather_engine_signals(db, devices: list) -> dict[str, list[dict]]:
    """WMI / SSH / WhatWeb signals for a list of devices, keyed by
    device id (str). One latest completed run per engine per host;
    rows are read in bulk (two queries per engine for the estate).
    A missing engine table (ssh_results does not exist until the
    parallel SSH-collector agent lands its migration) is skipped
    silently — never a 500. SSH row contract (scanner/ssh_runner.py,
    1.28.0): kind "os" rows carry extra {"host", "os_release": {ID,
    VERSION_ID, PRETTY_NAME, ...}, "kernel"}; kind "package" rows
    carry extra {"host", "name", "version", "distro_family":
    "debian"|"rhel"}. The distro + release for a package signal come
    from the same run's "os" row. A credential value NEVER appears
    here — engine result rows hold no secrets (scrub_secrets at
    store time; only a credential NAME may ride in extra), and this
    reader only ever reads version fields."""
    out: dict[str, list[dict]] = {str(d.id): [] for d in devices}
    if db is None:
        return out
    by_ip = {str(getattr(d, "ip", "")): str(d.id) for d in devices}
    by_host = {}
    for d in devices:
        if getattr(d, "hostname", None):
            by_host[str(d.hostname)] = str(d.id)
    by_ip.update(by_host)

    def _device_id_for(host: str | None):
        if not host:
            return None
        return by_ip.get(str(host).strip())

    # --- WMI: kind "os" (Caption/BuildNumber) + "software" --------
    try:
        from ..models import engine_result_model
        wmi_runs, wmi_by_id = _latest_engine_runs(db, "wmi", hosts=set(by_ip))
        if wmi_runs:
            result_model = engine_result_model("wmi")
            from types import SimpleNamespace as _NS
            rows = [_NS(run_id=r[0], kind=r[1], extra=r[2], value=r[3])
                    for r in db.query(result_model.run_id, result_model.kind,
                                      result_model.extra, result_model.value)
                    .filter(result_model.run_id.in_(
                        [r.id for r in wmi_runs.values()]),
                        result_model.kind.in_(("os", "software"))).all()]
            for row in rows:
                extra = row.extra or {}
                run = wmi_by_id.get(str(row.run_id))
                did = _device_id_for(extra.get("host"))
                if did is None and run is not None:
                    did = _device_id_for(_host_of_url(run.target)
                                         or run.target)
                if did is None:
                    continue
                if row.kind == "os":
                    caption = str(extra.get("Caption") or "")
                    build = extra.get("BuildNumber")
                    parsed = parse_windows(caption, build)
                    if parsed:
                        out[did].append(_new_signal(
                            product="windows", label="Microsoft Windows",
                            raw=f"{caption} (build {build})",
                            parsed=parsed[0], vkey=parsed[1], source="wmi",
                            run_id=row.run_id, cpe_product=parsed[2]))
                    elif caption:
                        out[did].append(_new_signal(
                            product="windows", label="Microsoft Windows",
                            raw=caption, source="wmi", run_id=row.run_id,
                            reason=("Windows build number not collected — "
                                    "patch level cannot be judged"
                                    if build is None else
                                    f"could not parse {caption!r}")))
                else:  # software — registry Uninstall keys
                    name = str(extra.get("DisplayName") or "")
                    version = str(extra.get("DisplayVersion")
                                  or extra.get("Version") or "")
                    if not name or not version:
                        continue
                    low = name.lower()
                    for key, spec in PRODUCTS.items():
                        if any(m in low for m in (spec.get("wmi_names") or ())):
                            parsed = spec["parser"](version)
                            if parsed:
                                out[did].append(_new_signal(
                                    product=key, label=spec["label"],
                                    raw=f"{name} {version}",
                                    parsed=parsed[0], vkey=parsed[1],
                                    source="wmi", run_id=row.run_id))
                            else:
                                out[did].append(_new_signal(
                                    product=key, label=spec["label"],
                                    raw=f"{name} {version}", source="wmi",
                                    run_id=row.run_id,
                                    reason=f"could not parse {version!r}"))
                            break
    except Exception:
        pass  # WMI signals are best-effort; Device/Port signals stand

    # --- SSH: kind "package" + "os" --------------------------------
    # Row contract (scanner/ssh_runner.py, 1.28.0): kind "os" rows
    # carry extra {"host", "os_release": {ID, VERSION_ID,
    # PRETTY_NAME, ...}, "kernel"}; kind "package" rows carry extra
    # {"host", "name", "version", "arch", "epoch", "distro_family":
    # "debian"|"rhel"}. The distro + release for a package signal
    # come from the same run's "os" row (os_release ID/VERSION_ID) —
    # distro_family "debian" covers both Ubuntu and Debian. A
    # credential NAME may ride in extra ("credential_name"); a
    # credential VALUE never does, and this reader only ever reads
    # version fields.
    try:
        from sqlalchemy import inspect as _sa_inspect
        if _sa_inspect(db.bind).has_table("ssh_results"):
            from ..models import engine_result_model
            ssh_runs, ssh_by_id = _latest_engine_runs(db, "ssh", hosts=set(by_ip))
            if ssh_runs:
                result_model = engine_result_model("ssh")
                from types import SimpleNamespace as _NS
                rows = [_NS(run_id=r[0], kind=r[1], extra=r[2], value=r[3])
                        for r in db.query(result_model.run_id,
                                          result_model.kind,
                                          result_model.extra,
                                          result_model.value)
                        .filter(result_model.run_id.in_(
                            [r.id for r in ssh_runs.values()]),
                            result_model.kind.in_(
                                ("package", "packages", "os"))).all()]
                # Pass 1: per-host OS facts from the "os" rows.
                host_os: dict[str, dict] = {}
                for row in rows:
                    if row.kind != "os":
                        continue
                    extra = row.extra or {}
                    host = extra.get("host")
                    run = ssh_by_id.get(str(row.run_id))
                    if not host and run is not None:
                        host = _host_of_url(run.target) or run.target
                    if not host:
                        continue
                    os_rel = extra.get("os_release") or {}
                    if not isinstance(os_rel, dict):
                        os_rel = {}
                    host_os[str(host)] = {
                        "distro": str(os_rel.get("ID") or "").lower() or None,
                        "release": str(os_rel.get("VERSION_ID") or "") or None,
                        "kernel": extra.get("kernel"),
                        "pretty": (os_rel.get("PRETTY_NAME")
                                   or os_rel.get("NAME") or "")}
                # Pass 2: signals.
                for row in rows:
                    extra = row.extra or {}
                    run = ssh_by_id.get(str(row.run_id))
                    did = _device_id_for(extra.get("host"))
                    if did is None and run is not None:
                        did = _device_id_for(_host_of_url(run.target)
                                             or run.target)
                    if did is None:
                        continue
                    host = str(extra.get("host") or "")
                    info = host_os.get(host) or {}
                    if row.kind == "os":
                        kernel = extra.get("kernel") or info.get("kernel")
                        if kernel:
                            parsed = parse_kernel(str(kernel))
                            if parsed:
                                out[did].append(_new_signal(
                                    product="linux-kernel",
                                    label="Linux kernel",
                                    raw=str(kernel), parsed=parsed[0],
                                    vkey=parsed[1], source="ssh",
                                    run_id=row.run_id,
                                    distro=info.get("distro"),
                                    distro_version=str(kernel),
                                    package="linux",
                                    release=info.get("release")))
                        pretty = info.get("pretty") or ""
                        if pretty:
                            for key in ("ubuntu", "debian"):
                                parsed = PRODUCTS[key]["parser"](str(pretty))
                                if parsed:
                                    out[did].append(_new_signal(
                                        product=key,
                                        label=PRODUCTS[key]["label"],
                                        raw=str(pretty), parsed=parsed[0],
                                        vkey=parsed[1], source="ssh",
                                        run_id=row.run_id))
                                    break
                        continue
                    # package rows
                    name = str(extra.get("name") or "")
                    version = str(extra.get("version") or "")
                    if not name and row.value:
                        bits = str(row.value).split(None, 1)
                        if len(bits) == 2:
                            name, version = bits
                    if not name or not version:
                        continue
                    low = name.lower()
                    family = str(extra.get("distro_family") or "")
                    table = (DISTRO_PACKAGE_TO_PRODUCT
                             if family == "debian" else
                             RPM_PACKAGE_TO_PRODUCT if family == "rhel"
                             else DISTRO_PACKAGE_TO_PRODUCT)
                    key = table.get(low)
                    if key is None:
                        continue
                    spec = PRODUCTS[key]
                    parsed = spec["parser"](version)
                    distro = info.get("distro")
                    if family == "rhel" and not distro:
                        distro = "rhel"
                    if parsed:
                        out[did].append(_new_signal(
                            product=key, label=spec["label"],
                            raw=f"{name} {version}",
                            parsed=parsed[0], vkey=parsed[1],
                            source="ssh", run_id=row.run_id,
                            distro=distro if distro in ("ubuntu", "debian", "rhel") else None,
                            distro_version=version, package=name,
                            release=info.get("release")))
                    else:
                        out[did].append(_new_signal(
                            product=key, label=spec["label"],
                            raw=f"{name} {version}", source="ssh",
                            run_id=row.run_id,
                            reason=f"could not parse {version!r}"))
    except Exception:
        pass  # SSH table absent (pre-1.28.0 tree) or unreadable

    # --- WhatWeb: kind "technology", plugin version[] --------------
    try:
        from ..models import engine_result_model
        ww_runs, ww_by_id = _latest_engine_runs(db, "whatweb", hosts=set(by_ip))
        if ww_runs:
            result_model = engine_result_model("whatweb")
            from types import SimpleNamespace as _NS
            rows = [_NS(run_id=r[0], kind=r[1], extra=r[2], value=r[3])
                    for r in db.query(result_model.run_id, result_model.kind,
                                      result_model.extra, result_model.value)
                    .filter(result_model.run_id.in_(
                        [r.id for r in ww_runs.values()]),
                        result_model.kind == "technology").all()]
            for row in rows:
                extra = row.extra or {}
                run = ww_by_id.get(str(row.run_id))
                host = _host_of_url(extra.get("url") or "")
                did = _device_id_for(host)
                if did is None and run is not None:
                    did = _device_id_for(_host_of_url(run.target)
                                         or run.target)
                if did is None:
                    continue
                plugin = str(extra.get("plugin") or "").lower()
                versions = (extra.get("values") or {}).get("version") or []
                if not versions:
                    continue
                raw_version = str(versions[0])
                for key, spec in PRODUCTS.items():
                    if any(m in plugin for m in (spec.get("whatweb_plugins") or ())):
                        parsed = spec["parser"](raw_version)
                        if parsed:
                            out[did].append(_new_signal(
                                product=key, label=spec["label"],
                                raw=f"{extra.get('plugin')} {raw_version}",
                                parsed=parsed[0], vkey=parsed[1],
                                source="whatweb", run_id=row.run_id))
                        break
    except Exception:
        pass
    return out


# ---------------------------------------------------------------------------
# Signal evaluation
# ---------------------------------------------------------------------------

def _top_cve(signal: dict) -> dict | None:
    """The worst matching CVE (KEV first, then highest CVSS)."""
    cves = signal.get("cves") or []
    if not cves:
        return None
    def _rank(c):
        return (0 if c.get("kev") else 1, -(c.get("cvss") or 0))
    return sorted(cves, key=_rank)[0]


def evaluate_signal(sig: dict, cache: dict, *, kev_cves: set,
                    cvss_cache: dict | None = None, db=None,
                    fetcher=None, osv_fetcher=None,
                    allow_fetch: bool = True) -> dict:
    """Judge one signal in place (mutates and returns it). Sets state,
    cves (matching, High/Critical or KEV), lower_cves, fixed_in and
    reason. Never raises — a failed evaluation is unknown with the
    reason carried."""
    try:
        return _evaluate_signal_inner(
            sig, cache, kev_cves=kev_cves, cvss_cache=cvss_cache, db=db,
            fetcher=fetcher, osv_fetcher=osv_fetcher,
            allow_fetch=allow_fetch)
    except Exception as e:
        sig["state"] = "unknown"
        sig["reason"] = f"evaluation failed: {e}"[:300]
        return sig


def _evaluate_signal_inner(sig, cache, *, kev_cves, cvss_cache, db,
                           fetcher, osv_fetcher, allow_fetch) -> dict:
    product = sig.get("product")
    if product is None:
        sig["state"] = "not-covered"
        sig["reason"] = ("Not covered — no version data for this product "
                         "in the curated map")
        return sig
    if sig.get("parsed") is None or sig.get("version_key") is None:
        sig["state"] = "unknown"
        sig["reason"] = sig.get("reason") or (
            f"could not parse {sig.get('raw')!r}" if sig.get("raw")
            else "no version collected")
        return sig
    spec = PRODUCTS[product]
    vkey = sig["version_key"]

    # --- Distro-packaged signal: the tracker judges it --------------
    distro = sig.get("distro")
    if distro in ("ubuntu", "debian") and spec.get("distro_packages"):
        package = sig.get("package") or (spec["distro_packages"] or {}).get(distro)
        ecosystem = distro_ecosystem(distro, sig.get("release"))
        entry, _cached = ensure_distro_data(
            package, ecosystem, fetcher=osv_fetcher, allow_fetch=allow_fetch)
        if entry.get("status") != "ok":
            # Tracker unavailable: NVD alone must NOT judge a distro
            # package (§3.4) — unknown with the reason, unless NVD
            # says the upstream version is not affected at all.
            nvd_entry, _ = ensure_product_advisories(
                product, db=db, fetcher=fetcher, allow_fetch=allow_fetch)
            nvd_matches = _nvd_matches(
                sig, nvd_entry, kev_cves, cvss_cache, cpe_product=sig.get("cpe_product"))
            if nvd_matches:
                sig["state"] = "unknown"
                sig["reason"] = ("no distro fix data — cannot tell whether "
                                 "this package release is patched")
                sig["cves"] = []
                # The NVD matches are context only (they did not
                # determine the state) — keep them alongside the
                # lower-severity ones _nvd_matches already recorded.
                sig["lower_cves"] = (sig.get("lower_cves") or []) + nvd_matches
            else:
                # No tracker data AND no NVD match: still unknown,
                # never ok (1.28.1 bug 3). An upstream range being
                # clear says nothing about whether this distro
                # package release carries the backport — only NVD
                # data exists here, so §3.4 says unknown with
                # "no distro fix data".
                sig["state"] = "unknown"
                sig["reason"] = ("Advisory data unavailable — distro "
                                 "tracker unreachable and NVD's upstream "
                                 "range cannot judge a distro package "
                                 "(no distro fix data)")
            return sig
        return _evaluate_distro_signal(
            sig, entry, cache, kev_cves=kev_cves, cvss_cache=cvss_cache,
            db=db, fetcher=fetcher, allow_fetch=allow_fetch)

    if distro == "rhel" and spec.get("distro_packages"):
        # RHEL family: no tracker in v1 — same honest rule as above.
        nvd_entry, _ = ensure_product_advisories(
            product, db=db, fetcher=fetcher, allow_fetch=allow_fetch)
        nvd_matches = _nvd_matches(
            sig, nvd_entry, kev_cves, cvss_cache, cpe_product=sig.get("cpe_product"))
        if nvd_matches:
            sig["state"] = "unknown"
            sig["reason"] = ("no distro fix data — RHEL tracker not "
                             "covered in v1, cannot tell whether this "
                             "package release is patched")
            sig["lower_cves"] = (sig.get("lower_cves") or []) + nvd_matches
        else:
            # Same rule as the Ubuntu/Debian branch (1.28.1 bug 3):
            # no NVD match is not a clean bill of health for a
            # distro package — without tracker data the state is
            # unknown, never ok.
            sig["state"] = "unknown"
            sig["reason"] = ("Advisory data unavailable — no distro fix "
                             "data (RHEL tracker not covered in v1, and "
                             "NVD's upstream range cannot judge a distro "
                             "package)")
        return sig

    # --- Tracker-only product (linux-kernel): NVD never judges it ---
    if spec.get("tracker_only"):
        package = sig.get("package") or "linux"
        ecosystem = distro_ecosystem(distro, sig.get("release"))
        entry, _cached = ensure_distro_data(
            package, ecosystem, fetcher=osv_fetcher, allow_fetch=allow_fetch)
        if entry.get("status") != "ok":
            sig["state"] = "unknown"
            sig["reason"] = ("no distro fix data — kernel versions are "
                             "judged by the distro tracker only, and it "
                             "is unavailable")
            return sig
        return _evaluate_distro_signal(
            sig, entry, cache, kev_cves=kev_cves, cvss_cache=cvss_cache,
            db=db, fetcher=fetcher, allow_fetch=allow_fetch)

    # --- Upstream product: NVD ranges -------------------------------
    nvd_entry, _cached = ensure_product_advisories(
        product, db=db, fetcher=fetcher, allow_fetch=allow_fetch)
    if nvd_entry.get("status") != "ok" or not nvd_entry.get("cves"):
        if nvd_entry.get("status") != "ok":
            sig["state"] = "unknown"
            last = nvd_entry.get("fetched_at")
            sig["reason"] = (
                "Advisory data unavailable — NVD unreachable"
                + (f", last good data {datetime.fromtimestamp(last, timezone.utc).isoformat()}"
                   if last else ", never fetched"))
            return sig
    matches = _nvd_matches(
        sig, nvd_entry, kev_cves, cvss_cache, cpe_product=sig.get("cpe_product"))
    _apply_match_state(sig, matches, source="NVD")
    return sig


def _nvd_matches(sig, nvd_entry, kev_cves, cvss_cache, cpe_product=None) -> list[dict]:
    """Matching CVEs (High/Critical or KEV) for an upstream signal,
    from one product's advisory entry."""
    out: list[dict] = []
    vkey = sig["version_key"]
    for cve in (nvd_entry.get("cves") or []):
        affected, fixed_in = cve_range_match(cve, vkey, cpe_product)
        if not affected:
            continue
        pub = _cve_public(cve, fixed_in, kev_cves, cvss_cache)
        if pub["kev"] or (pub["band"] in VULN_BANDS):
            out.append(pub)
        else:
            sig.setdefault("lower_cves", []).append(pub)
    return out


def _apply_match_state(sig, matches, *, source: str) -> None:
    """State from a match list: KEV wins, then High/Critical, else ok.
    The fixed-in comes from the top CVE; when it is None the row says
    "no fixed version published" (never an invented version)."""
    sig["cves"] = matches
    top = _top_cve(sig)
    sig["fixed_in"] = top.get("fixed_in") if top else None
    if any(c.get("kev") for c in matches):
        sig["state"] = "vulnerable-kev"
        sig["reason"] = (f"known exploited (CISA KEV) CVE affects this "
                         f"version ({source})")
    elif matches:
        sig["state"] = "vulnerable"
        sig["reason"] = (f"{len(matches)} High/Critical CVE(s) affect "
                         f"this version ({source})")
    else:
        sig["state"] = "ok"
        if sig.get("lower_cves"):
            sig["reason"] = ("no High/Critical CVE matches this version "
                             f"({len(sig['lower_cves'])} lower-severity "
                             f"CVE(s) also match — listed, not counted)")
        else:
            sig["reason"] = "no known vulnerabilities for this version"


def _evaluate_distro_signal(sig, osv_entry, cache, *, kev_cves, cvss_cache,
                            db, fetcher, allow_fetch) -> dict:
    """Tracker-wins evaluation for a distro package (§3.4). The OSV
    record for each CVE says whether THIS package release is
    affected (installed < fixed) or already fixed. NVD is consulted
    only for severity/KEV of the CVE ids the tracker names — never
    for the affected verdict."""
    installed = str(sig.get("distro_version") or sig.get("parsed") or "")
    matches: list[dict] = []
    fixed_names: list[str] = []
    for vuln in (osv_entry.get("vulns") or []):
        fixed = vuln.get("fixed")
        affected_versions = vuln.get("affected_versions") or []
        if fixed is not None:
            try:
                affected = dpkg_compare(installed, fixed) < 0
            except Exception:
                affected = installed in affected_versions
        else:
            affected = installed in affected_versions
        if not affected:
            if fixed:
                fixed_names.append(fixed)
            continue
        # The CVE id for the row: the upstream CVE when the tracker
        # names one, else the tracker's own UBUNTU-CVE-/DEBIAN-CVE- id.
        cve_ids = vuln.get("upstream_cves") or [vuln["id"]]
        for cve_id in cve_ids:
            nvd_cve = _find_nvd_cve(sig["product"], cve_id, cache,
                                    db=db, fetcher=fetcher,
                                    allow_fetch=allow_fetch)
            pub = {"id": cve_id,
                   "cvss": nvd_cve.get("score") if nvd_cve else None,
                   "band": nvd_cve.get("band") if nvd_cve else None,
                   "kev": cve_id in kev_cves,
                   "fixed_in": fixed,
                   "nvd": nvd_link(cve_id)}
            if pub["kev"] or (pub["band"] in VULN_BANDS) or pub["band"] is None:
                # Band None (severity unavailable) does not suppress a
                # tracker-proved affected verdict — the row shows
                # "score unavailable" instead.
                matches.append(pub)
            else:
                sig.setdefault("lower_cves", []).append(pub)
    sig["cves"] = matches
    top = _top_cve(sig)
    sig["fixed_in"] = top.get("fixed_in") if top else None
    if any(c.get("kev") for c in matches):
        sig["state"] = "vulnerable-kev"
        sig["reason"] = ("known exploited (CISA KEV) CVE affects this "
                         "package release (distro tracker)")
    elif matches:
        sig["state"] = "vulnerable"
        sig["reason"] = ("High/Critical CVE affects this package release "
                         "(distro tracker)")
    elif fixed_names:
        sig["state"] = "ok"
        sig["reason"] = (
            f"Fixed in {sorted(set(fixed_names))[0]} per the "
            f"{'Ubuntu' if sig.get('distro') == 'ubuntu' else 'Debian'} "
            "tracker — NVD's upstream range does not reflect the backport")
    else:
        sig["state"] = "ok"
        sig["reason"] = ("no known vulnerabilities for this package "
                         "release in the distro tracker")
    return sig


def _find_nvd_cve(product_key: str, cve_id: str, cache: dict, *, db=None,
                  fetcher=None, allow_fetch: bool = True) -> dict | None:
    """One CVE's score/band from the product's advisory entry
    (warming it first when allowed). None when unknown."""
    entry, _ = ensure_product_advisories(
        product_key, db=db, fetcher=fetcher, allow_fetch=allow_fetch)
    for cve in (entry.get("cves") or []):
        if cve.get("id") == cve_id:
            return cve
    return None


# ---------------------------------------------------------------------------
# Per-device computation (on read, worst signal wins)
# ---------------------------------------------------------------------------

def _rollup_state(signals: list[dict]) -> tuple[str, str | None]:
    """(device state, reason) from evaluated signals. No signals at
    all → unknown ("No version data collected for this device yet")."""
    if not signals:
        return "unknown", "No version data collected for this device yet"
    worst = min(_STATE_RANK[s["state"]] for s in signals)
    state = PATCH_STATES[worst]
    if state in ("vulnerable-kev", "vulnerable"):
        top = None
        for s in signals:
            if s["state"] == state:
                top = _top_cve(s)
                break
        if top:
            return state, f"{top['id']} affects {s['label']} {s['parsed'] or s['raw']}"
    if state == "ok":
        return state, "no known vulnerabilities for the judged versions"
    if state == "unknown":
        why = next((s.get("reason") for s in signals
                    if s["state"] == "unknown" and s.get("reason")), None)
        return state, why or "version unknown"
    return state, "product outside the curated map"


def _advisories_as_of(cache: dict) -> tuple[str | None, bool]:
    """(newest fetched_at ISO, any_cached) across the products in
    the cache. The page/report show "Checked <time> · Cached"."""
    newest = None
    any_cached = False
    for entry in (cache.get("products") or {}).values():
        if not isinstance(entry, dict):
            continue
        if entry.get("cves"):
            any_cached = True
        ts = entry.get("fetched_at")
        if ts:
            try:
                iso = datetime.fromtimestamp(float(ts), timezone.utc).isoformat()
            except (TypeError, ValueError):
                continue
            if newest is None or iso > newest:
                newest = iso
    return newest, any_cached


def compute_device_patch_state(db, device, *, allow_fetch: bool = True,
                               fetcher=None, osv_fetcher=None,
                               include_findings_link: bool = False,
                               engine_signals: list[dict] | None = None,
                               ports=None, _cache=None, _kev_cves=None,
                               _cvss_cache=None, _signal_memo=None) -> dict:
    """The full patch judgement for one device: every signal (raw +
    parsed + state + CVEs + source + run id), the roll-up state, and
    the advisory freshness. Computed on read — a nightly refresh
    changes every device's status without touching a device row."""
    cache = _cache if _cache is not None else load_patch_cache()
    kev_cves = _kev_cves if _kev_cves is not None else load_kev_cves()
    if _cvss_cache is not None:
        cvss_cache = _cvss_cache
    else:
        try:
            from .cvss import load_cache as _load_cvss_cache
            cvss_cache = _load_cvss_cache()
        except Exception:
            cvss_cache = {}
    signals = gather_device_signals(db, device, ports=ports)
    if engine_signals is not None:
        signals.extend(engine_signals)
    for sig in signals:
        # 1.35.1: identical (product, version, distro) signals recur
        # across the estate; judging each one re-scans the product's
        # whole CVE list. Memoise within one bulk compute only —
        # never across requests, so fresh advisories still apply.
        memo_key = None
        if _signal_memo is not None:
            memo_key = (sig.get("product"), sig.get("parsed"),
                        sig.get("distro"), sig.get("distro_version"),
                        sig.get("package"), sig.get("release"),
                        sig.get("cpe_product"), sig.get("raw"),
                        sig.get("label"))
            hit = _signal_memo.get(memo_key)
            if hit is not None:
                sig.update(copy.deepcopy(hit))
                continue
        evaluate_signal(sig, cache, kev_cves=kev_cves, cvss_cache=cvss_cache,
                        db=db, fetcher=fetcher, osv_fetcher=osv_fetcher,
                        allow_fetch=allow_fetch)
        if memo_key is not None:
            _signal_memo[memo_key] = copy.deepcopy({
                k: sig.get(k) for k in
                ("state", "reason", "cves", "lower_cves", "fixed_in")})
    state, reason = _rollup_state(signals)
    as_of, any_cached = _advisories_as_of(cache)
    # Worst-state CVE facts for the posture score breakdown
    # ("patch: vulnerable-kev (CVE-…)" / "patch: vulnerable (2 CVEs)").
    _vuln_cves: list[dict] = []
    for _sig in signals:
        if _sig.get("state") in ("vulnerable", "vulnerable-kev"):
            _vuln_cves.extend(_sig.get("cves") or [])
    _top = None
    if _vuln_cves:
        _top = sorted(_vuln_cves,
                      key=lambda c: c.get("score") or 0,
                      reverse=True)[0].get("id")
    out = {"device_id": str(device.id), "ip": getattr(device, "ip", None),
           "hostname": getattr(device, "hostname", None),
           "state": state, "reason": reason,
           "top_cve": _top, "vulnerable_count": len(_vuln_cves),
           "signals": [_public_signal(s) for s in signals],
           "advisories_as_of": as_of, "advisories_cached": any_cached}
    if include_findings_link and db is not None:
        _attach_also_found_by(db, out)
    return out


def _public_signal(sig: dict) -> dict:
    """The API shape of one signal (no internal keys)."""
    top = _top_cve(sig)
    return {"product": sig.get("product"), "label": sig.get("label"),
            "raw": sig.get("raw"), "parsed": sig.get("parsed"),
            "state": sig.get("state"), "reason": sig.get("reason"),
            "source": sig.get("source"), "run_id": sig.get("run_id"),
            "distro": sig.get("distro"),
            "distro_version": sig.get("distro_version"),
            "cves": sig.get("cves") or [],
            "lower_cves": sig.get("lower_cves") or [],
            "fixed_in": sig.get("fixed_in"),
            "top_cve": top["id"] if top else None}


def _attach_also_found_by(db, device_state: dict) -> None:
    """Link each matching CVE to an existing finding on the same
    device whose reference contains the CVE ("Also found by Nuclei
    on <date>"). One query per device — the detail endpoint only,
    never the bulk paths."""
    try:
        from ..models import VulnerabilityFinding
        ip = device_state.get("ip")
        if not ip:
            return
        for sig in device_state.get("signals") or []:
            for cve in (sig.get("cves") or []):
                row = (db.query(VulnerabilityFinding)
                       .filter(VulnerabilityFinding.host == ip,
                               VulnerabilityFinding.reference.ilike(
                                   f"%{cve['id']}%"))
                       .order_by(VulnerabilityFinding.created_at.asc()).first())
                if row is not None:
                    cve["also_found_by"] = {
                        "source": row.source,
                        "date": (row.created_at.date().isoformat()
                                 if getattr(row, "created_at", None) else None),
                        "finding_id": str(row.id)}
                else:
                    cve["also_found_by"] = None
    except Exception:
        pass


def compute_patch_states(db, devices=None, *, allow_fetch: bool = False,
                         fetcher=None, osv_fetcher=None) -> dict[str, dict]:
    """Bulk per-device states (summary, posture, alerts, reports):
    one ports query + two queries per engine for the estate, then
    local evaluation. ``allow_fetch=False`` by default — the bulk
    paths never block on NVD; the nightly refresh warms the cache
    and a cold product warms on first single-device request."""
    from ..models import Device, Port
    if devices is None:
        devices = db.query(Device).filter(Device.archived == False).all()  # noqa: E712
    ports_by_device: dict[str, list] = {str(d.id): [] for d in devices}
    try:
        ids = [d.id for d in devices]
        if ids:
            from types import SimpleNamespace as _NS
            for device_id, product, version, banner in db.query(
                    Port.device_id, Port.service_product,
                    Port.service_version, Port.banner).filter(
                    Port.device_id.in_(ids)).all():
                ports_by_device.setdefault(str(device_id), []).append(
                    _NS(service_product=product, service_version=version,
                        banner=banner))
    except Exception:
        pass
    engine = gather_engine_signals(db, devices)
    # 1.35.1: load the three cache files once for the estate, not
    # once per device.
    cache = load_patch_cache()
    kev_cves = load_kev_cves()
    try:
        from .cvss import load_cache as _load_cvss_cache
        cvss_cache = _load_cvss_cache()
    except Exception:
        cvss_cache = {}
    signal_memo: dict = {}
    out: dict[str, dict] = {}
    for d in devices:
        out[str(d.id)] = compute_device_patch_state(
            db, d, allow_fetch=allow_fetch, fetcher=fetcher,
            osv_fetcher=osv_fetcher,
            engine_signals=engine.get(str(d.id)) or [],
            ports=ports_by_device.get(str(d.id)) or [],
            _cache=cache, _kev_cves=kev_cves, _cvss_cache=cvss_cache,
            _signal_memo=signal_memo)
    return out


def patch_summary(db, *, allow_fetch: bool = False) -> dict:
    """GET /patch/summary payload: counts by state, devices with /
    without signals, products covered, advisory freshness. When no
    advisory data exists at all, status is "unavailable" (never a
    500) and every state is unknown with the reason."""
    from ..models import Device
    devices = db.query(Device).filter(Device.archived == False).all()  # noqa: E712
    states = compute_patch_states(db, devices, allow_fetch=allow_fetch)
    counts = {s: 0 for s in PATCH_STATES}
    with_signals = 0
    for st in states.values():
        counts[st["state"]] += 1
        if st["signals"]:
            with_signals += 1
    cache = load_patch_cache()
    as_of, any_cached = _advisories_as_of(cache)
    products_covered = sorted(PRODUCTS.keys())
    status = "ok" if any_cached else "unavailable"
    return {"counts": counts, "devices_with_signals": with_signals,
            "devices_total": len(devices),
            "devices_without_signals": len(devices) - with_signals,
            "products_covered": products_covered,
            "advisories_as_of": as_of, "advisories_cached": any_cached,
            "status": status,
            "cache_bytes": cache_size_bytes(),
            "cache_over_5mb": cache_size_bytes() > PATCH_CACHE_WARN_BYTES}


def patch_states_snapshot(db) -> dict[str, str]:
    """{device_id: state} from the cache only — the cheap before/after
    diff the nightly step uses to decide whether posture history
    needs recomputing."""
    states = compute_patch_states(db, allow_fetch=False)
    return {did: st["state"] for did, st in states.items()}


# ---------------------------------------------------------------------------
# Nightly refresh — refresh_patch_advisories()
# ---------------------------------------------------------------------------

def refresh_patch_advisories(db=None, *, fetcher=None, osv_fetcher=None,
                             products: list[str] | None = None) -> dict:
    """Refresh advisories for every product in the map (or only the
    named ``products`` — POST /patch/refresh) + the distro data for
    the (package, ecosystem) pairs the estate actually uses. Called
    by the 03:00 job (after CVE warming) and by POST /patch/refresh.
    NEVER raises: per-product failures are recorded in the outcome.
    Records per-product outcome AND how many devices each product
    covers, and recomputes posture history when any device's patch
    state changed (scores are stored history, so a state change
    must land a fresh history row)."""
    started = time.time()
    result: dict = {"status": "ok", "refreshed_at": None,
                    "products": {}, "distro": {},
                    "devices_covered": {}, "devices_covered_total": 0,
                    "posture_recomputed": False, "devices_changed": 0,
                    "error": None}
    if db is not None and not patch_tracking_enabled(db):
        result["status"] = "skipped"
        result["error"] = ("patch_tracking_enabled=false — nightly patch "
                           "step skipped")
        return result
    before: dict[str, str] = {}
    if db is not None:
        try:
            before = patch_states_snapshot(db)
        except Exception:
            before = {}
    api_key = nvd_api_key(db) if db is not None else None
    result["nvd_spacing_seconds"] = (NVD_SPACING_WITH_KEY_SECONDS if api_key
                                     else NVD_SPACING_SECONDS)
    result["nvd_api_key_configured"] = bool(api_key)
    wanted = sorted(products) if products else sorted(PRODUCTS.keys())
    for key in wanted:
        try:
            entry, cached = ensure_product_advisories(
                key, db=db, fetcher=fetcher, allow_fetch=True)
            outcome = {"status": entry.get("status"),
                       "cached": cached,
                       "cves": entry.get("stored", len(entry.get("cves") or [])),
                       "truncated": bool(entry.get("truncated")),
                       "fetched_at": entry.get("fetched_at"),
                       "error": entry.get("error")}
            if entry.get("status") != "ok":
                outcome["status"] = "unavailable"
            result["products"][key] = outcome
        except Exception as e:
            result["products"][key] = {"status": "failed",
                                       "error": str(e)[:300]}
    # Distro data for the pairs the estate uses (bounded).
    pairs: list[tuple[str, str | None]] = []
    if db is not None:
        try:
            pairs = distro_query_pairs(db)
        except Exception:
            pairs = []
    for package, ecosystem in pairs[:OSV_MAX_PACKAGES_PER_REFRESH]:
        try:
            entry, cached = ensure_distro_data(
                package, ecosystem, fetcher=osv_fetcher, allow_fetch=True)
            result["distro"][f"{package}|{ecosystem or ''}"] = {
                "status": entry.get("status"), "cached": cached,
                "vulns": len(entry.get("vulns") or []),
                "error": entry.get("error")}
        except Exception as e:
            result["distro"][f"{package}|{ecosystem or ''}"] = {
                "status": "failed", "error": str(e)[:300]}
    result["refreshed_at"] = datetime.now(timezone.utc).isoformat()
    result["elapsed_seconds"] = round(time.time() - started, 1)
    # Coverage + posture recompute (only when states actually moved).
    if db is not None:
        try:
            after_states = compute_patch_states(db, allow_fetch=False)
            covered: dict[str, int] = {}
            for st in after_states.values():
                for sig in st["signals"]:
                    if sig.get("product"):
                        covered[sig["product"]] = covered.get(sig["product"], 0) + 1
            result["devices_covered"] = covered
            result["devices_covered_total"] = sum(1 for st in after_states.values()
                                                  if st["signals"])
            changed = [did for did, st in after_states.items()
                       if before.get(did) != st["state"]]
            result["devices_changed"] = len(changed)
            if changed:
                from .posture import record_all_posture
                record_all_posture(db)
                result["posture_recomputed"] = True
        except Exception as e:
            result["posture_error"] = str(e)[:300]
    if any((p.get("status") not in ("ok",)) for p in result["products"].values()):
        failed = [k for k, p in result["products"].items()
                  if p.get("status") not in ("ok",)]
        result["status"] = "partial" if any(
            p.get("status") == "ok" for p in result["products"].values()) else "failed"
        result["error"] = f"products unavailable/failed: {', '.join(failed)}"
    return result


def distro_query_pairs(db) -> list[tuple[str, str | None]]:
    """(package, ecosystem) pairs the estate needs tracker data for:
    from every distro-packaged signal on every device (SSH package
    lists + distro-marked banners), deduplicated. The OS release
    comes from the device's os_name when present, else the ecosystem
    is None (OSV query without ecosystem, filtered to Ubuntu/Debian
    entries)."""
    from ..models import Device, Port
    pairs: set[tuple[str, str | None]] = set()
    devices = db.query(Device).filter(Device.archived == False).all()  # noqa: E712
    ports_by_device: dict[str, list] = {}
    try:
        for p in db.query(Port).filter(
                Port.device_id.in_([d.id for d in devices])).all():
            ports_by_device.setdefault(str(p.device_id), []).append(p)
    except Exception:
        pass
    engine = gather_engine_signals(db, devices)
    for d in devices:
        signals = gather_device_signals(
            db, d, ports=ports_by_device.get(str(d.id)) or [])
        signals.extend(engine.get(str(d.id)) or [])
        release = None
        os_name = getattr(d, "os_name", None)
        if os_name:
            for key in ("ubuntu", "debian"):
                parsed = PRODUCTS[key]["parser"](os_name)
                if parsed:
                    release = parsed[0]
                    break
        for sig in signals:
            if sig.get("distro") in ("ubuntu", "debian") and sig.get("package"):
                eco = distro_ecosystem(sig["distro"], release or sig.get("release"))
                pairs.add((sig["package"], eco))
    return sorted(pairs)


# ---------------------------------------------------------------------------
# Report builder (services/reports.py "patch" type reads this)
# ---------------------------------------------------------------------------

def build_patch_report(db, options: dict | None = None) -> dict:
    """The whole patch context for one report: summary counts, per-
    device rows (device, product, version, state, top CVE, fixed-in,
    source), a not-covered/unknown section, and a per-CVE appendix.
    Cache-only (a report never blocks on NVD — the nightly refresh
    warms the cache; a cold cache renders unknown states with the
    reason and the "Data as of" line says so)."""
    from ..models import Device
    options = options or {}
    devices = db.query(Device).filter(Device.archived == False).all()  # noqa: E712
    states = compute_patch_states(db, devices, allow_fetch=False)
    counts = {s: 0 for s in PATCH_STATES}
    rows: list[dict] = []
    unknown_rows: list[dict] = []
    cve_index: dict[str, dict] = {}
    for d in devices:
        st = states[str(d.id)]
        counts[st["state"]] += 1
        if st["state"] in ("unknown", "not-covered"):
            unknown_rows.append({
                "ip": d.ip, "hostname": d.hostname or "",
                "state": st["state"], "reason": st["reason"]})
        for sig in st["signals"]:
            top = sig.get("top_cve")
            row = {"ip": d.ip, "hostname": d.hostname or "",
                   "device": f"{d.hostname or d.ip} ({d.ip})",
                   "product": sig.get("label") or sig.get("product") or "",
                   "version": sig.get("parsed") or sig.get("raw") or "",
                   "raw": sig.get("raw") or "",
                   "state": sig.get("state"),
                   "top_cve": top,
                   "fixed_in": sig.get("fixed_in"),
                   "source": sig.get("source"),
                   "run_id": sig.get("run_id")}
            rows.append(row)
            for cve in (sig.get("cves") or []):
                ent = cve_index.setdefault(cve["id"], {
                    "id": cve["id"], "cvss": cve.get("cvss"),
                    "band": cve.get("band"), "kev": bool(cve.get("kev")),
                    "fixed_in": cve.get("fixed_in"),
                    "nvd": cve.get("nvd"), "devices": set()})
                ent["devices"].add(d.ip)
                if cve.get("fixed_in") and not ent["fixed_in"]:
                    ent["fixed_in"] = cve["fixed_in"]
    # Urgency order, then CVSS, then device (the page's order).
    rows.sort(key=lambda r: (_STATE_RANK.get(r["state"], 9), r["ip"]))
    appendix = []
    for ent in sorted(cve_index.values(),
                      key=lambda e: (0 if e["kev"] else 1, -(e["cvss"] or 0))):
        appendix.append({**ent, "devices": sorted(ent["devices"])})
    cache = load_patch_cache()
    as_of, any_cached = _advisories_as_of(cache)
    tier = options.get("tier") or "senior"
    # Executive tier: counts + sentences only. The renderers drop
    # the detail sections, but the context never carries IPs/version
    # strings/CVE ids at executive tier either — defence in depth.
    if tier == "executive":
        rows = []
        unknown_rows = []
        appendix = []
    return {"counts": counts, "rows": rows, "unknown_rows": unknown_rows,
            "cves": appendix, "devices_total": len(devices),
            "as_of": as_of,
            "as_of_text": (
                f"Data as of {as_of} (newest advisory fetch)" if as_of
                else "Data as of — no advisories fetched yet"),
            "advisories_cached": any_cached,
            "products_covered": sorted(PRODUCTS.keys())}


def patch_attention_lines(patch_ctx: dict) -> list[str]:
    """Plain-language attention lines for the executive tier: counts
    + sentences only — zero IPs, zero version strings, zero CVE ids."""
    counts = patch_ctx.get("counts") or {}
    lines = []
    kev = counts.get("vulnerable-kev", 0)
    vuln = counts.get("vulnerable", 0)
    if kev:
        lines.append(
            f"{kev} device{'s' if kev != 1 else ''} run software with a "
            "known exploited vulnerability — patch these first.")
    if vuln:
        lines.append(
            f"{vuln} device{'s' if vuln != 1 else ''} run software with a "
            "high or critical vulnerability — schedule fixes in the "
            "next patching window.")
    ok = counts.get("ok", 0)
    if ok:
        lines.append(
            f"{ok} device{'s' if ok != 1 else ''} have no known "
            "vulnerabilities for the versions checked.")
    unknown = counts.get("unknown", 0)
    if unknown:
        lines.append(
            f"{unknown} device{'s' if unknown != 1 else ''} could not be "
            "judged — no version was collected or it could not be "
            "parsed. These are not known-safe.")
    not_covered = counts.get("not-covered", 0)
    if not_covered:
        lines.append(
            f"{not_covered} device{'s' if not_covered != 1 else ''} run "
            "products outside the patch-tracking map — nothing was "
            "judged for them.")
    if not lines:
        lines.append("No devices in scope for patch tracking.")
    return lines


# ---------------------------------------------------------------------------
# Alert suppression store (patch_alerts.json)
# ---------------------------------------------------------------------------

def load_alerted() -> list[dict]:
    try:
        with open(alerts_path()) as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_alerted(rows: list[dict]) -> None:
    try:
        os.makedirs(settings.REPORTS_DIR, exist_ok=True)
        tmp = alerts_path() + f".tmp-{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump(rows, f)
        os.replace(tmp, alerts_path())
    except Exception:
        pass


def new_kev_pairs(db) -> list[dict]:
    """(device, CVE) pairs in state vulnerable-kev that have never
    been alerted: one message per new KEV CVE per device. Cache-only
    (the nightly refresh has just warmed it)."""
    states = compute_patch_states(db, allow_fetch=False)
    alerted = {(str(r.get("device_id")), str(r.get("cve_id")))
               for r in load_alerted()}
    out: list[dict] = []
    for did, st in states.items():
        if st["state"] != "vulnerable-kev":
            continue
        for sig in st["signals"]:
            if sig.get("state") != "vulnerable-kev":
                continue
            for cve in (sig.get("cves") or []):
                if not cve.get("kev"):
                    continue
                key = (did, cve["id"])
                if key in alerted:
                    continue
                out.append({"device_id": did, "ip": st["ip"],
                            "hostname": st["hostname"],
                            "cve": cve["id"], "product": sig.get("label"),
                            "version": sig.get("parsed") or sig.get("raw"),
                            "fixed_in": cve.get("fixed_in"),
                            "cvss": cve.get("cvss")})
    return out


def record_alerted_pairs(pairs: list[dict]) -> None:
    """Mark (device_id, cve_id) pairs alerted (atomic write). Only
    called for pairs that were actually delivered."""
    if not pairs:
        return
    rows = load_alerted()
    seen = {(str(r.get("device_id")), str(r.get("cve_id"))) for r in rows}
    now = datetime.now(timezone.utc).isoformat()
    for p in pairs:
        key = (str(p["device_id"]), str(p["cve"]))
        if key not in seen:
            rows.append({"device_id": key[0], "cve_id": key[1],
                         "alerted_at": now})
            seen.add(key)
    save_alerted(rows)
