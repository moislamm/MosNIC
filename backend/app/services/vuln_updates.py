"""Nightly vulnerability-data updater (MosNIC 1.8.0).

What it does, once a night (Celery Beat, 03:00 by default — see
``VULN_UPDATE_HOUR`` / ``VULN_UPDATE_MINUTE`` in ``.env``) and on
demand from the Updates page (superadmin-only, POST
/api/v1/vuln-updates/refresh):

  (a) Nuclei templates — refreshed IN PLACE in the
      ``nnic_nuclei_templates`` volume WITHOUT restarting the scanner.
      The refresh task (``worker.celery_app.refresh_nuclei_templates``)
      is routed to the ``scans`` queue, so it executes INSIDE the
      scanner container, which is the only container with both the
      nuclei binary and the volume mounted. Success is judged by
      templates actually on disk afterwards (count before/after +
      newest mtime), NEVER by the exit code: ``nuclei
      -update-templates`` exits 0 even on failure (GitHub 403 rate
      limit seen 2026-11-28 on the shared egress IP; ``GITHUB_TOKEN``
      raises the limit to 5,000/hr). A failed update keeps the old
      templates — nothing is ever wiped on failure.
  (b) Metasploit — there is NO ``docker exec`` path from the worker
      or backend by design (the backend's Docker socket mount is
      read-only and its code is GET-only by deliberate protection).
      So a true in-place ``msfupdate`` (a shell ``git pull`` inside
      the msf container) is NOT safely achievable from this job, and
      this module does not pretend otherwise. What the job DOES do,
      entirely through the in-protocol msfrpc API from the worker
      container: record framework version + module counts before and
      after, reload the module cache with msfconsole ``reload_all``
      over an msfrpc console (``core.reload_all_modules`` does NOT
      exist in msfrpcd 6.5.13 — it answers HTTP 500 "Unknown API
      Call" — verified live 2026-11-28; the console command is the
      working in-protocol equivalent, proven live the same evening:
      "Reloading modules from all module paths...", counts unchanged,
      msfrpc answering afterwards), then verify msfrpc still answers
      (login + ``core.version``). It also checks the Docker Hub tags
      API for a newer published ``metasploit-framework`` tag than the
      pinned image. When a newer tag exists, the update is now
      AUTOMATIC: ``maybe_update_msf_image()`` (called from
      ``run_refresh()`` after the reload, and from the manual
      ``POST /vuln-updates/msf-check`` task) asks the upgrader
      sidecar (``POST /msf-update``, UPGRADER_CONTRACT.md §12) to
      move the ``MSF_IMAGE_TAG`` pin in the live ``.env`` to the new
      tag and recreate ONLY the metasploit service, snapshotted
      first, with the pin reverted + the old image recreated on any
      failure. The pin lives in ``.env`` (not in
      ``docker-compose.yml``) because a bundle extract never
      overwrites the live ``.env``, so it survives full app
      upgrades. A newer tag while a scan is RUNNING defers
      (audit-logged, no update) — a RUNNING scan covers the
      Metasploit-stage case too, since every Metasploit stage runs
      inside a scan.
  (c) CVE/CVSS cache warming — pre-fetches CVSS from the NVD API for
      CVE ids present in findings, so reports do not have to fetch
      them lazily. Respects NVD rate limits: unauthenticated NVD is
      5 req/30 s, so requests are spaced 6 s apart (1 s apart with an
      API key — authenticated limit is 50 req/30 s); at most 30
      uncached CVEs per run; on HTTP 429/403 the run stops
      immediately WITHOUT caching the failure (a rate-limit is not a
      "CVE has no score"); other failures are cached unavailable for
      1 h by the shared cvss cache, exactly like report-time fetches.
      An optional user-supplied NVD API key is read from the
      ``nvd_api_key`` setting (Settings page / Updates page; masked
      like every other secret, never logged) or the ``NVD_API_KEY``
      env var. No key is ever signed up for.
  (d) CISA KEV — the known-exploited-vulnerabilities feed
      (https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json)
      is pulled into the shared cache file next to the CVSS cache
      (``kev_cache.json`` in REPORTS_DIR) and findings whose CVE is
      in KEV are badged (``enrich_finding`` sets ``kev_exploited``;
      see services/cvss.py). A stale/missing KEV cache simply means
      no badge — never a failure.
  (e) 1.28.0 patch advisories — ``refresh_patch_advisories()`` in
      services/patch.py, after CVE warming: one NVD query per
      product in the map plus OSV (distro tracker) queries for the
      (package, ecosystem) pairs the estate uses, cached 24 h in
      patch_cache.json. Records per-product outcome and how many
      devices each product covers; recomputes posture history when
      any device's patch state changed; then
      notifications.check_patch_kev_alerts() sends one message per
      NEW KEV CVE per device (suppressed via patch_alerts.json).
      Kill-switch: patch_tracking_enabled=false records a "skipped"
      step. Never raises, never interrupts a scan.

Safety:
  * NEVER interrupts a running scan: the job checks for any RUNNING
    scan first and returns ``deferred`` (audit-logged) when one
    exists. A scan that starts while the job runs is unaffected —
    the Nuclei refresh never deletes templates, and the msfrpc
    reload touches no scan state.
  * Every step is independent: one step failing records its error
    and the job continues with the rest; the overall status is
    ``success`` / ``partial`` / ``failed`` / ``deferred``.
  * All runs are audit-logged (component ``vuln_updates``) and the
    full last-run summary is stored as one JSON blob in the
    ``settings`` table (key ``vuln_updates.last_run``) — no Alembic
    migration was needed for this feature.
  * Every step records its own completion time (``completed_at`` on
    the step summary) and ``read_status()`` builds a ``sources``
    table — one row per data source / engine (Metasploit, Nuclei,
    service scripts, CVE/CVSS cache, CISA KEV, OUI list, ZAP, the
    app itself) with last-updated time, version/count and status
    (current / update_available / partial / failed / never_run) —
    so the Updates page shows recorded facts, never computed
    guesses. Image-pinned sources (service scripts, ZAP) report the
    image build time from the Docker daemon and say plainly that
    they change only on image rebuild/recreate.

State keys (settings table):
  * ``vuln_updates.last_run`` — JSON blob of the last run summary.
  * ``vuln_updates.running_since`` — ISO time while a run is in
    flight (guard against overlapping manual + nightly runs).
"""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from backend.app.services.docker_stats import image_info_for_container
from backend.app.services.oui import oui_stats

logger = logging.getLogger("mosnic.vuln_updates")

LAST_RUN_KEY = "vuln_updates.last_run"
RUNNING_KEY = "vuln_updates.running_since"

KEV_FEED_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
                "known_exploited_vulnerabilities.json")
KEV_TIMEOUT_SECONDS = 30

# CVE warming bounds (see module docstring — NVD unauthenticated
# limit is 5 req / 30 s).
MAX_WARM_CVES_PER_RUN = 30
NVD_SPACING_SECONDS = 6.0        # unauthenticated
NVD_SPACING_WITH_KEY_SECONDS = 1.0
MAX_CONSECUTIVE_FETCH_FAILURES = 3

# Metasploit image pinned in docker-compose.yml. The Hub check
# compares published tags against this; bump it when the compose pin
# changes, or the UI will wrongly claim a newer image exists.
# (2026-11-28, automatic msf update): the pin now lives in .env as
# MSF_IMAGE_TAG and docker-compose.yml resolves the image from it —
# msf_pinned_version() reads the env var first so the check follows
# the live pin after an automatic update, falling back to this
# constant (the default) when the var is unset (tests / old trees).
MSF_PINNED_VERSION = "6.5.13"
MSF_TAG_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
# Polling for the upgrader's msf-update operation: 10 s x 120 =
# ~20 min max (the pull + msfrpcd start are slow).
MSF_UPDATE_POLL_SECONDS = 10
MSF_UPDATE_POLL_MAX = 120
MSF_UPDATE_TERMINAL_STATES = ("succeeded", "failed", "auto_rolled_back",
                              "failed-rollback")
MSF_HUB_TAGS_URL = ("https://registry.hub.docker.com/v2/repositories/"
                    "metasploitframework/metasploit-framework/tags"
                    "?page_size=25&ordering=last_updated")
MSF_HUB_TIMEOUT_SECONDS = 10


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _stamp_completed(step: dict | None) -> None:
    """Record when one updater step finished (1.8.0): the step's own
    completion time, stored on the step summary so the Updates page
    can show a real per-source "last updated" instead of the whole
    run's finish time. No-op for non-dicts."""
    if isinstance(step, dict):
        step["completed_at"] = _now_iso()


def get_setting(db, key: str, default: str | None = None) -> str | None:
    try:
        from backend.app.models import Setting
        row = db.query(Setting).filter(Setting.key == key).first()
        return row.value if row is not None and row.value is not None else default
    except Exception:
        return default


def set_setting(db, key: str, value: str) -> None:
    from backend.app.models import Setting
    row = db.query(Setting).filter(Setting.key == key).first()
    if row:
        row.value = value
    else:
        db.add(Setting(key=key, value=value))
    db.commit()


def nvd_api_key(db=None) -> str | None:
    """User-supplied NVD API key: settings table first, NVD_API_KEY
    env var second. Never logged."""
    if db is not None:
        stored = get_setting(db, "nvd_api_key")
        if stored:
            return stored
    return os.environ.get("NVD_API_KEY") or None


def schedule_label() -> str:
    """Nightly run time as configured (env, read at Beat import)."""
    try:
        hour = int(os.environ.get("VULN_UPDATE_HOUR", "3"))
        minute = int(os.environ.get("VULN_UPDATE_MINUTE", "0"))
    except ValueError:
        hour, minute = 3, 0
    return f"{hour:02d}:{minute:02d}"


def is_running(db) -> bool:
    """True when a run started < 60 min ago and never cleared (the
    guard key is cleared in a finally by run_refresh)."""
    since = get_setting(db, RUNNING_KEY)
    if not since:
        return False
    try:
        started = datetime.fromisoformat(since)
    except ValueError:
        return False
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - started).total_seconds() < 3600


# ---------------------------------------------------------------------------
# (a) Nuclei templates — runs INSIDE the scanner container (scans queue)
# ---------------------------------------------------------------------------

def nuclei_template_stats(directory: str) -> dict:
    """{count, newest_mtime_iso} for *.yaml under directory (0 when
    absent/empty). Judged on disk, never on an exit code."""
    d = Path(directory)
    if not d.is_dir():
        return {"count": 0, "newest_mtime": None}
    yamls = list(d.rglob("*.yaml"))
    newest = None
    if yamls:
        newest = max(p.stat().st_mtime for p in yamls)
    return {
        "count": len(yamls),
        "newest_mtime": (datetime.fromtimestamp(newest, timezone.utc).isoformat()
                         if newest else None),
    }


def _nmap_info() -> dict:
    """nmap version + NSE script count (NSE scripts only change on
    image rebuild — recorded here so the UI can say so honestly)."""
    info: dict = {"version": None, "nse_script_count": None}
    try:
        proc = subprocess.run(["nmap", "--version"], capture_output=True,
                              text=True, timeout=30)
        first = (proc.stdout or "").splitlines()
        info["version"] = first[0].strip() if first else None
    except Exception as e:
        info["version_error"] = str(e)
    try:
        scripts_dir = None
        proc = subprocess.run(["nmap", "--datadir"], capture_output=True,
                              text=True, timeout=30)
        out = (proc.stdout or "").strip()
        if out:
            scripts_dir = Path(out) / "scripts"
        for candidate in (scripts_dir, Path("/usr/share/nmap/scripts")):
            if candidate and candidate.is_dir():
                info["nse_script_count"] = len(list(candidate.glob("*.nse")))
                break
    except Exception:
        pass
    return info


def refresh_nuclei_templates() -> dict:
    """Run ``nuclei -update-templates`` in place and judge by disk.

    MUST run in the scanner container (binary + volume live there).
    Never deletes anything: on failure the old templates stay put.
    Returns a plain-dict summary (Celery result backend must be able
    to serialise it)."""
    from backend.app.config import get_settings
    settings = get_settings()
    templates_dir = os.environ.get("NUCLEI_TEMPLATES_DIR",
                                   settings.NUCLEI_TEMPLATES_DIR)
    binary = os.environ.get("NUCLEI_PATH", settings.NUCLEI_PATH)
    before = nuclei_template_stats(templates_dir)
    result: dict = {"before": before, "after": None, "nmap": _nmap_info(),
                    "status": "failed", "error": None, "nuclei_version": None}
    try:
        proc = subprocess.run([binary, "-version"], capture_output=True,
                              text=True, timeout=60)
        result["nuclei_version"] = ((proc.stdout or proc.stderr or "")
                                    .strip().splitlines() or [None])[0]
    except Exception as e:
        result["nuclei_version_error"] = str(e)
    try:
        proc = subprocess.run(
            [binary, "-update-templates", "-ud", templates_dir, "-silent"],
            capture_output=True, text=True, timeout=600)
        tail = ((proc.stderr or proc.stdout or "")[-500:]).strip()
        result["exit_code"] = proc.returncode
        result["output_tail"] = tail
    except FileNotFoundError:
        result["error"] = f"nuclei binary not found at {binary!r}"
        result["after"] = nuclei_template_stats(templates_dir)
        return result
    except subprocess.TimeoutExpired:
        result["error"] = "nuclei -update-templates timed out after 600s"
        result["after"] = nuclei_template_stats(templates_dir)
        return result
    after = nuclei_template_stats(templates_dir)
    result["after"] = after
    # Judge by disk, not the exit code (nuclei exits 0 on failure).
    if after["count"] > 0:
        result["status"] = "ok"
        if proc.returncode != 0:
            result["note"] = ("nuclei exited non-zero but templates are "
                              "present on disk; old templates kept where "
                              "the update did not complete")
    else:
        result["error"] = ("nuclei -update-templates left no templates on "
                           f"disk (rc={proc.returncode}); old templates "
                           "were not wiped — the volume was already empty "
                           "or the update never wrote")
        if tail:
            result["error"] += f": {tail}"
    return result


# ---------------------------------------------------------------------------
# (b) Metasploit — msfrpc only (no docker exec, by design)
# ---------------------------------------------------------------------------

def _make_msf_client():
    from scanner.metasploit_rpc import MsfRpcClient
    from scanner.metasploit_runner import rpc_password, rpc_url, rpc_user
    return MsfRpcClient(rpc_url(), rpc_user(), rpc_password(), timeout=30)


def _msf_module_total(stats: dict) -> int | None:
    try:
        total = 0
        found = False
        for v in (stats or {}).values():
            if isinstance(v, int):
                total += v
                found = True
        return total if found else None
    except Exception:
        return None


def msf_pinned_version() -> str:
    """The live Metasploit pin: MSF_IMAGE_TAG from the environment
    (the worker/backend containers get it from the project .env via
    compose), else the MSF_PINNED_VERSION default."""
    return os.environ.get("MSF_IMAGE_TAG") or MSF_PINNED_VERSION


def is_valid_msf_tag(tag: str | None) -> bool:
    """A tag the upgrader will accept: exactly x.y.z, all numeric.
    Anything else (``latest``, ``6.5``, ``6.5.13-dev``, an injection
    attempt) is rejected — same rule as the upgrader's
    POST /msf-update (contract §12)."""
    return bool(tag) and MSF_TAG_RE.fullmatch(str(tag).strip()) is not None


def compare_msf_tags(a: str, b: str) -> int | None:
    """-1 / 0 / 1 for version tags a vs b, or None when either tag
    is not a numeric dotted version. Numeric per component,
    so 6.5.14 > 6.5.13 and 6.10.0 > 6.9.0 (string comparison would
    get the second one wrong). Shorter tuples pad with zeros, so
    6.5 == 6.5.0. A trailing pre-release/dev suffix is IGNORED:
    msfrpc reports the running framework as e.g. ``6.5.13-dev``
    for the ``6.5.13`` image, and that IS the 6.5.13 image — the
    suffix must not make the comparison undecided (else the
    automatic check would never detect a newer tag) nor make the
    running version look older than the image it came from."""
    va, vb = _parse_version_tuple(a), _parse_version_tuple(b)
    if va is None or vb is None:
        return None
    n = max(len(va), len(vb))
    va = va + (0,) * (n - len(va))
    vb = vb + (0,) * (n - len(vb))
    return (va > vb) - (va < vb)


def update_env_msf_tag(env_text: str, tag: str) -> str:
    """Replace-or-append MSF_IMAGE_TAG=<tag> in .env text (pure
    helper, unit-tested). scripts/msf_update.sh implements the same
    rule in its set_env_tag() — keep both in sync. Raises ValueError
    on a tag that is not x.y.z, so a bad tag can never be written."""
    if not is_valid_msf_tag(tag):
        raise ValueError(f"invalid Metasploit tag (want x.y.z): {tag!r}")
    new_text, n = re.subn(r"(?m)^MSF_IMAGE_TAG=.*$",
                          f"MSF_IMAGE_TAG={tag}", env_text, count=1)
    if n == 0:
        if new_text and not new_text.endswith("\n"):
            new_text += "\n"
        new_text += f"MSF_IMAGE_TAG={tag}\n"
    return new_text


def _parse_version_tuple(tag: str) -> tuple[int, ...] | None:
    """Numeric tuple for a version string, or None when it has no
    numeric dotted form. Only the LEADING digits of each component
    are used, so ``6.5.13-dev`` (what msfrpc reports for the 6.5.13
    image) parses as (6, 5, 13). Pure junk (``latest``, ````) is
    still None. NOTE: this tolerance is for COMPARING the running
    framework version; it does NOT make a ``-dev`` tag a valid
    update TARGET — Docker Hub candidates are still filtered by
    is_valid_msf_tag (clean x.y.z only) in check_msf_image_update,
    and the upgrader rejects anything else."""
    try:
        parts = []
        for p in str(tag).strip().split("."):
            m = re.match(r"(\d+)", p)
            if m is None:
                return None
            parts.append(int(m.group(1)))
        return tuple(parts) if parts else None
    except ValueError:
        return None


def check_msf_image_update(running_tag: str | None = None) -> dict:
    """Newest published metasploit-framework x.y.z tag on Docker Hub
    vs the pinned image. Best-effort; any failure -> available None
    with the error recorded, never a job failure.

    ``running_tag`` (the live framework version from msfrpc, when
    the caller knows it) is the comparison base when given, else
    the pin. The returned dict always carries ``pinned`` (the pin),
    ``running_tag``, ``newest_tag`` and ``update_available``."""
    pinned = msf_pinned_version()
    base = running_tag or pinned
    out: dict = {"pinned": pinned, "running_tag": base,
                 "newest_tag": None, "update_available": None, "error": None}
    try:
        req = urllib.request.Request(
            MSF_HUB_TAGS_URL,
            headers={"User-Agent": "MosNIC/1.0 (vuln-data-updater)"})
        with urllib.request.urlopen(req, timeout=MSF_HUB_TIMEOUT_SECONDS) as resp:
            payload = json.load(resp)
        tags = [r.get("name") for r in (payload.get("results") or [])]
        # Update CANDIDATES must be clean x.y.z release tags: a
        # published ``6.5.13-dev`` tag is not something the upgrader
        # will ever pull (is_valid_msf_tag rejects it), so it must
        # not become "newest". The tolerant _parse_version_tuple is
        # only for comparing the RUNNING framework version below.
        versions = [(t, _parse_version_tuple(t)) for t in tags
                    if is_valid_msf_tag(t)]
        versions = [(t, v) for t, v in versions if v is not None]
        if not versions:
            out["error"] = "Docker Hub returned no version tags"
            return out
        newest_tag, newest_ver = max(versions, key=lambda tv: tv[1])
        base_ver = _parse_version_tuple(base)
        out["newest_tag"] = newest_tag
        out["update_available"] = bool(
            base_ver is not None and newest_ver > base_ver)
        return out
    except Exception as e:
        out["error"] = str(e)[:300]
        return out


def _reload_modules_via_console(client, timeout: int = 600) -> dict:
    """Reload the module cache with msfconsole ``reload_all`` over an
    msfrpc console (in-protocol, no docker exec). ``reload_all``
    re-reads every module file from disk — with an unchanged image
    the counts come back identical, which is the expected outcome;
    the point is the cache is proven consistent and msfrpc is proven
    alive afterwards. Slow (~4–5 min for 7,276 modules live) — that
    is fine at 03:00, and a failure here is recorded, never fatal to
    the step (version + counts + post-reload rpc check are the real
    verification). Returns {reloaded, output_tail?, error?}."""
    from scanner.metasploit_runner import _run_console_until_idle
    out: dict = {"reloaded": False,
                 "reload_method": "console reload_all"}
    cid = None
    try:
        cid = client.console_create()
        client.console_write(cid, "reload_all\n")
        text = _run_console_until_idle(client, cid, timeout=timeout,
                                       poll=2.0)
        out["reloaded"] = "Reloading modules from all module paths" in text
        if out["reloaded"]:
            out["reload_output_tail"] = text[-300:]
        else:
            out["reload_error"] = ("reload_all ran but the expected "
                                   "'Reloading modules' line was not seen")
    except Exception as e:
        out["reload_error"] = str(e)[:300]
    finally:
        if cid is not None:
            try:
                client.console_destroy(cid)
            except Exception:
                pass
    return out


def refresh_metasploit() -> dict:
    """Record version + module counts, reload the module cache via
    msfrpc, verify msfrpc still answers. Returns a summary dict;
    never raises (callers record the error)."""
    result: dict = {"status": "failed", "error": None, "before": None,
                    "after": None, "rpc_ok_after": False,
                    "image": check_msf_image_update(),
                    "note": ("In-place msfupdate is not available via "
                             "msfrpc (no docker exec by design). Modules "
                             "update only when the container image is "
                             "recreated from a newer tag — and that now "
                             "happens automatically: when Docker Hub "
                             "publishes a newer tag, the updater moves "
                             "the MSF_IMAGE_TAG pin in .env and "
                             "recreates ONLY the metasploit container "
                             "(upgrader POST /msf-update, contract "
                             "§12) — see the 'update' block of this "
                             "step. This job reloads the module cache "
                             "with msfconsole reload_all over msfrpc "
                             "instead.")}
    try:
        client = _make_msf_client()
        before_version = client._call("core.version")
        before_stats = client._call("core.module_stats")
        result["before"] = {
            "version": (before_version or {}).get("version"),
            "module_stats": before_stats,
            "module_total": _msf_module_total(before_stats),
        }
        reload = _reload_modules_via_console(client)
        result.update(reload)
        # Verify msfrpc still answers afterwards (login + version).
        client2 = _make_msf_client()
        after_version = client2._call("core.version")
        after_stats = client2._call("core.module_stats")
        result["rpc_ok_after"] = True
        result["after"] = {
            "version": (after_version or {}).get("version"),
            "module_stats": after_stats,
            "module_total": _msf_module_total(after_stats),
        }
        result["status"] = "ok"
    except Exception as e:
        result["error"] = str(e)[:500]
        logger.warning("Metasploit refresh failed: %s", e)
    return result


def _msf_version() -> str | None:
    """Live framework version via msfrpc (login + core.version),
    or None when msfrpc does not answer. Lightweight — no module
    reload, so it is safe to call before deciding on an update."""
    try:
        client = _make_msf_client()
        version = (client._call("core.version") or {}).get("version")
        return str(version).strip() if version else None
    except Exception as e:
        logger.warning("Could not read live Metasploit version: %s", e)
        return None


def _record_msf_update_outcome(db, outcome: dict) -> None:
    """Merge one msf-update outcome into the stored last-run blob
    under metasploit.update, so GET /vuln-updates/status can surface
    it (msf_last_check) even when the outcome came from the manual
    msf-check task rather than a full run_refresh(). Best-effort:
    a storage failure is logged, never raised."""
    try:
        raw = get_setting(db, LAST_RUN_KEY)
        last_run = json.loads(raw) if raw else {}
        if not isinstance(last_run, dict):
            last_run = {}
        msf = last_run.get("metasploit")
        if not isinstance(msf, dict):
            msf = {}
            last_run["metasploit"] = msf
        msf["update"] = outcome
        set_setting(db, LAST_RUN_KEY, json.dumps(last_run))
    except Exception as e:
        logger.warning("Could not record msf update outcome: %s", e)


def maybe_update_msf_image(db, *, token: str, trigger: str,
                           username: str | None = None,
                           poll_seconds: int = MSF_UPDATE_POLL_SECONDS,
                           max_polls: int = MSF_UPDATE_POLL_MAX) -> dict:
    """Check Docker Hub for a newer Metasploit image and, when one
    exists and no scan is running, update to it via the upgrader.

    Returns {checked_at, running_tag, newest_tag, update_available,
    action, operation_id?, snapshot_id?, error?} where action is one
    of: "already_latest" | "deferred" | "updated_to <tag>" |
    "failed" | "check_failed". The outcome is audit-logged and
    merged into the stored last-run blob (metasploit.update).

    Never raises for an expected failure (Hub down, upgrader
    refusing, poll timeout) — the caller records the returned dict.
    A RUNNING scan defers the update: a scan covers the
    Metasploit-stage case too, since every Metasploit stage runs
    inside a scan, so no separate stage check is needed.
    """
    from backend.app.models import Scan, ScanStatus
    from backend.app.services.audit import write_audit

    checked_at = _now_iso()
    outcome: dict = {"checked_at": checked_at, "running_tag": None,
                     "newest_tag": None, "update_available": None,
                     "action": "check_failed", "operation_id": None,
                     "snapshot_id": None, "error": None}

    def _finish(action: str, error: str | None = None) -> dict:
        outcome["action"] = action
        outcome["error"] = error
        try:
            _record_msf_update_outcome(db, outcome)
        except Exception:
            pass
        try:
            write_audit(
                db, action="msf_image_update_" + (
                    "succeeded" if action.startswith("updated_to")
                    else "deferred" if action == "deferred"
                    else "already_latest" if action == "already_latest"
                    else "failed"),
                component="vuln_updates",
                description=(f"Metasploit image check ({trigger}): "
                             f"{action}"
                             + (f" — {error}" if error else "")
                             + (f" (operation {outcome['operation_id']})"
                                if outcome.get("operation_id") else "")),
                username=username or "system",
                severity="info" if action in (
                    "already_latest", "deferred") or action.startswith(
                    "updated_to") else "error")
        except Exception as e:
            logger.warning("Could not audit msf image check: %s", e)
        return outcome

    if not token:
        return _finish("failed", "no token available to call the upgrader")

    running_tag = _msf_version()
    hub = check_msf_image_update(running_tag=running_tag)
    outcome["running_tag"] = hub.get("running_tag")
    outcome["newest_tag"] = hub.get("newest_tag")
    outcome["update_available"] = hub.get("update_available")
    if hub.get("error") or hub.get("newest_tag") is None:
        return _finish("check_failed",
                       hub.get("error") or "Docker Hub returned no tags")
    if not hub.get("update_available"):
        return _finish("already_latest")
    newest_tag = str(hub["newest_tag"])
    if not is_valid_msf_tag(newest_tag):
        return _finish("check_failed",
                       f"newest Hub tag {newest_tag!r} is not x.y.z — "
                       "refusing to update to it")

    running = db.query(Scan).filter(
        Scan.status == ScanStatus.RUNNING).first()
    if running is not None:
        return _finish(
            "deferred",
            f"a scan is RUNNING ({running.id}); Metasploit image "
            f"update to {newest_tag} deferred, no scan was interrupted")

    operation_id = str(uuid.uuid4())
    outcome["operation_id"] = operation_id
    try:
        from backend.app.services.upgrader_client import (
            UpgraderError, get_operation_status, start_msf_update)
        start_msf_update(token=token, target_tag=newest_tag,
                         operation_id=operation_id)
    except Exception as e:
        return _finish("failed", f"upgrader refused the msf update: {e}"[:500])

    final: dict = {}
    for _ in range(max_polls):
        time.sleep(poll_seconds)
        try:
            final = get_operation_status(token=token,
                                         operation_id=operation_id)
        except Exception as e:
            logger.warning("msf update status poll failed (will retry): %s", e)
            continue
        state = str(final.get("state") or "")
        if state in MSF_UPDATE_TERMINAL_STATES:
            break
    else:
        return _finish("failed",
                       "timed out waiting for the upgrader (~20 min)")
    state = str(final.get("state") or "failed")
    result = final.get("result") or {}
    if isinstance(result, dict) and result.get("snapshot_id"):
        outcome["snapshot_id"] = result["snapshot_id"]
    if state == "succeeded":
        return _finish(f"updated_to {newest_tag}")
    error = (str(final.get("error") or "")
             or str((result or {}).get("error") or "")
             or f"upgrader reported {state}")
    return _finish("failed", error[:500])


# ---------------------------------------------------------------------------
# (d) CISA KEV feed
# ---------------------------------------------------------------------------

def fetch_kev_feed() -> dict:
    """Pull the CISA KEV feed into kev_cache.json (REPORTS_DIR).
    Returns a summary; never raises."""
    from backend.app.services.cvss import kev_cache_path
    result: dict = {"status": "failed", "error": None, "count": None,
                    "fetched_at": None}
    try:
        req = urllib.request.Request(
            KEV_FEED_URL,
            headers={"User-Agent": "MosNIC/1.0 (vuln-data-updater)"})
        with urllib.request.urlopen(req, timeout=KEV_TIMEOUT_SECONDS) as resp:
            payload = json.load(resp)
        vulns = payload.get("vulnerabilities") or []
        cves = sorted({str(v.get("cveID", "")).upper() for v in vulns
                       if v.get("cveID")})
        data = {"fetched_at": _now_iso(), "count": len(cves), "cves": cves}
        path = kev_cache_path()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp = path + f".tmp-{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump(data, f)
        os.replace(tmp, path)
        result.update({"status": "ok", "count": len(cves),
                       "fetched_at": data["fetched_at"]})
        # Drop the in-process KEV cache so enrich_finding sees the new feed.
        try:
            from backend.app.services import cvss as _cvss
            _cvss._KEV_CACHE = None
        except Exception:
            pass
    except Exception as e:
        result["error"] = str(e)[:500]
        logger.warning("KEV feed fetch failed: %s", e)
    return result


# ---------------------------------------------------------------------------
# (c) CVE/CVSS cache warming
# ---------------------------------------------------------------------------

def collect_distinct_cves(db) -> list[tuple[str, int]]:
    """Distinct CVE ids across all findings, most frequent first.
    [(CVE, finding_count)]."""
    from backend.app.models import VulnerabilityFinding
    from backend.app.services.cvss import extract_cve_ids
    counts: dict[str, int] = {}
    rows = db.query(VulnerabilityFinding.reference,
                    VulnerabilityFinding.description).all()
    for reference, description in rows:
        for cve in extract_cve_ids(reference, description):
            counts[cve] = counts.get(cve, 0) + 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))


def warm_cve_cache(db, *, api_key: str | None = None) -> dict:
    """Pre-fetch CVSS for CVE ids in findings (uncached only, max
    MAX_WARM_CVES_PER_RUN). Respects NVD rate limits — see module
    docstring. Returns a summary; never raises."""
    from backend.app.services import cvss as _cvss
    result: dict = {"status": "ok", "error": None, "distinct_cves": 0,
                    "fetched": 0, "already_cached": 0, "failed": 0,
                    "rate_limited": False, "skipped": 0}
    try:
        distinct = collect_distinct_cves(db)
        result["distinct_cves"] = len(distinct)
        cache = _cvss.load_cache()
        spacing = (NVD_SPACING_WITH_KEY_SECONDS if api_key
                   else NVD_SPACING_SECONDS)
        consecutive_failures = 0
        for cve, _count in distinct:
            if result["fetched"] >= MAX_WARM_CVES_PER_RUN:
                result["skipped"] = len(distinct) - result["fetched"] \
                    - result["already_cached"] - result["failed"]
                break
            entry = cache.get(cve)
            if isinstance(entry, dict) and entry.get("score") is not None:
                result["already_cached"] += 1
                continue
            try:
                if api_key:
                    payload = _cvss._fetch_nvd_json(cve, api_key=api_key)
                else:
                    # Single-arg call (pre-1.7.0 shape) so a
                    # monkeypatched one-arg fake keeps working.
                    payload = _cvss._fetch_nvd_json(cve)
                score, severity = _cvss._score_from_nvd(payload)
                cache[cve] = {"score": score, "severity": severity,
                              "fetched_at": time.time()}
                _cvss.save_cache(cache)
                result["fetched"] += 1
                consecutive_failures = 0
            except urllib.error.HTTPError as e:
                if e.code in (403, 429):
                    # Rate limit: stop now, cache NOTHING for this CVE
                    # (a limit is not "no score"), report honestly.
                    result["rate_limited"] = True
                    result["error"] = (f"NVD rate-limited (HTTP {e.code}) "
                                       f"after {result['fetched']} fetches; "
                                       "remaining CVEs left for the next run")
                    break
                result["failed"] += 1
                consecutive_failures += 1
                cache[cve] = {"score": None, "severity": None,
                              "fetched_at": time.time()}
                _cvss.save_cache(cache)
            except Exception:
                result["failed"] += 1
                consecutive_failures += 1
                cache[cve] = {"score": None, "severity": None,
                              "fetched_at": time.time()}
                _cvss.save_cache(cache)
            if consecutive_failures >= MAX_CONSECUTIVE_FETCH_FAILURES:
                result["error"] = (f"stopped after {consecutive_failures} "
                                   "consecutive NVD failures")
                break
            time.sleep(spacing)
        try:
            cache_after = _cvss.load_cache()
            result["cache_entries"] = len(cache_after)
            result["cache_scored"] = sum(
                1 for e in cache_after.values()
                if isinstance(e, dict) and e.get("score") is not None)
        except Exception:
            pass
        if result["failed"] and not result["error"]:
            result["status"] = "partial"
        return result
    except Exception as e:
        result["status"] = "failed"
        result["error"] = str(e)[:500]
        logger.warning("CVE cache warming failed: %s", e)
        return result


# ---------------------------------------------------------------------------
# 1.14.0 engine version checks (Prowler / massdns / subfinder).
#
# The three engines are pinned in the scanner image, so a newer
# release never upgrades in place — the check only REPORTS it (the
# Updates row goes update_available with the note "arrives on the
# next scanner-image rebuild — no in-place upgrade"). One HTTP GET
# per engine (PyPI for Prowler, GitHub releases API for the other
# two), 10 s timeout each; a failure is recorded as failed with the
# error, never a 500, never blocking the other steps. The results
# land in the last-run blob under "engine_versions" and _data_sources
# renders them into the per-engine rows.
# ---------------------------------------------------------------------------

_ENGINE_VERSION_SOURCES = (
    # (slug, label, kind, url, json path to the version string)
    ("prowler", "Prowler", "pypi",
     "https://pypi.org/pypi/prowler/json", ("info", "version")),
    ("massdns", "massdns", "github",
     "https://api.github.com/repos/blechschmidt/massdns/releases/latest",
     ("tag_name",)),
    ("subfinder", "subfinder", "github",
     "https://api.github.com/repos/projectdiscovery/subfinder/releases/latest",
     ("tag_name",)),
    # 1.32.0 NetExec: newest GitHub release vs the pinned nxc
    # version (ENGINE_SPECS). Update arrives on scanner-image
    # rebuild — never in place (brief §2.10).
    ("netexec", "NetExec", "github",
     "https://api.github.com/repos/Pennyw0rth/NetExec/releases/latest",
     ("tag_name",)),
    # 1.33.0 BloodHound CE: newest GitHub release vs the pinned CE
    # image version (ENGINE_SPECS 9.10.1). Update arrives on image
    # bump — never in place.
    ("bloodhound", "BloodHound CE", "github",
     "https://api.github.com/repos/SpecterOps/BloodHound/releases/latest",
     ("tag_name",)),
    # 1.34.0 Traceroute: deliberately NO entry here. The probe tool
    # is a native scanner-image binary (like masscan/zmap/snmp), not
    # a PyPI/GitHub-pinned release, so there is no upstream version
    # to check — its Updates row comes from ENGINE_SPECS in
    # _data_sources below and changes only on scanner-image rebuild.
)


def _fetch_json(url: str, timeout: int = 10) -> dict:
    """One JSON GET with a short timeout (urllib — no new deps).
    GitHub's unauthenticated limit is 60/hr per IP; the nightly run
    + a manual press stay far under it."""
    import urllib.request
    req = urllib.request.Request(url, headers={"User-Agent": "MosNIC/1.14.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def check_engine_versions(installed: dict[str, str] | None = None) -> dict:
    """Check the newest published version for each 1.14.0 engine.
    `installed` maps slug -> installed version (the Dockerfile pins
    when a run has not recorded one yet). Returns
    {slug: {installed, newest, update_available, checked_at, error}}."""
    from backend.app.engines import ENGINE_SPECS
    installed = installed or {}
    out: dict[str, dict] = {}
    for slug, label, kind, url, path in _ENGINE_VERSION_SOURCES:
        pinned = str(ENGINE_SPECS.get(slug, {}).get("version") or "")
        current = str(installed.get(slug) or pinned)
        entry = {"installed": current, "newest": None,
                 "update_available": False, "checked_at": _now_iso(),
                 "error": None}
        try:
            payload = _fetch_json(url)
            newest = payload
            for key in path:
                newest = newest[key]
            newest = str(newest).lstrip("v").strip()
            entry["newest"] = newest
            cur_ver = _parse_version_tuple(current)
            new_ver = _parse_version_tuple(newest)
            entry["update_available"] = bool(
                cur_ver is not None and new_ver is not None and new_ver > cur_ver)
        except Exception as e:
            entry["error"] = str(e)[:300]
        out[slug] = entry
    return out


# ---------------------------------------------------------------------------
# Orchestrator (runs on the generic worker, reports queue)
# ---------------------------------------------------------------------------

def run_refresh(db, *, trigger: str, username: str | None = None) -> dict:
    """One full refresh run. NEVER runs while a scan is RUNNING.
    Returns the summary dict (also stored + audit-logged)."""
    from backend.app.models import Scan, ScanStatus
    from backend.app.services.audit import write_audit

    started_at = _now_iso()
    summary: dict = {"started_at": started_at, "finished_at": None,
                     "trigger": trigger, "triggered_by": username,
                     "status": "failed", "error": None,
                     "nuclei": None, "metasploit": None,
                     "cve_cache": None, "kev": None,
                     "patch": None,
                     "ioc": None, "cve_watch": None}
    # Carry the engines blob forward: record_engine_version writes
    # per-engine version facts into the same LAST_RUN_KEY blob, and
    # _finish below overwrites it wholesale — without this, every
    # nightly refresh would wipe the engine rows (and step (d) below
    # would never see an installed version). Pre-existing wart,
    # fixed here because step (d) depends on it.
    try:
        _prev_raw = get_setting(db, LAST_RUN_KEY)
        _prev = json.loads(_prev_raw) if _prev_raw else {}
        if isinstance(_prev, dict) and isinstance(_prev.get("engines"), dict):
            summary["engines"] = _prev["engines"]
        if isinstance(_prev, dict) and isinstance(_prev.get("engine_versions"), dict):
            summary["engine_versions"] = _prev["engine_versions"]
    except Exception:
        pass

    def _finish(status: str, error: str | None = None) -> dict:
        summary["status"] = status
        summary["error"] = error
        summary["finished_at"] = _now_iso()
        try:
            set_setting(db, LAST_RUN_KEY, json.dumps(summary))
        except Exception as e:
            logger.warning("Could not store vuln-updates last run: %s", e)
        try:
            write_audit(db, action="vuln_data_updated"
                        if status in ("success", "partial") else
                        "vuln_data_update_failed",
                        component="vuln_updates",
                        description=(f"Vulnerability data update "
                                     f"({trigger}) finished: {status}"
                                     + (f" — {error}" if error else "")),
                        username=username or "system",
                        severity="info" if status in
                        ("success", "partial", "deferred") else "error")
        except Exception as e:
            logger.warning("Could not audit vuln-updates run: %s", e)
        try:
            set_setting(db, RUNNING_KEY, "")
        except Exception:
            pass
        return summary

    running = db.query(Scan).filter(
        Scan.status == ScanStatus.RUNNING).first()
    if running is not None:
        return _finish("deferred",
                       f"a scan is RUNNING ({running.id}); update deferred, "
                       "no scan was interrupted")
    try:
        set_setting(db, RUNNING_KEY, started_at)
    except Exception:
        pass

    # (a) Nuclei — dispatched to the scans queue (scanner container).
    try:
        from worker.celery_app import celery_app
        res = celery_app.send_task(
            "worker.celery_app.refresh_nuclei_templates", queue="scans")
        summary["nuclei"] = res.get(timeout=900, disable_sync_subtasks=False)
    except Exception as e:
        summary["nuclei"] = {"status": "failed",
                             "error": f"could not run nuclei refresh on the "
                                      f"scanner worker: {e}"[:500]}
        logger.warning("Nuclei refresh dispatch failed: %s", e)
    _stamp_completed(summary["nuclei"])

    # (b) Metasploit — msfrpc only, from this worker.
    summary["metasploit"] = refresh_metasploit()

    # (b2) Automatic Metasploit image update (contract §12): when
    # Docker Hub has a newer tag and no scan is running, move the
    # MSF_IMAGE_TAG pin and recreate ONLY the metasploit service via
    # the upgrader. The system token is minted here (role claim
    # "superadmin", which the upgrader honours directly — no DB
    # lookup); it is never logged and lives only for this call.
    try:
        from backend.app.auth import create_access_token
        _system_token = create_access_token(
            "system", role="superadmin", expires_minutes=60)
    except Exception as e:
        _system_token = None
        logger.warning("Could not mint msf-update system token: %s", e)
    if _system_token:
        try:
            summary["metasploit"]["update"] = maybe_update_msf_image(
                db, token=_system_token, trigger=trigger, username=username)
        except Exception as e:
            logger.warning("Metasploit image update check failed: %s", e)
            summary["metasploit"]["update"] = {
                "checked_at": _now_iso(), "action": "failed",
                "error": str(e)[:500]}
    else:
        summary["metasploit"]["update"] = {
            "checked_at": _now_iso(), "action": "failed",
            "error": "could not mint a system token for the upgrader"}
    _stamp_completed(summary["metasploit"])

    # (d) CISA KEV feed.
    summary["kev"] = fetch_kev_feed()
    _stamp_completed(summary["kev"])

    # (c) CVE cache warming (NVD, rate-limited).
    summary["cve_cache"] = warm_cve_cache(db, api_key=nvd_api_key(db))
    _stamp_completed(summary["cve_cache"])

    # (c2) 1.28.0 patch advisories (per product, NVD + distro
    # trackers) + KEV alerts. Placed after CVE warming (so CVSS
    # scores exist before advisories are evaluated). The brief
    # (§7) says "before the KEV feed fetch", but in this tree the
    # KEV step runs BEFORE CVE warming — moving KEV was out of
    # scope, so the patch step lands after CVE warming (and after
    # KEV). The step defers with the whole job when a scan is
    # RUNNING, never raises, and records per-product outcome +
    # devices covered in the status payload. The kill-switch
    # (patch_tracking_enabled=false) records a "skipped" step.
    # KEV alerts run right after the refresh (nightly path only):
    # one message per NEW KEV CVE per device, suppressed via
    # patch_alerts.json so the same CVE is never re-alerted.
    try:
        from backend.app.services import patch as _patch
        summary["patch"] = _patch.refresh_patch_advisories(db)
    except Exception as e:
        logger.warning("Patch advisory refresh failed: %s", e)
        summary["patch"] = {"status": "failed",
                            "error": f"patch step raised: {e}"[:500]}
    _stamp_completed(summary["patch"])
    if isinstance(summary.get("patch"), dict) \
            and summary["patch"].get("status") in ("ok", "partial"):
        try:
            from backend.app.services import notifications as _notif
            summary["patch"]["alerts"] = _notif.check_patch_kev_alerts(db)
        except Exception as e:
            logger.warning("Patch KEV alert check failed: %s", e)
            summary["patch"]["alerts"] = {"status": "failed",
                                          "error": str(e)[:300]}

    # (e) 1.23.0 IOC threat-intel feeds + CVE watch (D11 merge).
    # Independent steps like the rest: a failed IOC step makes the
    # run "partial", never "failed", when the other steps are ok.
    # Both helpers never raise for an expected failure, but guard
    # anyway so a surprise exception cannot take down the run.
    try:
        from backend.app.services import ioc as _ioc
        summary["ioc"] = _ioc.run_ioc_step(db)
    except Exception as e:
        logger.warning("IOC feed step failed: %s", e)
        summary["ioc"] = {"status": "failed",
                          "error": f"IOC step raised: {e}"[:500]}
    _stamp_completed(summary["ioc"])
    try:
        from backend.app.services import ioc as _ioc2
        summary["cve_watch"] = _ioc2.run_cve_watch_step(db)
    except Exception as e:
        logger.warning("CVE watch step failed: %s", e)
        summary["cve_watch"] = {"status": "failed",
                                "error": f"CVE watch step raised: {e}"[:500]}
    _stamp_completed(summary["cve_watch"])

    # (d) 1.14.0 engine version checks (Prowler PyPI, massdns +
    # subfinder GitHub releases). Report-only — a newer release
    # arrives on the next scanner-image rebuild, never in place.
    # Installed versions come from the engines blob (recorded by
    # each run) with the Dockerfile pin as fallback.
    try:
        _engines_blob = summary.get("engines") or {}
        _installed = {slug: (rec or {}).get("version")
                      for slug, rec in _engines_blob.items()
                      if isinstance(rec, dict) and (rec or {}).get("version")}
        summary["engine_versions"] = check_engine_versions(_installed)
    except Exception as e:
        logger.warning("Engine version checks failed: %s", e)
        summary["engine_versions"] = {"status": "failed",
                                      "error": str(e)[:300]}

    step_statuses = [
        (summary.get("nuclei") or {}).get("status"),
        (summary.get("metasploit") or {}).get("status"),
        (summary.get("cve_cache") or {}).get("status"),
        (summary.get("kev") or {}).get("status"),
        (summary.get("patch") or {}).get("status"),
        (summary.get("ioc") or {}).get("status"),
        (summary.get("cve_watch") or {}).get("status"),
    ]
    # A "skipped" step (patch kill-switch off) is neutral: it is
    # neither a success nor a failure for the overall status.
    _effective = [s if s != "skipped" else "ok" for s in step_statuses]
    if all(s == "ok" for s in _effective):
        return _finish("success")
    if any(s == "ok" for s in _effective):
        failed = [name for name, s in zip(
            ("nuclei", "metasploit", "cve_cache", "kev", "patch", "ioc",
             "cve_watch"), step_statuses)
            if s not in ("ok", "skipped")]
        return _finish("partial",
                       f"steps failed: {', '.join(failed)}")
    return _finish("failed", "all update steps failed — see per-step errors")


def _source_row(key: str, label: str, last_updated: str | None,
                detail: str, status: str, note: str,
                error: str | None = None) -> dict:
    """One row of the "Data & engine updates" table. ``status`` is
    one of: current / update_available / partial / failed /
    never_run."""
    return {"key": key, "label": label, "last_updated": last_updated,
            "detail": detail, "status": status, "note": note,
            "error": error}


def _data_sources(last_run: dict | None,
                  msf_last_check: dict | None,
                  syslog_facts: dict | None = None) -> list[dict]:
    """One row per data source / engine for the Updates page's "Data &
    engine updates" table (1.8.0).

    Every field is a recorded fact: a timestamp the updater wrote
    (per-step ``completed_at``, KEV ``fetched_at``, the MSF image
    check's ``checked_at``), a count/version read off disk or the
    live service, the OUI file's own ``generated_at``, or an image
    build time from the Docker daemon. Nothing here is a computed
    guess: when a fact is unavailable the row says so (last_updated
    None + a note) instead of inventing a time. A step that failed
    shows status "failed" with its error — never green.
    """
    run = last_run if isinstance(last_run, dict) else {}
    finished = run.get("finished_at")

    def _step(name: str) -> dict:
        s = run.get(name)
        return s if isinstance(s, dict) else {}

    nuclei = _step("nuclei")
    msf = _step("metasploit")
    cve = _step("cve_cache")
    kev = _step("kev")
    patch = _step("patch")
    ioc = _step("ioc")
    cve_watch = _step("cve_watch")

    # Image build times for the three image-pinned rows (scanner for
    # NSE scripts, zap, backend for the app itself) — three quick
    # Docker GETs, run in parallel so a slow daemon cannot stall the
    # status endpoint; a failure yields None per image, never a 500.
    images: dict[str, dict | None] = {}
    try:
        names = ("mosnic-scanner", "nnic-zap", "mosnic-backend")
        with ThreadPoolExecutor(max_workers=3) as pool:
            for name, info in zip(names, pool.map(
                    image_info_for_container, names)):
                images[name] = info
    except Exception:
        images = {}

    rows: list[dict] = []

    # --- Metasploit -------------------------------------------------
    msf_after = msf.get("after") or {}
    msf_before = msf.get("before") or {}
    msf_ver = msf_after.get("version") or msf_before.get("version")
    msf_total = msf_after.get("module_total")
    msf_detail = f"Framework {msf_ver}" if msf_ver else "—"
    if isinstance(msf_total, int):
        msf_detail += f" · {msf_total:,} modules"
    msf_image = msf.get("image") or {}
    msf_check = msf_last_check if isinstance(msf_last_check, dict) else {}
    msf_newest = msf_image.get("newest_tag") or msf_check.get("newest_tag")
    msf_pinned = msf_image.get("pinned") or msf_check.get("running_tag")
    if not msf:
        msf_status = "never_run"
        msf_note = ("No check has run yet — the nightly run reloads the "
                    "module cache and checks Docker Hub, or press "
                    "“Check for Metasploit update”.")
    elif msf.get("status") == "failed":
        msf_status = "failed"
        msf_note = msf.get("error") or "Module-cache reload failed."
    elif msf_check.get("action") in ("failed", "check_failed"):
        msf_status = "failed"
        msf_note = ("Docker Hub image check failed"
                    + (f": {msf_check.get('error')}"
                       if msf_check.get("error") else "")
                    + " — the module cache itself reloaded OK.")
    elif msf_image.get("update_available") is True:
        msf_status = "update_available"
        msf_note = (f"Newer image published: {msf_newest} (pinned "
                    f"{msf_pinned}) — the updater moves to the newer tag "
                    "automatically when no scan is running.")
    else:
        msf_status = "current"
        msf_note = ("Modules reload in place; a newer image tag is "
                    "applied automatically (snapshot first, only the "
                    "metasploit container recreated).")
        if msf_check.get("checked_at"):
            action = msf_check.get("action") or ""
            if action == "already_latest":
                action_text = "already on latest"
            elif action.startswith("updated_to "):
                action_text = f"updated to {action[len('updated_to '):]}"
            elif action == "deferred":
                action_text = "deferred — scan running"
            else:
                action_text = action
            msf_note += (f" Last image check {msf_check['checked_at']}: "
                         f"running {msf_check.get('running_tag') or '?'}, "
                         f"newest {msf_check.get('newest_tag') or '?'}"
                         + (f" — {action_text}" if action_text else "")
                         + ".")
    rows.append(_source_row(
        "metasploit", "Metasploit",
        msf.get("completed_at") or msf_check.get("checked_at") or finished,
        msf_detail, msf_status, msf_note,
        error=(msf.get("error") or msf_check.get("error"))
        if msf_status == "failed" else None))

    # --- Nuclei templates ------------------------------------------
    nuc_after = nuclei.get("after") or {}
    nuc_count = nuc_after.get("count")
    nuc_detail = (f"{nuc_count:,} templates"
                  if isinstance(nuc_count, int) else "—")
    if nuclei.get("nuclei_version"):
        nuc_detail += f" · {nuclei['nuclei_version']}"
    if not nuclei:
        nuc_status = "never_run"
        nuc_note = ("No refresh has run yet — the first nightly run is "
                    "at 03:00, or press “Update now”.")
    elif nuclei.get("status") == "failed":
        nuc_status = "failed"
        nuc_note = (nuclei.get("error")
                    or "Last refresh failed — old templates kept.")
    else:
        nuc_status = "current"
        newest = nuc_after.get("newest_mtime")
        nuc_note = (f"Newest template {newest}" if newest else
                    "Templates refreshed in place; a failed refresh "
                    "keeps the old templates.")
    rows.append(_source_row(
        "nuclei", "Nuclei templates",
        nuclei.get("completed_at") or finished,
        nuc_detail, nuc_status, nuc_note,
        error=nuclei.get("error") if nuc_status == "failed" else None))

    # --- Service scripts (image-pinned; engine version + script count) ---
    nmap = nuclei.get("nmap") or {}
    scanner_img = images.get("mosnic-scanner") or {}
    nse_detail = "—"
    if nmap.get("version"):
        # The recorded version string is the engine's own banner
        # ("Nmap version 7.80 ( https://nmap.org )") — display only
        # the version number, never the engine name.
        m = re.search(r"(\d+\.\d+(?:\.\d+)?)", str(nmap["version"]))
        nse_detail = f"Scanner engine {m.group(1)}" if m else "Scanner engine"
        if isinstance(nmap.get("nse_script_count"), int):
            nse_detail += f" · {nmap['nse_script_count']:,} service scripts"
    elif isinstance(nmap.get("nse_script_count"), int):
        nse_detail = f"{nmap['nse_script_count']:,} service scripts"
    if nmap or scanner_img.get("created"):
        nse_status = "current"
        nse_note = ("Service scripts ship inside the scanner image — they "
                    "change only when the image is rebuilt.")
        if not scanner_img.get("created"):
            nse_note += (" (Scanner image build time unavailable — "
                         "Docker socket not reachable.)")
        if not nmap:
            nse_note += " Service-script count not recorded yet — press “Update now”."
    else:
        nse_status = "never_run"
        nse_note = ("No refresh has run yet — press “Update now” to "
                    "record the service-script count. Service scripts ship inside the "
                    "scanner image and change only on rebuild.")
    rows.append(_source_row(
        "nmap_nse", "Service scripts", scanner_img.get("created"),
        nse_detail, nse_status, nse_note))

    # --- CVE / CVSS cache ------------------------------------------
    entries = cve.get("cache_entries")
    scored = cve.get("cache_scored")
    if isinstance(entries, int):
        cve_detail = f"{entries:,} CVEs cached"
        if isinstance(scored, int):
            cve_detail += f" ({scored:,} with scores)"
    else:
        cve_detail = "—"
    if not cve:
        cve_status = "never_run"
        cve_note = ("No warming run yet — the first nightly run is at "
                    "03:00, or press “Update now”.")
    elif cve.get("status") == "failed":
        cve_status = "failed"
        cve_note = cve.get("error") or "Last warming run failed."
    else:
        cve_status = ("partial" if (cve.get("status") == "partial"
                                    or cve.get("rate_limited"))
                      else "current")
        bits = []
        if isinstance(cve.get("distinct_cves"), int):
            bits.append(f"{cve['distinct_cves']} distinct CVEs in findings")
        bits.append(f"last run fetched {cve.get('fetched') or 0}, "
                    f"{cve.get('already_cached') or 0} already cached")
        if cve.get("failed"):
            bits.append(f"{cve['failed']} fetches failed")
        cve_note = "; ".join(bits) + "."
        if cve.get("rate_limited"):
            cve_note += (" NVD rate-limited this run — remaining CVEs "
                         "wait for the next run.")
        if cve.get("error") and cve_status == "partial":
            cve_note += f" ({cve['error']})"
    rows.append(_source_row(
        "cve_cache", "CVE / CVSS cache",
        cve.get("completed_at") or finished,
        cve_detail, cve_status, cve_note,
        error=cve.get("error") if cve_status == "failed" else None))

    # --- CISA KEV feed ---------------------------------------------
    kev_count = kev.get("count")
    kev_detail = (f"{kev_count:,} known exploited CVEs"
                  if isinstance(kev_count, int) else "—")
    if not kev:
        kev_status = "never_run"
        kev_note = ("No fetch has run yet — the first nightly run is at "
                    "03:00, or press “Update now”.")
    elif kev.get("status") == "failed":
        kev_status = "failed"
        kev_note = kev.get("error") or "Last fetch failed."
    else:
        kev_status = "current"
        kev_note = "Matching findings are badged in the vulnerability lists."
    rows.append(_source_row(
        "kev", "CISA KEV feed",
        kev.get("fetched_at") or kev.get("completed_at") or finished,
        kev_detail, kev_status, kev_note,
        error=kev.get("error") if kev_status == "failed" else None))

    # --- 1.28.0 patch advisories -----------------------------------
    # Products covered, advisories cached, last refresh, next
    # scheduled refresh (03:00), NVD spacing in use. The step's
    # per-product outcome is the recorded fact; the row says how
    # many devices each product covers ("6 products, 63 devices
    # judged"), not just a timestamp.
    _patch_products = patch.get("products") or {}
    _patch_covered = patch.get("devices_covered") or {}
    _patch_n = len(_patch_products)
    _patch_ok = len([p for p in _patch_products.values()
                     if isinstance(p, dict) and p.get("status") == "ok"])
    _patch_devices = patch.get("devices_covered_total")
    if not patch:
        _patch_status = "never_run"
        _patch_detail = "—"
        _patch_note = ("No refresh has run yet — the first nightly run is "
                       "at 03:00, or press “Update now”.")
    elif patch.get("status") == "skipped":
        _patch_status = "never_run"
        _patch_detail = f"{_patch_n} product(s) in the map"
        _patch_note = ("Patch tracking is off "
                       "(patch_tracking_enabled=false) — the nightly step "
                       "is skipped. Enable it in Settings → Updates.")
    elif patch.get("status") == "failed":
        _patch_status = "failed"
        _patch_detail = f"{_patch_n} product(s) in the map"
        _patch_note = patch.get("error") or "Last refresh failed."
    else:
        _patch_status = ("partial" if patch.get("status") == "partial"
                         else "current")
        _patch_detail = (f"{_patch_n} product(s), {_patch_ok} ok"
                         + (f" · {_patch_devices} device(s) with signals"
                            if isinstance(_patch_devices, int) else ""))
        _patch_note = ("Next refresh 03:00. NVD spacing "
                       f"{patch.get('nvd_spacing_seconds', NVD_SPACING_SECONDS):g} s "
                       + ("(API key configured)" if patch.get("nvd_api_key_configured") else "(unauthenticated)")
                       + (f"; {_patch_devices} device(s) judged"
                          if isinstance(_patch_devices, int) else "")
                       + (f"; coverage: " + ", ".join(
                           f"{k} {v}" for k, v in sorted(_patch_covered.items()))
                          if _patch_covered else "")
                       + ".")
        if patch.get("error") and _patch_status == "partial":
            _patch_note += f" ({patch['error']})"
    rows.append(_source_row(
        "patch", "Patch advisories",
        patch.get("refreshed_at") or patch.get("completed_at") or finished,
        _patch_detail, _patch_status, _patch_note,
        error=patch.get("error") if _patch_status == "failed" else None))

    # --- 1.23.0 IOC threat-intel feeds (one row per feed) -----------
    # The cache file is the source of per-feed fetched_at / counts;
    # the last-run "ioc" step carries the run outcome. A stale cache
    # is "partial" with its age named (the table has no "stale"
    # status — see _source_row), never silently green.
    try:
        from backend.app.services import ioc as _ioc
        _ioc_cache = _ioc.load_cache()
        _ioc_rows = _ioc.feed_statuses(_ioc_cache, ioc or None)
    except Exception as e:
        logger.warning("IOC feed rows failed: %s", e)
        _ioc_cache = {}
        _ioc_rows = []
    for _frow in _ioc_rows:
        _fkey = _frow["key"]
        _fstep = (ioc.get("feeds") or {}).get(_fkey) if isinstance(ioc, dict) else {}
        _fdetail = _frow["detail"] if "detail" in _frow else None
        if _fdetail is None:
            _count = _frow.get("count")
            _fdetail = (f"{_count:,} indicator(s)"
                        if isinstance(_count, int) else "—")
        _fnote = _frow.get("note") or ""
        if isinstance(_fstep, dict) and _fstep.get("status") == "skipped":
            _fstatus = "never_run"
            _fnote = "Feed disabled in Settings."
        else:
            _fstatus = _frow.get("status") or "never_run"
        if not ioc:
            _fstatus = "never_run"
            _fnote = ("No refresh has run yet — the first nightly run is "
                      "at 03:00, or press “Update now”.")
        rows.append(_source_row(
            f"ioc_{_fkey}", _frow["label"],
            _frow.get("fetched_at") or ioc.get("completed_at") or finished,
            _fdetail, _fstatus, _fnote,
            error=_frow.get("error") if _fstatus == "failed" else None))

    # --- 1.23.0 CVE watch (D11 merge) -------------------------------
    _cw_terms = cve_watch.get("terms") or {}
    _cw_new = cve_watch.get("new_cves")
    if not cve_watch:
        _cw_status = "never_run"
        _cw_detail = "—"
        _cw_note = ("No watch run yet — the first nightly run is at "
                    "03:00, or press “Update now”.")
    elif cve_watch.get("status") == "failed":
        _cw_status = "failed"
        _cw_detail = "—"
        _cw_note = cve_watch.get("error") or "Last watch run failed."
    else:
        _cw_status = ("partial" if cve_watch.get("status") == "partial"
                      or cve_watch.get("rate_limited") else "current")
        _n_terms = cve_watch.get("terms_watched")
        _cw_detail = (f"{_n_terms} term(s) watched"
                      if isinstance(_n_terms, int) else "—")
        if isinstance(_cw_new, int):
            _cw_detail += f" · {_cw_new} new CVE(s) this run"
        if not _cw_terms:
            _cw_note = ("No vendors/products watched — add terms in "
                        "Settings.")
        else:
            _bits = []
            for _term, _entry in _cw_terms.items():
                if isinstance(_entry, dict):
                    _bits.append(f"{_term}: {_entry.get('matched', 0)} "
                                 f"matched, {_entry.get('new', 0)} new")
            _cw_note = "; ".join(_bits) + "."
            if cve_watch.get("rate_limited"):
                _cw_note += (" NVD rate-limited this run — remaining "
                             "terms wait for the next run.")
            if cve_watch.get("alerts_capped"):
                _cw_note += " Alert batch was capped at 5."
    rows.append(_source_row(
        "cve_watch", "CVE watch",
        cve_watch.get("completed_at") or finished,
        _cw_detail, _cw_status, _cw_note,
        error=cve_watch.get("error") if _cw_status == "failed" else None))

    # --- OUI database (bundled IEEE list) --------------------------
    try:
        oui = oui_stats()
    except Exception:
        oui = {"count": 0, "source": None, "generated_at": None}
    oui_count = oui.get("count") or 0
    if oui_count:
        oui_detail = f"{oui_count:,} prefixes (MA-L)"
        oui_status = "current"
        oui_note = ("Bundled IEEE list — refresh with "
                    "scripts/update_oui.py --download, then redeploy. "
                    "A stale list is harmless: new prefixes show "
                    "“Unknown”.")
        if oui.get("source"):
            oui_note += f" Source: {oui['source']}"
    else:
        oui_detail = "—"
        oui_status = "never_run"
        oui_note = ("OUI data file missing — vendor lookups show "
                    "“Unknown”. Refresh with scripts/update_oui.py "
                    "--download, then redeploy.")
    rows.append(_source_row(
        "oui", "OUI database (MAC → manufacturer)",
        oui.get("generated_at"), oui_detail, oui_status, oui_note))

    # --- ZAP rules / add-ons (image-pinned) ------------------------
    zap_img = images.get("nnic-zap") or {}
    if zap_img.get("image"):
        zap_detail = str(zap_img["image"])
        zap_status = "current"
        zap_note = ("Pinned image — ZAP rules and add-ons ship inside it "
                    "and change only when the image is recreated.")
    else:
        zap_detail = "—"
        zap_status = "never_run"
        zap_note = ("ZAP container not found — is the ZAP service "
                    "running? Rules and add-ons are pinned in its image.")
    rows.append(_source_row(
        "zap", "ZAP rules / add-ons", zap_img.get("created"),
        zap_detail, zap_status, zap_note))

    # --- 1.10.0 engines --------------------------------------------
    # One row per engine, rendered from the vuln_updates last-run
    # blob's "engines" dict (written by scanner/engine_common
    # record_engine_version at the end of each run). Versions change
    # only on scanner image rebuild, like the NSE row — there is no
    # nightly refresh job for these engines in v1.
    engines_blob = run.get("engines")
    if not isinstance(engines_blob, dict):
        engines_blob = {}
    try:
        from backend.app.engines import ENGINE_SPECS
        # 1.18.0: skip kind "ingest" (syslog_ingest) — a collector,
        # not a runner; it already has its own dedicated receiver
        # row above, and a "No Syslog ingest run yet" row here would
        # be wrong (there is never a run to do).
        _engine_specs = [(slug, ENGINE_SPECS[slug]["label"],
                          ENGINE_SPECS[slug]["version"],
                          ENGINE_SPECS[slug]["note"])
                         for slug in ENGINE_SPECS
                         if ENGINE_SPECS[slug].get("kind") != "ingest"]
    except Exception:
        _engine_specs = []
    for _slug, _label, _pinned, _note in _engine_specs:
        _rec = engines_blob.get(_slug)
        if not isinstance(_rec, dict):
            _rec = {}
        _version = _rec.get("version") or _pinned
        _detail = _rec.get("detail") or _version or "—"
        if _rec:
            _e_status = _rec.get("status") or "current"
            _e_note = _rec.get("error") or _note
            _e_last = _rec.get("last_run")
        else:
            _e_status = "never_run"
            _e_note = (f"No {_label} run yet — enable it in Settings and "
                       f"run it from its page. {_note}")
            _e_last = None
        # 1.14.0 newest-version check (nightly step (d)): a newer
        # release means update_available — it arrives on the next
        # scanner-image rebuild, never in place.
        _ver_checks = run.get("engine_versions")
        if isinstance(_ver_checks, dict):
            _vc = _ver_checks.get(_slug)
            if isinstance(_vc, dict):
                if _vc.get("update_available") is True:
                    _e_status = "update_available"
                    _e_note = (f"Newer {_label} published: {_vc.get('newest')} "
                               f"(installed {_vc.get('installed') or _version}) — "
                               "arrives on the next scanner-image rebuild — "
                               "no in-place upgrade.")
                elif _vc.get("error") and _e_status == "never_run":
                    _e_note += (f" (Newest-version check failed: "
                                f"{_vc.get('error')})")
        if _slug == "traceroute" and _e_status != "failed":
            # 1.34.0: native scanner-image tool — no in-place or
            # upstream-release update path (see _ENGINE_VERSION_SOURCES).
            _e_note = (_e_note + " Native tool in the scanner image — "
                       "it changes only when the image is rebuilt.")
        rows.append(_source_row(
            _slug, _label, _e_last, _detail, _e_status, _e_note,
            error=_rec.get("error") if _e_status == "failed" else None))

    # --- MosNIC app itself (for reference) -------------------------
    try:
        from backend.app.config import get_settings
        app_version = get_settings().APP_VERSION
    except Exception:
        app_version = None
    backend_img = images.get("mosnic-backend") or {}
    rows.append(_source_row(
        "app", "MosNIC app", backend_img.get("created"),
        f"Version {app_version}" if app_version else "Version unknown",
        "current",
        "The app image itself — rebuilt on every deploy. See Upgrade "
        "history below for when this version was deployed."))

    # --- Syslog ingest receiver (1.18.0) ---------------------------
    # Installed rsyslog version from the receiver heartbeat (written
    # by the watchdog every 60 s), newest from the GitHub releases
    # API for rsyslog/rsyslog (no key; cached 24 h in
    # syslog_ingest_meta by read_status). Status: current /
    # update_available / failed / never_run + heartbeat age + last
    # aggregation — the same contract as the other rows.
    syslog_facts = syslog_facts if isinstance(syslog_facts, dict) else {}
    sys_enabled = bool(syslog_facts.get("enabled"))
    sys_hb = syslog_facts.get("heartbeat") or {}
    sys_agg = syslog_facts.get("last_aggregation") or {}
    sys_check = syslog_facts.get("rsyslog_check") or {}
    sys_version = sys_hb.get("rsyslog_version") if isinstance(sys_hb, dict) else None
    sys_detail = (f"rsyslog {sys_version}" if sys_version else "rsyslog —")
    sys_detail += f" · parser {syslog_facts.get('parser_version') or '—'}"
    if isinstance(sys_agg, dict) and sys_agg.get("rows_aggregated") is not None:
        sys_detail += (f" · last aggregation {sys_agg.get('rows_aggregated')} "
                       f"rollup(s) in {sys_agg.get('seconds', '—')} s")
    sys_last = None
    if isinstance(sys_hb, dict) and sys_hb.get("at"):
        sys_last = sys_hb.get("at")
    elif isinstance(sys_agg, dict) and sys_agg.get("at"):
        sys_last = sys_agg.get("at")
    if not sys_enabled:
        sys_status = "never_run"
        sys_note = ("Syslog ingest is off — enable it in Settings to "
                    "start the receiver (no sources are ingested while "
                    "it is off).")
    elif not sys_hb:
        sys_status = "failed"
        sys_note = ("No receiver heartbeat yet — the mosnic-syslog "
                    "container has not reported in. Check the container "
                    "on the server.")
    else:
        hb_age = None
        try:
            hb_age = (datetime.utcnow() - datetime.fromisoformat(
                str(sys_hb.get("at")))).total_seconds()
        except (TypeError, ValueError):
            hb_age = None
        if hb_age is not None and hb_age > 300:
            sys_status = "failed"
            sys_note = (f"Receiver heartbeat is stale ({int(hb_age // 60)} "
                        "min old) — the receiver may be down. Aggregation "
                        "continues from what is already staged.")
        elif sys_check.get("update_available") is True:
            sys_status = "update_available"
            sys_note = (f"Newer rsyslog published: "
                        f"{sys_check.get('newest_tag')} (installed "
                        f"{sys_version or '?'}) — the receiver image is "
                        "rebuilt on the next deploy that touches it.")
        else:
            sys_status = "current"
            sys_note = ("Receiver alive; rollups land every minute. "
                        "A newer rsyslog release shows here when one is "
                        "published.")
            if sys_check.get("checked_at"):
                sys_note += (f" Last release check "
                            f"{sys_check['checked_at']}.")
    rows.append(_source_row(
        "syslog_ingest", "Syslog ingest receiver", sys_last,
        sys_detail, sys_status, sys_note,
        error=None if sys_status != "failed" else
        "Receiver heartbeat missing or stale"))
    return rows


RSYSLOG_HUB_TAGS_URL = ("https://api.github.com/repos/rsyslog/rsyslog/"
                        "releases/latest")
RSYSLOG_CHECK_TTL_SECONDS = 24 * 3600


def check_rsyslog_update(installed: str | None = None) -> dict:
    """Newest rsyslog release on GitHub vs the installed version
    (best-effort; any failure -> update_available None with the error
    recorded, never a job failure). GitHub's unauthenticated rate
    limit is 60 requests/hour — the caller caches the result 24 h."""
    out: dict = {"installed": installed, "newest_tag": None,
                 "update_available": None, "error": None,
                 "checked_at": datetime.utcnow().isoformat()}
    try:
        req = urllib.request.Request(
            RSYSLOG_HUB_TAGS_URL,
            headers={"Accept": "application/vnd.github+json",
                     "User-Agent": "MosNIC"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        newest = str(data.get("tag_name") or "").lstrip("v")
        if not newest:
            out["error"] = "GitHub releases API returned no tag"
            return out
        out["newest_tag"] = newest
        if installed:
            try:
                from packaging.version import Version
                out["update_available"] = (
                    Version(newest) > Version(str(installed).lstrip("v")))
            except Exception:
                out["update_available"] = (newest != str(installed).lstrip("v"))
        return out
    except Exception as e:
        out["error"] = str(e)[:300]
        return out


def read_status(db) -> dict:
    """Payload for GET /vuln-updates/status."""
    last_run = None
    raw = get_setting(db, LAST_RUN_KEY)
    if raw:
        try:
            last_run = json.loads(raw)
        except ValueError:
            last_run = None
    # Last Metasploit image check (from the last run's
    # metasploit.update block, written by maybe_update_msf_image —
    # nightly runs and manual msf-checks both land there).
    msf_last_check = None
    if isinstance(last_run, dict):
        update = (last_run.get("metasploit") or {}).get("update")
        if isinstance(update, dict) and update.get("checked_at"):
            msf_last_check = {
                "checked_at": update.get("checked_at"),
                "running_tag": update.get("running_tag"),
                "newest_tag": update.get("newest_tag"),
                "action": update.get("action"),
                "operation_id": update.get("operation_id"),
                "snapshot_id": update.get("snapshot_id"),
                "error": update.get("error"),
            }
    # Syslog ingest receiver facts (1.18.0): heartbeat + last
    # aggregation + enabled flag from the DB, rsyslog release check
    # cached 24 h in syslog_ingest_meta (the GitHub API is
    # unauthenticated, 60 requests/hour — never call it on every
    # status read).
    syslog_facts: dict = {}
    try:
        from backend.app.services import syslog_ingest as _si
        syslog_facts = {
            "enabled": _si.get_syslog_ingest_bool(
                db, "syslog_ingest_enabled", False),
            "heartbeat": _si.get_meta(db, "receiver_heartbeat") or {},
            "last_aggregation": _si.get_meta(db, "last_aggregation") or {},
            "parser_version": _si.PARSER_VERSION,
        }
        _cached = _si.get_meta(db, "rsyslog_update_check") or {}
        _fresh = False
        if isinstance(_cached, dict) and _cached.get("checked_at"):
            try:
                _age = (datetime.utcnow() - datetime.fromisoformat(
                    str(_cached["checked_at"]))).total_seconds()
                _fresh = _age < RSYSLOG_CHECK_TTL_SECONDS
            except (TypeError, ValueError):
                _fresh = False
        if _fresh:
            syslog_facts["rsyslog_check"] = _cached
        else:
            _hb = syslog_facts["heartbeat"]
            _check = check_rsyslog_update(
                _hb.get("rsyslog_version") if isinstance(_hb, dict) else None)
            syslog_facts["rsyslog_check"] = _check
            try:
                _si.set_meta(db, "rsyslog_update_check", _check)
            except Exception:
                pass
    except Exception as e:
        logger.warning("Syslog ingest facts for Updates row failed: %s", e)
        syslog_facts = {}
    return {
        "schedule": schedule_label(),
        "schedule_note": ("Nightly, Celery Beat. Change the time with "
                          "VULN_UPDATE_HOUR / VULN_UPDATE_MINUTE in .env "
                          "(scheduler restart required)."),
        "nvd_api_key_configured": bool(nvd_api_key(db)),
        "running": is_running(db),
        "last_run": last_run,
        "msf_last_check": msf_last_check,
        # "Data & engine updates" table (1.8.0): one row per source,
        # each a recorded fact — see _data_sources().
        "sources": _data_sources(last_run, msf_last_check, syslog_facts),
        "notes": [
            "Nuclei templates refresh in place; a failed refresh keeps "
            "the old templates.",
            "Metasploit: when Docker Hub publishes a newer image tag, "
            "the updater moves the MSF_IMAGE_TAG pin in .env and "
            "recreates ONLY the metasploit container automatically "
            "(upgrader POST /msf-update, snapshotted first, pin "
            "reverted on failure). A newer tag while a scan is "
            "RUNNING defers instead — no scan is ever interrupted.",
            "Service scripts change only on image rebuild.",
        ],
    }
