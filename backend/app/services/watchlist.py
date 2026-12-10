"""Scan-list upload + external watchlist — target input, MosNIC rework
(2026-11-28, SCAN-INPUT workstream, local only, NOT deployed).

Both features feed targets into scans through the SAME validation as
typed targets: everything here delegates to
``backend/app/services/scope.py::validate_preview`` — no validation
logic is duplicated. A target that fails scope validation can never
reach a scan, whether it was typed, uploaded, or came from the
watchlist. (The public toggle / confirmation / role gate was
removed 2026-11-29; the remaining scope checks — blocked ranges
and the host cap — are enforced again at scan / schedule
creation time.)

Two input shapes, one parser:
- ``parse_target_lines`` — one target per line; a line may also hold
  comma-separated targets; blank lines and ``#`` comments (whole-line
  or trailing `` # ...``) are ignored. ``#`` can never occur inside a
  valid target, so stripping a trailing comment is safe.
- Upload (POST /scans/targets/upload) and watchlist refresh
  (POST /watchlist/refresh) both return the same result shape:
  ``{accepted, rejected: [{line, input, reason}], total_hosts,
  requires_public_confirmation, allowed, errors, over_limit}``.
  ``total_hosts`` counts ACCEPTED targets only (de-duplicated across
  overlaps, same interval merge as the scope engine); the 1024-host
  cap (``max_scan_hosts`` setting) is enforced on the accepted list.

Watchlist sources (the user request said "point to an external watch
list", which is ambiguous between a URL and a file — BOTH are
implemented):
- ``watchlist_url`` — fetched server-side, http/https only, 10 s
  timeout, 1 MB size cap, at most 3 redirects. The URL is set by a
  superadmin in Settings (see settings.py scope_keys); fetching it is
  a deliberate server-side fetch of an admin-configured URL.
- ``watchlist_file_path`` — a file the backend can read (absolute
  path), same 1 MB cap, same line format.
- Refresh source ``auto`` (default) prefers the URL when one is set,
  else the file. A fetch failure is loud: the endpoint returns 502,
  the last error is stored, and NO targets are offered — a failed
  fetch never silently scans zero targets.

Storage: all ``watchlist_*`` settings-table rows (no new migration).
``watchlist_last_targets`` caches the last successfully validated
accepted list as JSON, so New Scan can offer the targets without
re-fetching on every page load; ``watchlist_last_fetched`` /
``watchlist_last_accepted`` / ``watchlist_last_rejected`` /
``watchlist_last_error`` / ``watchlist_last_source`` are the
last-fetch metadata shown in the UI. Fetched contents are never
logged — audit rows carry counts only.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

from .scope import load_scope, validate_preview

MAX_WATCHLIST_BYTES = 1_048_576  # 1 MB cap on upload + watchlist fetch/file
MAX_REDIRECTS = 3
FETCH_TIMEOUT_SECONDS = 10


class WatchlistError(ValueError):
    """Raised when a watchlist cannot be fetched or read."""


def parse_target_lines(text: str) -> list[tuple[int, str]]:
    """Parse one-target-per-line text into [(line_no, target)].

    Blank lines and ``#`` comment lines are skipped; a line may hold
    several comma-separated targets; a trailing `` # comment`` is
    stripped. Line numbers are 1-based, for the per-line reject list.
    """
    out: list[tuple[int, str]] = []
    for lineno, raw_line in enumerate((text or "").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Trailing comment: '#' cannot appear in a valid target.
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
            if not line:
                continue
        for token in line.split(","):
            token = token.strip()
            if token:
                out.append((lineno, token))
    return out


def validate_target_tokens(lines: list[tuple[int, str]], *, user=None,
                           role=None, public_confirmed: bool = False,
                           db=None) -> dict:
    """Validate parsed ``(line, target)`` pairs with the scope engine.

    Returns the shared result shape (see module docstring). Per-line
    reject reasons come from a single-target ``validate_preview`` call
    for each rejected token only — the full list is validated in one
    call, so scope is loaded once for the common case.
    """
    tokens = [tok for _line, tok in lines]
    if not tokens:
        return {"accepted": [], "rejected": [], "total_hosts": 0,
                "requires_public_confirmation": False, "allowed": False,
                "errors": ["No targets found — the list is empty."],
                "over_limit": False}
    full = validate_preview(tokens, user=user, role=role,
                            public_confirmed=public_confirmed, db=db)
    out_of_scope = set(full.get("out_of_scope") or [])
    accepted: list[str] = []
    rejected: list[dict] = []
    for idx, (lineno, tok) in enumerate(lines):
        entry = (full.get("entries") or [{}])[idx] if idx < len(full.get("entries") or []) else {}
        if entry.get("kind") == "invalid" or tok in out_of_scope:
            # Exact reason for this one token (cheap: rejected lines
            # are normally few, and this reuses the same validator).
            single = validate_preview([tok], user=user, role=role,
                                      public_confirmed=public_confirmed,
                                      db=db)
            reason = (single.get("errors") or ["Target is not allowed."])[0]
            rejected.append({"line": lineno, "input": tok, "reason": reason})
        else:
            accepted.append(tok)
    if accepted:
        accepted_preview = validate_preview(
            accepted, user=user, role=role,
            public_confirmed=public_confirmed, db=db)
        total_hosts = accepted_preview["total_hosts"]
        requires_public = accepted_preview["requires_public_confirmation"]
        cap_errors = [e for e in accepted_preview["errors"]
                      if "over the limit" in e]
    else:
        total_hosts = 0
        requires_public = bool(full.get("requires_public_confirmation"))
        cap_errors = []
    scope = load_scope(db)
    over_limit = total_hosts > scope.max_hosts
    errors = list(full.get("errors") or [])
    allowed = (not rejected and not cap_errors and not over_limit
               and not (requires_public and not public_confirmed))
    return {"accepted": accepted, "rejected": rejected,
            "total_hosts": total_hosts,
            "requires_public_confirmation": requires_public,
            "allowed": allowed, "errors": errors,
            "over_limit": over_limit}


def validate_target_text(text: str, *, user=None, role=None,
                         public_confirmed: bool = False, db=None) -> dict:
    """Parse + validate free-form target-list text (upload / watchlist)."""
    result = validate_target_tokens(
        parse_target_lines(text), user=user, role=role,
        public_confirmed=public_confirmed, db=db)
    result["lines_read"] = len((text or "").splitlines())
    return result


# --- Per-engine list validation (1.17.4 engine lists, brief 2.3) --------

_MASSDNS_NAME_RE = re.compile(r"[A-Za-z0-9_.*-]+(\.[A-Za-z0-9_.*-]+)*")
_MAX_MASSDNS_NAMES = 10000


def _validate_url_line(token: str, *, db=None, cache=None) -> str | None:
    """URL validation mirroring _engine_factory._validate_url_target:
    http/https, a host, and the host passes scope. Returns a
    plain-language reason when invalid, else None."""
    parts = urllib.parse.urlparse(
        token if "://" in token else f"http://{token}")
    if parts.scheme not in ("http", "https"):
        return "target URL must start with http:// or https://"
    host = parts.hostname
    if not host:
        return "target URL has no host"
    try:
        from .scope import TargetValidationError, enforce
        if cache is not None:
            if host not in cache:
                try:
                    enforce([host], db=db)
                    cache[host] = None
                except TargetValidationError as e:
                    cache[host] = str(e)
            err = cache[host]
            if err is not None:
                return err
        else:
            enforce([host], db=db)
    except TargetValidationError as e:
        return str(e)
    return None


def _ipv4_merged_count(parsed_entries) -> int:
    """Merged IPv4 host count across parsed scope entries (version-4
    intervals only; the same interval merge as scope's host count)."""
    spans = sorted((s, e) for entry in parsed_entries
                   for (s, e, v) in entry.intervals if v == 4)
    total = 0
    cur_start = cur_end = None
    for s, e in spans:
        if cur_start is None:
            cur_start, cur_end = s, e
        elif s <= cur_end + 1:
            cur_end = max(cur_end, e)
        else:
            total += cur_end - cur_start + 1
            cur_start, cur_end = s, e
    if cur_start is not None:
        total += cur_end - cur_start + 1
    return total


def validate_target_lines_for_engine(lines, engine, *, user=None, role=None,
                                     public_confirmed=False,
                                     db=None, mode="dir"):
    """Validate parsed (line, target) pairs with ONE engine's rules
    (1.17.4 engine lists, brief 2.3) — the same rules the engine's
    create path uses, so a line accepted here is accepted there.
    Returns the shared TargetListResult shape (accepted, rejected
    with per-line reasons, total_hosts, allowed, errors, over_limit).

    Per-engine rules, exactly as the brief specifies:
    - masscan/zmap: scope rules + the 1.15.0 IPv4-only filter — a line
      that resolves only to IPv6 is rejected with the same
      plain-language reason the run would give.
    - massdns: the name regex + best-effort resolve — an unresolvable
      name is accepted (massdns records NXDOMAIN evidence); a
      blocked/invalid name is rejected.
    - domain/host engines: enforce([line]) — blocked ranges and
      unresolvable names rejected with the reason.
    - url engines: URL parse + host scope; ffuf additionally requires
      FUZZ in the line.
    - Gobuster: mode-aware — dns mode validates as a domain, dir/vhost
      as a URL, using the form's current mode.
    Raises ValueError for an unknown engine or for Prowler (its target
    is provider:account, not a list) — the caller turns it into a 400.
    """
    from ..engines import ENGINE_SPECS
    from .scope import (TargetValidationError, enforce, expand_targets,
                        load_scope)
    spec = ENGINE_SPECS.get(engine or "")
    if spec is None:
        raise ValueError(f"Unknown engine: {engine!r}")
    kind = spec["target_kind"]
    label = spec["label"]
    if kind == "cloud":
        raise ValueError(
            "Prowler takes a provider:account, not a target list")
    if not lines:
        return {"accepted": [], "rejected": [], "total_hosts": 0,
                "requires_public_confirmation": False, "allowed": False,
                "errors": ["No targets found — the list is empty."],
                "over_limit": False}
    # Dedupe the expensive part (live finding 2026-12-01): enforce() /
    # expand_targets() fetch crt.sh + DNS per token, and this loop calls
    # them once per line — 51 identical domain lines stalled the async
    # upload endpoint's event loop for minutes (one 15 s CT timeout
    # each). Each distinct token is validated once per call; the verdict
    # is reused for its duplicate lines. Per-line verdicts, line numbers
    # and totals are unchanged — _ipv4_merged_count merges identical
    # intervals, so duplicates do not inflate the host count.
    _enforce_cache: dict[str, str | None] = {}
    _expand_cache: dict[str, tuple] = {}

    def _enforce_once(tok: str) -> None:
        if tok not in _enforce_cache:
            try:
                enforce([tok], db=db)
                _enforce_cache[tok] = None
            except TargetValidationError as e:
                _enforce_cache[tok] = str(e)
        err = _enforce_cache[tok]
        if err is not None:
            raise TargetValidationError(err)

    def _expand_once(tok: str):
        if tok not in _expand_cache:
            _expand_cache[tok] = expand_targets([tok], db=db)
        return _expand_cache[tok]

    accepted = []
    rejected = []
    v4_parsed = []  # parsed entries for accepted masscan/zmap lines
    for lineno, tok in lines:
        if kind == "targets":
            # masscan/zmap: the create path in order — expand,
            # enforce, then the IPv4-only filter.
            try:
                expanded, parsed = _expand_once(tok)
                _enforce_once(tok)
            except TargetValidationError as e:
                rejected.append({"line": lineno, "input": tok,
                                 "reason": str(e)})
                continue
            from scanner.engine_common import ipv4_only_targets
            kept, _dropped = ipv4_only_targets(expanded)
            if not kept:
                rejected.append({
                    "line": lineno, "input": tok,
                    "reason": f"{tok} resolved only to IPv6 addresses; "
                              f"{label} scans IPv4 only"})
                continue
            accepted.append(tok)
            v4_parsed.extend(parsed)
        elif kind == "domain_list":
            # massdns: one token may hold several space/comma-separated
            # names (the create path splits on [\s,;]+); each name is
            # validated on its own line number.
            names = [n.strip().rstrip(".") for n in
                     re.split(r"[\s,;]+", tok) if n.strip()]
            for name in names:
                if not _MASSDNS_NAME_RE.fullmatch(name):
                    rejected.append({"line": lineno, "input": name,
                                     "reason": f"not a valid name: {name!r}"})
                    continue
                try:
                    _enforce_once(name)
                except TargetValidationError as e:
                    # Only "Cannot resolve hostname" is tolerated —
                    # massdns records it as NXDOMAIN evidence.
                    if "Cannot resolve hostname" not in str(e):
                        rejected.append({"line": lineno, "input": name,
                                         "reason": str(e)})
                        continue
                accepted.append(name)
        elif kind in ("domain", "host", "host_list"):
            try:
                _enforce_once(tok)
            except TargetValidationError as e:
                rejected.append({"line": lineno, "input": tok,
                                 "reason": str(e)})
                continue
            accepted.append(tok)
        elif kind == "url":
            reason = _validate_url_line(tok, db=db, cache=_enforce_cache)
            if reason is not None:
                rejected.append({"line": lineno, "input": tok,
                                 "reason": reason})
                continue
            if engine == "ffuf" and "FUZZ" not in tok:
                rejected.append({
                    "line": lineno, "input": tok,
                    "reason": "ffuf URL must contain the FUZZ keyword"})
                continue
            accepted.append(tok)
        elif kind == "url_or_domain":
            if str(mode or "dir").lower() == "dns":
                try:
                    _enforce_once(tok)
                except TargetValidationError as e:
                    rejected.append({"line": lineno, "input": tok,
                                     "reason": str(e)})
                    continue
            else:
                reason = _validate_url_line(tok, db=db, cache=_enforce_cache)
                if reason is not None:
                    rejected.append({"line": lineno, "input": tok,
                                     "reason": reason})
                    continue
            accepted.append(tok)
        else:
            # Fallback: scope rules (same as the Nmap path).
            try:
                _enforce_once(tok)
            except TargetValidationError as e:
                rejected.append({"line": lineno, "input": tok,
                                 "reason": str(e)})
                continue
            accepted.append(tok)
    scope = load_scope(db)
    errors = []
    over_limit = False
    if kind == "targets":
        total_hosts = _ipv4_merged_count(v4_parsed)
        if total_hosts > scope.max_hosts:
            over_limit = True
            errors.append(
                f"Scan would cover {total_hosts} hosts, over the limit of "
                f"{scope.max_hosts} — narrow the targets or raise "
                f"'Max scan hosts' in Settings (admin only)")
    elif kind == "domain_list":
        total_hosts = len(accepted)
        if len(accepted) > _MAX_MASSDNS_NAMES:
            over_limit = True
            errors.append(
                f"massdns takes at most 10,000 names per run "
                f"({len(accepted)} given)")
    else:
        total_hosts = len(accepted)
    allowed = not rejected and not over_limit
    return {"accepted": accepted, "rejected": rejected,
            "total_hosts": total_hosts,
            "requires_public_confirmation": False,
            "allowed": allowed, "errors": errors,
            "over_limit": over_limit}


# --- settings-table access (watchlist_* keys, no migration) -------------

def _setting_rows(db) -> dict:
    try:
        from backend.app.models import Setting
        return {r.key: r.value for r in db.query(Setting).all()}
    except Exception:
        return {}


def _set_setting(db, key: str, value: str) -> None:
    from backend.app.models import Setting
    row = db.query(Setting).filter(Setting.key == key).first()
    if row:
        row.value = value
    else:
        db.add(Setting(key=key, value=value))
    db.commit()


def load_watchlist_config(db) -> dict:
    """Configured watchlist sources + last-fetch metadata (all strings)."""
    rows = _setting_rows(db)
    try:
        last_accepted = int(rows.get("watchlist_last_accepted") or 0)
    except (TypeError, ValueError):
        last_accepted = 0
    try:
        last_rejected = int(rows.get("watchlist_last_rejected") or 0)
    except (TypeError, ValueError):
        last_rejected = 0
    return {
        "url": rows.get("watchlist_url") or "",
        "file_path": rows.get("watchlist_file_path") or "",
        "last_source": rows.get("watchlist_last_source") or "",
        "last_fetched": rows.get("watchlist_last_fetched") or None,
        "last_accepted": last_accepted,
        "last_rejected": last_rejected,
        "last_error": rows.get("watchlist_last_error") or "",
    }


def cached_watchlist_targets(db) -> list[str]:
    """Last successfully validated accepted watchlist targets (cache)."""
    rows = _setting_rows(db)
    try:
        parsed = json.loads(rows.get("watchlist_last_targets") or "[]")
    except (TypeError, ValueError):
        return []
    if not isinstance(parsed, list):
        return []
    return [str(t) for t in parsed if isinstance(t, str) and t.strip()]


def watchlist_targets_in(targets, db) -> list[str]:
    """Which of `targets` are in the last fetched watchlist (audit use)."""
    cached = set(cached_watchlist_targets(db))
    return [t for t in (targets or []) if t in cached]


def _record_fetch(db, *, source: str, accepted: list[str],
                  rejected_count: int, error: str = "") -> None:
    """Store last-fetch metadata + the accepted-targets cache.

    On failure the previous accepted cache is KEPT (a failed fetch
    must not wipe the last good list), but the error is recorded.
    Contents are never written to logs — only counts live here.
    """
    _set_setting(db, "watchlist_last_fetched",
                 datetime.utcnow().isoformat() + "Z")
    _set_setting(db, "watchlist_last_source", source)
    _set_setting(db, "watchlist_last_accepted", str(len(accepted)))
    _set_setting(db, "watchlist_last_rejected", str(rejected_count))
    _set_setting(db, "watchlist_last_error", error or "")
    if not error:
        _set_setting(db, "watchlist_last_targets",
                     json.dumps(accepted, sort_keys=True))


# --- fetching ------------------------------------------------------------

class _RedirectLimiter(urllib.request.HTTPRedirectHandler):
    """Follow at most MAX_REDIRECTS redirects, http/https only."""

    def __init__(self, max_redirects: int = MAX_REDIRECTS):
        super().__init__()
        self.max_redirects = max_redirects
        self.count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.count += 1
        if self.count > self.max_redirects:
            raise WatchlistError(
                f"Watchlist URL redirected more than {self.max_redirects} times")
        scheme = urllib.parse.urlparse(newurl).scheme.lower()
        if scheme not in ("http", "https"):
            raise WatchlistError(
                f"Watchlist URL redirected to a non-HTTP(S) address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_get(url: str) -> str:
    """GET a URL with the watchlist guards. Separated out so tests can
    stub the network without touching urllib internals."""
    req = urllib.request.Request(url, headers={"User-Agent": "MosNIC-watchlist/1.0"})
    opener = urllib.request.build_opener(_RedirectLimiter())
    try:
        with opener.open(req, timeout=FETCH_TIMEOUT_SECONDS) as resp:
            if urllib.parse.urlparse(resp.geturl()).scheme.lower() not in ("http", "https"):
                raise WatchlistError("Watchlist URL resolved to a non-HTTP(S) address")
            raw = resp.read(MAX_WATCHLIST_BYTES + 1)
    except WatchlistError:
        raise
    except urllib.error.HTTPError as e:
        raise WatchlistError(f"Watchlist URL returned HTTP {e.code}") from e
    except urllib.error.URLError as e:
        raise WatchlistError(f"Could not fetch watchlist URL: {e.reason}") from e
    except TimeoutError as e:
        raise WatchlistError(
            f"Watchlist fetch timed out after {FETCH_TIMEOUT_SECONDS}s") from e
    except OSError as e:
        raise WatchlistError(f"Could not fetch watchlist URL: {e}") from e
    if len(raw) > MAX_WATCHLIST_BYTES:
        raise WatchlistError("Watchlist is larger than the 1 MB limit")
    return raw.decode("utf-8", errors="replace")


def _read_local_file(path: str) -> str:
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_WATCHLIST_BYTES + 1)
    except FileNotFoundError as e:
        raise WatchlistError(f"Watchlist file not found: {path}") from e
    except OSError as e:
        raise WatchlistError(f"Could not read watchlist file: {e}") from e
    if len(raw) > MAX_WATCHLIST_BYTES:
        raise WatchlistError("Watchlist file is larger than the 1 MB limit")
    return raw.decode("utf-8", errors="replace")


def fetch_watchlist_text(db, *, source: str = "auto") -> tuple[str, str]:
    """Fetch the configured watchlist; returns (text, source_used).

    source: "auto" (URL if set, else file), "url", or "file".
    Raises WatchlistError with a plain-language reason on any failure.
    """
    cfg = load_watchlist_config(db)
    if source not in ("auto", "url", "file"):
        raise WatchlistError("source must be 'auto', 'url' or 'file'")
    if source in ("auto", "url") and cfg["url"]:
        url = cfg["url"]
        scheme = urllib.parse.urlparse(url).scheme.lower()
        if scheme not in ("http", "https"):
            raise WatchlistError(
                "Watchlist URL must start with http:// or https://")
        return _http_get(url), "url"
    if source in ("auto", "file") and cfg["file_path"]:
        return _read_local_file(cfg["file_path"]), "file"
    if source == "url":
        raise WatchlistError("No watchlist URL is configured")
    if source == "file":
        raise WatchlistError("No watchlist file path is configured")
    raise WatchlistError(
        "No watchlist is configured — set a watchlist URL or a local "
        "file path in Settings first")


def refresh_watchlist(db, *, user=None, role=None,
                      public_confirmed: bool = False,
                      source: str = "auto") -> dict:
    """Fetch + validate the watchlist; cache the result; return the
    shared result shape plus ``source`` / ``fetched_at`` / ``success``.

    On fetch failure the exception is a WatchlistError AND the failure
    is recorded in the last-fetch metadata (so the UI can show it);
    the caller turns it into a loud 502 — never a silent empty list.
    """
    text, used_source = fetch_watchlist_text(db, source=source)
    result = validate_target_text(text, user=user, role=role,
                                  public_confirmed=public_confirmed, db=db)
    _record_fetch(db, source=used_source, accepted=result["accepted"],
                  rejected_count=len(result["rejected"]))
    result["source"] = used_source
    result["fetched_at"] = load_watchlist_config(db)["last_fetched"]
    result["success"] = True
    return result


def record_fetch_failure(db, *, source: str, error: str) -> None:
    """Record a failed fetch in the last-fetch metadata (counts kept
    from the last good fetch; the accepted-targets cache is untouched)."""
    cfg = load_watchlist_config(db)
    _record_fetch(db, source=source or cfg["last_source"] or "auto",
                  accepted=cached_watchlist_targets(db),
                  rejected_count=cfg["last_rejected"], error=error)
