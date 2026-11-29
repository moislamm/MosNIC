"""Metasploit tier policy + confirmation gate — the server-side
enforcement point the Metasploit runner MUST call before running
anything.

This module is deliberately dependency-free (stdlib only, no backend
or scanner imports) so both the API schemas (backend/app/schemas.py,
which 422s invalid requests) and the scan pipeline
(scanner/nmap_runner.py, defence in depth at execution time) can use
the same rules without import cycles.

THREE TIERS (server-side, not UI labels):
- 'check' — auxiliary scanner/check modules ONLY. No exploit module,
  no payload, no post module, no session. Default.
- 'prove' — auxiliary + exploit modules, but only non-destructive
  ones; payloads are allowed ONLY as the vehicle for a session that
  proves the exploit worked. No post-exploitation gathering, no data
  destruction. Sessions permitted, and a session opening is the proof
  a finding records (finding.session_id + metasploit_sessions row).
- 'full' — full exploitation: auxiliary + exploit + payload + post
  modules, including post-exploitation gathering.

Module classification is by msf module path prefix:
  auxiliary/... -> 'auxiliary'   exploit/... -> 'exploit'
  payload/... or single/... -> 'payload'   post/... -> 'post'
Anything else is rejected as unknown — the runner must never run a
module it cannot classify. NOTE: kind-level enforcement cannot tell
a destructive exploit from a safe one. The Metasploit worker MUST
also maintain a per-tier module ALLOWLIST (only named, reviewed,
non-destructive modules for 'prove'; 'full' still excludes data-
destruction modules) and call check_module_allowed() for every module
before invoking msfconsole/msfrpc. This function is the gate; the
allowlist is the list it gates against.

CONFIRMATION GATE:
- 'check' needs no confirmation.
- 'prove' and 'full' REQUIRE metasploit_confirmed=True AND
  metasploit_confirm_target naming one of the scan's targets (exact
  string match, or an IP contained in a target CIDR). The API rejects
  (422) anything else; the pipeline re-validates at run time.

HARD SCOPE RULE (unchanged): only the user's own LAN under the same
allowlist as Nmap (ALLOWED_TARGET_NETWORKS, RFC1918 by default).
validate_metasploit_targets() re-validates every target with
scanner.nmap_runner.validate_targets BEFORE any msf call — the runner
must call it, exactly like the Nuclei/ZAP stages do.
"""
from __future__ import annotations

import ipaddress

METASPLOIT_MODES = ("check", "prove", "full")

# Module kind -> tiers allowed to run it. 'payload' is allowed in
# 'prove' ONLY as the session vehicle for a permitted exploit (see
# module docstring); 'post' is 'full' only.
_ALLOWED_KINDS = {
    "check": frozenset({"auxiliary"}),
    "prove": frozenset({"auxiliary", "exploit", "payload"}),
    "full": frozenset({"auxiliary", "exploit", "payload", "post"}),
}

# Destructive module-name fragments that are NEVER allowed in 'prove',
# even for an exploit kind — data destruction is not proof. 'full'
# still excludes them: destroying user data is never a scan outcome.
# (The Metasploit worker's allowlist is the primary control; this is
# a backstop for obviously destructive module paths.)
_DESTRUCTIVE_FRAGMENTS = ("wipe", "destroy", "delete", "format", "ransom",
                          "kill_disk", "disk_wipe")


def module_kind(module: str) -> str:
    """Classify an msf module path into a kind. Raises ValueError for
    anything unclassifiable — unclassified modules must never run."""
    if not isinstance(module, str) or not module.strip():
        raise ValueError("Metasploit module must be a non-empty string")
    m = module.strip().lower()
    if m.startswith("auxiliary/"):
        return "auxiliary"
    if m.startswith("exploit/"):
        return "exploit"
    if m.startswith("post/"):
        return "post"
    if m.startswith("payload/") or m.startswith("single/"):
        return "payload"
    raise ValueError(f"Cannot classify Metasploit module: {module!r} "
                     "(expected auxiliary/ | exploit/ | post/ | payload/)")


def check_module_allowed(mode: str, module: str) -> str:
    """Enforcement point: returns the module kind if this tier may run
    this module, else raises ValueError. The Metasploit runner MUST
    call this for EVERY module (and every payload) before invoking
    msfconsole/msfrpc, after its own per-tier allowlist check."""
    if mode not in METASPLOIT_MODES:
        raise ValueError(f"metasploit_mode must be one of {sorted(METASPLOIT_MODES)}")
    kind = module_kind(module)
    if kind not in _ALLOWED_KINDS[mode]:
        raise ValueError(
            f"Metasploit module {module!r} (kind {kind!r}) is not allowed "
            f"in mode {mode!r} (allowed kinds: {sorted(_ALLOWED_KINDS[mode])})")
    lowered = module.lower()
    if any(frag in lowered for frag in _DESTRUCTIVE_FRAGMENTS):
        raise ValueError(
            f"Metasploit module {module!r} looks destructive and is never "
            "allowed as a scan module")
    return kind


def confirm_target_matches(confirm_target: str | None, targets: list[str]) -> bool:
    """True when the confirmation names one of the scan's targets:
    exact string match, or an IP contained in a target CIDR/network."""
    if not confirm_target or not targets:
        return False
    ct = confirm_target.strip()
    if ct in [str(t).strip() for t in targets]:
        return True
    try:
        addr = ipaddress.ip_address(ct)
    except ValueError:
        return False
    for t in targets:
        try:
            if addr in ipaddress.ip_network(str(t).strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def validate_metasploit_request(*, mode: str, confirmed: bool,
                                confirm_target: str | None,
                                targets: list[str],
                                metasploit_checks: bool) -> None:
    """Validate a Metasploit request (API + pipeline share this).
    Raises ValueError with a human-readable message on any violation:
    unknown mode; prove/full without metasploit_checks; prove/full
    without an explicit confirmation naming a target."""
    if not metasploit_checks:
        if mode not in METASPLOIT_MODES:
            raise ValueError(
                f"metasploit_mode must be one of {sorted(METASPLOIT_MODES)}")
        if mode in ("prove", "full"):
            raise ValueError(
                f"metasploit_mode {mode!r} requires metasploit_checks=true")
        return
    if mode not in METASPLOIT_MODES:
        raise ValueError(
            f"metasploit_mode must be one of {sorted(METASPLOIT_MODES)}")
    if mode in ("prove", "full"):
        if not confirmed:
            raise ValueError(
                f"metasploit_mode {mode!r} requires explicit confirmation "
                "(metasploit_confirmed=true) — exploitation is opt-in")
        if not confirm_target or not confirm_target.strip():
            raise ValueError(
                f"metasploit_mode {mode!r} requires metasploit_confirm_target "
                "naming the target you confirmed")
        if not confirm_target_matches(confirm_target, targets or []):
            raise ValueError(
                f"metasploit_confirm_target {confirm_target!r} does not match "
                f"the scan targets {targets!r} — confirm the exact target")
