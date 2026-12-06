"""Config normalisation (1.29.0, config-drift-brief.md §6.1).

Pure functions — no DB, no network — unit-testable without a device.

Every strip-list entry may only remove something that is NOT a
configuration decision. If a line could be a decision (a rule, a
user, a VLAN, an NTP server), it is never stripped. When in doubt,
do not strip it; the first false alarm is fixed by adding a
NARROWER regex, never by broadening an existing one.

Every strip-list change bumps NORMALISER_VERSION, recorded on each
device_configs row, so a hash computed under an old strip-list is
never compared to one computed under a new one — after a strip-list
change the next night re-baselines last_known_good for affected
devices and says so in the run note, instead of reporting a flood
of false drift.
"""
from __future__ import annotations

import hashlib
import json
import re

NORMALISER_VERSION = 1

# Common volatile patterns (every SSH family): timestamps, uptime,
# byte counts, build/compile dates in banners, DHCP lease lines,
# crypto PKI certificate bodies (the cert PRESENCE is scored
# separately; the base64 body changes on renewal and is not a
# config decision), session counters.
_COMMON_STRIP: list[tuple[str, str]] = [
    (r"^! Last configuration change at .*$", "IOS 'last change' timestamp"),
    (r"^! NVRAM config last updated .*$", "IOS NVRAM timestamp"),
    (r"^! Current configuration : \d+ bytes$", "IOS byte count"),
    (r"^Current configuration : \d+ bytes$", "IOS byte count (no bang)"),
    (r"^! uptime is .*$", "uptime line"),
    (r"^!+ *$", "bare bang separators"),
    (r"^# Last commit: .*$", "Junos last-commit timestamp"),
    (r"^#.*by RouterOS .*", "MikroTik export header date"),
    (r"^#config-version=.*$", "FortiOS config version stamp"),
    (r"^#build.*$", "FortiOS build stamp"),
    (r"^!.*\d{4}-\d{2}-\d{2}.*$", "dated banner/comment line"),
]

# Per-family additions. OPNsense config.xml: <revision> /
# <last_change> elements are stripped from the XML before hashing;
# the CONTENT of the rules is never stripped.
_FAMILY_STRIP: dict[str, list[tuple[str, str]]] = {
    "cisco_ios": [],
    "cisco_nxos": [],
    "juniper_junos": [],
    "arista_eos": [],
    "aruba": [],
    "dell_os10": [],
    "extreme": [],
    "netgear": [],
    "mikrotik": [],
    "opnsense": [
        (r"<revision>\d+</revision>", "OPNsense config revision counter"),
        (r"<last_change>\d+</last_change>", "OPNsense last-change timestamp"),
        (r"<revision>.*?</revision>", "OPNsense config revision (any form)"),
    ],
    "pfsense": [
        (r"<revision>\d+</revision>", "pfSense config revision counter"),
        (r"<last_change>\d+</last_change>", "pfSense last-change timestamp"),
    ],
    "panos": [],
    "fortios": [],
    "asa": [],
    "srx": [],
    "checkpoint": [],
    "sophos": [],
    "sonicwall": [],
    "watchguard": [],
    "meraki": [],
    "omada": [],
    "unifi": [],
    "wlc": [],
    "aruba_central": [],
    "mist": [],
    "catalyst_center": [],
    "ruckus": [],
}

# Volatile fields for API/JSON collectors (structural strip-list,
# not regexes — §3.5): dropped before canonicalisation. Firmware
# currentVersion is kept as a FIELD but does not by itself create a
# drift finding (§6.2 — handled by the scorer, not the strip-list).
JSON_VOLATILE_FIELDS = {"lastReportedAt", "lastSeen", "last_seen", "last_reported_at"}

# Lines that, on their own, mean "firmware/version changed" and
# nothing else (§6.2 — an info finding, never scored as a config
# change). A diff whose every changed line matches one of these is
# version-only.
_VERSION_LINE_PATTERNS = [
    re.compile(r"(?i)\bversion\s+\d+[\w.+-]*\b"),
    re.compile(r"(?i)\b(firmware|software|system image|ios|nx-os|eos|junos)\b.*\b\d+\.\d+"),
    re.compile(r"<version>.*?</version>", re.IGNORECASE),
    re.compile(r"(?i)\"currentVersion\"\s*:\s*\"[^\"]+\""),
]

# Secret-value patterns for masking (§6.5). The FIELD NAME stays
# visible so the diff shows WHICH thing changed; only the value is
# replaced. Never the value itself — not in a diff, a summary, a
# notification, a log or a report.
_SECRET_LINE_PATTERNS: list[tuple[re.Pattern, str]] = [
    # Cisco-style: snmp-server community <value> [RO|RW]
    (re.compile(r"(?i)(snmp-server community\s+)\S+"), r"\1***"),
    (re.compile(r"(?i)(snmp-server host\s+\S+\s+)\S+"), r"\1***"),
    # username <name> password/secret <value> / enable password/secret
    (re.compile(r"(?i)((?:username\s+\S+\s+)?(?:password|secret)\s+(?:\d+\s+)?)\S+"), r"\1***"),
    (re.compile(r"(?i)(enable\s+(?:password|secret)\s+(?:\d+\s+)?)\S+"), r"\1***"),
    # crypto / key material
    (re.compile(r"(?i)(crypto key.*?\s)\S{8,}"), r"\1***"),
    (re.compile(r"(?i)(wpa-psk|psk|pre-shared-key|shared-secret)\s+\"?[^\s\"]+\"?"), r"\1 ***"),
    # Junos set-form secrets
    (re.compile(r"(?i)(set system (?:login user \S+ authentication (?:plain-text-password|encrypted-password)|root-authentication encrypted-password)\s+)\S+"), r"\1***"),
    # XML (OPNsense/pfSense config.xml): <password>, <secret>, <psk>, <community>, <apikey>, <key>
    (re.compile(r"(?i)(<(?:password|secret|psk|community|apikey|api_key|key|private-key)>)[^<]*(</(?:password|secret|psk|community|apikey|api_key|key|private-key)>)"), r"\1***\2"),
    # JSON API collectors: "key": "value" for known secret fields
    (re.compile(r"(?i)(\"?(?:api[_-]?key|secret|psk|password|token|community)\"?\s*:\s*\")[^\"]*(\")"), r"\1***\2"),
    # Generic: key = value / key: value for secret-ish keys
    (re.compile(r"(?i)((?:secret|password|psk|community|api[_-]?key|token)\s*[=:]\s*)\S+"), r"\1***"),
]

# A line that is ONLY a certificate body (base64 block) — stripped
# as a block by _strip_cert_bodies, not by the line strip-list.
_CERT_BLOCK_START = re.compile(r"(?i)^\s*(crypto pki certificate chain|certificate\b.*begin certificate)\b")


def _strip_cert_bodies(lines: list[str]) -> list[str]:
    """Drop `crypto pki certificate chain` blocks (the cert body
    changes on renewal; presence is scored separately)."""
    out: list[str] = []
    in_cert = False
    for line in lines:
        if _CERT_BLOCK_START.search(line):
            in_cert = True
            out.append(line.split()[0] + " <certificate body stripped>")
            continue
        if in_cert:
            stripped = line.strip()
            if stripped.lower().startswith(("quit", "exit", "!", "crypto pki")) or not stripped:
                in_cert = False
                if stripped.lower().startswith(("quit", "exit")):
                    continue
                out.append(line)
                continue
            # Base64 body line (or the "certificate" header) — drop.
            if re.fullmatch(r"[A-Za-z0-9+/=]+", stripped) or "certificate" in stripped.lower():
                continue
            in_cert = False
            out.append(line)
            continue
        out.append(line)
    return out


def strip_patterns_for(family: str) -> list[tuple[str, str]]:
    """The full strip-list for a family: common + per-family."""
    return list(_COMMON_STRIP) + list(_FAMILY_STRIP.get(family or "", []))


def normalise(raw: str | None, family: str) -> tuple[str, str]:
    """Apply the family's strip-list and hash the result.

    Returns (clean_text, sha256_hex). Line endings are normalised,
    trailing whitespace stripped, blank lines dropped (a blank line
    is not a configuration decision), and line ORDER is preserved —
    a reordered config is a different config.
    """
    if raw is None:
        raw = ""
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    patterns = [(re.compile(p), why) for p, why in strip_patterns_for(family)]
    kept: list[str] = []
    for line in lines:
        line = line.rstrip()
        if not line.strip():
            continue
        if any(p.search(line) for p, _why in patterns):
            continue
        kept.append(line)
    kept = _strip_cert_bodies(kept)
    clean = "\n".join(kept) + ("\n" if kept else "")
    digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()
    return clean, digest


def _canonical_json(obj) -> object:
    """Sort keys, sort lists by a stable id, drop volatile fields."""
    if isinstance(obj, dict):
        return {k: _canonical_json(v) for k, v in sorted(obj.items())
                if k not in JSON_VOLATILE_FIELDS}
    if isinstance(obj, list):
        items = [_canonical_json(v) for v in obj]
        try:
            return sorted(items, key=lambda v: json.dumps(v, sort_keys=True))
        except TypeError:
            return items
    return obj


def normalise_json(raw: str | None) -> tuple[str, str]:
    """Canonicalise an API collector's JSON (the §3.5 pattern):
    sort keys, sort lists by stable id, drop volatile fields, hash
    the canonical JSON. Returns (canonical_text, sha256_hex)."""
    if not raw:
        return "", hashlib.sha256(b"").hexdigest()
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        # Not JSON — fall back to the text normaliser (a hash change
        # still means "something changed"; the scorer caps it).
        return normalise(raw, "meraki")
    canonical = json.dumps(_canonical_json(parsed), sort_keys=True, indent=2)
    return canonical, hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def mask_secrets(text: str | None) -> str:
    """Mask secret VALUES in a config/diff for display (§6.5). The
    field name stays so the reader sees WHICH thing changed; the
    value is replaced with ***. Safe to call on already-masked text
    (idempotent)."""
    if not text:
        return ""
    out = text
    for pattern, repl in _SECRET_LINE_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def is_version_only_diff(old_clean: str, new_clean: str) -> bool:
    """True when every changed line in the diff is a firmware/version
    line (§6.2) — the change is version-only, an info finding, never
    scored as a config change."""
    import difflib
    # The unified-diff header lines (---/+++/@@) also start with
    # -/+/-, so they must be skipped — they are not changed lines
    # (a pure version change was wrongly judged "not version-only"
    # because the headers never match a version pattern).
    changed = [l[1:] for l in difflib.unified_diff(
        old_clean.splitlines(), new_clean.splitlines(), lineterm="")
        if l[:1] in ("+", "-") and not l.startswith(("---", "+++", "@@"))]
    if not changed:
        return False
    return all(any(p.search(line) for p in _VERSION_LINE_PATTERNS) for line in changed)


def unified_diff(old_clean: str, new_clean: str,
                 from_label: str = "baseline", to_label: str = "current") -> str:
    """The line diff the user reads (unified diff, clean old vs
    clean new). Secret-masked (§6.5) — the diff is stored and shown
    as-is, so masking here (idempotent with the API's mask) is the
    only safe default; a raw unified_diff would leak the secret
    value on every changed line that carries one."""
    import difflib
    raw = "".join(difflib.unified_diff(
        old_clean.splitlines(keepends=True),
        new_clean.splitlines(keepends=True),
        fromfile=from_label, tofile=to_label))
    return mask_secrets(raw)
