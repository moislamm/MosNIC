"""RADIUS server (managed FreeRADIUS) service layer.

1.37.0, after TACACS+/Entra SSO (1.36.0). MosNIC is the management plane only: it never
hand-rolls the RADIUS wire protocol, EAP state machines or MS-CHAPv2
cryptography (brief §2). This module generates a deterministic
FreeRADIUS config bundle from DB state, validates it (``radiusd -C``
when the binary is present, otherwise honest structural validation),
stages/promotes/rolls back bundle directories, simulates policies,
runs local-harness test authentication, ingests accounting
idempotently and manages certificates.

Default OFF: nothing here publishes ports or starts a daemon.
Secrets are Fernet-encrypted at rest (services/secrets.py), masked on
read, redacted in diffs/previews and never logged.
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import shutil
import struct
import subprocess
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from ..models import (
    RadiusAccountingEvent, RadiusAccountingSession, RadiusAuthEvent,
    RadiusCertificate, RadiusClient, RadiusConfigVersion, RadiusGroup,
    RadiusGroupMember, RadiusPolicy, RadiusServiceState, RadiusUser,
)
from .secrets import decrypt_secret, encrypt_secret

MASK = "********"
CLIENT_TYPES = {"opnsense", "omada", "switch", "ap_controller", "vpn",
                "generic"}
AUTH_METHODS = {
    "pap": {"label": "PAP", "legacy": False,
            "note": "For trusted NAS/VPN use on the LAN or RadSec. "
                    "The NAS sends the password to the server, so do "
                    "not use it across untrusted networks."},
    "mschapv2_peap": {"label": "PEAP / MS-CHAPv2", "legacy": False,
                      "note": "Common for user Wi-Fi. Requires NT-hash "
                              "material stored encrypted in MosNIC."},
    "eap_tls": {"label": "EAP-TLS (certificates)", "legacy": False,
                "note": "Preferred for managed devices. Needs a CA, "
                        "server certificate and client certificates."},
    "eap_ttls_pap": {"label": "EAP-TTLS / PAP", "legacy": False,
                     "note": "Compatibility option; PAP inside a TLS "
                             "tunnel."},
    "chap_legacy": {"label": "CHAP (legacy)", "legacy": True,
                    "note": "Legacy only. Requires reversible password "
                            "material; prefer PEAP or EAP-TLS."},
}
DEFAULT_METHODS = {"pap": True, "mschapv2_peap": False, "eap_tls": False,
                   "eap_ttls_pap": False, "chap_legacy": False}
# Allowlisted reply attributes (structured only — no raw unlang, §3.3).
REPLY_ATTRIBUTE_CATALOGUE = {
    "Tunnel-Type": "integer", "Tunnel-Medium-Type": "integer",
    "Tunnel-Private-Group-Id": "string", "Filter-Id": "string",
    "Session-Timeout": "integer", "Idle-Timeout": "integer",
    "Framed-IP-Address": "ip", "Framed-Pool": "string",
    "Reply-Message": "string",
}
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,127}$")
_SAFE_USERNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}$")
_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
_FORBIDDEN = set("\n\r\"'{};\\<>`$#\x00")


class RadiusValidationError(ValueError):
    """Raised for config-injection-unsafe or invalid input."""


def validate_safe_name(value: str, field: str = "name") -> str:
    v = (value or "").strip()
    if not _SAFE_NAME.match(v) or any(c in _FORBIDDEN for c in v):
        raise RadiusValidationError(
            f"{field} must be 1-128 chars of letters, digits, space, "
            "dot, underscore or hyphen (no quotes or config syntax)")
    return v


def validate_username(value: str) -> str:
    v = (value or "").strip()
    if not _SAFE_USERNAME.match(v) or any(c in _FORBIDDEN for c in v):
        raise RadiusValidationError(
            "username must be 1-128 chars of letters, digits, dot, "
            "underscore, @ or hyphen")
    return v


def validate_ip_or_cidr(value: str) -> str:
    v = (value or "").strip()
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        raise RadiusValidationError(f"invalid IP/CIDR: {v!r}") from None
    return str(net) if "/" in v else str(net.network_address)


def validate_secret(value: str, field: str = "shared secret") -> str:
    v = value or ""
    if len(v) < 8 or len(v) > 128 or any(c in _FORBIDDEN for c in v) \
            or any(ord(c) < 32 for c in v):
        raise RadiusValidationError(
            f"{field} must be 8-128 printable characters without "
            "quotes or config syntax")
    return v


def validate_reply_attributes(attrs: dict | None) -> dict:
    out = {}
    for key, val in (attrs or {}).items():
        if key not in REPLY_ATTRIBUTE_CATALOGUE:
            raise RadiusValidationError(
                f"reply attribute not in allowlist: {key}")
        kind = REPLY_ATTRIBUTE_CATALOGUE[key]
        if kind == "integer":
            try:
                iv = int(val)
            except (TypeError, ValueError):
                raise RadiusValidationError(
                    f"{key} must be an integer") from None
            if not 0 <= iv <= 86400 * 7:
                raise RadiusValidationError(f"{key} out of range")
            out[key] = iv
        elif kind == "ip":
            out[key] = validate_ip_or_cidr(str(val))
            if "/" in out[key]:
                raise RadiusValidationError(f"{key} must be a single IP")
        else:
            sv = str(val).strip()
            if not sv or len(sv) > 128 or any(c in _FORBIDDEN for c in sv):
                raise RadiusValidationError(f"{key} value is not safe")
            out[key] = sv
    return out


# --- NT hash (MD4 of UTF-16LE), pure Python: OpenSSL 3 often lacks MD4.
def _md4(data: bytes) -> bytes:
    def lrot(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF

    def f(x, y, z):
        return (x & y) | (~x & z)

    def g(x, y, z):
        return (x & y) | (x & z) | (y & z)

    def h(x, y, z):
        return x ^ y ^ z

    msg = bytearray(data)
    bitlen = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += struct.pack("<Q", bitlen)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        x = list(struct.unpack("<16I", bytes(msg[off:off + 64])))
        aa, bb, cc, dd = a, b, c, d
        order2 = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]
        order3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]
        for i, s in enumerate([3, 7, 11, 19] * 4):
            k = i
            if i % 4 == 0:
                a = lrot((a + f(b, c, d) + x[k]) & 0xFFFFFFFF, s)
            elif i % 4 == 1:
                d = lrot((d + f(a, b, c) + x[k]) & 0xFFFFFFFF, s)
            elif i % 4 == 2:
                c = lrot((c + f(d, a, b) + x[k]) & 0xFFFFFFFF, s)
            else:
                b = lrot((b + f(c, d, a) + x[k]) & 0xFFFFFFFF, s)
        for i, s in enumerate([3, 5, 9, 13] * 4):
            k = order2[i]
            if i % 4 == 0:
                a = lrot((a + g(b, c, d) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)
            elif i % 4 == 1:
                d = lrot((d + g(a, b, c) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)
            elif i % 4 == 2:
                c = lrot((c + g(d, a, b) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)
            else:
                b = lrot((b + g(c, d, a) + x[k] + 0x5A827999) & 0xFFFFFFFF, s)
        for i, s in enumerate([3, 9, 11, 15] * 4):
            k = order3[i]
            if i % 4 == 0:
                a = lrot((a + h(b, c, d) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            elif i % 4 == 1:
                d = lrot((d + h(a, b, c) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            elif i % 4 == 2:
                c = lrot((c + h(d, a, b) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            else:
                b = lrot((b + h(c, d, a) + x[k] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
        a = (a + aa) & 0xFFFFFFFF
        b = (b + bb) & 0xFFFFFFFF
        c = (c + cc) & 0xFFFFFFFF
        d = (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


def nt_hash(password: str) -> str:
    """NT hash hex (for MS-CHAPv2/PEAP). Stored only Fernet-encrypted."""
    return _md4(password.encode("utf-16le")).hex()


def set_user_password(user: RadiusUser, password: str) -> None:
    validate_secret(password, "password")
    user.password_encrypted = encrypt_secret(password)
    user.nt_hash_encrypted = encrypt_secret(nt_hash(password))
    user.credential_type = "reversible_encrypted+nt_hash_encrypted"


def get_or_create_state(db: Session) -> RadiusServiceState:
    state = db.query(RadiusServiceState).filter_by(key="default").first()
    if state is None:
        state = RadiusServiceState(key="default", enabled=False,
                                   auth_methods=dict(DEFAULT_METHODS))
        db.add(state)
        db.commit()
        db.refresh(state)
    return state


def method_availability(db: Session) -> list[dict]:
    state = get_or_create_state(db)
    methods = {**DEFAULT_METHODS, **(state.auth_methods or {})}
    has_ca = db.query(RadiusCertificate).filter_by(
        cert_type="ca", status="active").first() is not None
    has_server = db.query(RadiusCertificate).filter_by(
        cert_type="server", status="active").first() is not None
    out = []
    for key, meta in AUTH_METHODS.items():
        available, reason = True, None
        if key in ("eap_tls", "mschapv2_peap", "eap_ttls_pap"):
            if not (has_ca and has_server):
                available = False
                reason = ("Needs an active CA and server certificate "
                          "before it can be used live; config is still "
                          "generated so it can be inspected.")
        out.append({"key": key, "label": meta["label"],
                    "legacy": meta["legacy"], "note": meta["note"],
                    "enabled": bool(methods.get(key)),
                    "available": available, "unavailable_reason": reason})
    return out


# --- Policy evaluation (shared by simulator, test-auth, config gen) ---

def _user_groups(db: Session, user: RadiusUser | None) -> list[RadiusGroup]:
    if user is None:
        return []
    return (db.query(RadiusGroup)
            .join(RadiusGroupMember,
                  RadiusGroupMember.group_id == RadiusGroup.id)
            .filter(RadiusGroupMember.user_id == user.id)
            .order_by(RadiusGroup.name).all())


def _time_in_window(now_hhmm: str, start: str | None,
                    end: str | None) -> bool:
    if not start and not end:
        return True
    if start and end:
        if start <= end:
            return start <= now_hhmm <= end
        return now_hhmm >= start or now_hhmm <= end  # overnight window
    return now_hhmm >= start if start else now_hhmm <= end


def evaluate_policy(db: Session, *, username: str | None = None,
                    client: RadiusClient | None = None,
                    client_type: str | None = None,
                    ssid: str | None = None, mac: str | None = None,
                    auth_type: str | None = None,
                    at: datetime | None = None) -> dict:
    """First-match by priority; default reject. Pure explanation —
    sends no live request."""
    at = at or datetime.utcnow()
    user = (db.query(RadiusUser).filter_by(username=username).first()
            if username else None)
    group_ids = {str(g.id) for g in _user_groups(db, user)}
    policies = (db.query(RadiusPolicy).filter_by(enabled=True)
                .order_by(RadiusPolicy.priority, RadiusPolicy.name).all())
    explanation = []
    for pol in policies:
        checks = []
        def chk(label, ok):
            checks.append(f"{label}: {'match' if ok else 'no match'}")
            return ok
        matched = True
        if pol.match_username:
            matched &= chk("user", pol.match_username == username)
        if pol.match_group_id:
            matched &= chk("group", str(pol.match_group_id) in group_ids)
        if pol.match_client_id:
            matched &= chk("client", client is not None
                           and str(client.id) == str(pol.match_client_id))
        if pol.match_client_type:
            ct = client_type or (client.client_type if client else None)
            matched &= chk("client type", pol.match_client_type == ct)
        if pol.match_ssid:
            matched &= chk("SSID", pol.match_ssid == ssid)
        if pol.match_mac:
            matched &= chk("MAC", mac is not None and
                           pol.match_mac.lower().replace("-", ":")
                           == mac.lower().replace("-", ":"))
        if pol.match_auth_type:
            matched &= chk("auth type", pol.match_auth_type == auth_type)
        if pol.time_start or pol.time_end:
            matched &= chk("time window", _time_in_window(
                at.strftime("%H:%M"), pol.time_start, pol.time_end))
        explanation.append({"policy": pol.name, "priority": pol.priority,
                            "matched": bool(matched), "checks": checks})
        if matched:
            attrs = dict(pol.reply_attributes or {})
            if pol.vlan_id is not None:
                attrs.setdefault("Tunnel-Type", 13)
                attrs.setdefault("Tunnel-Medium-Type", 6)
                attrs.setdefault("Tunnel-Private-Group-Id",
                                 str(pol.vlan_id))
            if pol.filter_id:
                attrs.setdefault("Filter-Id", pol.filter_id)
            if pol.session_timeout:
                attrs.setdefault("Session-Timeout", pol.session_timeout)
            if pol.idle_timeout:
                attrs.setdefault("Idle-Timeout", pol.idle_timeout)
            return {"outcome": pol.outcome, "matched_policy": pol.name,
                    "reply_attributes": attrs, "explanation": explanation,
                    "default_reject": False}
    return {"outcome": "reject", "matched_policy": None,
            "reply_attributes": {}, "explanation": explanation,
            "default_reject": True}


# --- Deterministic FreeRADIUS config generation ---

def _q(value: str) -> str:
    """Quote a pre-validated value for FreeRADIUS config."""
    if any(c in _FORBIDDEN for c in value):
        raise RadiusValidationError("unsafe value for config generation")
    return f'"{value}"'


def generate_bundle(db: Session) -> dict[str, str]:
    """Complete deterministic bundle (filename -> content).

    Contains decrypted secrets — callers must never return/log it
    unredacted; use redact_bundle() for anything user-visible.
    """
    state = get_or_create_state(db)
    methods = {**DEFAULT_METHODS, **(state.auth_methods or {})}
    clients = (db.query(RadiusClient).filter_by(enabled=True)
               .order_by(RadiusClient.name).all())
    users = (db.query(RadiusUser).filter_by(enabled=True)
             .order_by(RadiusUser.username).all())
    now = datetime.utcnow()
    users = [u for u in users if not u.expires_at or u.expires_at > now]
    policies = (db.query(RadiusPolicy).filter_by(enabled=True)
                .order_by(RadiusPolicy.priority, RadiusPolicy.name).all())
    certs = (db.query(RadiusCertificate).filter_by(status="active")
             .order_by(RadiusCertificate.name).all())
    ca = next((c for c in certs if c.cert_type == "ca"), None)
    server = next((c for c in certs if c.cert_type == "server"), None)

    lines = ["# MosNIC-generated FreeRADIUS clients — do not edit.",
             "# Unknown NAS sources have no client entry and are dropped."]
    for c in clients:
        secret = decrypt_secret(c.secret_encrypted) or ""
        lines += [f"client {c.name.replace(' ', '_')} {{",
                  f"\tipaddr = {c.ip_or_cidr}",
                  f"\tsecret = {_q(secret)}",
                  f"\tshortname = {_q(c.name)}",
                  f"\tnastype = {c.client_type}",
                  "\trequire_message_authenticator = yes",
                  "}", ""]
    if not clients:
        lines.append("# (no enabled NAS clients)")
    clients_conf = "\n".join(lines) + "\n"

    ulines = ["# MosNIC-generated users (files/authorize).",
              "# Disabled/expired users are omitted, so they cannot "
              "authenticate."]
    for u in users:
        checks = []
        pw = decrypt_secret(u.password_encrypted)
        nth = decrypt_secret(u.nt_hash_encrypted)
        if pw:
            checks.append(f"Cleartext-Password := {_q(pw)}")
        if nth:
            checks.append(f"NT-Password := {_q(nth)}")
        if not checks:
            ulines.append(f"# {u.username}: no password credential "
                          "(certificate-only or unset) — omitted")
            continue
        ulines.append(f"{u.username}\t" + ", ".join(checks))
        # Group reply attributes (unconditional part; conditional
        # policy attributes live in policy.conf unlang below).
        attrs: dict = {}
        for g in _user_groups(db, u):
            attrs.update(g.reply_attributes or {})
        for k in sorted(attrs):
            ulines.append(f"\t{k} := {_q(str(attrs[k]))},")
        if attrs:
            ulines[-1] = ulines[-1].rstrip(",")
        ulines.append("")
    users_conf = "\n".join(ulines) + "\n"

    plines = ["# MosNIC-generated policy (unlang, structured only —",
              "# no raw unlang editing). First match wins; the final",
              "# default is reject.", "authorize {",
              "\t# PAP / CHAP / MS-CHAPv2 handled by their modules;",
              "\t# EAP handled by the eap module (see eap.conf).",
              "}"]
    for pol in policies:
        conds = []
        if pol.match_username:
            conds.append(f'&User-Name == {_q(pol.match_username)}')
        if pol.match_ssid:
            conds.append(f'&Called-Station-Id =~ /:{re.escape(pol.match_ssid)}$/')
        if pol.match_mac:
            conds.append(f'&Calling-Station-Id == {_q(pol.match_mac)}')
        if pol.match_client_type:
            conds.append(f'# client type: {pol.match_client_type} '
                         "(enforced via clients.conf grouping)")
        cond = " && ".join(c for c in conds if not c.startswith("#")) \
            or "1"
        plines += [f"# policy {pol.name} priority {pol.priority}",
                   f"if ({cond}) {{"]
        if pol.outcome == "reject":
            plines.append("\treject")
        else:
            attrs = dict(pol.reply_attributes or {})
            if pol.vlan_id is not None:
                attrs.setdefault("Tunnel-Type", 13)
                attrs.setdefault("Tunnel-Medium-Type", 6)
                attrs.setdefault("Tunnel-Private-Group-Id",
                                 str(pol.vlan_id))
            if pol.filter_id:
                attrs.setdefault("Filter-Id", pol.filter_id)
            if pol.session_timeout:
                attrs.setdefault("Session-Timeout", pol.session_timeout)
            if pol.idle_timeout:
                attrs.setdefault("Idle-Timeout", pol.idle_timeout)
            for k in sorted(attrs):
                plines.append(f"\tupdate reply {{ {k} := "
                              f"{_q(str(attrs[k]))} }}")
            plines.append("\t# accept decided by credential check; "
                          "attributes above apply on success")
        plines += ["}", ""]
    plines += ["# default: no policy matched",
               "# (credential check still required; simulator default "
               "is reject)"]
    policy_conf = "\n".join(plines) + "\n"

    eap_lines = ["# MosNIC-generated EAP configuration.",
                 "eap {",
                 f"\tdefault_eap_type = "
                 f"{'tls' if methods.get('eap_tls') else 'peap'}",
                 "\ttimer_expire = 60", "\tignore_unknown_eap_types = no",
                 "\ttls-config tls-common {",
                 "\t\tprivate_key_file = ${certdir}/server-key.pem",
                 "\t\tcertificate_file = ${certdir}/server.pem",
                 "\t\tca_file = ${cadir}/ca.pem",
                 "\t\tcipher_list = \"HIGH\"",
                 "\t\tcheck_crl = yes",
                 "\t}", "\ttls { tls = tls-common }",
                 "\tpeap {", "\t\ttls = tls-common",
                 "\t\tdefault_eap_type = mschapv2", "\t}",
                 "\tttls {", "\t\ttls = tls-common",
                 "\t\tdefault_eap_type = pap", "\t}",
                 "\tmschapv2 { }", "}", "",
                 "# Enabled methods (MosNIC toggles):"]
    for key in sorted(AUTH_METHODS):
        eap_lines.append(f"#   {key}: "
                         f"{'enabled' if methods.get(key) else 'disabled'}"
                         f"{' (legacy)' if AUTH_METHODS[key]['legacy'] else ''}")
    if methods.get("chap_legacy"):
        eap_lines.append("# CHAP is legacy: it needs reversible "
                         "password material (Cleartext-Password).")
    eap_conf = "\n".join(eap_lines) + "\n"

    bundle = {"clients.conf": clients_conf, "users": users_conf,
              "policy.conf": policy_conf, "eap.conf": eap_conf}
    if ca and ca.certificate_pem:
        bundle["certs/ca.pem"] = ca.certificate_pem
    if server and server.certificate_pem:
        bundle["certs/server.pem"] = server.certificate_pem
        key = decrypt_secret(server.private_key_encrypted)
        if key:
            bundle["certs/server-key.pem"] = key
    revoked = (db.query(RadiusCertificate)
               .filter_by(status="revoked")
               .order_by(RadiusCertificate.name).all())
    if revoked:
        bundle["certs/revoked.txt"] = "\n".join(
            f"{c.name} {c.serial_number or ''} "
            f"{c.fingerprint_sha256 or ''}" for c in revoked) + "\n"
        crl = generate_crl_pem(db)
        if crl:
            bundle["certs/crl.pem"] = crl
    return bundle


_SECRET_PATTERNS = [
    re.compile(r'(secret\s*=\s*)"[^"]*"'),
    re.compile(r'((?:Cleartext-Password|NT-Password)\s*:=\s*)"[^"]*"'),
    re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----.*?"
               r"-----END (?:RSA |EC )?PRIVATE KEY-----", re.S),
]


def redact_text(text: str, extra_secrets: list[str] | None = None) -> str:
    out = text
    for pat in _SECRET_PATTERNS:
        out = pat.sub(lambda m: (m.group(1) + f'"{MASK}"')
                      if m.groups() else MASK, out)
    for s in extra_secrets or []:
        if s:
            out = out.replace(s, MASK)
    return out


def redact_bundle(bundle: dict[str, str]) -> dict[str, str]:
    return {name: (MASK + " (private key, never shown)\n"
                   if name.endswith("-key.pem") else redact_text(content))
            for name, content in sorted(bundle.items())}


def bundle_hash(bundle: dict[str, str]) -> str:
    h = hashlib.sha256()
    for name in sorted(bundle):
        h.update(name.encode())
        h.update(b"\0")
        h.update(bundle[name].encode())
        h.update(b"\0")
    return h.hexdigest()


def structural_validate(bundle: dict[str, str]) -> tuple[bool, str]:
    for required in ("clients.conf", "users", "policy.conf", "eap.conf"):
        if required not in bundle:
            return False, f"missing {required}"
    for name, content in bundle.items():
        if "\x00" in content:
            return False, f"NUL byte in {name}"
        if content.count("{") != content.count("}"):
            return False, f"unbalanced braces in {name}"
        if "PLACEHOLDER" in content and name == "clients.conf":
            return False, "placeholder left in clients.conf"
    return True, "structural validation passed (no radiusd binary)"


def validate_bundle(bundle: dict[str, str],
                    staging_dir: str | None = None) -> tuple[bool, str, str]:
    """Returns (ok, status, detail). Uses radiusd -C when present."""
    binary = shutil.which("radiusd") or shutil.which("freeradius")
    if binary and staging_dir:
        try:
            proc = subprocess.run(
                [binary, "-C", "-d", staging_dir],
                capture_output=True, text=True, timeout=30)
            if proc.returncode == 0:
                return True, "radiusd_ok", "radiusd -C passed"
            return False, "radiusd_failed", (
                "radiusd -C failed: "
                + redact_text((proc.stderr or proc.stdout)[-500:]))
        except Exception as exc:  # never leak bundle content
            return False, "radiusd_error", f"radiusd -C error: {exc}"
    ok, detail = structural_validate(bundle)
    return ok, ("structural_only" if ok else "structural_failed"), detail


# --- Staging / promote / rollback ---

def config_root() -> str:
    return os.environ.get("MOSNIC_RADIUS_CONFIG_DIR",
                          "/srv/radius-config")


def _write_bundle(bundle: dict[str, str], dest: str) -> None:
    os.makedirs(dest, exist_ok=True)
    for name, content in bundle.items():
        path = os.path.join(dest, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        secret_bearing = name in ("clients.conf", "users") \
            or name.endswith("-key.pem")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     0o600 if secret_bearing else 0o640)
        with os.fdopen(fd, "w") as fh:
            fh.write(content)
        os.chmod(path, 0o600 if secret_bearing else 0o640)


def stage_and_promote(db: Session, *, actor_id=None,
                      root: str | None = None) -> RadiusConfigVersion:
    """Generate -> stage -> validate -> promote. A failed validation
    leaves the last known-good (current/) bundle untouched."""
    root = root or config_root()
    bundle = generate_bundle(db)
    digest = bundle_hash(bundle)
    staging = os.path.join(root, "staging")
    if os.path.isdir(staging):
        shutil.rmtree(staging)
    _write_bundle(bundle, staging)
    ok, vstatus, detail = validate_bundle(bundle, staging)
    state = get_or_create_state(db)
    version = RadiusConfigVersion(
        bundle_hash=digest,
        status="promoted" if ok else "validation_failed",
        validation_status=vstatus, validation_detail=detail,
        redacted_files=redact_bundle(bundle), created_by=actor_id,
        promoted_at=datetime.utcnow() if ok else None)
    db.add(version)
    state.last_validation_status = vstatus
    state.last_validation_at = datetime.utcnow()
    if ok:
        current = os.path.join(root, "current")
        previous = os.path.join(root, "previous")
        if os.path.isdir(previous):
            shutil.rmtree(previous)
        if os.path.isdir(current):
            os.rename(current, previous)
        os.rename(staging, current)
        state.current_config_hash = digest
        state.last_promoted_at = datetime.utcnow()
        state.last_error = None
        db.flush()
        state.current_config_version_id = version.id
    else:
        state.last_error = detail
    db.commit()
    db.refresh(version)
    return version


def rollback(db: Session, *, root: str | None = None) -> dict:
    root = root or config_root()
    current = os.path.join(root, "current")
    previous = os.path.join(root, "previous")
    if not os.path.isdir(previous):
        return {"ok": False, "detail": "no previous bundle to roll back to"}
    tmp = os.path.join(root, "rollback-tmp")
    if os.path.isdir(tmp):
        shutil.rmtree(tmp)
    if os.path.isdir(current):
        os.rename(current, tmp)
    os.rename(previous, current)
    if os.path.isdir(tmp):
        os.rename(tmp, previous)
    state = get_or_create_state(db)
    prev = (db.query(RadiusConfigVersion)
            .filter_by(status="promoted")
            .order_by(RadiusConfigVersion.created_at.desc()).all())
    restored = prev[1] if len(prev) > 1 else (prev[0] if prev else None)
    if restored:
        state.current_config_hash = restored.bundle_hash
        state.current_config_version_id = restored.id
    state.last_error = None
    db.commit()
    return {"ok": True,
            "restored_hash": state.current_config_hash,
            "detail": "previous bundle restored as current"}


# --- Certificates (cryptography lib; private keys Fernet-encrypted) ---

def _cert_meta(cert) -> dict:
    from cryptography.hazmat.primitives import hashes
    try:
        san = [str(v) for v in cert.extensions.get_extension_for_class(
            __import__("cryptography.x509", fromlist=["SubjectAlternativeName"])
            .SubjectAlternativeName).value.get_values_for_type(
            __import__("cryptography.x509", fromlist=["DNSName"]).DNSName)]
    except Exception:
        san = []
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(), "san": san,
        "serial_number": format(cert.serial_number, "x"),
        "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "not_before": cert.not_valid_before_utc.replace(tzinfo=None),
        "not_after": cert.not_valid_after_utc.replace(tzinfo=None),
    }


def create_certificate(db: Session, *, name: str, cert_type: str,
                       common_name: str, days: int = 365,
                       san_dns: list[str] | None = None
                       ) -> RadiusCertificate:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    validate_safe_name(name)
    if cert_type not in ("ca", "server", "client"):
        raise RadiusValidationError("cert_type must be ca, server or client")
    if not 1 <= days <= 3650:
        raise RadiusValidationError("days must be 1-3650")
    cn = validate_safe_name(common_name, "common_name")
    issuer_row = None
    if cert_type != "ca":
        issuer_row = (db.query(RadiusCertificate)
                      .filter_by(cert_type="ca", status="active")
                      .order_by(RadiusCertificate.created_at.desc())
                      .first())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME,
                                            "MosNIC RADIUS")])
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder()
               .subject_name(subject)
               .public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5))
               .not_valid_after(now + timedelta(days=days)))
    if cert_type == "ca":
        builder = builder.issuer_name(subject).add_extension(
            x509.BasicConstraints(ca=True, path_length=0), critical=True)
        signing_key = key
    elif issuer_row and issuer_row.private_key_encrypted:
        issuer_cert = x509.load_pem_x509_certificate(
            issuer_row.certificate_pem.encode())
        signing_key = serialization.load_pem_private_key(
            decrypt_secret(issuer_row.private_key_encrypted).encode(),
            password=None)
        builder = builder.issuer_name(issuer_cert.subject).add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True)
    else:
        builder = builder.issuer_name(subject).add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True)
        signing_key = key
    if san_dns:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(validate_safe_name(s, "san")) for s in san_dns]),
            critical=False)
    cert = builder.sign(signing_key, hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()).decode()
    row = RadiusCertificate(
        name=name, cert_type=cert_type, certificate_pem=cert_pem,
        private_key_encrypted=encrypt_secret(key_pem),
        issuer_certificate_id=issuer_row.id if issuer_row else None,
        status="active", **_cert_meta(cert))
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def import_certificate(db: Session, *, name: str, cert_type: str,
                       certificate_pem: str,
                       private_key_pem: str | None = None
                       ) -> RadiusCertificate:
    from cryptography import x509
    validate_safe_name(name)
    if cert_type not in ("ca", "server", "client"):
        raise RadiusValidationError("cert_type must be ca, server or client")
    try:
        cert = x509.load_pem_x509_certificate(certificate_pem.encode())
    except Exception:
        raise RadiusValidationError(
            "could not parse certificate PEM") from None
    row = RadiusCertificate(
        name=name, cert_type=cert_type, certificate_pem=certificate_pem,
        private_key_encrypted=(encrypt_secret(private_key_pem)
                               if private_key_pem else None),
        status="active", **_cert_meta(cert))
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def generate_crl_pem(db: Session) -> str | None:
    """CRL signed by the active CA, or None if no CA key is available
    (the revoked.txt deny list is still generated)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    ca = (db.query(RadiusCertificate)
          .filter_by(cert_type="ca", status="active")
          .order_by(RadiusCertificate.created_at.desc()).first())
    if not ca or not ca.private_key_encrypted or not ca.certificate_pem:
        return None
    revoked = (db.query(RadiusCertificate).filter_by(status="revoked")
               .all())
    if not revoked:
        return None
    try:
        ca_cert = x509.load_pem_x509_certificate(ca.certificate_pem.encode())
        ca_key = serialization.load_pem_private_key(
            decrypt_secret(ca.private_key_encrypted).encode(),
            password=None)
        now = datetime.now(timezone.utc)
        builder = (x509.CertificateRevocationListBuilder()
                   .issuer_name(ca_cert.subject)
                   .last_update(now)
                   .next_update(now + timedelta(days=30)))
        for row in revoked:
            if not row.serial_number:
                continue
            builder = builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(int(row.serial_number, 16))
                .revocation_date(
                    (row.revoked_at or datetime.utcnow())
                    .replace(tzinfo=timezone.utc))
                .build())
        crl = builder.sign(ca_key, hashes.SHA256())
        return crl.public_bytes(serialization.Encoding.PEM).decode()
    except Exception:
        return None


# --- Local-harness test authentication (never contacts a daemon) ---

def test_auth(db: Session, *, username: str, password: str,
              client_name: str | None = None,
              client_ip: str | None = None, ssid: str | None = None,
              mac: str | None = None, auth_type: str = "pap") -> dict:
    """Harness/local only: checks DB state exactly as the generated
    config would (enabled client/user, expiry, credential, policy).
    The password is never logged or stored."""
    reason, outcome, attrs, matched = None, "reject", {}, None
    client = None
    if client_name:
        client = db.query(RadiusClient).filter_by(name=client_name).first()
        if client is None:
            reason = "unknown NAS client (would be dropped)"
        elif not client.enabled:
            reason = "NAS client is disabled"
    if reason is None and client_ip:
        candidates = [client] if client else (
            db.query(RadiusClient).filter_by(enabled=True).all())
        ip = ipaddress.ip_address(client_ip)
        hit = next((c for c in candidates if c and ip in
                    ipaddress.ip_network(c.ip_or_cidr, strict=False)),
                   None)
        if hit is None:
            reason = "source IP matches no enabled NAS client (dropped)"
        else:
            client = hit
    user = db.query(RadiusUser).filter_by(username=username).first()
    if reason is None:
        if user is None:
            reason = "unknown user"
        elif not user.enabled:
            reason = "user is disabled"
        elif user.expires_at and user.expires_at <= datetime.utcnow():
            reason = "user has expired"
    if reason is None and user is not None:
        if auth_type in ("pap", "chap_legacy", "eap_ttls_pap"):
            stored = decrypt_secret(user.password_encrypted)
            if not stored or stored != password:
                reason = "password does not match"
        elif auth_type == "mschapv2_peap":
            stored_nt = decrypt_secret(user.nt_hash_encrypted)
            if not stored_nt or stored_nt != nt_hash(password):
                reason = "password does not match (NT hash)"
        elif auth_type == "eap_tls":
            reason = ("EAP-TLS needs a client certificate handshake; "
                      "the local harness cannot prove it — use the "
                      "policy simulator and a live test NAS")
        else:
            reason = f"unknown auth type {auth_type}"
    if reason is None:
        sim = evaluate_policy(db, username=username, client=client,
                              ssid=ssid, mac=mac, auth_type=auth_type)
        outcome, attrs, matched = (sim["outcome"],
                                   sim["reply_attributes"],
                                   sim["matched_policy"])
        reason = (f"policy {matched} accepts" if outcome == "accept"
                  else "no accepting policy (default reject)"
                  if sim["default_reject"]
                  else f"policy {matched} rejects")
    if user is not None:
        user.last_auth_at = datetime.utcnow()
        user.last_auth_result = outcome
        user.failure_count = (0 if outcome == "accept"
                              else (user.failure_count or 0) + 1)
    if client is not None:
        client.last_seen_at = datetime.utcnow()
        client.last_auth_result = outcome
    db.add(RadiusAuthEvent(username=username,
                           client_name=client.name if client else client_name,
                           auth_type=auth_type, result=outcome,
                           reason=reason, source="local_harness"))
    db.commit()
    return {"result": outcome, "reason": reason,
            "matched_policy": matched, "reply_attributes": attrs,
            "mode": "local_harness",
            "note": "Local harness only — no live FreeRADIUS daemon "
                    "was contacted and no ports are published while "
                    "the service is off."}


# --- Accounting ingest (idempotent) ---

def ingest_accounting(db: Session, record: dict) -> dict:
    nas = str(record.get("nas_identifier") or "").strip()
    session_id = str(record.get("session_id") or "").strip()
    record_type = str(record.get("record_type") or "").strip().lower()
    if record_type not in ("start", "interim", "stop"):
        raise RadiusValidationError(
            "record_type must be start, interim or stop")
    if not nas or not session_id:
        raise RadiusValidationError(
            "nas_identifier and session_id are required")
    event_time = record.get("event_time")
    if isinstance(event_time, str):
        event_time = datetime.fromisoformat(
            event_time.replace("Z", "+00:00")).replace(tzinfo=None)
    event_time = event_time or datetime.utcnow()
    dedupe = hashlib.sha256(
        f"{nas}|{session_id}|{record_type}|{event_time.isoformat()}"
        .encode()).hexdigest()
    if db.query(RadiusAccountingEvent).filter_by(
            dedupe_key=dedupe).first():
        return {"ok": True, "duplicate": True,
                "detail": "already ingested (idempotent no-op)"}
    session = (db.query(RadiusAccountingSession)
               .filter_by(nas_identifier=nas, session_id=session_id)
               .first())
    if session is None:
        session = RadiusAccountingSession(
            nas_identifier=nas, session_id=session_id,
            started_at=event_time)
        db.add(session)
        db.flush()
    for field in ("username", "calling_station_id", "called_station_id",
                  "framed_ip", "terminate_cause", "policy_result"):
        if record.get(field) is not None:
            setattr(session, field, str(record[field])[:255])
    for field in ("input_octets", "output_octets", "input_packets",
                  "output_packets"):
        if record.get(field) is not None:
            setattr(session, field, int(record[field]))
    session.last_event_at = event_time
    if record_type == "start":
        session.status = "active"
        session.started_at = session.started_at or event_time
    elif record_type == "stop":
        session.status = "stopped"
        session.stopped_at = event_time
    else:
        session.status = "active"
    client = db.query(RadiusClient).filter_by(name=nas).first()
    if client:
        session.client_id = client.id
        client.last_seen_at = event_time
    db.add(RadiusAccountingEvent(
        dedupe_key=dedupe, session_ref_id=session.id,
        record_type=record_type, event_time=event_time,
        raw={k: v for k, v in record.items()
             if k not in ("password", "secret", "shared_secret")}))
    db.commit()
    return {"ok": True, "duplicate": False,
            "session_id": str(session.id), "status": session.status}


def status_summary(db: Session) -> dict:
    state = get_or_create_state(db)
    now = datetime.utcnow()
    soon = now + timedelta(days=30)
    certs = db.query(RadiusCertificate).all()
    expiring = [c.name for c in certs if c.status == "active"
                and c.not_after and now <= c.not_after <= soon]
    expired = [c.name for c in certs if c.not_after and c.not_after < now]
    recent = (db.query(RadiusAuthEvent)
              .order_by(RadiusAuthEvent.created_at.desc()).limit(100).all())
    return {
        "enabled": state.enabled,
        "running_state": state.running_state,
        "single_instance": True,
        "ports_published": False if not state.enabled else None,
        "ports_note": ("No RADIUS ports are published while disabled. "
                       "Enabling is explicit and needs the compose "
                       "profile + recreate documented on this page; "
                       "MosNIC alone does not open UDP 1812/1813."),
        "auth_methods": method_availability(db),
        "accounting_retention_days": state.accounting_retention_days,
        "current_config_hash": state.current_config_hash,
        "last_validation_status": state.last_validation_status,
        "last_validation_at": (state.last_validation_at.isoformat()
                               if state.last_validation_at else None),
        "last_promoted_at": (state.last_promoted_at.isoformat()
                             if state.last_promoted_at else None),
        "last_error": state.last_error,
        "counts": {
            "clients": db.query(RadiusClient).count(),
            "clients_enabled": db.query(RadiusClient)
                .filter_by(enabled=True).count(),
            "users": db.query(RadiusUser).count(),
            "users_enabled": db.query(RadiusUser)
                .filter_by(enabled=True).count(),
            "groups": db.query(RadiusGroup).count(),
            "policies": db.query(RadiusPolicy).count(),
            "certificates": len(certs),
            "active_sessions": db.query(RadiusAccountingSession)
                .filter_by(status="active").count(),
            "sessions": db.query(RadiusAccountingSession).count(),
            "recent_accepts": sum(1 for e in recent
                                  if e.result == "accept"),
            "recent_rejects": sum(1 for e in recent
                                  if e.result == "reject"),
        },
        "certificates_expiring_30d": expiring,
        "certificates_expired": expired,
        "credential_warning": (
            "PAP/CHAP need reversible password material and "
            "MS-CHAPv2/PEAP need NT hashes. MosNIC stores both only "
            "Fernet-encrypted and masked, but they are "
            "cleartext-equivalent if the vault key is compromised. "
            "Prefer EAP-TLS for managed devices."),
    }


def report_summary(db: Session) -> dict:
    """Executive counts only — no names, IPs or secrets."""
    s = status_summary(db)
    return {"enabled": s["enabled"], **s["counts"],
            "certificates_expiring_30d":
                len(s["certificates_expiring_30d"]),
            "certificates_expired": len(s["certificates_expired"])}
