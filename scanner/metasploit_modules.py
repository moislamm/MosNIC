"""Curated Metasploit module catalogue — the ONLY modules the MosNIC
Metasploit runner will ever run, and the single place the UI can one
day expose them from.

This is deliberately SHORT (11 modules, not the whole framework) and
data-driven: the runner selects entries whose ``ports``/``services``
match a host's discovered open ports, then enforces the tier twice —
once against the entry's own ``tiers`` tuple and once through
``scanner.metasploit_policy.check_module_allowed`` for the module AND
its payload. Anything not in this catalogue never runs.

RULES the catalogue encodes (see scanner/metasploit_runner.py):
- 'check' tier: auxiliary scanner modules only. Probe-only — a
  positive result is a FINDING (detection), never a session.
- 'prove' tier: as 'check', plus the two non-destructive exploits —
  but ONLY after the matching check module reported the host
  vulnerable IN THIS RUN (``requires_check``). Payloads are BIND
  payloads (the target listens, msf connects): the scanner runs
  inside a Docker container whose 172.20.x address is NOT reachable
  from LAN targets, so reverse_tcp callbacks could never arrive.
  Bind payloads need no LHOST and no published port.
- 'full' tier: as 'prove', plus post-exploitation gathering on
  opened sessions — two post modules (one per platform) and a few
  direct session commands (sysinfo, id, uname, hostname, ls /tmp).
  NO credential dumping (no hashdump / mimikatz), NO lateral
  movement, NO destructive modules — the policy rejects destructive
  names in every tier and the catalogue contains none.
- NO brute force, NO DoS, NO credential guessing anywhere: no
  *_login scanner, no snmp_enum with a community string, no
  ssh_enumusers. The default-credentials stage
  (scanner/default_creds.py) owns default logins, with its own cap.

``positive_markers`` are lower-cased substrings searched in the
module's console output. They are best-effort patterns against real
msfconsole output (e.g. smb_ms17_010 prints "Host is likely
VULNERABLE to MS17-010!"); a module whose output matches none of
them produces NO finding — a negative check is not a finding.
``parser`` names a dedicated parser in metasploit_runner for the one
module (http/options) whose signal is "which methods are listed",
not a fixed string.
"""
from __future__ import annotations

# Entry fields:
#   module: msf module path (also the finding template_id)
#   name: plain-language finding name
#   description: what the module does, in plain words
#   risk: risk of RUNNING it — low (read-only probe) / medium
#         (exploit attempt, harmless payload) / high (post-exploitation)
#   tiers: modes allowed to run it
#   ports: open TCP ports that select it (data-driven from the scan)
#   services: service-name substrings that also select it
#   severity: finding severity when the check is positive
#   reference / remediation: CVE / fix text for the finding
#   payload: msf payload in "payload/..." form for the POLICY check;
#            the runner strips the "payload/" prefix before sending it
#            to msf (msf wants "windows/meterpreter/bind_tcp").
#   requires_check: module path of the check that must have reported
#            this host vulnerable in this run before the exploit runs
#   platform: "windows" | "linux" | None (exploits + post modules)
#   positive_markers: lower-cased substrings = "issue present"
#   parser: optional dedicated parser name (see metasploit_runner)
#   plain_summary: finding plain_summary template ({host}, {port})
MODULE_CATALOGUE: tuple[dict, ...] = (
    # --- check tier: auxiliary scanner modules only -------------------
    {
        "module": "auxiliary/scanner/smb/smb_ms17_010",
        "name": "MS17-010 EternalBlue check",
        "description": "Checks whether the host is vulnerable to the "
                       "MS17-010 SMB flaw (EternalBlue) without exploiting it.",
        "risk": "low", "tiers": ("check", "prove", "full"),
        "ports": frozenset({445}), "services": ("smb", "microsoft-ds"),
        "severity": "critical", "reference": "CVE-2017-0144",
        "remediation": "Apply the MS17-010 security update and disable SMBv1.",
        "payload": None, "requires_check": None, "platform": None,
        "positive_markers": ("likely vulnerable to ms17-010",),
        "parser": None,
        "plain_summary": "MS17-010 check says {host} is likely vulnerable "
                         "to EternalBlue (SMB flaw) — the host needs patching.",
    },
    {
        "module": "auxiliary/scanner/smb/smb_version",
        "name": "SMB version check",
        "description": "Reads the SMB version the host speaks; SMBv1 is "
                       "old, unpatched and the carrier for EternalBlue.",
        "risk": "low", "tiers": ("check", "prove", "full"),
        "ports": frozenset({445, 139}), "services": ("smb", "microsoft-ds", "netbios-ssn"),
        "severity": "medium", "reference": "CVE-2017-0144",
        "remediation": "Disable SMBv1 on the host; require SMBv2 or later.",
        "payload": None, "requires_check": None, "platform": None,
        "positive_markers": ("nt lm 0.12", "smb1", "smbv1", "lanman"),
        "parser": None,
        "plain_summary": "{host} still speaks SMBv1, an old unpatched "
                         "version of Windows file sharing.",
    },
    {
        "module": "auxiliary/scanner/ssh/ssh_version",
        "name": "SSH version check",
        "description": "Reads the SSH banner and flags end-of-life OpenSSH "
                       "versions (4.x/5.x/6.x) with known flaws.",
        "risk": "low", "tiers": ("check", "prove", "full"),
        "ports": frozenset({22}), "services": ("ssh",),
        "severity": "medium", "reference": None,
        "remediation": "Upgrade OpenSSH to a supported release (8.x or later).",
        "payload": None, "requires_check": None, "platform": None,
        "positive_markers": ("openssh_4", "openssh_5", "openssh_6"),
        "parser": None,
        "plain_summary": "{host} runs an old, end-of-life OpenSSH version "
                         "on port {port}.",
    },
    {
        "module": "auxiliary/scanner/ftp/ftp_version",
        "name": "FTP version check",
        "description": "Reads the FTP banner; vsFTPd 2.3.4 famously ships "
                       "with a backdoor.",
        "risk": "low", "tiers": ("check", "prove", "full"),
        "ports": frozenset({21}), "services": ("ftp",),
        "severity": "critical", "reference": "CVE-2011-2523",
        "remediation": "Replace vsFTPd 2.3.4 immediately — it contains a backdoor.",
        "payload": None, "requires_check": None, "platform": None,
        "positive_markers": ("vsftpd 2.3.4",),
        "parser": None,
        "plain_summary": "{host} advertises vsFTPd 2.3.4, a version with a "
                         "known backdoor.",
    },
    {
        "module": "auxiliary/scanner/ssl/ssl_version",
        "name": "SSL/TLS version check",
        "description": "Asks which SSL/TLS versions the host offers; SSLv2, "
                       "SSLv3 and TLS 1.0 are broken and should be off.",
        "risk": "low", "tiers": ("check", "prove", "full"),
        "ports": frozenset({443, 8443}), "services": ("https", "ssl", "https-alt"),
        "severity": "high", "reference": "CVE-2014-3566",
        "remediation": "Disable SSLv2, SSLv3 and TLS 1.0; require TLS 1.2 or later.",
        "payload": None, "requires_check": None, "platform": None,
        "positive_markers": ("sslv2", "sslv3", "ssl 3.0", "tlsv1.0", "tls 1.0"),
        "parser": None,
        "plain_summary": "{host} still offers an old, broken SSL/TLS "
                         "version on port {port}.",
    },
    {
        "module": "auxiliary/scanner/http/http_version",
        "name": "Web server version check",
        "description": "Reads the web server banner and flags end-of-life "
                       "server releases.",
        "risk": "low", "tiers": ("check", "prove", "full"),
        "ports": frozenset({80, 8080, 8000, 8001, 3000, 9000}),
        "services": ("http",),
        "severity": "medium", "reference": None,
        "remediation": "Upgrade the web server to a supported release.",
        "payload": None, "requires_check": None, "platform": None,
        "positive_markers": ("apache/2.2", "apache/2.0", "apache/1.3",
                             "nginx/1.0", "nginx/0.", "microsoft-iis/6.0",
                             "microsoft-iis/7.0"),
        "parser": None,
        "plain_summary": "{host} runs an old web server version on port {port}.",
    },
    {
        "module": "auxiliary/scanner/http/options",
        "name": "HTTP methods check",
        "description": "Asks which HTTP methods the server allows; TRACE, "
                       "PUT or DELETE enabled is a misconfiguration.",
        "risk": "low", "tiers": ("check", "prove", "full"),
        "ports": frozenset({80, 8080, 8000, 8001, 3000, 9000}),
        "services": ("http",),
        "severity": "medium", "reference": None,
        "remediation": "Disable TRACE, PUT and DELETE methods on the web server.",
        "payload": None, "requires_check": None, "platform": None,
        "positive_markers": (),
        "parser": "http_options",
        "plain_summary": "{host} allows risky HTTP methods (TRACE, PUT or "
                         "DELETE) on port {port}.",
    },
    # --- prove tier: non-destructive exploits, check-gated -------------
    {
        "module": "exploit/windows/smb/ms17_010_eternalblue",
        "name": "MS17-010 EternalBlue exploit (proof only)",
        "description": "Exploits the MS17-010 SMB flaw to open a session — "
                       "proof the host is exploitable. Only runs after the "
                       "check module said this host is vulnerable.",
        "risk": "medium", "tiers": ("prove", "full"),
        "ports": frozenset({445}), "services": ("smb", "microsoft-ds"),
        "severity": "critical", "reference": "CVE-2017-0144",
        "remediation": "Apply the MS17-010 security update and disable SMBv1.",
        "payload": "payload/windows/meterpreter/bind_tcp",
        "requires_check": "auxiliary/scanner/smb/smb_ms17_010",
        "platform": "windows",
        "positive_markers": ("meterpreter session", "session opened"),
        "parser": None,
        "plain_summary": "Got a Meterpreter session on {host} using "
                         "MS17-010 — the host is exploitable.",
    },
    {
        "module": "exploit/unix/ftp/vsftpd_234_backdoor",
        "name": "vsFTPd 2.3.4 backdoor exploit (proof only)",
        "description": "Triggers the vsFTPd 2.3.4 backdoor to open a shell — "
                       "proof the host is exploitable. Only runs after the "
                       "FTP version check saw the 2.3.4 banner.",
        "risk": "medium", "tiers": ("prove", "full"),
        "ports": frozenset({21}), "services": ("ftp",),
        "severity": "critical", "reference": "CVE-2011-2523",
        "remediation": "Replace vsFTPd 2.3.4 immediately — it contains a backdoor.",
        "payload": "payload/cmd/unix/bind_perl",
        "requires_check": "auxiliary/scanner/ftp/ftp_version",
        "platform": "linux",
        "positive_markers": ("command shell session", "session opened"),
        "parser": None,
        "plain_summary": "Got a shell session on {host} using the vsFTPd "
                         "2.3.4 backdoor — the host is exploitable.",
    },
    # --- full tier: post-exploitation gathering (no cred dumping) ------
    {
        "module": "post/windows/gather/enum_applications",
        "name": "Post-exploitation: list installed applications (Windows)",
        "description": "On an opened Windows session, lists installed "
                       "applications — inventory, not credentials.",
        "risk": "high", "tiers": ("full",),
        "ports": frozenset(), "services": (),
        "severity": "info", "reference": None,
        "remediation": None,
        "payload": None, "requires_check": None, "platform": "windows",
        "positive_markers": (),
        "parser": None,
        "plain_summary": "After getting a session on {host}, listed the "
                         "installed applications.",
    },
    {
        "module": "post/linux/gather/enum_system",
        "name": "Post-exploitation: gather system information (Linux)",
        "description": "On an opened Linux session, gathers system details "
                       "(hostname, OS, kernel) — inventory, not credentials.",
        "risk": "high", "tiers": ("full",),
        "ports": frozenset(), "services": (),
        "severity": "info", "reference": None,
        "remediation": None,
        "payload": None, "requires_check": None, "platform": "linux",
        "positive_markers": (),
        "parser": None,
        "plain_summary": "After getting a session on {host}, gathered "
                         "system information.",
    },
)

_BY_MODULE = {e["module"]: e for e in MODULE_CATALOGUE}


def get_entry(module: str) -> dict | None:
    """Catalogue entry for an msf module path, or None (not catalogued
    means never run — the runner refuses uncatalogued modules)."""
    return _BY_MODULE.get(module)


def entries_for_mode(mode: str) -> tuple[dict, ...]:
    """Catalogue entries a tier may run (before the policy gate — the
    runner still calls check_module_allowed per module)."""
    return tuple(e for e in MODULE_CATALOGUE if mode in e["tiers"])


def select_modules(hosts: list[dict], mode: str) -> list[dict]:
    """Data-driven module selection: for each discovered host, the
    catalogue entries whose ports/services match an OPEN TCP port on
    that host, in this tier. Post modules have no ports (they run per
    opened session, not per host) and are never selected here.

    Returns a list of {"host", "port", "entry"} dicts, de-duplicated
    by (host, module)."""
    selected: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for entry in entries_for_mode(mode):
        if not entry["ports"]:
            continue  # post modules: selected per session, not per host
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
                svc = (p.get("service") or "").lower()
                if port in entry["ports"] or any(
                        s in svc for s in entry["services"]):
                    key = (str(ip), entry["module"])
                    if key not in seen:
                        seen.add(key)
                        selected.append({"host": str(ip), "port": port,
                                         "entry": entry})
                    break
    return selected


def post_entries_for_platform(platform: str | None) -> tuple[dict, ...]:
    """Post modules for a session's platform ('windows'/'linux')."""
    return tuple(e for e in MODULE_CATALOGUE
                 if "full" in e["tiers"] and e["module"].startswith("post/")
                 and e.get("platform") == (platform or "").lower())
