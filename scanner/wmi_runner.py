"""Windows inventory — WMI / WinRM / CIM / PowerShell remoting
(MosNIC 1.27.0 Deep Discovery, §2.3).

Transports, in negotiation order (recorded per host in the result
rows and the run notes):
  1. WinRM / WS-Man + CIM — pywinrm (pinned), Get-CimInstance classes
     over HTTP(S) 5985/5986. Preferred.
  2. WMI over DCOM — impacket 0.12.0 (already in the image), the
     seed stage's DCOM path extended from 2 queries to the full
     inventory. Fallback when WinRM is off (needs TCP 135 + 445 +
     ephemeral RPC ports).
  3. PowerShell remoting fallback — same pywinrm session, an
     Invoke-Command script block with read-only Get-* cmdlets only
     (allow-listed in _PS_ALLOWED_PREFIXES). Last resort.

Inventory: OS/build, hardware, NICs, software (registry Uninstall
keys — Win32_Product is slow and incomplete and is never used),
services, shares, users/groups, patches. Kerberos/NTLM is handled
by the transport libraries. No plaintext passwords in logs, jobs or
reports — secrets are redacted from every error string before it is
stored or logged, and only the username (never the password) is
recorded.

A host that answers no transport says so plainly ("no WMI/WinRM
answer — check the account, WinRM service state, and DCOM ports").
"""
from __future__ import annotations

import json
import logging
import re
import threading
from datetime import datetime, timedelta

from scanner.engine_common import (
    RunCancelled, _ensure_project_root, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run, record_engine_version,
    scrub_secrets, start_run, store_findings_for_engine, store_results,
)
from scanner.snmp_deep import redact_secrets, secret_fingerprint

_ensure_project_root()

logger = logging.getLogger("mosnic.wmi")

WMI_VERSION = "wmi 1.27.0 (pywinrm 0.5.0 / impacket 0.12.0)"

# WMI class -> (result kind, properties). Win32_Product is deliberately
# absent: slow and incomplete — software comes from the registry
# Uninstall keys (see _software_via_winrm / _software_via_dcom).
WMI_QUERIES: dict[str, tuple[str, list[str]]] = {
    "os": ("Win32_OperatingSystem",
           ["Caption", "Version", "BuildNumber", "LastBootUpTime",
            "TotalVisibleMemorySize", "FreePhysicalMemory", "SerialNumber"]),
    "hardware_system": ("Win32_ComputerSystem",
                        ["Name", "Domain", "Manufacturer", "Model",
                         "TotalPhysicalMemory", "NumberOfProcessors"]),
    "hardware_cpu": ("Win32_Processor",
                     ["Name", "NumberOfCores", "NumberOfLogicalProcessors",
                      "MaxClockSpeed"]),
    "hardware_memory": ("Win32_PhysicalMemory",
                        ["Capacity", "Speed", "Manufacturer", "PartNumber"]),
    "hardware_disk": ("Win32_LogicalDisk",
                      ["DeviceID", "VolumeName", "Size", "FreeSpace",
                       "FileSystem", "DriveType"]),
    "nic": ("Win32_NetworkAdapterConfiguration",
            ["Description", "MACAddress", "IPAddress", "IPSubnet",
             "DefaultIPGateway", "DNSServerSearchOrder", "DHCPEnabled"]),
    "service": ("Win32_Service",
                ["Name", "DisplayName", "State", "StartMode", "StartName"]),
    "share": ("Win32_Share", ["Name", "Path", "Type", "Description"]),
    "user": ("Win32_UserAccount",
             ["Name", "FullName", "Disabled", "LocalAccount", "SID"]),
    "group": ("Win32_Group", ["Name", "LocalAccount", "SID"]),
    "patch": ("Win32_QuickFixEngineering",
              ["HotFixID", "Description", "InstalledOn", "InstalledBy"]),
    "software_registry": ("Win32Reg_AddRemovePrograms",
                          ["DisplayName", "Version", "Publisher"]),
}

# Kind written to wmi_results per query key.
KIND_BY_QUERY = {
    "os": "os", "hardware_system": "hardware", "hardware_cpu": "hardware",
    "hardware_memory": "hardware", "hardware_disk": "hardware",
    "nic": "nic", "service": "service", "share": "share",
    "user": "user", "group": "user", "patch": "patch",
    "software_registry": "software",
}

# OS end-of-support, keyed by caption substring (+ optional max build).
# Dated in code (§7): only a build KNOWN past support is flagged.
# Windows 10 22H2 (build 19045) was supported to 2025-10-14; anything
# at/above it is not flagged by this table.
WIN_EOL = [
    ("Windows 7", None, "2020-01-14"),
    ("Windows 8.1", None, "2023-01-10"),
    ("Windows 8", None, "2016-01-12"),
    ("Windows Server 2008 R2", None, "2020-01-14"),
    ("Windows Server 2008", None, "2020-01-14"),
    ("Windows Server 2012 R2", None, "2023-10-10"),
    ("Windows Server 2012", None, "2023-10-10"),
    ("Windows 10", 19044, "2023-06-13"),  # 21H2 and earlier
    ("Windows 10", 19045, "2025-10-14"),  # 22H2
]

# PowerShell remoting fallback: read-only Get-* cmdlets ONLY.
_PS_ALLOWED_PREFIXES = (
    "Get-CimInstance", "Get-Service", "Get-SmbShare", "Get-LocalUser",
    "Get-LocalGroup", "Get-HotFix", "Get-ComputerInfo", "Get-ItemProperty",
    "Get-NetAdapter", "Get-Volume", "Get-WindowsOptionalFeature",
)

TRANSPORT_ALIASES = {"dcim": "dcom", "dcom": "dcom", "winrm": "winrm",
                     "cim": "winrm", "psremoting": "psremoting",
                     "powershell": "psremoting"}


def normalise_transport_preference(raw: str | None) -> list[str]:
    """'winrm,dcim,psremoting' -> ['winrm', 'dcom', 'psremoting'].
    Unknown names are dropped (never crash the run on a typo)."""
    out: list[str] = []
    for part in (raw or "winrm,dcim,psremoting").split(","):
        name = TRANSPORT_ALIASES.get(part.strip().lower())
        if name and name not in out:
            out.append(name)
    return out or ["winrm", "dcom", "psremoting"]


def check_os_eol(caption: str | None, build: str | int | None) -> str | None:
    """Return the EOL date when caption+build is past vendor support,
    else None. No data -> no finding (a rule that cannot be evaluated
    produces no finding)."""
    if not caption:
        return None
    try:
        build_n = int(str(build)) if build is not None else None
    except (TypeError, ValueError):
        build_n = None
    for substr, max_build, eol in WIN_EOL:
        if substr.lower() not in caption.lower():
            continue
        if max_build is not None and build_n is not None and build_n > max_build:
            continue
        if max_build is not None and build_n is None:
            continue  # cannot tell the build — do not guess
        if datetime.strptime(eol, "%Y-%m-%d").date() <= datetime.utcnow().date():
            return eol
    return None


# ---------------------------------------------------------------------------
# WinRM / CIM (pywinrm)
# ---------------------------------------------------------------------------

def _winrm_session(host: str, username: str, password: str, domain: str,
                   timeout: int):
    import winrm
    user = f"{domain}\\{username}" if domain else username
    return winrm.Session(host, auth=(user, password), transport="ntlm",
                         server_cert_validation="ignore",
                         read_timeout_sec=timeout + 10,
                         operation_timeout_sec=timeout)


def _ps_json(session, script: str, timeout: int) -> object:
    """Run one PowerShell snippet that ends in ConvertTo-Json; parse
    the stdout as JSON (single object, list, or empty)."""
    resp = session.run_ps(script)
    out = (resp.std_out or b"").decode("utf-8", "replace").strip()
    err = (resp.std_err or b"").decode("utf-8", "replace").strip()
    if resp.status_code != 0:
        raise RuntimeError(f"PowerShell failed (exit {resp.status_code}): {err[:300]}")
    if not out:
        return []
    try:
        parsed = json.loads(out)
    except json.JSONDecodeError:
        return []
    if parsed is None:
        return []
    return parsed if isinstance(parsed, list) else [parsed]


def _winrm_collect(host: str, username: str, password: str, domain: str,
                   timeout: int) -> tuple[dict, str | None]:
    """Full inventory over WinRM/CIM. Returns (data, error).
    data: {query_key: [row dicts]}; error is None on success."""
    try:
        session = _winrm_session(host, username, password, domain, timeout)
    except Exception as exc:  # noqa: BLE001 — per-host, plain words
        return {}, f"WinRM session failed: {exc}"
    data: dict[str, list[dict]] = {}
    try:
        for key, (cls, props) in WMI_QUERIES.items():
            if key == "software_registry":
                continue  # registry software comes from the PS path below
            prop_list = ", ".join(props)
            script = (f"Get-CimInstance -ClassName {cls} | "
                      f"Select-Object {prop_list} | "
                      "ConvertTo-Json -Compress -Depth 2")
            try:
                rows = _ps_json(session, script, timeout)
                data[key] = [dict(r) for r in rows if isinstance(r, dict)]
            except Exception as exc:  # noqa: BLE001 — per-class, noted
                data[key] = []
                logger.debug("WinRM %s %s failed: %s", host, cls, exc)
        data["software"] = _software_via_winrm(session, timeout)
    except Exception as exc:  # noqa: BLE001 — per-host
        return data, f"WinRM collection failed: {exc}"
    return data, None


def _software_via_winrm(session, timeout: int) -> list[dict]:
    """Installed software from the registry Uninstall keys (both
    64-bit and Wow6432Node views). Source recorded as
    'registry-uninstall' so the UI can say which source was used."""
    script = (
        "$paths = 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*',"
        " 'HKLM:\\SOFTWARE\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*';"
        " Get-ItemProperty $paths -ErrorAction SilentlyContinue |"
        " Where-Object { $_.DisplayName } |"
        " Select-Object DisplayName, DisplayVersion, Publisher |"
        " ConvertTo-Json -Compress -Depth 2")
    try:
        rows = _ps_json(session, script, timeout)
        return [{"DisplayName": r.get("DisplayName"),
                 "Version": r.get("DisplayVersion"),
                 "Publisher": r.get("Publisher"),
                 "source": "registry-uninstall"}
                for r in rows if isinstance(r, dict)]
    except Exception:  # noqa: BLE001 — software list is best-effort
        return []


def _smbv1_via_winrm(session, timeout: int) -> bool | None:
    """True when the SMB1 optional feature is enabled, False when
    disabled, None when it cannot be evaluated (no finding then)."""
    script = ("Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol "
              "| Select-Object State | ConvertTo-Json -Compress")
    try:
        rows = _ps_json(session, script, timeout)
        if rows and isinstance(rows[0], dict):
            return str(rows[0].get("State", "")).lower() == "enabled"
    except Exception:  # noqa: BLE001 — unevaluable, not a finding
        pass
    return None


# ---------------------------------------------------------------------------
# WMI over DCOM (impacket) — the seed stage's path, extended to the
# full inventory in one connection, thread + join timeout.
# ---------------------------------------------------------------------------

def _dcom_collect(host: str, username: str, password: str, domain: str,
                  timeout: int) -> tuple[dict, str | None]:
    """Full inventory over DCOM. Runs in a thread with a join timeout
    (impacket has no socket timeout of its own)."""
    result: dict = {}
    error: list = []

    def _run():
        try:
            from impacket.dcerpc.v5.dcomrt import DCOMConnection, NULL
            from impacket.dcerpc.v5.dcom import wmi
            dcom = DCOMConnection(host, username, password, domain,
                                  oxidResolver=True)
            try:
                iInterface = dcom.CoCreateInstanceEx(
                    wmi.CLSID_WbemLevel1Login, wmi.IID_IWbemLevel1Login)
                login = wmi.IWbemLevel1Login(iInterface)
                services = login.NTLMLogin("//" + host + "/root/cimv2", NULL, NULL)

                def _exec(wql: str, props: list[str]) -> list[dict]:
                    rows: list[dict] = []
                    try:
                        enum = services.ExecQuery(wql)
                    except Exception:
                        return rows
                    while True:
                        try:
                            items = enum.Next(0xFFFFFFFF, 1)
                        except Exception:
                            break
                        if not items:
                            break
                        raw = items[0].getProperties()
                        row: dict = {}
                        for prop in props:
                            entry = raw.get(prop) if isinstance(raw, dict) else None
                            if isinstance(entry, dict):
                                row[prop] = entry.get("value")
                            elif entry is not None:
                                row[prop] = entry
                            else:
                                for name, val in (raw or []):
                                    if name == prop:
                                        row[prop] = val.get("value") if isinstance(val, dict) else val
                        rows.append(row)
                    return rows

                data: dict[str, list[dict]] = {}
                for key, (cls, props) in WMI_QUERIES.items():
                    if key == "software_registry":
                        data[key] = _exec(
                            "SELECT DisplayName, Version, Publisher FROM "
                            "Win32Reg_AddRemovePrograms", props)
                        continue
                    if cls == "Win32_NetworkAdapterConfiguration":
                        wql = (f"SELECT {', '.join(props)} FROM {cls} "
                               "WHERE IPEnabled=True")
                    else:
                        wql = f"SELECT {', '.join(props)} FROM {cls}"
                    data[key] = _exec(wql, props)
                # SMBv1 via the registry (StdRegProv) — read-only.
                try:
                    from impacket.dcerpc.v5.dcomrt import DCOMConnection as _DC  # noqa: F401
                    data["smbv1"] = _dcom_smbv1(services)
                except Exception:  # noqa: BLE001 — unevaluable
                    data["smbv1"] = None
                result["data"] = data
            finally:
                try:
                    dcom.disconnect()
                except Exception:
                    pass
        except Exception as e:  # noqa: BLE001 — per-host failure
            error.append(e)

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    t.join(timeout=timeout)
    if t.is_alive():
        return {}, f"WMI query to {host} timed out after {timeout}s"
    if error:
        return {}, f"WMI over DCOM failed: {error[0]}"
    return result.get("data", {}), None


def _dcom_smbv1(services) -> bool | None:
    """SMBv1 over DCOM is unevaluable: StdRegProv method invocation is
    not exposed via ExecQuery, and there is no WMI class that reports
    the SMB1 feature state. Returns None always — the WinRM path
    (Get-WindowsOptionalFeature) is the authoritative check, and a
    None here means 'no finding', never a guess."""
    return None


# ---------------------------------------------------------------------------
# PowerShell remoting fallback (pywinrm Invoke-Command, Get-* only)
# ---------------------------------------------------------------------------

def _psremoting_collect(host: str, username: str, password: str, domain: str,
                        timeout: int) -> tuple[dict, str | None]:
    """Last resort: Invoke-Command with read-only Get-* cmdlets.
    Any script line not starting with an allow-listed cmdlet is
    rejected before it runs."""
    scripts = {
        "os": "Get-CimInstance -ClassName Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, LastBootUpTime | ConvertTo-Json -Compress",
        "service": "Get-Service | Select-Object Name, DisplayName, Status, StartType | ConvertTo-Json -Compress",
        "share": "Get-SmbShare | Select-Object Name, Path, Description | ConvertTo-Json -Compress",
        "user": "Get-LocalUser | Select-Object Name, Enabled, Description | ConvertTo-Json -Compress",
        "patch": "Get-HotFix | Select-Object HotFixID, Description, InstalledOn | ConvertTo-Json -Compress",
        "software": "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' | Where-Object { $_.DisplayName } | Select-Object DisplayName, DisplayVersion, Publisher | ConvertTo-Json -Compress",
    }
    for name, script in scripts.items():
        first = script.split()[0]
        if first not in _PS_ALLOWED_PREFIXES:
            raise RuntimeError(f"PSRemoting script rejected (not allow-listed): {first}")
    try:
        session = _winrm_session(host, username, password, domain, timeout)
    except Exception as exc:  # noqa: BLE001 — per-host
        return {}, f"PowerShell remoting session failed: {exc}"
    data: dict[str, list[dict]] = {}
    try:
        for key, script in scripts.items():
            try:
                rows = _ps_json(session, script, timeout)
                data[key] = [dict(r) for r in rows if isinstance(r, dict)]
            except Exception:  # noqa: BLE001 — per-script, noted
                data[key] = []
    except Exception as exc:  # noqa: BLE001 — per-host
        return data, f"PowerShell remoting failed: {exc}"
    return data, None


# ---------------------------------------------------------------------------
# Shaping + findings
# ---------------------------------------------------------------------------

def _promote_os_build(db, host: str, data: dict) -> None:
    """1.28.0 (Q3=yes): promote the already-collected Windows build
    number into Device.wmi_os_build so the matching engine can judge
    Windows patch state. Best-effort — a missing device row or a
    write failure is noted by the caller, never fails the run."""
    from backend.app.models import Device
    os_rows = (data or {}).get("os") or []
    if not os_rows:
        return
    caption = str(os_rows[0].get("Caption") or "")
    build = os_rows[0].get("BuildNumber")
    device = db.query(Device).filter(Device.ip == str(host)).first()
    if device is None:
        return
    if caption:
        device.wmi_os_name = caption
    if build is not None and str(build).strip():
        device.wmi_os_build = str(build)
    db.commit()


def _value_for_row(key: str, row: dict) -> str:
    if key == "os":
        return str(row.get("Caption") or row.get("Name") or "")
    if key in ("hardware_system", "hardware_cpu", "hardware_memory", "hardware_disk"):
        return str(row.get("Name") or row.get("Model") or row.get("DeviceID")
                   or row.get("Caption") or "")
    if key == "nic":
        ips = row.get("IPAddress")
        if isinstance(ips, list):
            return ", ".join(str(x) for x in ips)
        return str(ips or row.get("Description") or "")
    if key == "service":
        return str(row.get("Name") or row.get("DisplayName") or "")
    if key == "share":
        return str(row.get("Name") or "")
    if key in ("user", "group"):
        return str(row.get("Name") or "")
    if key == "patch":
        return str(row.get("HotFixID") or "")
    if key == "software":
        return str(row.get("DisplayName") or "")
    return str(row)[:200]


def shape_wmi_results(data: dict, host: str, transport: str) -> list[dict]:
    """One result row per inventoried item (not one JSON blob per
    host), each carrying the transport that answered."""
    rows: list[dict] = []
    for key, items in (data or {}).items():
        if key in ("smbv1",):
            continue
        kind = KIND_BY_QUERY.get(key, key)
        for item in items or []:
            if not isinstance(item, dict):
                continue
            value = _value_for_row(key, item)
            if not value:
                continue
            extra = dict(item)
            extra["transport"] = transport
            extra["host"] = host
            if key == "nic":
                ips = item.get("IPAddress")
                extra["ip_addresses"] = ips if isinstance(ips, list) else ([str(ips)] if ips else [])
            rows.append({"kind": kind, "value": value[:500], "source": transport,
                         "extra": scrub_secrets(extra)})
    return rows


def wmi_findings(data: dict, host: str, smbv1: bool | None) -> list[dict]:
    """§7 WMI findings. A rule that cannot be evaluated (no data)
    produces no finding and says so in the run notes (caller)."""
    findings: list[dict] = []
    for user in (data.get("user") or []):
        if str(user.get("Name", "")).lower() == "guest" and user.get("Disabled") is False:
            findings.append({
                "template_id": "wmi-guest-enabled", "name": "Guest account is enabled",
                "severity": "high", "host": host,
                "description": f"The Guest account is enabled on {host} — anyone "
                               "can log on without a password.",
                "matched_at": host,
                "remediation": "Disable the Guest account unless it is explicitly needed.",
                "plain_summary": "The Guest account is enabled — logon without a password is possible.",
                "module": "wmi"})
    if smbv1 is True:
        findings.append({
            "template_id": "wmi-smbv1-running", "name": "SMBv1 is enabled",
            "severity": "high", "host": host,
            "description": f"SMBv1 is enabled on {host} — SMBv1 is obsolete and "
                           "has known remotely exploitable flaws (WannaCry).",
            "matched_at": host,
            "remediation": "Disable the SMB1Protocol Windows feature.",
            "plain_summary": "SMBv1 is enabled — an obsolete, exploitable protocol.",
            "module": "wmi"})
    os_rows = data.get("os") or []
    if os_rows:
        caption = str(os_rows[0].get("Caption") or "")
        eol = check_os_eol(caption, os_rows[0].get("BuildNumber"))
        if eol:
            findings.append({
                "template_id": "wmi-os-eol", "name": "Operating system is past vendor support",
                "severity": "high", "host": host,
                "description": f"{caption} on {host} reached end of support on {eol} "
                               "and no longer receives security updates.",
                "matched_at": host,
                "remediation": "Upgrade to a supported Windows version.",
                "plain_summary": "This Windows version is past end of support — no more security updates.",
                "module": "wmi"})
    patches = data.get("patch") or []
    dates = []
    for p in patches:
        raw = p.get("InstalledOn")
        if raw:
            try:
                dates.append(datetime.strptime(str(raw)[:10], "%Y-%m-%d").date())
            except ValueError:
                try:
                    dates.append(datetime.strptime(str(raw)[:10], "%m/%d/%Y").date())
                except ValueError:
                    pass
    if dates and (datetime.utcnow().date() - max(dates)).days > 90:
        findings.append({
            "template_id": "wmi-missing-patches", "name": "No patch installed in over 90 days",
            "severity": "medium", "host": host,
            "description": f"The newest patch on {host} was installed on "
                           f"{max(dates)} — over 90 days ago.",
            "matched_at": host,
            "remediation": "Run Windows Update and install the latest patches.",
            "plain_summary": "No Windows patch in over 90 days.",
            "module": "wmi"})
    return findings


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

def run_wmi_run(run_id: str, *, db_factory=None,
                secrets: dict | None = None) -> dict:
    """Run one WMI run over the target host(s). Credentials resolve
    per host (1.30.1 D4): the transient `secrets` task arg first
    (never persisted — secrets may hold {"username", "password",
    "domain"} or {"wmi": {...}}), then the vault for that host
    (device > group > engine 'wmi' > global), then the legacy
    settings (only when the vault holds no wmi row at all). A host
    with no credential is noted and skipped; a run with no
    credential anywhere fails loudly before probing."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("wmi")
    result_model = engine_result_model("wmi")
    secret_values: list[str] = []
    used_username: str | None = None
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        timeout = int(options.get("timeout_seconds",
                                  engine_setting(db, "wmi_timeout_seconds", "20") or 20))
        transports = normalise_transport_preference(
            options.get("transport_preference")
            or engine_setting(db, "wmi_transport_preference", "winrm,dcim,psremoting"))
        transient = (secrets or {}).get("wmi") if isinstance((secrets or {}).get("wmi"), dict) else (secrets or {})
        t_username = str(transient.get("username") or options.get("username") or "")
        t_password = str(transient.get("password") or "")
        t_domain = str(transient.get("domain") or options.get("domain") or "")
        from backend.app.services.credentials import wmi_credential_for_host
        if not (t_username and t_password) and \
                wmi_credential_for_host(db, engine="wmi") is None:
            raise ValueError("no Windows credentials supplied — WMI needs a "
                             "username and password (vault, per-run entry)")
        hosts = [t.strip() for t in str(run.target or "").split(",") if t.strip()]
        if not hosts:
            raise ValueError("no target host — give one or more Windows hosts")
        rows: list[dict] = []
        findings: list[dict] = []
        notes: list[str] = []
        transport_counts: dict[str, int] = {}
        for host in hosts:
            check_cancelled(db, run)
            run.stage = f"inventorying {host}"
            db.commit()
            if t_username and t_password:
                username, password, domain = t_username, t_password, t_domain
            else:
                host_cred = wmi_credential_for_host(db, host=host, engine="wmi")
                if host_cred is None:
                    notes.append(f"{host}: no WMI credential applies to "
                                 "this host — add one in Settings → "
                                 "Credentials (per-device, per-group, "
                                 "per-engine or global).")
                    continue
                username = host_cred["username"]
                password = host_cred["password"]
                domain = host_cred["domain"]
                secret_values.append(password)
            if used_username is None:
                used_username = username
            collected: dict | None = None
            used_transport: str | None = None
            smbv1: bool | None = None
            host_errors: list[str] = []
            for transport in transports:
                try:
                    if transport == "winrm":
                        try:
                            import winrm  # noqa: F401 — presence check
                        except ImportError:
                            host_errors.append("WinRM: pywinrm is not installed in the scanner image")
                            continue
                        data, err = _winrm_collect(host, username, password, domain, timeout)
                        if err:
                            host_errors.append(f"WinRM: {err}")
                            continue
                        if not any(data.values()):
                            host_errors.append("WinRM: connected but no inventory returned")
                            continue
                        collected, used_transport = data, "winrm"
                        try:
                            session = _winrm_session(host, username, password, domain, timeout)
                            smbv1 = _smbv1_via_winrm(session, timeout)
                        except Exception:  # noqa: BLE001 — unevaluable
                            smbv1 = None
                        break
                    if transport == "dcom":
                        try:
                            import impacket  # noqa: F401 — presence check
                        except ImportError:
                            host_errors.append("WMI/DCOM: impacket is not installed in the scanner image")
                            continue
                        data, err = _dcom_collect(host, username, password, domain, timeout)
                        if err:
                            host_errors.append(f"WMI/DCOM: {err}")
                            continue
                        if not any(v for k, v in data.items() if k != "smbv1"):
                            host_errors.append("WMI/DCOM: connected but no inventory returned")
                            continue
                        collected, used_transport = data, "dcom"
                        break
                    if transport == "psremoting":
                        try:
                            import winrm  # noqa: F401 — presence check
                        except ImportError:
                            host_errors.append("PSRemoting: pywinrm is not installed in the scanner image")
                            continue
                        data, err = _psremoting_collect(host, username, password, domain, timeout)
                        if err:
                            host_errors.append(f"PSRemoting: {err}")
                            continue
                        if not any(data.values()):
                            host_errors.append("PSRemoting: connected but no inventory returned")
                            continue
                        collected, used_transport = data, "psremoting"
                        break
                except Exception as exc:  # noqa: BLE001 — per-transport, try next
                    host_errors.append(f"{transport}: {exc}")
            if collected is None:
                notes.append(f"{host}: no WMI/WinRM answer — check the account, "
                             "WinRM service state, and DCOM ports. "
                             + "; ".join(host_errors[:3]))
                continue
            transport_counts[used_transport] = transport_counts.get(used_transport, 0) + 1
            rows.extend(shape_wmi_results(collected, host, used_transport))
            findings.extend(wmi_findings(collected, host, smbv1))
            try:
                _promote_os_build(db, host, collected)
            except Exception as exc:  # noqa: BLE001 — promotion is best-effort
                db.rollback()
                notes.append(f"{host}: could not promote OS build to "
                             f"the device record ({exc})")
            if smbv1 is None:
                notes.append(f"{host}: SMBv1 state could not be evaluated "
                             "(no SMBv1 finding raised)")
            if not (collected.get("software") or collected.get("software_registry")):
                notes.append(f"{host}: software list empty — registry Uninstall "
                             "keys returned nothing (source: registry-uninstall)")
            logger.info("WMI %s answered via %s", host, used_transport)
        stored = store_results(db, run, rows, result_model)
        if findings:
            store_findings_for_engine(db, findings, "wmi", engine_run_id=run.id)
        run.options = {**options,
                       "username": used_username,
                       "username_fingerprint": secret_fingerprint(used_username or ""),
                       "transports_used": transport_counts,
                       "notes": notes[:50]}
        db.commit()
        record_engine_version(db, "wmi", WMI_VERSION,
                              f"{len(hosts)} host(s), transports {transport_counts}",
                              status="current")
        return finish_run(db, run, counts={"hosts": len(hosts), "results": stored})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as e:
        record_engine_version(db, "wmi", WMI_VERSION, "wmi run",
                              status="failed", error=str(e)[:500])
        return fail_run(db, run, redact_secrets(str(e), secret_values))
    finally:
        db.close()
