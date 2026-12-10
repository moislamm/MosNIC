"""NetExec runner tests (1.32.0): preset -> argv mapping (no
forbidden string in any argv), output parser against synthetic-
but-realistic 1.5.1-shaped fixtures, findings mapping, secret
scrubbing. No binary is run and no host is contacted."""
import json

import pytest

from scanner.netexec_policy import (
    FORBIDDEN_FLAGS, FORBIDDEN_MODULES, PRESETS,
    validate_netexec_request,
)
from scanner.netexec_runner import (
    _redact, build_argv, findings_from_rows, parse_netexec_output,
    preset_phases,
)

TARGET = "192.168.1.10"
CRED = {"username": "alice", "password": "Sup3rSecret!",
        "domain": "CORP", "local_auth": False}


def options_for(preset):
    raw = {"presets": [preset],
           "tier": PRESETS[preset]["tier"],
           "confirmed": True, "confirm_target": TARGET,
           "username": "alice", "domain": "CORP",
           "user_list": ["alice", "bob"],
           "spray_passwords": ["Password1", "Welcome1"]}
    return validate_netexec_request(raw, [TARGET])


def test_every_preset_argv_is_clean():
    for preset, spec in PRESETS.items():
        options = options_for(preset)
        for protocol in spec["protocols"]:
            for variant in preset_phases(preset):
                argv = build_argv(preset, protocol, TARGET, options,
                                  CRED, variant=variant)
                assert argv[1] == protocol
                assert argv[2] == TARGET
                assert "--no-progress" in argv
                for token in argv:
                    assert token not in FORBIDDEN_FLAGS, (preset, argv)
                    assert token not in FORBIDDEN_MODULES, (preset, argv)
                joined = " ".join(argv)
                for flag in FORBIDDEN_FLAGS:
                    if flag.startswith("--"):
                        assert flag not in joined, (preset, argv)


def test_preset_argv_shapes():
    assert build_argv("P1", "smb", TARGET, options_for("P1"), None) == \
        ["nxc", "smb", TARGET, "--no-progress"]
    p2_null = build_argv("P2", "smb", TARGET, options_for("P2"), None,
                         variant="null")
    assert p2_null[-5:] == ["-u", "", "-p", "", "--shares"]
    p2_guest = build_argv("P2", "smb", TARGET, options_for("P2"), None,
                          variant="guest")
    assert p2_guest[-5:] == ["-u", "guest", "-p", "", "--shares"]
    p3 = build_argv("P3", "smb", TARGET, options_for("P3"), CRED)
    assert p3[-2:] == ["--users", "--local-groups"]
    assert "--groups" not in p3  # [REMOVED] no-op on SMB in 1.5.1
    p7 = build_argv("P7", "smb", TARGET, options_for("P7"), CRED)
    assert p7[-1] == "--loggedon-users"
    p8 = build_argv("P8", "smb", TARGET, options_for("P8"), None)
    assert p8[-4:] == ["-M", "spooler", "-M", "smbghost"]
    p9_enum = build_argv("P9", "ldap", TARGET, options_for("P9"), CRED,
                         variant="enumerate")
    assert p9_enum[-2:] == ["--users", "--groups"]
    p9_maq = build_argv("P9", "ldap", TARGET, options_for("P9"), CRED,
                        variant="maq")
    assert p9_maq[-2:] == ["-M", "maq"]
    p10 = build_argv("P10", "mssql", TARGET, options_for("P10"), CRED)
    assert "--windows-auth" not in p10  # does not exist in 1.5.1
    assert p10[-2:] == ["-d", "CORP"]


def test_p6_argv_carries_spray_limits():
    argv = build_argv("P6", "smb", TARGET, options_for("P6"), None)
    assert argv[argv.index("-u") + 1:argv.index("-p")] == ["alice", "bob"]
    assert "--gfail-limit" in argv and "3" in argv
    assert "--ufail-limit" in argv and "--fail-limit" in argv
    assert "10" in argv
    assert "--continue-on-success" not in argv


def test_build_argv_refuses_wrong_protocol_and_missing_credential():
    with pytest.raises(ValueError, match="does not run over"):
        build_argv("P9", "smb", TARGET, options_for("P9"), CRED)
    with pytest.raises(ValueError, match="needs a login"):
        build_argv("P3", "smb", TARGET, options_for("P3"), None)


def test_build_argv_refuses_credential_file_paths(tmp_path):
    secret_file = tmp_path / "passwords.txt"
    secret_file.write_text("hunter2\n")
    cred = {**CRED, "password": str(secret_file)}
    with pytest.raises(ValueError, match="credential file"):
        build_argv("P5", "smb", TARGET, options_for("P5"), cred)


# Synthetic fixtures in the exact 1.5.1 line shapes (prefix columns,
# [*]/[+]/[-] markers, fixed-width tables) — no real host output.
SMB_BANNER = (
    "SMB         192.168.1.10    445    DESKTOP-1        [*] "
    "Windows 11 Pro 22631 x64 (name:DESKTOP-1) (domain:CORP) "
    "(signing:False) (SMBv1:True) (Null Auth:True)\n")
SMB_LOGIN_OK = (
    "SMB         192.168.1.10    445    DESKTOP-1        [+] "
    "CORP\\alice:Sup3rSecret! (Pwn3d!)\n")
SMB_LOGIN_FAIL = (
    "SMB         192.168.1.10    445    DESKTOP-1        [-] "
    "CORP\\bob:WrongPass1 STATUS_LOGON_FAILURE\n")
SMB_SHARES = (
    "SMB         192.168.1.10    445    DESKTOP-1        [*] "
    "Enumerated shares\n"
    "SMB         192.168.1.10    445    DESKTOP-1        "
    "Share           Permissions     Remark\n"
    "SMB         192.168.1.10    445    DESKTOP-1        "
    "-----           -----------     ------\n"
    "SMB         192.168.1.10    445    DESKTOP-1        "
    "ADMIN$                          Remote Admin\n"
    "SMB         192.168.1.10    445    DESKTOP-1        "
    "Public          READ,WRITE      Family files\n"
    "SMB         192.168.1.10    445    DESKTOP-1        "
    "Docs            READ            Documents\n")


def test_parse_smb_banner_login_and_shares():
    rows = parse_netexec_output(
        SMB_BANNER + SMB_LOGIN_OK + SMB_LOGIN_FAIL + SMB_SHARES, "smb")
    by_kind = {}
    for row in rows:
        by_kind.setdefault(row["kind"], []).append(row)
    host = by_kind["host"][0]
    assert host["value"] == TARGET
    assert host["extra"]["signing"] is False
    assert host["extra"]["smbv1"] is True
    assert host["extra"]["null_session"] is True
    assert host["extra"]["admin"] is True  # merged from Pwn3d line
    logins = {r["extra"]["username"]: r for r in by_kind["login"]}
    assert logins["alice"]["extra"]["success"] is True
    assert logins["alice"]["extra"]["admin"] is True
    assert logins["bob"]["extra"]["success"] is False
    shares = {r["value"]: r for r in by_kind["share"]}
    assert shares["\\\\192.168.1.10\\Public"]["extra"]["access"] == "write"
    assert shares["\\\\192.168.1.10\\Docs"]["extra"]["access"] == "read"
    assert shares["\\\\192.168.1.10\\ADMIN$"]["extra"]["access"] == "none"
    # The echoed password never survives into a row.
    assert "Sup3rSecret!" not in json.dumps(rows)
    assert "WrongPass1" not in json.dumps(rows)


def test_parse_users_groups_sessions_and_modules():
    text = (
        "SMB         192.168.1.10    445    DESKTOP-1        [*] "
        "Enumerated 2 local users: DESKTOP-1\n"
        "SMB         192.168.1.10    445    DESKTOP-1        "
        "-Username-                    -Last PW Set-       -BadPW- -Description-\n"
        "SMB         192.168.1.10    445    DESKTOP-1        "
        "alice                         2026-11-01 10:00    0       \n"
        "SMB         192.168.1.10    445    DESKTOP-1        "
        "bob                           2026-10-01 09:00    2       \n"
        "SMB         192.168.1.10    445    DESKTOP-1        [+] "
        "Enumerated local groups\n"
        "SMB         192.168.1.10    445    DESKTOP-1        "
        "544 - Administrators\n"
        "SMB         192.168.1.10    445    DESKTOP-1        "
        "545 - Users\n"
        "SMB         192.168.1.10    445    DESKTOP-1        "
        "CORP\\alice                    logon_server: DC1\n"
        "SPOOLER     192.168.1.10    445    DESKTOP-1        "
        "Spooler service enabled\n")
    rows = parse_netexec_output(text, "smb")
    kinds = {(r["kind"], r["value"]) for r in rows}
    assert ("user", "alice") in kinds and ("user", "bob") in kinds
    assert ("group", "Administrators") in kinds
    assert ("session", "192.168.1.10 CORP\\alice") in kinds
    finding = [r for r in rows if r["kind"] == "finding"][0]
    assert finding["extra"]["template_id"] == "netexec-spooler-enabled"


def test_parse_ldap_users_groups_and_maq():
    text = (
        "LDAP        192.168.1.5     389    DC1              [*] "
        "Windows Server 2022 (name:DC1) (domain:corp.local) "
        "(signing:None) (channel binding:Never)\n"
        "LDAP        192.168.1.5     389    DC1              "
        "-Username-                    -Last PW Set-       -BadPW-  -Description-\n"
        "LDAP        192.168.1.5     389    DC1              "
        "alice                         2026-11-01 10:00    0        \n"
        "LDAP        192.168.1.5     389    DC1              "
        "-Group-                                  -Members- -Description-\n"
        "LDAP        192.168.1.5     389    DC1              "
        "Domain Admins                            2         \n"
        "MAQ         192.168.1.5     389    DC1              "
        "MachineAccountQuota: 10\n")
    rows = parse_netexec_output(text, "ldap")
    kinds = {(r["kind"], r["value"]) for r in rows}
    assert ("host", "192.168.1.5") in kinds
    assert ("user", "alice") in kinds
    assert ("group", "Domain Admins") in kinds
    findings = findings_from_rows(rows, preset="P9", protocol="ldap")
    assert [f["template_id"] for f in findings] == ["netexec-ldap-misconfig"]


def test_parse_rdp_nla_and_ssh_login():
    rdp = parse_netexec_output(
        "RDP         192.168.1.10    3389   DESKTOP-1        [*] "
        "Windows 11 (name:DESKTOP-1) (domain:CORP) (nla:False)\n", "rdp")
    assert rdp[0]["extra"]["nla"] is False
    findings = findings_from_rows(rdp, preset="P5", protocol="rdp")
    assert findings[0]["template_id"] == "netexec-rdp-nla-off"

    ssh = parse_netexec_output(
        "SSH         192.168.1.20    22     NONE             [*] "
        "SSH-2.0-OpenSSH_9.6\n"
        "SSH         192.168.1.20    22     NONE             [+] "
        "alice:Sup3rSecret! \n"
        "SSH         192.168.1.20    22     NONE             [-] "
        "bob:WrongPass1\n", "ssh")
    logins = {r["extra"]["username"]: r["extra"]["success"]
              for r in ssh if r["kind"] == "login"}
    assert logins == {"alice": True, "bob": False}
    assert "Sup3rSecret!" not in json.dumps(ssh)


def test_findings_mapping_no_cve_no_password():
    rows = parse_netexec_output(
        SMB_BANNER + SMB_LOGIN_OK + SMB_SHARES, "smb")
    findings = findings_from_rows(rows, preset="P5", protocol="smb")
    templates = {f["template_id"] for f in findings}
    assert templates == {
        "netexec-smb-signing-off", "netexec-smbv1-enabled",
        "netexec-blank-password", "netexec-admin-access",
        "netexec-share-writable", "netexec-share-readable"}
    blob = json.dumps(findings)
    assert "Sup3rSecret!" not in blob
    assert "CVE-" not in blob and "cvss" not in blob.lower()
    for finding in findings:
        assert finding["severity"] in (
            "critical", "high", "medium", "low", "info")
        assert finding["host"] == TARGET


def test_weak_password_and_sa_findings():
    rows = parse_netexec_output(SMB_LOGIN_OK, "smb")
    findings = findings_from_rows(rows, preset="P6", protocol="smb")
    assert "netexec-weak-password" in {f["template_id"] for f in findings}

    mssql = parse_netexec_output(
        "MSSQL       192.168.1.30    1433   SQL1             [+] "
        "SQL1\\sa:Sup3rSecret! (Pwn3d!)\n", "mssql")
    findings = findings_from_rows(mssql, preset="P10", protocol="mssql")
    assert "netexec-mssql-sa-login" in {f["template_id"] for f in findings}


def test_failed_login_is_not_a_finding():
    rows = parse_netexec_output(SMB_LOGIN_FAIL, "smb")
    assert findings_from_rows(rows, preset="P5", protocol="smb") == []


def test_redact_removes_exact_secrets():
    text = "CORP\\alice:Sup3rSecret! and Password1 again"
    assert _redact(text, ["Sup3rSecret!", "Password1"]) == \
        "CORP\\alice:[redacted] and [redacted] again"


def test_parse_empty_and_garbage_output():
    assert parse_netexec_output("", "smb") == []
    assert parse_netexec_output("not netexec output\n", "smb") == []
