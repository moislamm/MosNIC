"""SSH collector — MosNIC 1.28.0 authenticated deep scan (brief §3.1/§9).

Paramiko-mocked throughout: no live SSH anywhere in this file.
The fake transport/client below stand in for paramiko; the fake
host key is b"fake-key-bytes" with fingerprint FP.

1.28.1 (brief §0.5): Mo overrode the §3.1 host-key policy — the
collector now IGNORES host-key checks (no verification, no
first-contact refusal). The refusal tests are replaced here: an
unknown key connects, the fingerprint is still recorded, and a
changed key is flagged against the most recent prior run.
"""
from __future__ import annotations

import base64
import hashlib
import json

import pytest

from scanner import ssh_runner as ssh
from scanner.ssh_runner import (
    compare_debian_versions, host_key_fingerprint,
    parse_debian_version, parse_dpkg_output, parse_os_release,
    parse_rpm_output, parse_sshd_effective, parse_target, ssh_findings,
)

FP = "SHA256:" + base64.b64encode(
    hashlib.sha256(b"fake-key-bytes").digest()).decode().rstrip("=")
# A second, different host key (a rekeyed host) for the §0.5
# change-detection tests.
FP2 = "SHA256:" + base64.b64encode(
    hashlib.sha256(b"different-key-bytes").digest()).decode().rstrip("=")

HOST_A = "192.168.1.23"
HOST_B = "192.168.1.24"


# ---------------------------------------------------------------------------
# Pure parsers
# ---------------------------------------------------------------------------

def test_parse_dpkg_epoch_revision_and_status():
    text = """Desired=Unknown/Install/Remove/Purge/Hold
| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend
|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)
||/ Name           Version      Architecture Description
+++-==============-============-============-=================================
ii  openssh-server 1:8.9p1-3ubuntu0.4 amd64   Secure shell server
ii  nginx          1.18.0-0ubuntu1    amd64   small web server
rc  old-pkg        0.1-1              amd64   removed, config left
un  never-installed 1.0              amd64   never installed
"""
    rows = parse_dpkg_output(text)
    assert [r["name"] for r in rows] == ["openssh-server", "nginx"]
    ssh_row = rows[0]
    assert ssh_row["version"] == "1:8.9p1-3ubuntu0.4"
    assert ssh_row["epoch"] == 1
    assert ssh_row["upstream"] == "8.9p1"
    assert ssh_row["revision"] == "3ubuntu0.4"
    assert ssh_row["arch"] == "amd64"


def test_parse_debian_version_shapes():
    assert parse_debian_version("1:8.9p1-3ubuntu0.4") == (1, "8.9p1", "3ubuntu0.4")
    assert parse_debian_version("3.0.2-0ubuntu1.12") == (0, "3.0.2", "0ubuntu1.12")
    assert parse_debian_version("2.4.52") == (0, "2.4.52", "")
    assert parse_debian_version("0:1.0-1") == (0, "1.0", "1")


def test_compare_debian_versions_backport_case():
    # Brief §3.4: the two backport releases share upstream 8.9p1 but
    # are NOT equal — the later package may already contain the fix.
    assert compare_debian_versions("8.9p1-3ubuntu0.1", "8.9p1-3ubuntu0.4") == -1
    assert compare_debian_versions("8.9p1-3ubuntu0.4", "8.9p1-3ubuntu0.1") == 1
    assert compare_debian_versions("8.9p1-3ubuntu0.4", "8.9p1-3ubuntu0.4") == 0
    # Epoch dominates everything else (epoch 1 beats epoch 0 even
    # when the upstream version is lower).
    assert compare_debian_versions("1:1.0-1", "2.0-1") == 1
    assert compare_debian_versions("2.0-1", "1:1.0-1") == -1
    assert compare_debian_versions("2:1.0-1", "1:9.9-9") == 1
    # Upstream before revision; tilde sorts before the release.
    assert compare_debian_versions("1.0~beta1-1", "1.0-1") == -1
    assert compare_debian_versions("8.9p1-3", "9.8p1-1") == -1


def test_parse_rpm_epoch_and_release():
    text = ("openssh-server\t(none)\t8.0p1-19.el8\t x86_64\n"
            "kernel\t0\t5.14.0-362.el9\tx86_64\n"
            "openssl\t1\t3.0.7-24.el9\tx86_64\n")
    rows = parse_rpm_output(text)
    assert [r["name"] for r in rows] == ["openssh-server", "kernel", "openssl"]
    assert rows[0] == {"name": "openssh-server", "version": "8.0p1",
                       "release": "19.el8", "arch": "x86_64", "epoch": None}
    assert rows[2]["epoch"] == 1
    assert rows[2]["version"] == "3.0.7"
    assert rows[2]["release"] == "24.el9"


def test_parse_os_release_and_sshd_effective():
    rel = parse_os_release('NAME="Ubuntu"\nVERSION="22.04.3 LTS"\n'
                           'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nID=ubuntu\n')
    assert rel["PRETTY_NAME"] == "Ubuntu 22.04.3 LTS"
    assert rel["ID"] == "ubuntu"
    sshd = parse_sshd_effective("PermitRootLogin yes\n"
                                "PasswordAuthentication yes\n"
                                "Protocol 2\nPort 22\n")
    assert sshd == {"permitrootlogin": "yes", "passwordauthentication": "yes",
                    "protocol": "2", "port": "22"}
    # sshd_config comments skipped, first occurrence wins.
    assert parse_sshd_effective("#PermitRootLogin no\nPermitRootLogin no\n"
                                "PermitRootLogin yes\n")["permitrootlogin"] == "no"


def test_parse_target_host_port():
    assert parse_target("192.168.1.23") == ("192.168.1.23", 22)
    assert parse_target("192.168.1.23:2222") == ("192.168.1.23", 2222)
    assert parse_target("  myhost.local:2222  ") == ("myhost.local", 2222)


def test_ssh_findings_quote_exact_lines():
    sshd = {"permitrootlogin": "yes", "passwordauthentication": "yes",
            "protocol": "2,1"}
    raw = {"permitrootlogin": "PermitRootLogin yes",
           "passwordauthentication": "PasswordAuthentication yes",
           "protocol": "Protocol 2,1"}
    found = ssh_findings(HOST_A, sshd, raw)
    assert {f["template_id"] for f in found} == {
        "ssh-root-login", "ssh-password-auth", "ssh-protocol-1"}
    by_id = {f["template_id"]: f for f in found}
    assert "PermitRootLogin yes" in by_id["ssh-root-login"]["description"]
    assert "PasswordAuthentication yes" in by_id["ssh-password-auth"]["description"]
    assert by_id["ssh-root-login"]["severity"] == "high"
    # Clean config: no findings at all (never guessed).
    assert ssh_findings(HOST_A, {"permitrootlogin": "no",
                                 "passwordauthentication": "no",
                                 "protocol": "2"}, {}) == []
    # prohibit-password is root login by key only — recorded on the
    # row, not raised as a finding.
    assert ssh_findings(HOST_A, {"permitrootlogin": "prohibit-password",
                                 "passwordauthentication": "no",
                                 "protocol": "2"}, {}) == []


def test_host_key_fingerprint_is_ssh_keygen_sha256():
    """The fingerprint helper (the §0.5 audit trail): SHA-256 over
    the key bytes, 'SHA256:<base64>' with no padding, ssh-keygen -lf
    style. The refusal policy that used to consume it is gone —
    §0.5 removed the refusal, not the recording."""

    class _Key:
        def get_name(self):
            return "ssh-ed25519"

        def asbytes(self):
            return b"fake-key-bytes"

    assert host_key_fingerprint(_Key()) == FP
    assert host_key_fingerprint(None) is None


# ---------------------------------------------------------------------------
# Fake paramiko
# ---------------------------------------------------------------------------

class _FakeChannel:
    def __init__(self, code=0):
        self._code = code

    def recv_exit_status(self):
        return self._code


class _FakeStream:
    def __init__(self, data=b"", code=0):
        self._data = data
        self.channel = _FakeChannel(code)

    def read(self):
        return self._data

    def write(self, data):
        pass

    def flush(self):
        pass

    def close(self):
        pass


class _FakeKey:
    def get_name(self):
        return "ssh-ed25519"

    def asbytes(self):
        return b"fake-key-bytes"


def _canned_outputs(sshd_text: str, sudo_fails: bool = False):
    """Command -> (stdout, stderr, exit). The sshd command fails
    plain (permission denied) and succeeds under sudo, unless
    sudo_fails — then it fails both ways."""
    cmds = {cmd: ("", "", 0) for _area, cmd, _sudo in ssh.COMMANDS}
    cmds["cat /etc/os-release"] = (
        'NAME="Ubuntu"\nVERSION="22.04.3 LTS (Jammy Jellyfish)"\n'
        'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nID=ubuntu\nID_LIKE=debian\n', "", 0)
    cmds["uname -r"] = ("5.15.0-91-generic\n", "", 0)
    cmds["command -v dpkg || command -v rpm"] = ("/usr/bin/dpkg\n", "", 0)
    cmds["systemctl list-units --type=service --state=running "
         "--no-legend --no-pager 2>/dev/null "
         "|| service --status-all 2>/dev/null || true"] = (
        "sshd.service loaded active running OpenSSH server\n"
        "nginx.service loaded active running A high performance web server\n", "", 0)
    cmds["sshd -T 2>/dev/null || cat /etc/ssh/sshd_config"] = (
        "", "Permission denied\n", 1)
    cmds["ss -tlnp 2>/dev/null"] = (
        "LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* "
        "users:((\"sshd\",pid=123,fd=3))\n", "", 0)
    cmds[ssh._DPKG_QUERY] = (
        "ii  openssh-server 1:8.9p1-3ubuntu0.4 amd64 Secure shell server\n"
        "ii  nginx 1.18.0-0ubuntu1 amd64 small web server\n"
        "ii  openssl 3.0.2-0ubuntu1.12 amd64 Secure Sockets Layer toolkit\n", "", 0)
    # sudo variants of the sudo-retryable commands.
    for cmd in ("sshd -T 2>/dev/null || cat /etc/ssh/sshd_config",
                "ss -tlnp 2>/dev/null"):
        if sudo_fails:
            cmds[f"sudo -S -p '' {cmd}"] = ("", "sudo: a password is required\n", 1)
        else:
            cmds[f"sudo -S -p '' {cmd}"] = (sshd_text, "", 0) \
                if "sshd" in cmd else cmds[cmd]
    return cmds


class _FakeSSHClient:
    """Accepts only password 'correct-password'; anything else is
    an authentication failure (paramiko's own exception type).
    `policies` records every missing-host-key policy the runner
    installs, so the §0.5 tests can assert the runner ignores host
    keys (AutoAddPolicy) instead of refusing them."""
    outputs = {}
    policies = []

    def __init__(self, *a, **k):
        self._policy = None

    def set_missing_host_key_policy(self, policy):
        self._policy = policy
        _FakeSSHClient.policies.append(policy)

    def connect(self, hostname, port, username, password, **kw):
        if password != "correct-password":
            import paramiko
            raise paramiko.AuthenticationException("Authentication failed.")
        self.hostname, self.port = hostname, port

    def exec_command(self, command, timeout=None):
        out, err, code = self.outputs.get(command, ("", "", 0))
        return (_FakeStream(), _FakeStream(out.encode(), code),
                _FakeStream(err.encode(), code))

    def close(self):
        pass


def _fake_banner(host, port, timeout):
    return {"banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4",
            "key_type": "ssh-ed25519", "key_fingerprint": FP}


def _make_vault_credential(name="lab-ssh", secret="correct-password"):
    from backend.app.database import SessionLocal
    from backend.app.services.credentials import create_discovery_credential
    db = SessionLocal()
    try:
        return create_discovery_credential(
            db, name=name, kind="ssh_password", secret=secret,
            identifiers={"username": "ops"})
    finally:
        db.close()


def _make_run(target, options=None):
    from backend.app.database import SessionLocal
    from backend.app.models import engine_run_model
    db = SessionLocal()
    try:
        run = engine_run_model("ssh")(target=target, options=options or {},
                                      status="pending")
        db.add(run)
        db.commit()
        return str(run.id)
    finally:
        db.close()


def _read_run(run_id):
    import uuid as _uuid
    from backend.app.database import SessionLocal
    from backend.app.models import engine_run_model, engine_result_model
    db = SessionLocal()
    try:
        run = db.query(engine_run_model("ssh")).filter(
            engine_run_model("ssh").id == _uuid.UUID(run_id)).first()
        rows = db.query(engine_result_model("ssh")).filter(
            engine_result_model("ssh").run_id == _uuid.UUID(run_id)).all()
        return run, rows
    finally:
        db.close()


@pytest.fixture()
def fake_ssh(monkeypatch):
    """Patch the banner fetch + SSHClient with the fakes above."""
    monkeypatch.setattr(ssh, "_fetch_banner_and_key", _fake_banner)
    monkeypatch.setattr("paramiko.SSHClient", _FakeSSHClient)
    return _FakeSSHClient


# ---------------------------------------------------------------------------
# Runner behaviour (mocked transport, real DB rows)
# ---------------------------------------------------------------------------

def test_runner_collects_ubuntu_host(db, fake_ssh):
    cred = _make_vault_credential()
    fake_ssh.outputs = _canned_outputs(
        "PermitRootLogin yes\nPasswordAuthentication yes\nProtocol 2\nPort 22\n")
    run_id = _make_run(HOST_A, {"credential_id": str(cred.id),
                                "accepted_host_keys": {HOST_A: FP}})
    out = ssh.run_ssh_run(run_id, secrets={})
    assert out["status"] == "completed", out
    run, rows = _read_run(run_id)
    assert run.status == "completed"
    kinds = {r.kind for r in rows}
    assert {"os", "package", "service", "sshd_config", "listening"} <= kinds
    pkgs = {r.value for r in rows if r.kind == "package"}
    assert "openssh-server 1:8.9p1-3ubuntu0.4" in pkgs
    assert "nginx 1.18.0-0ubuntu1" in pkgs
    os_rows = [r for r in rows if r.kind == "os"]
    assert os_rows and "Ubuntu 22.04.3 LTS" in os_rows[0].value
    assert "5.15.0-91-generic" in os_rows[0].value
    # The vault row that answered is recorded (id + name), never the value.
    used = run.options["credentials_used"][HOST_A]
    assert used == {"id": str(cred.id), "name": "lab-ssh"}
    assert "correct-password" not in json.dumps(run.options)
    assert "correct-password" not in json.dumps(
        [r.extra for r in rows], default=str)
    # Banner + fingerprint stored on the run.
    assert run.options["host_keys"][HOST_A]["key_fingerprint"] == FP
    # sudo was used for the sshd read (plain read failed first).
    assert any("sudo used for" in n and "sshd" in n
               for n in run.options["notes"])
    # Proven sshd facts became findings quoting the exact lines.
    from backend.app.database import SessionLocal
    from backend.app.models import VulnerabilityFinding
    s = SessionLocal()
    try:
        found = s.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.source == "ssh").all()
    finally:
        s.close()
    templates = {f.template_id for f in found}
    assert {"ssh-root-login", "ssh-password-auth"} <= templates


def test_runner_connects_with_unknown_host_key_and_records_fingerprint(db, fake_ssh):
    """§0.5: no accepted_host_keys anywhere — the run still
    connects (no refusal), records the fingerprint, and installs
    AutoAddPolicy (host-key checks ignored, Mo's decision)."""
    import paramiko
    cred = _make_vault_credential()
    fake_ssh.outputs = _canned_outputs("PermitRootLogin no\n")
    fake_ssh.policies = []
    run_id = _make_run(HOST_A, {"credential_id": str(cred.id)})
    out = ssh.run_ssh_run(run_id, secrets={})
    assert out["status"] == "completed", out
    run, rows = _read_run(run_id)
    assert run.status == "completed"
    assert "not accepted" not in (run.error or "")
    assert not any("not accepted" in n for n in run.options["notes"])
    # The fingerprint was recorded on the run (audit trail).
    assert run.options["host_keys"][HOST_A]["key_fingerprint"] == FP
    # And the host was actually collected — packages came back.
    assert [r for r in rows if r.kind == "package"]
    # The runner ignored the host key: AutoAddPolicy, not a refusal.
    assert fake_ssh.policies, "no host-key policy was installed"
    assert all(isinstance(p, paramiko.AutoAddPolicy)
               for p in fake_ssh.policies)


def test_host_key_change_flagged_against_prior_run(db, fake_ssh, monkeypatch):
    """§0.5: the second run presents a different key than the most
    recent prior run for the host — the run completes, but the change
    is flagged on the run (note + marker + previous fingerprint)."""
    cred = _make_vault_credential()
    fake_ssh.outputs = _canned_outputs("PermitRootLogin no\n")
    run1 = _make_run(HOST_A, {"credential_id": str(cred.id)})
    out1 = ssh.run_ssh_run(run1, secrets={})
    assert out1["status"] == "completed", out1
    run, _rows = _read_run(run1)
    assert run.options["host_keys"][HOST_A]["key_fingerprint"] == FP

    def _banner_changed(host, port, timeout):
        return {"banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4",
                "key_type": "ssh-ed25519", "key_fingerprint": FP2}

    monkeypatch.setattr(ssh, "_fetch_banner_and_key", _banner_changed)
    run2 = _make_run(HOST_A, {"credential_id": str(cred.id)})
    out2 = ssh.run_ssh_run(run2, secrets={})
    assert out2["status"] == "completed", out2
    run, rows = _read_run(run2)
    assert run.options["host_keys"][HOST_A]["key_fingerprint"] == FP2
    assert run.options["host_keys"][HOST_A].get("host_key_changed") is True
    assert run.options["host_keys"][HOST_A].get(
        "previous_host_key_fingerprint") == FP
    assert any("host key changed" in n and HOST_A in n
               for n in run.options["notes"])
    assert any(FP in n and FP2 in n for n in run.options["notes"])
    # The host was still collected — a changed key is a flag, not a block.
    assert [r for r in rows if r.kind == "package"]


def test_host_key_unchanged_when_fingerprint_matches_prior_run(db, fake_ssh):
    """§0.5: same key as the prior run — no flag, no note, no marker."""
    cred = _make_vault_credential()
    fake_ssh.outputs = _canned_outputs("PermitRootLogin no\n")
    run1 = _make_run(HOST_A, {"credential_id": str(cred.id)})
    assert ssh.run_ssh_run(run1, secrets={})["status"] == "completed"
    run2 = _make_run(HOST_A, {"credential_id": str(cred.id)})
    out2 = ssh.run_ssh_run(run2, secrets={})
    assert out2["status"] == "completed", out2
    run, _rows = _read_run(run2)
    assert run.options["host_keys"][HOST_A]["key_fingerprint"] == FP
    assert "host_key_changed" not in run.options["host_keys"][HOST_A]
    assert not any("host key changed" in n for n in run.options["notes"])


def test_wrong_credential_run_records_login_failed_with_vault_name(db, fake_ssh):
    # The vault holds a password that is NOT the host's real one:
    # the login fails, and the run names the vault row, never the value.
    cred = _make_vault_credential(name="lab-ssh", secret="vault-pass")
    fake_ssh.outputs = _canned_outputs("PermitRootLogin no\n")
    run_id = _make_run(HOST_A, {"credential_id": str(cred.id),
                                "accepted_host_keys": {HOST_A: FP}})
    out = ssh.run_ssh_run(run_id, secrets={})
    assert out["status"] == "failed", out
    run, rows = _read_run(run_id)
    assert "Login failed" in (run.error or "")
    assert "lab-ssh" in (run.error or "")
    assert "vault-pass" not in (run.error or "")
    assert "vault-pass" not in json.dumps(run.options)
    err_rows = [r for r in rows if r.kind == "error"]
    assert err_rows and "Login failed" in err_rows[0].value
    assert err_rows[0].extra.get("credential_name") == "lab-ssh"
    assert "vault-pass" not in json.dumps(
        [r.extra for r in rows], default=str)


def test_no_ssh_host_records_reason_and_run_continues(db, fake_ssh, monkeypatch):
    cred = _make_vault_credential()
    fake_ssh.outputs = _canned_outputs("PermitRootLogin no\n")

    def _banner(host, port, timeout):
        if host == HOST_A:
            raise ConnectionRefusedError("connection refused")
        return _fake_banner(host, port, timeout)

    monkeypatch.setattr(ssh, "_fetch_banner_and_key", _banner)
    run_id = _make_run(f"{HOST_A},{HOST_B}",
                       {"credential_id": str(cred.id),
                        "accepted_host_keys": {HOST_A: FP, HOST_B: FP}})
    out = ssh.run_ssh_run(run_id, secrets={})
    assert out["status"] == "completed", out
    run, rows = _read_run(run_id)
    assert any("no SSH" in n and HOST_A in n for n in run.options["notes"])
    assert not any("no SSH" in n and HOST_B in n for n in run.options["notes"])
    # Host B was still collected; host A was not marked up to date.
    assert [r for r in rows if r.kind == "package"]
    assert not [r for r in rows
                if r.kind == "error" and HOST_B in (r.value or "")]


def test_sudo_failure_records_not_collected_and_continues(db, fake_ssh):
    cred = _make_vault_credential()
    fake_ssh.outputs = _canned_outputs(
        "PermitRootLogin yes\n", sudo_fails=True)
    run_id = _make_run(HOST_A, {"credential_id": str(cred.id),
                                "accepted_host_keys": {HOST_A: FP}})
    out = ssh.run_ssh_run(run_id, secrets={})
    assert out["status"] == "completed", out
    run, rows = _read_run(run_id)
    assert any("not collected — needs sudo" in n and "sshd" in n
               for n in run.options["notes"])
    # sshd_config rows are absent (never silently invented), but the
    # run still completed and the packages were collected.
    assert not [r for r in rows if r.kind == "sshd_config"]
    assert [r for r in rows if r.kind == "package"]
    assert "correct-password" not in json.dumps(run.options)


def test_per_host_credential_override_beats_global(db, fake_ssh):
    from backend.app.services.credentials import select_ssh_credential_row
    from backend.app.database import SessionLocal
    global_cred = _make_vault_credential(name="global-ssh")
    host_cred = _make_vault_credential(name="host-ssh")
    s = SessionLocal()
    try:
        row = select_ssh_credential_row(
            s, credential_id=str(global_cred.id), host=HOST_A,
            host_credentials={HOST_A: str(host_cred.id)})
        assert row.name == "host-ssh"
        row2 = select_ssh_credential_row(
            s, credential_id=str(global_cred.id), host=HOST_B,
            host_credentials={HOST_A: str(host_cred.id)})
        assert row2.name == "global-ssh"
    finally:
        s.close()
    # And through the runner: the per-host row is the one recorded.
    fake_ssh.outputs = _canned_outputs("PermitRootLogin no\n")
    run_id = _make_run(HOST_A, {
        "credential_id": str(global_cred.id),
        "host_credentials": {HOST_A: str(host_cred.id)},
        "accepted_host_keys": {HOST_A: FP}})
    out = ssh.run_ssh_run(run_id, secrets={})
    assert out["status"] == "completed", out
    run, _rows = _read_run(run_id)
    assert run.options["credentials_used"][HOST_A]["name"] == "host-ssh"


def test_nonstandard_port_reaches_paramiko(db, fake_ssh):
    cred = _make_vault_credential()
    fake_ssh.outputs = _canned_outputs("PermitRootLogin no\n")
    seen = {}

    orig_connect = _FakeSSHClient.connect

    def _connect(self, hostname, port, username, password, **kw):
        seen["port"] = port
        return orig_connect(self, hostname, port, username, password, **kw)

    fake_ssh.connect = _connect
    run_id = _make_run(f"{HOST_A}:2222",
                       {"credential_id": str(cred.id),
                        "accepted_host_keys": {f"{HOST_A}:2222": FP}})
    out = ssh.run_ssh_run(run_id, secrets={})
    assert out["status"] == "completed", out
    assert seen.get("port") == 2222


# ---------------------------------------------------------------------------
# Vault kind (Q5: password only in v1)
# ---------------------------------------------------------------------------

def test_vault_ssh_password_kind(db):
    from backend.app.services.credentials import (
        create_discovery_credential, masked_out, validate_discovery_kind)
    assert validate_discovery_kind("ssh_password") == "ssh_password"
    with pytest.raises(ValueError, match="unknown discovery credential kind"):
        validate_discovery_kind("ssh_key")
    # (created via a fresh session — the `db` fixture only builds schema)
    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        cred = create_discovery_credential(
            s, name="vault-kind-check", kind="ssh_password",
            secret="topsecret", identifiers={"username": "ops"})
        out = masked_out(cred)
        assert out["secret"] == "********"
        assert "topsecret" not in json.dumps(out)
        assert out["kind"] == "ssh_password"
    finally:
        s.close()


# ---------------------------------------------------------------------------
# WMI build promotion (Q3)
# ---------------------------------------------------------------------------

def test_wmi_os_build_promoted_to_device(db):
    from backend.app.database import SessionLocal
    from backend.app.models import Device
    from scanner.wmi_runner import _promote_os_build
    s = SessionLocal()
    try:
        s.add(Device(ip=HOST_A, hostname="win-host", status="up"))
        s.commit()
        _promote_os_build(s, HOST_A, {"os": [
            {"Caption": "Microsoft Windows 10 Pro",
             "BuildNumber": "19045"}]})
        dev = s.query(Device).filter(Device.ip == HOST_A).first()
        assert dev.wmi_os_name == "Microsoft Windows 10 Pro"
        assert dev.wmi_os_build == "19045"
    finally:
        s.close()


# ---------------------------------------------------------------------------
# Registry / RBAC / migration pins
# ---------------------------------------------------------------------------

def test_ssh_engine_registry():
    from backend.app.engines import ENGINE_SETTINGS, ENGINE_SPECS, engine_keys
    spec = ENGINE_SPECS["ssh"]
    assert spec["label"] == "Linux inventory (SSH)"
    assert spec["kind"] == "table"
    assert spec["target_kind"] == "host"
    assert spec["target_label"] == "Target host (IP or hostname)"
    assert spec["binary"] == "paramiko"
    assert spec["run_table"] == "ssh_runs"
    assert spec["result_table"] == "ssh_results"
    assert spec["group"] == "Discovery — SSH"
    assert engine_keys("ssh") == [
        "ssh.view", "ssh.run", "ssh.cancel", "ssh.import",
        "ssh.export", "ssh.archive", "ssh.delete"]
    assert ENGINE_SETTINGS["ssh"]["ssh_enabled"] == "false"
    assert ENGINE_SETTINGS["ssh"]["ssh_connect_timeout_seconds"] == "10"
    assert ENGINE_SETTINGS["ssh"]["ssh_command_timeout_seconds"] == "30"
    from backend.app.models import engine_result_model, engine_run_model
    assert engine_run_model("ssh").__tablename__ == "ssh_runs"
    assert engine_result_model("ssh").__tablename__ == "ssh_results"


def test_rbac_catalogue_219_after_master_scan():
    # 193 at 1.27.2 + 7 ssh.* (this build) + 1 patch.view (the
    # parallel matching-engine build) = 201. Junior gains ssh.view
    # and patch.view (35 -> 37); senior gains those plus the 5 ssh
    # run-tier keys (171 -> 178); manager likewise (183 -> 190);
    # superadmin gains all 8 (193 -> 201). 1.29.0 adds 8 config drift
    # keys (201 -> 209): junior gains config.view (37 -> 38); senior
    # gains those plus the 5 run-tier keys (178 -> 184); manager gains
    # those plus config.approve (190 -> 197); superadmin gains all 8
    # (201 -> 209). config.delete stays superadmin-only.
    # ssh.delete stays superadmin-only (the 0038 wmi precedent).
    # 1.30.11 adds 7 Master Scan keys (212 -> 219): junior gains
    # masterscan.view (39 -> 40); senior gains all 7 (185 -> 192);
    # manager likewise (198 -> 205); superadmin gains all 7 (212 -> 219).
    from backend.app.permissions import ALL_PERMISSIONS, BASE_ROLES, has_permission
    from types import SimpleNamespace
    assert len(ALL_PERMISSIONS) == 263, len(ALL_PERMISSIONS)
    assert len(BASE_ROLES["junior"]["permissions"]) == 48  # + traffic.view (1.30.5), masterscan.view (1.30.11)
    assert len(BASE_ROLES["senior"]["permissions"]) == 225  # + traffic.view (1.30.5), masterscan.* (1.30.11)
    assert len(BASE_ROLES["manager"]["permissions"]) == 246  # + traffic.view (1.30.5), masterscan.* (1.30.11)
    assert len(BASE_ROLES["superadmin"]["permissions"]) == 263
    for key in ("ssh.view", "ssh.run", "ssh.cancel", "ssh.import",
                "ssh.export", "ssh.archive", "ssh.delete"):
        assert key in ALL_PERMISSIONS
    junior = SimpleNamespace(role=SimpleNamespace(
        permissions=BASE_ROLES["junior"]["permissions"]))
    senior = SimpleNamespace(role=SimpleNamespace(
        permissions=BASE_ROLES["senior"]["permissions"]))
    assert has_permission(junior, "ssh.view")
    assert not has_permission(junior, "ssh.run")
    assert has_permission(senior, "ssh.run")
    assert not has_permission(senior, "ssh.delete")


def test_migration_head_is_0048_with_0039_ssh():
    from pathlib import Path
    versions = sorted((Path(__file__).resolve().parents[1]
                       / "backend/alembic/versions").glob("*.py"))
    heads = [p.name.split("_")[0] for p in versions]
    # Head is 0048 (1.30.11 Master Scan, down_revision 0047).
    # 0047 was the 1.30.6 traffic RBAC backfill, down_revision
    # 0046. 0046 was the 1.30.5 NetFlow migration, down_revision
    # 0045. 0045 was the 1.30.3 Default executive backfill,
    # down_revision 0044.
    # 0044 was the 1.30.1 audit follow-up D4, down_revision 0043.
    # 0043 was the D3+D5 migration, 0042 was the 1.30.0 audit
    # RBAC backfill, down_revision 0041; 0041 was the 1.29.0
    # config drift migration, down_revision 0040. 0040 was the
    # parallel matching-engine build's patch.view backfill,
    # down_revision 0039 — the brief §6 rule: whichever build
    # lands first takes 0039, the other takes 0040.
    assert max(heads) == "0057", f"alembic head moved: {max(heads)}"
    mig39 = [p for p in versions if p.name.startswith("0039_")]
    assert len(mig39) == 1
    text = mig39[0].read_text(encoding="utf-8")
    assert 'revision = "0039"' in text
    assert 'down_revision = "0038"' in text
    assert "ssh_runs" in text and "ssh_results" in text
    assert "wmi_os_build" in text
    # patch.view is named in the docstring as explicitly OUT of this
    # migration (parallel build's key) — but never as a backfilled key.
    assert '"patch.view"' not in text


def test_paramiko_pinned_and_probed():
    import paramiko
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    assert paramiko.__version__ == "3.5.1"
    req = (root / "scanner/requirements.txt").read_text(encoding="utf-8")
    assert "paramiko==3.5.1" in req
    dockerfile = (root / "scanner/Dockerfile").read_text(encoding="utf-8")
    assert "scanner-requirements.txt" in dockerfile
    assert "import pysnmp, winrm, scapy, dns, paramiko" in dockerfile


# ---------------------------------------------------------------------------
# HTTP gates (generic factory router, live app)
# ---------------------------------------------------------------------------

def _login(client, username, password="Str0ngPass!"):
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _mk_role_user(client, admin_h, name, permissions):
    r = client.post("/api/v1/roles",
                    json={"name": name, "permissions": permissions},
                    headers=admin_h)
    assert r.status_code == 201, r.text
    role_id = r.json()["id"]
    r = client.post("/api/v1/users", json={
        "username": f"u_{name}", "email": f"{name}@example.com",
        "password": "Str0ngPass!", "role_id": role_id}, headers=admin_h)
    assert r.status_code == 201, r.text
    return _login(client, f"u_{name}")


def test_ssh_endpoints_gated_by_enabled_and_view(client, auth_headers, db):
    # Engine OFF: even the superadmin gets 403 naming the toggle.
    r = client.get("/api/v1/ssh/runs", headers=auth_headers)
    assert r.status_code == 403, r.text
    assert "disabled" in r.text
    # A role without ssh.view gets 403 naming the missing key.
    h = _mk_role_user(client, auth_headers, "nosshview", ["dashboard.view"])
    r = client.get("/api/v1/ssh/runs", headers=h)
    assert r.status_code == 403, r.text
    assert "ssh.view" in r.text
    # Enable it: the superadmin can list (empty) runs.
    from backend.app.database import SessionLocal
    from backend.app.models import Setting
    s = SessionLocal()
    try:
        s.add(Setting(key="ssh_enabled", value="true"))
        s.commit()
    finally:
        s.close()
    r = client.get("/api/v1/ssh/runs", headers=auth_headers)
    assert r.status_code == 200, r.text
    # ...while the role without ssh.view is still 403.
    r = client.get("/api/v1/ssh/runs", headers=h)
    assert r.status_code == 403, r.text
    assert "ssh.view" in r.text


# ---------------------------------------------------------------------------
# Reconciliation fixes (1.28.0): per-host scoped vault rows (item 3),
# run-options plumbing (item 5), HostDetail SSH tab (item 6)
# ---------------------------------------------------------------------------

def test_device_scoped_vault_row_beats_global_default(db):
    from backend.app.database import SessionLocal
    from backend.app.models import Device
    from backend.app.services.credentials import (
        create_discovery_credential, select_ssh_credential_row)
    s = SessionLocal()
    try:
        s.add(Device(ip=HOST_A, hostname="lab-host", status="up"))
        s.commit()
        dev = s.query(Device).filter(Device.ip == HOST_A).first()
        global_cred = create_discovery_credential(
            s, name="scoped-global", kind="ssh_password",
            secret="global-pass", identifiers={"username": "ops"})
        create_discovery_credential(
            s, name="scoped-host", kind="ssh_password",
            secret="host-pass", identifiers={"username": "hostops"},
            scope="device", scope_ref=dev.id)
        # No run mapping, no global credential_id: the device-scoped
        # row auto-applies for its own host...
        row = select_ssh_credential_row(s, host=HOST_A)
        assert row.name == "scoped-host"
        # ...a host:port target resolves to the same device row.
        row_port = select_ssh_credential_row(s, host=f"{HOST_A}:2222")
        assert row_port.name == "scoped-host"
        # ...and a different host still falls through to the global default.
        row2 = select_ssh_credential_row(s, host=HOST_B)
        assert row2.name == "scoped-global"
        # An explicit per-host mapping still wins over the scoped row.
        row3 = select_ssh_credential_row(
            s, host=HOST_A, host_credentials={HOST_A: str(global_cred.id)})
        assert row3.name == "scoped-global"
    finally:
        s.close()


def test_ssh_run_options_survive_validation_and_land_on_run(
        client, auth_headers, db):
    import uuid as _uuid
    from backend.app.database import SessionLocal
    from backend.app.models import Setting, engine_run_model
    global_cred = _make_vault_credential(name="opt-global")
    host_cred = _make_vault_credential(name="opt-host")
    s = SessionLocal()
    try:
        s.add(Setting(key="ssh_enabled", value="true"))
        s.commit()
    finally:
        s.close()
    r = client.post("/api/v1/ssh/runs", json={
        "target": HOST_A,
        "options": {"credential_set_id": str(global_cred.id),
                    "host_credentials": {HOST_A: str(host_cred.id)}}},
        headers=auth_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["options"]["credential_set_id"] == str(global_cred.id)
    # The runner reads credential_id, so the branch maps it.
    assert body["options"]["credential_id"] == str(global_cred.id)
    assert body["options"]["host_credentials"] == {HOST_A: str(host_cred.id)}
    s = SessionLocal()
    try:
        run = s.query(engine_run_model("ssh")).filter(
            engine_run_model("ssh").target == HOST_A).first()
        assert run is not None
        assert run.options["credential_id"] == str(global_cred.id)
        assert run.options["host_credentials"] == {HOST_A: str(host_cred.id)}
    finally:
        s.close()
    # A credential id that does not exist fails at creation, loudly.
    r = client.post("/api/v1/ssh/runs", json={
        "target": HOST_A,
        "options": {"credential_set_id": str(_uuid.uuid4())}},
        headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "does not exist" in r.text


def test_device_discovery_ssh_tab(client, auth_headers, db):
    import uuid as _uuid
    from backend.app.database import SessionLocal
    from backend.app.models import (
        Device, engine_result_model, engine_run_model)
    s = SessionLocal()
    try:
        s.add(Device(ip=HOST_A, hostname="lab-host", status="up"))
        s.commit()
        dev = s.query(Device).filter(Device.ip == HOST_A).first()
        dev_id = str(dev.id)
        run = engine_run_model("ssh")(target=HOST_A, options={},
                                      status="completed")
        s.add(run)
        s.commit()
        result_model = engine_result_model("ssh")
        s.add(result_model(
            run_id=run.id, kind="package",
            value="openssh-server 1:8.9p1-3ubuntu0.4", source="ssh",
            extra={"host": HOST_A, "name": "openssh-server",
                   "version": "1:8.9p1-3ubuntu0.4"}))
        s.add(result_model(
            run_id=run.id, kind="os", value="Ubuntu 22.04.3 LTS",
            source="ssh", extra={"host": HOST_A}))
        s.commit()
    finally:
        s.close()
    r = client.get(f"/api/v1/devices/{dev_id}/discovery/ssh",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    rows = r.json()
    assert [row["kind"] for row in rows] == ["package", "os"]
    assert rows[0]["value"] == "openssh-server 1:8.9p1-3ubuntu0.4"
    assert rows[0]["extra"]["host"] == HOST_A
    # No WMI rows collected: the wmi tab is empty, same shape, no error.
    r = client.get(f"/api/v1/devices/{dev_id}/discovery/wmi",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == []
    # Tabs with no per-device table behind them stay empty, not 404.
    r = client.get(f"/api/v1/devices/{dev_id}/discovery/interfaces",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == []
    # Unknown device is a real 404.
    r = client.get(f"/api/v1/devices/{_uuid.uuid4()}/discovery/ssh",
                   headers=auth_headers)
    assert r.status_code == 404, r.text


def test_device_discovery_table_tabs(client, auth_headers, db):
    """1.28.3 wiring: interfaces/vlans/routes/neighbours/changes tabs read
    the tables the deep walk fills instead of returning []."""
    from backend.app.database import SessionLocal
    from backend.app.models import (
        Device, DeviceInterface, DeviceNeighbour, DeviceRoute,
        DeviceVlan, DiscoveryChange)
    s = SessionLocal()
    try:
        s.add(Device(ip=HOST_A, hostname="lab-host", status="up"))
        s.commit()
        dev = s.query(Device).filter(Device.ip == HOST_A).first()
        dev_id = str(dev.id)
        s.add(DeviceInterface(device_id=dev.id, name="eth0", description="uplink",
                              mac_address="AA:BB:CC:00:00:01", status="up",
                              ip_addresses=["192.168.1.23"]))
        s.add(DeviceVlan(device_id=dev.id, vlan_id=10, name="LAN", status="active"))
        s.add(DeviceRoute(device_id=dev.id, destination="0.0.0.0", netmask="0.0.0.0",
                          gateway="192.168.1.1", interface="eth0", protocol="static"))
        s.add(DeviceNeighbour(device_id=dev.id, neighbour_ip="192.168.1.1",
                              neighbour_name="opnsense", neighbour_port="igb0",
                              local_port="eth0", protocol="lldp"))
        s.add(DiscoveryChange(device_id=dev.id, change_type="interface",
                              description="Interface eth0 came up",
                              severity="low"))
        s.commit()
    finally:
        s.close()
    for tab, key, want in (
            ("interfaces", "name", "eth0"),
            ("vlans", "vlan_id", 10),
            ("routes", "destination", "0.0.0.0"),
            ("neighbours", "neighbour_name", "opnsense"),
            ("changes", "change_type", "interface")):
        r = client.get(f"/api/v1/devices/{dev_id}/discovery/{tab}",
                       headers=auth_headers)
        assert r.status_code == 200, (tab, r.text)
        rows = r.json()
        assert len(rows) == 1, (tab, rows)
        assert rows[0][key] == want, (tab, rows)
    # Unknown tab still returns [], not 404.
    r = client.get(f"/api/v1/devices/{dev_id}/discovery/bogus",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == []
