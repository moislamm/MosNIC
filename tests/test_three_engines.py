"""Tests for the 1.14.0 engine pack (Prowler, massdns, subfinder).

Three layers, mirroring test_engines_1_10.py:
(a) pure unit tests — argv building + parsers, incl. the nasty cases
    from the brief (Prowler exits 3 with findings, massdns TIMEOUT
    rows, subfinder exits 0 with every source failed);
(b) fake-binary end-to-end runs of every runner against the test
    SQLite DB (fake binaries are small scripts in tmp_path, pointed
    at via the *_PATH env vars the runners read);
(c) router RBAC matrix + import validation + migration 0034
    round-trip + vuln_updates engine rows + credentials vault.

No Docker, no live binaries, no network beyond the test DB. The
Prowler OCSF fixture (tests/fixtures/prowler-ocsf-sample.json) is
REAL output from the pinned binary's `iac` provider — see
the design notes/probes/prowler-iac/ — not hand-written.
"""
import json
import os
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect

from backend.app.database import SessionLocal
from backend.app.models import (
    AuditLog, EngineCredential, engine_result_model, engine_run_model,
)
from backend.app.services.secrets import encrypt_secret
from scanner.massdns_runner import (
    build_massdns_args, parse_massdns_ndjson, parse_massdns_simple,
    run_massdns_run, split_names,
)
from scanner.prowler_runner import (
    PROWLER_VERSION, TEST_CHECKS, build_prowler_args, parse_prowler_ocsf,
    run_prowler_run,
)
# Aliased on import: a bare `test_*` name in this module would be
# collected by pytest as a test function (fixture 'cred' not found).
from scanner.prowler_runner import (
    test_prowler_credential as _test_prowler_credential,
)
from scanner.subfinder_runner import (
    KEYLESS_SOURCES, KNOWN_SOURCES, SUBFINDER_VERSION,
    build_subfinder_args, parse_subfinder_json, parse_subfinder_stats,
    parse_subfinder_txt, run_subfinder_run, validate_sources,
)
from scanner.subfinder_runner import (
    test_subfinder_credential as _test_subfinder_credential,
)

THREE_ENGINES = ["prowler", "massdns", "subfinder"]
FIXTURES = Path(__file__).resolve().parent / "fixtures"


# --- helpers ---------------------------------------------------------------

def _write_script(path: Path, body: str) -> str:
    path.write_text(body)
    path.chmod(0o755)
    return str(path)


def _make_run(slug: str, target: str, options: dict | None = None) -> str:
    db = SessionLocal()
    try:
        model = engine_run_model(slug)
        run = model(target=target, options=options or {}, status="pending")
        db.add(run)
        db.commit()
        return str(run.id)
    finally:
        db.close()


def _login(client, username: str, password: str = "Str0ngPass!"):
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _make_user_headers(client, auth_headers, username: str, role: str):
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=auth_headers)
    assert r.status_code == 201, r.text
    return _login(client, username)


def _enable_engine(client, auth_headers, slug: str):
    r = client.put("/api/v1/settings", json={f"{slug}_enabled": True},
                   headers=auth_headers)
    assert r.status_code == 200, r.text


def _make_credential(db, kind: str, provider: str, name: str,
                     identifiers: dict | None = None,
                     secret: str = "test-secret") -> str:
    row = EngineCredential(
        name=name, kind=kind, provider=provider,
        identifiers=identifiers or {},
        secret_encrypted=encrypt_secret(secret),
        created_by=None)
    db.add(row)
    db.commit()
    return str(row.id)


# --- (a) Prowler: argv + parser ---------------------------------------------

def test_prowler_args():
    args = build_prowler_args(
        "aws", "/tmp/out", "prowler",
        checks=["s3_bucket_public_access"], services=["s3"],
        severity="high", compliance="cis_2.0_aws",
        regions=["eu-west-1", "us-east-1"])
    assert args[:2] == ["prowler", "aws"]
    assert args[2:8] == ["-M", "json-ocsf", "-o", "/tmp/out", "-F", "prowler"]
    # -z keeps exit 0 when findings are found (exit 3 otherwise).
    assert "-z" in args
    # List flags take SPACE-separated values (argparse nargs) — a
    # comma-joined value would be read as one nonexistent check.
    i = args.index("--checks")
    assert args[i + 1] == "s3_bucket_public_access"
    assert args[args.index("--services") + 1] == "s3"
    assert args[args.index("--severity") + 1] == "high"
    assert args[args.index("--compliance") + 1] == "cis_2.0_aws"
    i = args.index("--region")
    assert args[i + 1:i + 3] == ["eu-west-1", "us-east-1"]
    # No filters -> no filter flags at all.
    bare = build_prowler_args("gcp", "/tmp/out", "prowler")
    assert "--checks" not in bare and "--services" not in bare
    assert "--severity" not in bare and "--compliance" not in bare
    assert "--region" not in bare


def test_prowler_parser_real_ocsf_fixture():
    """The fixture is real `prowler iac` JSON-OCSF output from the
    pinned binary — the parser must handle its exact shape."""
    text = (FIXTURES / "prowler-ocsf-sample.json").read_text()
    rows, summary = parse_prowler_ocsf(text)
    assert summary["total"] > 0, "fixture must contain findings"
    assert summary["fail"] + summary["manual"] == len(rows)
    assert summary["pass"] >= 0
    for row in rows:
        assert row["kind"] == "finding"
        assert row["source"] == "prowler"
        assert "::" in row["value"]
        assert row["extra"]["check_id"]
        assert row["extra"]["status"] in ("FAIL", "MANUAL")
    # PASS rows are counted, never stored.
    assert summary["pass"] == summary["total"] - len(rows)


def test_prowler_parser_json_array_form():
    text = json.dumps([
        {"status_code": "FAIL", "check_id": "s3_bucket_public_access",
         "check_title": "S3 public access", "severity": "high",
         "provider": "aws", "account_id": "123456789012",
         "region": "eu-west-1", "resource_id": "my-bucket",
         "risk": "Data exposure", "remediation": "Block public access"},
        {"status_code": "PASS", "check_id": "iam_root_mfa_enabled",
         "provider": "aws", "account_id": "123456789012"},
    ])
    rows, summary = parse_prowler_ocsf(text)
    assert summary == {"total": 2, "pass": 1, "fail": 1, "manual": 0}
    assert len(rows) == 1
    assert rows[0]["value"] == "s3_bucket_public_access:: my-bucket"
    assert rows[0]["extra"]["severity"] == "high"


def test_prowler_parser_scrubs_secrets():
    """Cloud configuration can contain secret-shaped values — the
    parser must never store them in a result row's extra."""
    text = json.dumps([{
        "status_code": "FAIL", "check_id": "iam_user_access_key_exposed",
        "provider": "aws", "account_id": "123456789012",
        "resource_id": "AKIAIOSFODNN7EXAMPLE",
        "risk": "key AKIAIOSFODNN7EXAMPLE is exposed",
        "remediation": "Rotate it",
        "secret_value": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    }])
    rows, summary = parse_prowler_ocsf(text)
    assert len(rows) == 1
    blob = json.dumps(rows[0]["extra"])
    assert "AKIAIOSFODNN7EXAMPLE" not in blob
    assert "wJalrXUtnFEMI" not in blob
    assert "[redacted]" in blob


def test_prowler_test_checks_known():
    # One cheap, always-present check per provider for the
    # credential test — the ids must exist in --list-checks output.
    assert set(TEST_CHECKS) == {"aws", "azure", "gcp"}
    assert all(isinstance(v, str) and v for v in TEST_CHECKS.values())


# --- (a) massdns: argv + parsers ---------------------------------------------

def test_massdns_split_names():
    assert split_names("example.com, www.example.com\nexample.com.") == [
        "example.com", "www.example.com"]
    assert split_names("") == []
    assert split_names("  a.com ; b.com  ") == ["a.com", "b.com"]


def test_massdns_args():
    args = build_massdns_args(
        resolvers_file="/tmp/res.txt", record_type="A",
        output_file="/tmp/out.ndjson", names_file="/tmp/names.txt",
        resolve_count=50)
    assert args[0] == "massdns"
    assert args[1:5] == ["-r", "/tmp/res.txt", "-t", "A"]
    assert args[5:9] == ["-o", "Je", "-w", "/tmp/out.ndjson"]
    # --root: the scanner runs as root; without it massdns drops to
    # nobody and cannot write /app/reports.
    assert "--root" in args
    assert args[args.index("-c") + 1] == "50"


def test_massdns_parser_real_probe_ndjson():
    """The probe's real smoke output: every name TIMEOUT (this
    sandbox's egress blocks UDP DNS) — timeout rows are evidence,
    not dropped."""
    text = (FIXTURES / "massdns-probe.ndjson").read_text()
    rows, summary = parse_massdns_ndjson(text)
    assert summary["timeout"] == 3
    assert summary["resolved"] == 0 and summary["nxdomain"] == 0
    assert len(rows) == 3
    assert all(r["kind"] == "timeout" for r in rows)
    assert {r["value"] for r in rows} == {
        "example.com", "www.example.com",
        "nonexistent-name-xyz123.example.com"}


def test_massdns_parser_noerror_nxdomain_malformed():
    text = "\n".join([
        json.dumps({"name": "example.com.", "type": "A", "class": "IN",
                    "status": "NOERROR", "data": {"answers": [
                        {"name": "example.com.", "type": "A", "class": "IN",
                         "ttl": 300, "data": "93.184.216.34"}]}}),
        json.dumps({"name": "nope.example.com.", "type": "A", "class": "IN",
                    "status": "NXDOMAIN", "data": {}}),
        "not json at all",
        "",
    ])
    rows, summary = parse_massdns_ndjson(text)
    assert summary == {"resolved": 1, "nxdomain": 1, "timeout": 0,
                       "malformed": 1}
    a_row = [r for r in rows if r["kind"] == "a"][0]
    assert a_row["value"] == "example.com"
    assert a_row["extra"]["answers"] == ["93.184.216.34"]
    nx = [r for r in rows if r["kind"] == "nxdomain"][0]
    assert nx["value"] == "nope.example.com"


def test_massdns_parser_simple():
    text = "example.com. A 93.184.216.34\nwww.example.com. A 93.184.216.34\n"
    rows, summary = parse_massdns_simple(text)
    assert summary["resolved"] == 2
    assert {r["value"] for r in rows} == {"example.com", "www.example.com"}
    assert all(r["kind"] == "a" for r in rows)


# --- (a) subfinder: argv + parsers + source lists -----------------------------

def test_subfinder_args():
    args = build_subfinder_args(
        domain="example.com", output_file="/tmp/out.jsonl",
        sources=["crtsh", "anubis"], all_sources=True, recursive=True,
        provider_config="/tmp/pc.yaml", timeout_seconds=30,
        max_time_minutes=10)
    assert args[:3] == ["subfinder", "-d", "example.com"]
    assert "-oJ" in args and "-duc" in args and "-stats" in args
    assert "-all" in args and "-recursive" in args
    assert args[args.index("-s") + 1] == "crtsh,anubis"
    assert args[args.index("-pc") + 1] == "/tmp/pc.yaml"
    assert args[args.index("-timeout") + 1] == "30"
    assert args[args.index("-max-time") + 1] == "10"


def test_subfinder_source_lists_from_probe():
    """54 sources from `subfinder -ls` on the pinned binary:
    12 keyless, 5 optional-key, 37 keyed."""
    assert len(KNOWN_SOURCES) == 54
    assert len(KEYLESS_SOURCES) == 12
    assert set(KEYLESS_SOURCES) <= set(KNOWN_SOURCES)
    for s in ("crtsh", "anubis", "waybackarchive"):
        assert s in KEYLESS_SOURCES
    for s in ("virustotal", "shodan", "github"):
        assert s in KNOWN_SOURCES and s not in KEYLESS_SOURCES


def test_subfinder_validate_sources():
    # validate_sources normalises case/whitespace AND sorts.
    assert validate_sources([" CRTsh ", "anubis"]) == ["anubis", "crtsh"]
    with pytest.raises(ValueError, match="unknown subfinder source"):
        validate_sources(["not-a-source"])


def test_subfinder_parsers():
    text = "\n".join([
        json.dumps({"host": "a.example.com", "source": "crtsh"}),
        json.dumps({"host": "b.example.com", "sources": ["anubis", "crtsh"]}),
        "garbage",
    ])
    rows = parse_subfinder_json(text)
    assert [r["value"] for r in rows] == ["a.example.com", "b.example.com"]
    assert rows[0]["source"] == "crtsh"
    assert rows[1]["source"] == "anubis"
    assert parse_subfinder_txt(
        "a.example.com\n\nb.example.com\n") == [
        "a.example.com", "b.example.com"]


def test_subfinder_stats_parser():
    out = "\n".join([
        "Printing source statistics",
        "crtsh ok 2 1 0",
        "anubis ok 0 1 1",
        "",
        "2 sources were included but skipped",
        "virustotal",
        "shodan",
    ])
    stats, skipped = parse_subfinder_stats(out)
    assert stats["crtsh"] == {"results": 2, "requests": 1, "errors": 0}
    assert stats["anubis"]["errors"] == 1
    assert skipped == ["virustotal", "shodan"]


# --- (b) fake-binary end-to-end runs ------------------------------------------

FAKE_MASSDNS = """#!/bin/sh
# Writes canned NDJSON to the -w file, one record type at a time.
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-w" ]; then out="$a"; fi
  if [ "$prev" = "-t" ]; then rtype="$a"; fi
  prev="$a"
done
if [ "$rtype" = "A" ]; then
  printf '%s\\n' '{"name":"example.com.","type":"A","class":"IN","status":"NOERROR","data":{"answers":[{"name":"example.com.","type":"A","class":"IN","ttl":300,"data":"93.184.216.34"}]}}' '{"name":"nope.example.com.","type":"A","class":"IN","status":"NXDOMAIN","data":{}}' > "$out"
else
  printf '%s\\n' '{"name":"example.com.","type":"AAAA","class":"IN","status":"NOERROR","data":{"answers":[{"name":"example.com.","type":"AAAA","class":"IN","ttl":300,"data":"2606:2800:220:1:248:1893:25c8:1946"}]}}' > "$out"
fi
exit 0
"""

FAKE_SUBFINDER = """#!/bin/sh
# Writes canned -oJ JSONL to the -o file and a stats table to stdout.
# The stats table echoes the -s source that was asked for, so the
# credential test (which runs -s <keyed source>) sees its source run
# clean; the run test (-s crtsh,anubis) sees crtsh run clean.
out=""; src="crtsh"; prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  if [ "$prev" = "-s" ]; then src="$a"; fi
  prev="$a"
done
printf '%s\\n' '{"host":"a.example.com","source":"crtsh"}' '{"host":"b.example.com","sources":["anubis","crtsh"]}' > "$out"
printf '%s\\n' "Printing source statistics" "$src ok 2 1 0" "crtsh ok 2 1 0" ""
exit 0
"""

FAKE_PROWLER = """#!/bin/sh
# --version / --list-checks answer inline; a real invocation writes
# one canned OCSF file into the -o directory. The canned objects use
# the REAL nested OCSF shape (metadata.event_code,
# finding_info.title, cloud.*, resources[0].uid, risk_details,
# remediation.desc) — verified against the pinned binary's own
# `prowler iac` output, tests/fixtures/prowler-ocsf-sample.json.
if [ "$1" = "--version" ]; then echo "5.53.0"; exit 0; fi
if [ "$2" = "--list-checks" ]; then exit 0; fi
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  prev="$a"
done
printf '%s\\n' '{"status_code":"FAIL","status":"New","severity":"high","metadata":{"event_code":"s3_bucket_public_access"},"finding_info":{"title":"S3 public access"},"cloud":{"provider":"aws","account":{"uid":"123456789012"},"region":"eu-west-1"},"resources":[{"uid":"my-bucket"}],"risk_details":"Data exposure","remediation":{"desc":"Block public access","references":[]},"status_detail":"Public access not blocked","unmapped":{"compliance":{}}}' '{"status_code":"MANUAL","status":"New","severity":"critical","metadata":{"event_code":"iam_root_mfa_enabled"},"finding_info":{"title":"Root MFA"},"cloud":{"provider":"aws","account":{"uid":"123456789012"},"region":"eu-west-1"},"resources":[{"uid":"123456789012"}],"risk_details":"Root without MFA","remediation":{"desc":"Enable MFA","references":[]},"status_detail":"Manual verification needed","unmapped":{"compliance":{}}}' '{"status_code":"PASS","status":"New","severity":"low","metadata":{"event_code":"ec2_instance_public_ip"},"finding_info":{"title":"Public IP"},"cloud":{"provider":"aws","account":{"uid":"123456789012"},"region":"eu-west-1"},"resources":[{"uid":"i-1234"}],"risk_details":"","remediation":{"desc":"","references":[]},"status_detail":"No issues found","unmapped":{"compliance":{}}}' > "$out/prowler-output-123456789012-20261130.ocsf.json"
exit 0
"""


def _make_prowler_credential(db) -> str:
    return _make_credential(
        db, "prowler_aws", "aws", "aws-readonly",
        identifiers={"access_key_id": "AKIAIOSFODNN7EXAMPLE"},
        secret=json.dumps({"secret_access_key": "test-secret-key"}))


def test_massdns_fake_run_stores_rows(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-massdns", FAKE_MASSDNS)
    monkeypatch.setenv("MASSDNS_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("massdns", "example.com, nope.example.com",
                       {"record_types": ["A", "AAAA"], "resolvers": "system"})
    out = run_massdns_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    db = SessionLocal()
    try:
        run = db.query(engine_run_model("massdns")).filter(
            engine_run_model("massdns").id == uuid.UUID(run_id)).first()
        assert run.status == "completed"
        rows = db.query(engine_result_model("massdns")).filter(
            engine_result_model("massdns").run_id == uuid.UUID(run_id)).all()
        kinds = sorted(r.kind for r in rows)
        assert kinds == ["a", "aaaa", "nxdomain"], kinds
        a_row = [r for r in rows if r.kind == "a"][0]
        assert a_row.extra["answers"] == ["93.184.216.34"]
    finally:
        db.close()


def test_massdns_fake_run_all_timeout_fails_loud(db, tmp_path, monkeypatch):
    """Every name timing out on every resolver FAILS the run — a
    silent green 0 would hide a dead resolver."""
    fake = _write_script(tmp_path / "fake-massdns-timeout", """#!/bin/sh
out=""; prev=""
for a in "$@"; do if [ "$prev" = "-w" ]; then out="$a"; fi; prev="$a"; done
printf '%s\\n' '{"name":"example.com.","type":"A","class":"IN","error":"TIMEOUT"}' > "$out"
exit 0
""")
    monkeypatch.setenv("MASSDNS_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("massdns", "example.com",
                       {"record_types": ["A"], "resolvers": "system"})
    out = run_massdns_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "failed", out
    assert "timed out" in out["error"].lower()


def test_subfinder_fake_run_stores_rows(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-subfinder", FAKE_SUBFINDER)
    monkeypatch.setenv("SUBFINDER_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("subfinder", "example.com",
                       {"sources": ["crtsh", "anubis"]})
    out = run_subfinder_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    db = SessionLocal()
    try:
        rows = db.query(engine_result_model("subfinder")).filter(
            engine_result_model("subfinder").run_id == uuid.UUID(run_id)).all()
        assert sorted(r.value for r in rows) == [
            "a.example.com", "b.example.com"]
        assert all(r.kind == "host" for r in rows)
    finally:
        db.close()


def test_subfinder_fake_run_all_sources_failed_fails_loud(
        db, tmp_path, monkeypatch):
    """subfinder exits 0 with every source failed — the runner must
    FAIL the run, not complete green with 0 rows."""
    fake = _write_script(tmp_path / "fake-subfinder-fail", """#!/bin/sh
out=""; prev=""
for a in "$@"; do if [ "$prev" = "-o" ]; then out="$a"; fi; prev="$a"; done
: > "$out"
printf '%s\\n' "Printing source statistics" "crtsh ok 0 1 1" "anubis ok 0 1 1" ""
exit 0
""")
    monkeypatch.setenv("SUBFINDER_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("subfinder", "example.com", {"sources": ["crtsh"]})
    out = run_subfinder_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "failed", out
    assert "crtsh" in out["error"]


def test_prowler_fake_run_stores_findings(db, tmp_path, monkeypatch):
    fake = _write_script(tmp_path / "fake-prowler", FAKE_PROWLER)
    monkeypatch.setenv("PROWLER_PATH", fake)
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    db = SessionLocal()
    try:
        cred_id = _make_prowler_credential(db)
    finally:
        db.close()
    run_id = _make_run("prowler", "aws:123456789012",
                       {"credential_set_id": cred_id})
    out = run_prowler_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "completed", out
    db = SessionLocal()
    try:
        rows = db.query(engine_result_model("prowler")).filter(
            engine_result_model("prowler").run_id == uuid.UUID(run_id)).all()
        assert len(rows) == 2  # FAIL + MANUAL; PASS counted, not stored
        assert sorted(r.value for r in rows) == [
            "iam_root_mfa_enabled:: 123456789012",
            "s3_bucket_public_access:: my-bucket"]
        from backend.app.models import VulnerabilityFinding
        findings = db.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.source == "prowler").all()
        assert len(findings) == 2
        assert {f.host for f in findings} == {"aws:123456789012"}
        assert {f.severity for f in findings} == {"high", "critical"}
        assert all(f.source == "prowler" for f in findings)
        # There is no CVSS column on VulnerabilityFinding at all —
        # no CVSS is ever invented for a Prowler finding; the
        # vulnerability report shows severity only.
    finally:
        db.close()


def test_prowler_run_refuses_without_credential(db, tmp_path, monkeypatch):
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    run_id = _make_run("prowler", "aws:123456789012", {})
    out = run_prowler_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "failed", out
    assert "credential" in out["error"].lower()


def test_prowler_run_refuses_mismatched_credential(db, tmp_path, monkeypatch):
    monkeypatch.setenv("SCAN_OUTPUT_DIR", str(tmp_path))
    db = SessionLocal()
    try:
        cred_id = _make_prowler_credential(db)
    finally:
        db.close()
    run_id = _make_run("prowler", "gcp:my-project",
                       {"credential_set_id": cred_id})
    out = run_prowler_run(run_id, db_factory=SessionLocal)
    assert out["status"] == "failed", out
    assert "aws" in out["error"] and "gcp" in out["error"]


def test_credential_tests_with_fake_binaries(db, tmp_path, monkeypatch):
    """The vault Test buttons: Prowler --list-checks + one real
    check; subfinder one source call with a stats read."""
    prowler_fake = _write_script(tmp_path / "fake-prowler", FAKE_PROWLER)
    subfinder_fake = _write_script(tmp_path / "fake-subfinder", FAKE_SUBFINDER)
    monkeypatch.setenv("PROWLER_PATH", prowler_fake)
    monkeypatch.setenv("SUBFINDER_PATH", subfinder_fake)
    db = SessionLocal()
    try:
        prowler_id = _make_prowler_credential(db)
        # virustotal is a keyed source — crtsh is keyless
        # and has no key to test.
        subfinder_id = _make_credential(
            db, "subfinder", "virustotal", "virustotal-key")
        prowler_cred = db.query(EngineCredential).filter(
            EngineCredential.id == uuid.UUID(prowler_id)).first()
        subfinder_cred = db.query(EngineCredential).filter(
            EngineCredential.id == uuid.UUID(subfinder_id)).first()
        ok, error = _test_prowler_credential(db, prowler_cred)
        assert ok is True and error is None, error
        ok, error = _test_subfinder_credential(db, subfinder_cred)
        assert ok is True and error is None, error
    finally:
        db.close()


# --- (c) router RBAC + import + settings + vault -----------------------------

CREATE_PAYLOADS = {
    "prowler": {"target": "aws:123456789012",
                "options": {"credential_set_id": "00000000-0000-0000-0000-000000000000"}},
    # LAN IP literals, not public domains: this VM's DNS returns
    # 198.18.241.x (benchmarking, blocked) for every public name, so
    # a public domain would fail scope validation before the RBAC
    # point is reached — the same reason the harvester/amass tests
    # use 192.168.1.10. The runner is never executed by a create.
    "massdns": {"target": "192.168.1.10",
                "options": {"record_types": ["A"]}},
    "subfinder": {"target": "192.168.1.10",
                  "options": {"sources": ["crtsh"]}},
}


@pytest.mark.parametrize("slug", THREE_ENGINES)
def test_table_engine_rbac_matrix(client, auth_headers, slug):
    junior = _make_user_headers(client, auth_headers, f"jun-{slug}", "junior")
    senior = _make_user_headers(client, auth_headers, f"sen-{slug}", "senior")
    _enable_engine(client, auth_headers, slug)
    base = f"/api/v1/{slug}"
    assert client.get(f"{base}/runs").status_code == 401
    r = client.get(f"{base}/runs", headers=junior)
    assert r.status_code == 200, r.text
    assert isinstance(r.json(), list)
    r = client.post(f"{base}/runs", json=CREATE_PAYLOADS[slug], headers=junior)
    assert r.status_code == 403, r.text
    r = client.post(f"{base}/runs", json=CREATE_PAYLOADS[slug], headers=senior)
    # Prowler create with a nonexistent credential set id is a 400,
    # not a 201 — the RBAC point is that senior is ALLOWED past the
    # permission gate (junior got 403 above).
    if slug == "prowler":
        assert r.status_code == 400, r.text
        assert "credential" in r.text.lower()
    else:
        assert r.status_code == 201, r.text
        assert r.json()["status"] == "pending"


@pytest.mark.parametrize("slug", THREE_ENGINES)
def test_table_engine_create_refuses_when_disabled(client, auth_headers, slug):
    senior = _make_user_headers(client, auth_headers, f"sen2-{slug}", "senior")
    r = client.post(f"/api/v1/{slug}/runs", json=CREATE_PAYLOADS[slug],
                    headers=senior)
    assert r.status_code == 403, r.text
    assert "disabled" in r.text


def test_prowler_create_requires_real_credential(client, auth_headers):
    senior = _make_user_headers(client, auth_headers, "sen-prow-cred", "senior")
    _enable_engine(client, auth_headers, "prowler")
    # No credential_set_id at all.
    r = client.post("/api/v1/prowler/runs",
                    json={"target": "aws:123456789012", "options": {}},
                    headers=senior)
    assert r.status_code == 400, r.text
    # A credential for the WRONG provider.
    db = SessionLocal()
    try:
        cred_id = _make_prowler_credential(db)
    finally:
        db.close()
    r = client.post("/api/v1/prowler/runs",
                    json={"target": "gcp:my-project",
                          "options": {"credential_set_id": cred_id}},
                    headers=senior)
    assert r.status_code == 400, r.text
    assert "aws" in r.text.lower()


def test_massdns_create_rejects_bad_record_type(client, auth_headers):
    senior = _make_user_headers(client, auth_headers, "sen-mdns-bad", "senior")
    _enable_engine(client, auth_headers, "massdns")
    r = client.post("/api/v1/massdns/runs",
                    json={"target": "192.168.1.10",
                          "options": {"record_types": ["A", "SOA"]}},
                    headers=senior)
    assert r.status_code == 400, r.text


def test_subfinder_create_rejects_unknown_source(client, auth_headers):
    senior = _make_user_headers(client, auth_headers, "sen-sub-bad", "senior")
    _enable_engine(client, auth_headers, "subfinder")
    r = client.post("/api/v1/subfinder/runs",
                    json={"target": "192.168.1.10",
                          "options": {"sources": ["not-a-source"]}},
                    headers=senior)
    assert r.status_code == 400, r.text


def test_prowler_import_round_trip(client, auth_headers):
    senior = _make_user_headers(client, auth_headers, "sen-prow-imp", "senior")
    _enable_engine(client, auth_headers, "prowler")
    text = (FIXTURES / "prowler-ocsf-sample.json").read_text()
    r = client.post("/api/v1/prowler/import",
                    files={"file": ("out.ocsf.json", text.encode())},
                    headers=senior)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["target"].startswith("aws:") or ":" in body["target"]
    assert body["results_count"] >= 1


def test_massdns_import_round_trip(client, auth_headers):
    senior = _make_user_headers(client, auth_headers, "sen-mdns-imp", "senior")
    _enable_engine(client, auth_headers, "massdns")
    text = (FIXTURES / "massdns-probe.ndjson").read_text()
    r = client.post("/api/v1/massdns/import",
                    files={"file": ("out.ndjson", text.encode())},
                    headers=senior)
    assert r.status_code == 201, r.text
    assert r.json()["results_count"] == 3


def test_subfinder_import_round_trip(client, auth_headers):
    senior = _make_user_headers(client, auth_headers, "sen-sub-imp", "senior")
    _enable_engine(client, auth_headers, "subfinder")
    # LAN IP literal, not a public subdomain: import scope
    # enforces every name in the file, and this VM's DNS resolves
    # public names to the blocked benchmarking range.
    text = json.dumps({"host": "192.168.1.10", "source": "crtsh"})
    r = client.post("/api/v1/subfinder/import",
                    files={"file": ("out.json", text.encode())},
                    headers=senior)
    assert r.status_code == 201, r.text
    assert r.json()["results_count"] == 1


def test_engines_endpoint_lists_three_with_enabled_state(
        client, auth_headers):
    _enable_engine(client, auth_headers, "massdns")
    r = client.get("/api/v1/engines", headers=auth_headers)
    assert r.status_code == 200, r.text
    by_slug = {e["slug"]: e for e in r.json()}
    assert set(THREE_ENGINES) <= set(by_slug)
    assert by_slug["massdns"]["enabled"] is True
    assert by_slug["prowler"]["enabled"] is False
    assert by_slug["subfinder"]["enabled"] is False
    assert by_slug["prowler"]["version"] == PROWLER_VERSION
    assert by_slug["massdns"]["version"] == "1.1.0"
    assert by_slug["subfinder"]["version"] == SUBFINDER_VERSION


def test_settings_validation_rejects_bad_values(client, auth_headers):
    for key, bad in [
        ("prowler_default_severity", "banana"),
        ("prowler_providers", "aws,oracle"),
        ("massdns_resolvers", "carrier-pigeon"),
        ("massdns_record_types", "A,SOA"),
        ("massdns_retries", "-1"),
        ("subfinder_sources", "crtsh,not-a-source"),
        ("prowler_timeout_seconds", "-5"),
    ]:
        r = client.put("/api/v1/settings", json={key: bad},
                       headers=auth_headers)
        assert r.status_code == 400, f"{key}={bad}: {r.text}"
    # And the good values save.
    r = client.put("/api/v1/settings", json={
        "prowler_default_severity": "high",
        "prowler_providers": "aws,gcp",
        "massdns_resolvers": "public",
        "massdns_record_types": "A,AAAA",
        "massdns_retries": "50",
        "subfinder_sources": "crtsh,anubis",
        "prowler_timeout_seconds": "3600",
    }, headers=auth_headers)
    assert r.status_code == 200, r.text


def test_credentials_vault_crud_round_trip(client, auth_headers):
    # Create: the secret is never returned, only the masked marker.
    r = client.post("/api/v1/engine-credentials", json={
        "name": "aws-readonly", "kind": "prowler_aws", "provider": "aws",
        "identifiers": {"access_key_id": "AKIAIOSFODNN7EXAMPLE"},
        "secret": "test-secret-key"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["secret"] == "********"
    assert "test-secret-key" not in r.text
    assert body["fingerprint"]
    cred_id = body["id"]
    # List + get: still masked.
    r = client.get("/api/v1/engine-credentials", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert len(r.json()) == 1
    r = client.get(f"/api/v1/engine-credentials/{cred_id}",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["secret"] == "********"
    # Update with a blank secret keeps the stored one.
    r = client.put(f"/api/v1/engine-credentials/{cred_id}",
                   json={"name": "aws-readonly-2", "secret": ""},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["name"] == "aws-readonly-2"
    assert r.json()["secret"] == "********"
    # A duplicate name is refused; a bad kind is refused.
    r = client.post("/api/v1/engine-credentials", json={
        "name": "aws-readonly-2", "kind": "prowler_aws", "provider": "aws",
        "identifiers": {"access_key_id": "AKIAIOSFODNN7EXAMPLE"},
        "secret": "other"}, headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.post("/api/v1/engine-credentials", json={
        "name": "nope", "kind": "prowler_oracle", "provider": "oracle",
        "secret": "x"}, headers=auth_headers)
    assert r.status_code == 400, r.text
    # Audit rows exist for create + update, naming the credential
    # but never the secret.
    db = SessionLocal()
    try:
        audits = db.query(AuditLog).filter(
            AuditLog.action.in_(
                ["engine_credential_created", "engine_credential_updated"])
        ).all()
        assert len(audits) >= 2
        assert all("test-secret-key" not in (a.description or "")
                   for a in audits)
    finally:
        db.close()
    # Delete.
    r = client.delete(f"/api/v1/engine-credentials/{cred_id}",
                      headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/engine-credentials", headers=auth_headers)
    assert r.json() == []


def test_credentials_vault_requires_settings_edit(client, auth_headers):
    junior = _make_user_headers(client, auth_headers, "jun-cred", "junior")
    r = client.post("/api/v1/engine-credentials", json={
        "name": "x", "kind": "prowler_aws", "provider": "aws",
        "identifiers": {"access_key_id": "AKIAIOSFODNN7EXAMPLE"},
        "secret": "y"}, headers=junior)
    assert r.status_code == 403, r.text
    r = client.get("/api/v1/engine-credentials", headers=junior)
    assert r.status_code == 200, r.text


def test_engine_version_sources_cover_three(db):
    from backend.app.services.vuln_updates import _ENGINE_VERSION_SOURCES
    # (slug, label, kind, url, json path) tuples, not a dict.
    by_slug = {row[0]: row for row in _ENGINE_VERSION_SOURCES}
    assert set(by_slug) >= set(THREE_ENGINES)
    assert "pypi.org" in by_slug["prowler"][3]
    assert "massdns" in by_slug["massdns"][3]
    assert "subfinder" in by_slug["subfinder"][3]


def test_registry_has_three_engines_with_settings():
    from backend.app.engines import ENGINE_SETTINGS, ENGINE_SPECS
    for slug in THREE_ENGINES:
        assert slug in ENGINE_SPECS
        assert slug in ENGINE_SETTINGS
        assert ENGINE_SETTINGS[slug][f"{slug}_enabled"] == "false"
    assert ENGINE_SPECS["prowler"]["version"] == PROWLER_VERSION
    assert ENGINE_SPECS["massdns"]["version"] == "1.1.0"
    assert ENGINE_SPECS["subfinder"]["version"] == SUBFINDER_VERSION


def test_migration_0034_up_down_up_on_sqlite():
    from sqlalchemy import text as sa_text
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "mig0034", Path(__file__).resolve().parents[1]
        / "backend" / "alembic" / "versions" / "0034_engines_1_14.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.revision == "0034" and mod.down_revision == "0033"
    engine = create_engine("sqlite://")

    def run(direction):
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with ctx.begin_transaction(_per_migration=True):
                with Operations.context(ctx):
                    getattr(mod, direction)()

    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE roles (id CHAR(32) PRIMARY KEY, name VARCHAR(100), "
            "permissions JSON)"))
        conn.execute(sa_text(
            "INSERT INTO roles (id, name, permissions) VALUES "
            "('11111111111111111111111111111111', 'junior', '[]'),"
            "('22222222222222222222222222222222', 'senior', '[]'),"
            "('33333333333333333333333333333333', 'manager', '[]'),"
            "('44444444444444444444444444444444', 'superadmin', '[]'),"
            "('55555555555555555555555555555555', 'custom-ops', '[\"scans.view\"]')"))
    run("upgrade")
    tables = set(inspect(engine).get_table_names())
    expected = {"prowler_runs", "prowler_results", "massdns_runs",
                "massdns_results", "subfinder_runs", "subfinder_results",
                "engine_credentials"}
    assert expected <= tables, tables - expected
    with engine.connect() as conn:
        perms = {r[0]: json.loads(r[1]) for r in conn.execute(
            sa_text("SELECT name, permissions FROM roles"))}
    assert set(perms["junior"]) == {f"{s}.view" for s in THREE_ENGINES}
    assert len(perms["senior"]) == 21
    assert len(perms["manager"]) == 21
    assert len(perms["superadmin"]) == 21
    assert "prowler.run" in perms["senior"]
    assert "subfinder.delete" in perms["superadmin"]
    assert perms["custom-ops"] == ["scans.view"]  # custom roles untouched
    run("downgrade")
    tables = set(inspect(engine).get_table_names())
    assert not (expected & tables)
    with engine.connect() as conn:
        perms = {r[0]: json.loads(r[1]) for r in conn.execute(
            sa_text("SELECT name, permissions FROM roles"))}
    assert perms["junior"] == []
    assert perms["senior"] == []
    run("upgrade")
    tables = set(inspect(engine).get_table_names())
    assert expected <= tables


# --- (d) 1.14.1 fixes: massdns NXDOMAIN path, target TEXT, per-engine limits ---

def test_massdns_create_allows_unresolvable_name(client, auth_headers, monkeypatch):
    """1.14.1: an unresolvable massdns name is NXDOMAIN evidence, not a 400."""
    import socket
    real_getaddrinfo = socket.getaddrinfo

    def _fake(host, *args, **kwargs):
        if host == "definitely-not-real-xyz123.corp.example":
            raise socket.gaierror(-2, "Name or service not known")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", _fake)
    senior = _make_user_headers(client, auth_headers, "sen-mdns-nx", "senior")
    _enable_engine(client, auth_headers, "massdns")
    r = client.post("/api/v1/massdns/runs",
                    json={"target": "definitely-not-real-xyz123.corp.example",
                          "options": {"record_types": ["A"]}},
                    headers=senior)
    assert r.status_code == 201, r.text
    assert r.json()["status"] == "pending"
    run_id = r.json()["id"]
    # A blocked target still fails loudly — only "Cannot resolve" is tolerated.
    r = client.post("/api/v1/massdns/runs",
                    json={"target": "127.0.0.1", "options": {"record_types": ["A"]}},
                    headers=senior)
    assert r.status_code == 400, r.text
    # Cleanup: cancel the pending run first (pending runs cannot be
    # deleted directly), then delete it.
    r = client.post(f"/api/v1/massdns/runs/{run_id}/cancel", headers=senior)
    assert r.status_code == 200, r.text
    r = client.delete(f"/api/v1/massdns/runs/{run_id}", headers=senior)
    assert r.status_code == 200, r.text


def test_migration_0035_target_text_up_down_up_on_sqlite():
    """1.14.1: run `target` VARCHAR(500) -> TEXT on all ten *_runs tables."""
    from sqlalchemy import text as sa_text
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "mig0035", Path(__file__).resolve().parents[1]
        / "backend" / "alembic" / "versions" / "0035_runs_target_text_1_14_1.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.revision == "0035" and mod.down_revision == "0034"
    assert len(mod.RUN_TABLES) == 10
    engine = create_engine("sqlite://")

    def run(direction):
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with ctx.begin_transaction(_per_migration=True):
                with Operations.context(ctx):
                    getattr(mod, direction)()

    with engine.begin() as conn:
        for table in mod.RUN_TABLES:
            conn.execute(sa_text(
                f'CREATE TABLE {table} (id CHAR(32) PRIMARY KEY, '
                f'"target" VARCHAR(500) NOT NULL)'))
    run("upgrade")
    cols = {c["name"]: str(c["type"])
            for c in inspect(engine).get_columns("massdns_runs")}
    assert "TEXT" in cols["target"], cols
    long_target = "sub." * 1250  # 5,000 chars, like the subfinder handoff
    with engine.begin() as conn:
        conn.execute(sa_text(
            'INSERT INTO massdns_runs (id, "target") VALUES (:id, :t)'),
            {"id": "x" * 32, "t": long_target})
        got = conn.execute(
            sa_text('SELECT "target" FROM massdns_runs')).fetchone()[0]
    assert got == long_target
    run("downgrade")
    run("upgrade")


def test_run_create_limits_are_per_engine():
    """1.14.1: slowapi keys limits by function name — each engine's
    create_run needs its own key, or the identical limits stack."""
    from backend.app.engines import ENGINE_SPECS
    from backend.app.ratelimit import limiter
    keys = list(limiter._route_limits)
    table_slugs = [s for s, spec in ENGINE_SPECS.items() if spec["kind"] == "table"]
    assert len(table_slugs) == 20  # 10 + 6 Deep Discovery table engines (1.27.0) + ssh (1.28.0)
    for slug in table_slugs:
        matches = [k for k in keys if k.endswith(f".create_run_{slug}")]
        assert len(matches) == 1, keys
        assert len(limiter._route_limits[matches[0]]) == 1
    for slug in ("masscan", "zmap"):
        matches = [k for k in keys if k.endswith(f".create_run_{slug}")]
        assert len(matches) == 1, keys
        assert len(limiter._route_limits[matches[0]]) == 1
    assert not [k for k in keys if k.endswith(".create_run")], keys
