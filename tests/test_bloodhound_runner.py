"""BloodHound runner (1.33.0): fixed argv, ZIP parse/manifest,
Q1-Q12 analysis from a synthetic collector ZIP, CE upload mocked
HTTP, fail-loud CE unavailable."""
import io
import json
import time
import zipfile

import pytest

from scanner.bloodhound_runner import (
    BloodhoundCEUnavailable, analyse_graph, build_argv, build_graph,
    parse_bloodhound_zip, result_rows_for, upload_to_bloodhound_ce)

NOW = 1_800_000_000.0
DAY = 86400


def _obj(oid, name, props=None, **extra):
    row = {"ObjectIdentifier": oid,
           "Properties": {"name": name, "domain": "corp.local",
                          **(props or {})}}
    row.update(extra)
    return row


def make_zip(*, manifest_count=None, extra_files=None):
    users = [
        _obj("U-SARAH", "SARAH@CORP.LOCAL",
             {"enabled": True, "lastlogon": NOW - DAY,
              "pwdlastset": NOW - 10 * DAY}),
        _obj("U-DA", "ADMIN@CORP.LOCAL",
             {"enabled": True, "lastlogon": NOW - DAY,
              "pwdlastset": NOW - 10 * DAY}),
        _obj("U-SVC", "SVC-SQL@CORP.LOCAL",
             {"enabled": True, "hasspn": True,
              "serviceprincipalnames": ["MSSQLSvc/sql.corp.local"],
              "lastlogon": NOW - DAY, "pwdlastset": NOW - 400 * DAY,
              "pwdneverexpires": True}),
        _obj("U-ASREP", "OLDUSER@CORP.LOCAL",
             {"enabled": True, "dontreqpreauth": True,
              "lastlogon": NOW - 300 * DAY,
              "pwdlastset": NOW - 400 * DAY}),
        _obj("U-STALE", "STALEADMIN@CORP.LOCAL",
             {"enabled": False, "lastlogon": NOW - 400 * DAY,
              "pwdlastset": NOW - 400 * DAY}),
    ]
    groups = [
        _obj("G-DA", "DOMAIN ADMINS@CORP.LOCAL",
             Members=[{"ObjectIdentifier": "U-DA"}]),
        _obj("G-HELP", "HELPDESK@CORP.LOCAL",
             Members=[{"ObjectIdentifier": "U-SARAH"},
                      {"ObjectIdentifier": "U-STALE"}],
             Aces=[{"PrincipalSID": "U-STALE",
                    "RightName": "GenericAll"}]),
    ]
    computers = [
        _obj("C-WS1", "WS1.CORP.LOCAL", {"enabled": True},
             LocalAdmins={"Results": [
                 {"ObjectIdentifier": "G-HELP"}]},
             Sessions={"Results": [{"UserSID": "U-DA"}]}),
        _obj("C-SRV", "SRV1.CORP.LOCAL",
             {"enabled": True, "unconstraineddelegation": True}),
    ]
    domains = [
        _obj("D-1", "CORP.LOCAL", {},
             Aces=[{"PrincipalSID": "U-SVC", "RightName": "GetChanges"},
                   {"PrincipalSID": "U-SVC",
                    "RightName": "GetChangesAll"}]),
    ]
    certs = [
        _obj("CT-1", "WEAKTEMPLATE@CORP.LOCAL",
             {"enrolleesuppliessubject": True,
              "authenticationenabled": True,
              "requiresmanagerapproval": False,
              "authorizedsignatures": 0},
             Aces=[{"PrincipalSID": "U-SARAH",
                    "RightName": "Enroll"}]),
    ]
    files = {"users": users, "groups": groups,
             "computers": computers, "domains": domains,
             "certtemplates": certs}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for type_name, rows in files.items():
            count = manifest_count if manifest_count is not None \
                else len(rows)
            zf.writestr(
                f"20261207_{type_name}.json",
                json.dumps({"data": rows,
                            "meta": {"type": type_name,
                                     "count": count,
                                     "methods": 0}}))
        for name, content in (extra_files or {}).items():
            zf.writestr(name, content)
    return buf.getvalue()


def _analysis(questions=None, previous=None):
    parsed = parse_bloodhound_zip(make_zip())
    graph = build_graph(parsed)
    return parsed, analyse_graph(
        graph, questions or [f"Q{i}" for i in range(1, 13)],
        previous_snapshot=previous, now=NOW)


def test_fixed_argv():
    argv = build_argv("corp.local", "192.168.1.10", "reader",
                      "pw", "dc_only", "prefix")
    assert argv[1:] == ["-d", "corp.local", "-dc", "192.168.1.10",
                        "-u", "reader", "-p", "pw", "-c", "DCOnly",
                        "--zip", "-op", "prefix"]
    assert build_argv("corp.local", "dc", "u", "p", "deep",
                      "x")[10] == "All"


def test_parse_zip_and_manifest():
    parsed = parse_bloodhound_zip(make_zip())
    assert parsed["domain"] == "corp.local"
    assert parsed["counts"]["users"] == 5
    with pytest.raises(ValueError, match="manifest"):
        parse_bloodhound_zip(make_zip(manifest_count=99))
    with pytest.raises(ValueError):
        parse_bloodhound_zip(b"not a zip")
    with pytest.raises(ValueError, match="credential"):
        parse_bloodhound_zip(make_zip(
            extra_files={"credentials.json": "{}"}))


def test_analysis_answers_and_findings():
    _parsed, analysis = _analysis()
    answers = {a["question"]: a for a in analysis["answers"]}
    # Q1: Sarah -> Helpdesk -> admin WS1 -> DA session.
    assert answers["Q1"]["count"] >= 1
    assert analysis["paths"]
    assert analysis["paths"][0]["start"] == "SARAH@CORP.LOCAL"
    assert analysis["paths"][0]["steps"]
    assert answers["Q4"]["count"] == 1  # Kerberoastable svc
    assert answers["Q5"]["count"] == 1  # AS-REP
    assert answers["Q6"]["count"] >= 1  # stale/disabled w/ rights
    assert answers["Q7"]["count"] >= 1  # old/never-expires
    assert answers["Q8"]["count"] >= 1  # DCSync svc
    assert answers["Q9"]["count"] == 1  # unconstrained delegation
    assert answers["Q10"]["count"] >= 1  # privileged session
    assert answers["Q11"]["count"] == 1  # cert template
    templates = {f["template_id"] for f in analysis["findings"]}
    assert "bloodhound-path-to-da" in templates
    assert "bloodhound-dcsync" in templates
    assert "bloodhound-kerberoastable" in templates


def test_drift_against_previous():
    _p, first = _analysis(["Q12"])
    _p, second = _analysis(["Q12"], previous=first["snapshot"])
    answers = {a["question"]: a for a in second["answers"]}
    assert answers["Q12"]["count"] == 0
    # A previous snapshot missing the DA member -> new member drift.
    previous = dict(first["snapshot"])
    previous["privileged_members"] = []
    _p, third = _analysis(["Q12"], previous=previous)
    templates = {f["template_id"] for f in third["findings"]}
    assert "bloodhound-new-privileged-member" in templates


def test_result_rows_top_only_no_secrets():
    parsed, analysis = _analysis()
    rows = result_rows_for(parsed, analysis, scope="standard",
                           ingest={"job_id": "1", "status": "submitted"})
    kinds = {r["kind"] for r in rows}
    assert {"domain", "answer", "path", "finding"} <= kinds
    for row in rows:
        if row["kind"] == "answer":
            assert len(row["extra"]["top"]) <= 5
    # No credential material keys/values stored (the word
    # "password" in plain-language remediation is fine).
    assert '"password":' not in json.dumps(rows).lower()


def test_ce_upload_mocked_http(monkeypatch):
    monkeypatch.setenv("BLOODHOUND_API_URL", "http://ce:8080")
    monkeypatch.setenv("BLOODHOUND_ADMIN_USER", "admin")
    monkeypatch.setenv("BLOODHOUND_ADMIN_PASSWORD", "ce-pw")
    calls = []

    def fake_http(method, url, headers, body):
        calls.append((method, url, headers, body))
        if url.endswith("/api/v2/login"):
            return 200, {}, json.dumps({"data": {
                "session_token": "tok", "auth_expired": False}}).encode()
        if url.endswith("/api/v2/file-upload/start"):
            return 200, {}, json.dumps({"data": {"id": 42}}).encode()
        if url.endswith("/api/v2/file-upload/42"):
            assert headers.get("Content-Type") == "application/zip"
            return 200, {}, b"{}"
        if url.endswith("/api/v2/file-upload/42/end"):
            return 200, {}, b"{}"
        raise AssertionError(url)

    ingest = upload_to_bloodhound_ce(make_zip(), http_client=fake_http)
    assert ingest["job_id"] in ("42", 42)
    assert ingest["status"] == "submitted"
    assert [c[0] for c in calls] == ["POST"] * 4
    assert calls[1][2].get("Authorization") == "Bearer tok"


def test_ce_unavailable_fails_loud(monkeypatch):
    monkeypatch.delenv("BLOODHOUND_API_URL", raising=False)
    monkeypatch.delenv("BLOODHOUND_ADMIN_PASSWORD", raising=False)
    with pytest.raises(BloodhoundCEUnavailable):
        upload_to_bloodhound_ce(make_zip())
    monkeypatch.setenv("BLOODHOUND_API_URL", "http://ce:8080")
    monkeypatch.setenv("BLOODHOUND_ADMIN_PASSWORD", "ce-pw")

    def down(method, url, headers, body):
        raise ConnectionError("refused")

    with pytest.raises(BloodhoundCEUnavailable, match="BloodHound CE"):
        upload_to_bloodhound_ce(make_zip(), http_client=down)
