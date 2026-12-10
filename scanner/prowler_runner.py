"""Prowler runner (1.14.0 engine pack): cloud security checks.

Prowler reads a cloud account's configuration through its APIs with
a read-only identity and reports every failing check as a finding.
It never writes anything to the account. Only FAIL and MANUAL
findings are stored as result rows — PASS results are counted, not
stored (a full account produces thousands of them).

Credentials NEVER come from the environment: the runner loads the
EngineCredential row named by the run's ``credential_set_id``
option, decrypts it inside the scanner container (Fernet via
services/secrets.py — the same vault as the TOTP secrets), and
passes it to the child process through environment variables only
(AWS/Azure) or a 0600 temp file (GCP service-account JSON, deleted
after the run). Ambient cloud credentials are stripped from the
child's environment first — a stray AWS_PROFILE on the scanner host
must never decide which account gets audited.

Output is JSON-OCSF (``-M json-ocsf``): a JSON array of finding
objects (one object per line is also accepted by the parser).
The output file is named ``prowler-output-<account>-<timestamp>
.ocsf.json`` (or ``<stem>-<account>-<timestamp>.ocsf.json`` with
``-F``), so the runner globs ``*.ocsf.json`` in the run directory
instead of assuming a name.

Real OCSF field locations (verified 2026-11-30 against real
`prowler iac` output from the pinned binary — see
tests/fixtures/prowler-ocsf-sample.json, 64 rows: 54 PASS, 10
FAIL): the check id is ``metadata.event_code``, the title is
``finding_info.title``, provider/account/region are
``cloud.provider`` / ``cloud.account.uid`` / ``cloud.region``,
the resource is ``resources[0].uid``, the verdict is
``status_code`` (PASS/FAIL/MANUAL — ``status`` is the OCSF
finding lifecycle, always "New"), ``risk_details`` is a string,
``remediation`` is ``{desc, references}``, compliance lives in
``unmapped.compliance``. The parser prefers these nested paths
and falls back to flat top-level keys, so older/hand-written
OCSF still parses.

Exit codes: prowler exits 3 when failures are found. ``-z``
(``--ignore-exit-code-3``) keeps the exit at 0 so a run with
findings still completes — a non-zero exit with ``-z`` is a real
tool failure and the run FAILS loudly.

Flags below were verified against the pinned binary's own ``-h``
(``prowler --help``, ``prowler aws --help`` etc. — see
``the design notes/probes/prowler-h.txt``); nothing here is from memory.
"""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

from scanner.engine_common import (
    RunCancelled,
    _ensure_project_root,
    _env,
    cancel_run,
    check_cancelled,
    engine_setting,
    fail_run,
    finish_run,
    is_cancelled,
    load_run,
    record_engine_version,
    scrub_secrets,
    start_run,
    store_findings_for_engine,
    store_results,
)

logger = logging.getLogger("mosnic.engines")

PROWLER_VERSION = "5.53.0"
PROVIDERS = ("aws", "azure", "gcp")

# One cheap, always-present check per provider, used ONLY by the
# credential test (test_prowler_credential): a single real API call
# proves the credential authenticates. These ids were verified
# against `prowler <provider> --list-checks` output from the pinned
# binary (see the design notes/probes/prowler-<provider>-checks.txt).
TEST_CHECKS = {
    "aws": "iam_root_mfa_enabled",
    "azure": "defender_auto_provisioning_log_analytics_agent_vms_on",
    "gcp": "iam_sa_no_user_managed_keys",
}

# OCSF status values that become stored findings (FAIL = the check
# failed; MANUAL = a human must verify — stored, never dropped).
_FINDING_STATUSES = ("FAIL", "MANUAL")
_PASS_STATUSES = ("PASS",)

_SEVERITIES = ("critical", "high", "medium", "low", "informational")


def _prowler_bin() -> str:
    """The prowler binary — PROWLER_PATH override exists so the
    tests can point at a fake binary (same pattern as the 1.10.0
    runners' *_PATH env vars)."""
    return _env("PROWLER_PATH", "prowler")


def _output_dir() -> Path:
    return Path(os.environ.get("SCAN_OUTPUT_DIR", "/app/reports/scans"))


def build_prowler_args(
    provider: str,
    output_dir: str,
    file_stem: str,
    *,
    checks: list[str] | None = None,
    services: list[str] | None = None,
    severity: str | None = None,
    compliance: str | None = None,
    regions: list[str] | None = None,
) -> list[str]:
    """argv for one Prowler run. ``-z`` keeps the exit at 0 when
    findings are found (exit 3 otherwise); a non-zero exit with
    ``-z`` is a real failure.

    NOTE on list flags (verified against `prowler aws --help`):
    --checks/--services/--severity/--region all take SPACE-
    separated values (argparse nargs), NOT comma-joined ones — a
    comma-joined value is read as one (nonexistent) check name."""
    argv = [
        _prowler_bin(), provider,
        "-M", "json-ocsf",
        "-o", output_dir,
        "-F", file_stem,
        "-z",
    ]
    if checks:
        argv += ["--checks", *checks]
    if services:
        argv += ["--services", *services]
    if severity:
        argv += ["--severity", severity]
    if compliance:
        argv += ["--compliance", compliance]
    if regions:
        argv += ["--region", *regions]
    return argv


def _pick(obj: dict, *names: str):
    """First present, non-empty value among the given key names
    (OCSF shapes differ slightly between providers/versions)."""
    for name in names:
        value = obj.get(name)
        if value not in (None, ""):
            return value
    return None


def _nested(obj: dict, *keys: str):
    """Walk a nested dict path (``_nested(obj, "cloud", "account",
    "uid")``) — returns None when any step is missing or not a
    dict. Prowler's real JSON-OCSF nests the interesting fields:
    check id lives in ``metadata.event_code``, the title in
    ``finding_info.title``, provider/account/region in ``cloud.*``,
    the resource in ``resources[0]`` — verified 2026-11-30 against
    real `prowler iac` output from the pinned binary (see
    tests/fixtures/prowler-ocsf-sample.json)."""
    cur: object = obj
    for key in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(key)
        if cur in (None, ""):
            return None
    return cur


def _first_resource(obj: dict) -> dict:
    """The first entry of the OCSF ``resources`` array, or {}."""
    resources = obj.get("resources")
    if isinstance(resources, list) and resources and isinstance(resources[0], dict):
        return resources[0]
    return {}


def _as_text(value) -> str | None:
    """A value as a string, or None: dicts give up their most
    useful text key (risk_details/remediation are strings in real
    output, dicts in some versions — never store a raw dict where
    a finding's description/remediation expects text)."""
    if value is None:
        return None
    if isinstance(value, str):
        return value.strip() or None
    if isinstance(value, dict):
        for key in ("desc", "description", "risk", "text", "message"):
            inner = value.get(key)
            if isinstance(inner, str) and inner.strip():
                return inner.strip()
        return None
    return str(value).strip() or None


def parse_prowler_ocsf(text: str) -> tuple[list[dict], dict]:
    """Parse Prowler JSON-OCSF output into (result rows, summary).

    Accepts one finding object per line OR a JSON array of them.
    One result row per FAIL/MANUAL finding: kind ``finding``,
    value ``<check_id>:: <resource id>``, source ``prowler``,
    extra carrying the check title, severity, provider, account,
    region, risk and remediation — scrubbed, never raw (cloud
    configuration can contain secret-shaped values). PASS findings
    are counted, not stored. Returns the summary too (total / pass
    / fail / manual), because the run's counts only hold the
    stored rows.
    """
    rows: list[dict] = []
    total = passed = failed = manual = 0
    seen: set[str] = set()
    for obj in _iter_ocsf_objects(text):
        if not isinstance(obj, dict):
            continue
        total += 1
        status = str(_pick(obj, "status_code", "status") or "").upper()
        # Real OCSF field locations (verified against the pinned
        # binary's own output) first, flat top-level keys as a
        # fallback — the unit tests and the fake binary use the
        # flat form; real Prowler output is nested.
        check_id = str(
            _nested(obj, "metadata", "event_code")
            or _nested(obj, "finding_info", "analytic", "uid")
            or _pick(obj, "check_id")
            or "").strip()
        if not check_id:
            continue
        if status in _PASS_STATUSES:
            passed += 1
            continue
        if status not in _FINDING_STATUSES:
            # Unknown status: count it as a failure rather than
            # silently dropping a finding we do not recognise.
            status = "FAIL"
        if status == "FAIL":
            failed += 1
        else:
            manual += 1
        severity = str(_pick(obj, "severity") or "info").strip().lower()
        if severity == "informational":
            severity = "info"
        if severity not in ("critical", "high", "medium", "low", "info"):
            severity = "info"
        resource_obj = _first_resource(obj)
        resource = str(
            resource_obj.get("uid") or resource_obj.get("name")
            or _pick(obj, "resource_id", "resource_arn", "resource")
            or "account"
        ).strip()
        # IaC findings carry the source location in finding_info.uid
        # (prowler-iac-AWS-0089-iac-branch-main.tf-14:16) while
        # resources[0].uid is just the file (main.tf) — the same
        # check failing on two buckets in one file would otherwise
        # collapse into one row. Append the line:col when present.
        finding_uid = str(_nested(obj, "finding_info", "uid") or "")
        if finding_uid and resource != "account":
            loc = re.search(
                rf"{re.escape(resource)}-(\d+:\d+)$", finding_uid)
            if loc:
                resource = f"{resource}:{loc.group(1)}"
        value = f"{check_id}:: {resource}"
        # Prowler's own finding uid is the dedup key when present
        # (it carries the location); the value|status pair is the
        # fallback for hand-written/flat OCSF without one.
        key = finding_uid or f"{value}|{status}"
        if key in seen:
            continue
        seen.add(key)
        check_title = (
            _nested(obj, "finding_info", "title")
            or _nested(obj, "finding_info", "analytic", "name")
            or _pick(obj, "check_title", "title"))
        provider = (
            _nested(obj, "cloud", "provider")
            or _nested(obj, "unmapped", "provider")
            or _pick(obj, "provider", "cloud_provider"))
        account_id = (
            _nested(obj, "cloud", "account", "uid")
            or _nested(obj, "cloud", "account", "name")
            or _pick(obj, "account_id", "account"))
        region = (
            _nested(obj, "cloud", "region")
            or resource_obj.get("region")
            or _pick(obj, "region"))
        risk = _as_text(
            _pick(obj, "risk_details", "risk"))
        remediation_raw = _pick(obj, "remediation")
        remediation = _as_text(remediation_raw)
        remediation_refs = None
        if isinstance(remediation_raw, dict):
            refs = remediation_raw.get("references")
            if isinstance(refs, list):
                remediation_refs = [str(r) for r in refs if r]
        compliance = (
            _nested(obj, "unmapped", "compliance")
            or _pick(obj, "compliance"))
        detail = _pick(obj, "status_detail", "message")
        extra = scrub_secrets({
            "check_id": check_id,
            "check_title": check_title,
            "status": status,
            "severity": severity,
            "provider": provider,
            "account_id": account_id,
            "region": region,
            "resource_id": resource,
            "risk": risk,
            "remediation": remediation,
            "remediation_references": remediation_refs,
            "compliance": compliance,
            "detail": detail,
            "finding_uid": finding_uid or None,
        })
        rows.append({
            "kind": "finding",
            "value": value,
            "source": "prowler",
            "extra": {k: v for k, v in extra.items() if v not in (None, "")},
            "_severity": severity,
            "_check_title": str(check_title or check_id),
        })
    summary = {"total": total, "pass": passed, "fail": failed, "manual": manual}
    return rows, summary


def _iter_ocsf_objects(text: str):
    """Yield one parsed object per OCSF record in ``text``: either a
    JSON array, or one JSON object per line (blank lines skipped).
    A line that is not JSON is skipped — Prowler's stdout is not
    part of the output file, but a truncated file must not take the
    whole parse down with it."""
    stripped = (text or "").strip()
    if not stripped:
        return
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            return
        if isinstance(data, list):
            yield from data
        return
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except json.JSONDecodeError:
            continue


def _credential_env(db, cred) -> tuple[dict[str, str], str | None]:
    """Decrypt one EngineCredential row into the environment the
    Prowler child needs. Returns (env additions, temp-file path or
    None). The GCP service-account JSON goes to a 0600 temp file
    (GOOGLE_APPLICATION_CREDENTIALS); the caller deletes it.

    Raises RuntimeError naming the problem — never with a secret in
    the message — when the row is unusable.
    """
    from backend.app.services.secrets import decrypt_secret

    blob = decrypt_secret(cred.secret_encrypted)
    if blob is None:
        raise RuntimeError(
            f"credential {cred.name!r} cannot be decrypted — it needs "
            "re-entering in Settings → Engine credentials")
    provider = str(cred.provider or "").lower()
    identifiers = dict(cred.identifiers or {})
    if provider == "aws":
        try:
            secret = json.loads(blob)
            secret_key = secret["secret_access_key"]
            session_token = secret.get("session_token")
        except (ValueError, KeyError, TypeError):
            raise RuntimeError(
                f"credential {cred.name!r} is not a valid AWS secret "
                "blob — re-enter it in Settings → Engine credentials")
        access_key = str(identifiers.get("access_key_id") or "").strip()
        if not access_key or not secret_key:
            raise RuntimeError(
                f"credential {cred.name!r} is missing its AWS access "
                "key id or secret access key")
        env = {
            "AWS_ACCESS_KEY_ID": access_key,
            "AWS_SECRET_ACCESS_KEY": str(secret_key),
        }
        if session_token:
            env["AWS_SESSION_TOKEN"] = str(session_token)
        return env, None
    if provider == "azure":
        tenant = str(identifiers.get("tenant_id") or "").strip()
        client = str(identifiers.get("client_id") or "").strip()
        subscription = str(identifiers.get("subscription_id") or "").strip()
        if not tenant or not client or not subscription or not blob.strip():
            raise RuntimeError(
                f"credential {cred.name!r} is missing an Azure "
                "tenant/client/subscription id or client secret")
        return {
            "AZURE_TENANT_ID": tenant,
            "AZURE_CLIENT_ID": client,
            "AZURE_CLIENT_SECRET": blob,
            "AZURE_SUBSCRIPTION_ID": subscription,
        }, None
    if provider == "gcp":
        try:
            json.loads(blob)
        except ValueError:
            raise RuntimeError(
                f"credential {cred.name!r} is not valid service-account "
                "JSON — re-enter it in Settings → Engine credentials")
        fd, path = tempfile.mkstemp(prefix="mosnic-prowler-gcp-", suffix=".json")
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, blob.encode("utf-8"))
        finally:
            os.close(fd)
        return {"GOOGLE_APPLICATION_CREDENTIALS": path}, path
    raise RuntimeError(
        f"credential {cred.name!r} has an unknown provider {provider!r}")


def _child_env(env_additions: dict[str, str]) -> dict[str, str]:
    """The child process environment: the scanner's environment
    MINUS any ambient cloud credentials (a stray AWS_PROFILE or
    GOOGLE_APPLICATION_CREDENTIALS on the host must never decide
    which account gets audited), plus the vault credential."""
    env = {
        k: v for k, v in os.environ.items()
        if not k.startswith(("AWS_", "AZURE_", "GOOGLE_"))
        and k not in ("GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG")
    }
    env.update(env_additions)
    return env


def _prowler_version() -> str:
    """The installed Prowler version (``prowler --version``), or the
    pinned version when the probe fails — the pin is the floor, not
    a guess at the installed binary."""
    try:
        proc = subprocess.run(
            [_prowler_bin(), "--version"], capture_output=True, text=True,
            timeout=60)
        out = (proc.stdout or "").strip()
        if out:
            return out.splitlines()[0].strip()
    except Exception:
        pass
    return PROWLER_VERSION


def prowler_timeout_seconds(db) -> int:
    try:
        return int(engine_setting(db, "prowler_timeout_seconds", "3600"))
    except ValueError:
        return 3600


def test_prowler_credential(db, cred) -> tuple[bool, str | None]:
    """Probe one Prowler credential: ``--list-checks`` first (fast
    fail when the CLI or the credential shape is broken), then ONE
    real check (TEST_CHECKS) — a single read-only API call that
    proves the credential authenticates. Returns (ok, error).

    Pass = the single check ran (exit 0 with ``-z`` — findings do
    not matter). Fail = the tool errored; the error returned is the
    tool's own last line, never a secret.
    """
    provider = str(cred.provider or "").lower()
    if provider not in PROVIDERS:
        return False, f"unknown provider {provider!r}"
    try:
        env_additions, tmp_path = _credential_env(db, cred)
    except RuntimeError as exc:
        return False, str(exc)
    try:
        env = _child_env(env_additions)
        for argv in (
            [_prowler_bin(), provider, "--list-checks"],
            build_prowler_args(
                provider, tempfile.gettempdir(), "mosnic-credential-test",
                checks=[TEST_CHECKS[provider]]),
        ):
            try:
                proc = subprocess.run(
                    argv, capture_output=True, text=True, timeout=600,
                    env=env, start_new_session=True)
            except FileNotFoundError:
                return False, ("prowler is not installed — rebuild the "
                               "scanner image (scanner/Dockerfile)")
            except subprocess.TimeoutExpired:
                return False, "prowler timed out after 600s"
            if proc.returncode != 0:
                tail = ((proc.stderr or proc.stdout or "").strip()
                        .splitlines() or ["prowler failed"])[-1][:500]
                return False, f"prowler exited {proc.returncode}: {tail}"
        return True, None
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def run_prowler_run(run_id: str, *, db_factory=None, secrets: dict | None = None) -> dict:
    """Run one Prowler run row to completion. Raises on failure
    (the Celery task marks the row FAILED); returns the summary dict."""
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import EngineCredential, engine_result_model, engine_run_model
    db = (db_factory or SessionLocal)()
    run_model = engine_run_model("prowler")
    result_model = engine_result_model("prowler")
    tmp_path = None
    try:
        run = load_run(db, run_model, run_id)
        start_run(db, run)
        options = dict(run.options or {})
        target = str(run.target or "").strip()
        if ":" not in target:
            raise RuntimeError(
                f"target {target!r} is not provider:account "
                "(e.g. aws:123456789012)")
        provider, account = target.split(":", 1)
        provider = provider.strip().lower()
        account = account.strip()
        if provider not in PROVIDERS or not account:
            raise RuntimeError(
                f"target {target!r} is not provider:account — provider "
                f"must be one of {', '.join(PROVIDERS)}")
        credential_set_id = options.get("credential_set_id")
        if not credential_set_id:
            raise RuntimeError(
                "no credential set selected — Prowler never runs with "
                "ambient credentials; pick one in Settings → Engine "
                "credentials")
        import uuid as _uuid
        cred = db.query(EngineCredential).filter(
            EngineCredential.id == _uuid.UUID(str(credential_set_id))).first()
        if cred is None:
            raise RuntimeError(
                f"credential set {credential_set_id} not found — it may "
                "have been deleted; pick another in Settings → Engine "
                "credentials")
        if str(cred.provider or "").lower() != provider:
            raise RuntimeError(
                f"credential {cred.name!r} is for provider "
                f"{cred.provider!r}, not {provider!r}")
        env_additions, tmp_path = _credential_env(db, cred)
        timeout = prowler_timeout_seconds(db)
        out_dir = _output_dir() / f"prowler-{run.id}"
        out_dir.mkdir(parents=True, exist_ok=True)
        run.raw_output_path = str(out_dir)
        run.stage = "checking"
        db.commit()
        argv = build_prowler_args(
            provider, str(out_dir), "prowler",
            checks=_split_list(options.get("checks")),
            services=_split_list(options.get("services")),
            severity=(str(options.get("severity") or "").strip().lower()
                      or None),
            compliance=(str(options.get("compliance") or "").strip() or None),
            regions=_split_list(options.get("regions")),
        )
        # run_process does not take an env — Prowler's child needs
        # the vault credential, so the subprocess is driven here
        # with the same cancel/timeout shape (poll 0.5 s, SIGTERM,
        # 10 s grace, SIGKILL).
        try:
            proc = _run_with_env(db, run, argv, timeout if timeout > 0 else None,
                                 env_additions)
        except RunCancelled:
            return cancel_run(db, run)
        if proc.returncode != 0:
            tail = ((proc.stderr or proc.stdout or "").strip()
                    .splitlines() or ["prowler failed"])[-1][:500]
            raise RuntimeError(f"prowler failed (exit {proc.returncode}): {tail}")
        ocsf_files = sorted(out_dir.glob("*.ocsf.json"))
        if not ocsf_files:
            raise RuntimeError(
                "prowler finished but wrote no *.ocsf.json output — "
                "the run cannot be trusted; see the scanner logs")
        text = ""
        for path in ocsf_files:
            text += path.read_text(encoding="utf-8", errors="replace") + "\n"
        rows, summary = parse_prowler_ocsf(text)
        if summary["total"] == 0:
            raise RuntimeError(
                "prowler wrote output but it contained no findings at "
                "all — not even PASS rows — the output is unusable")
        stored = store_results(db, run, rows, result_model)
        findings = [{
            "template_id": r["extra"].get("check_id"),
            "host": target,
            "name": r.get("_check_title") or r["extra"].get("check_id"),
            "severity": r.get("_severity") or "info",
            "description": r["extra"].get("risk"),
            "remediation": r["extra"].get("remediation"),
            "reference": None,
            "source": "prowler",
            "plain_summary": (
                f"Prowler check {r['extra'].get('check_id')} failed on "
                f"{r['extra'].get('resource_id')} "
                f"({r['extra'].get('provider')}:{r['extra'].get('account_id')})"),
            "module": "prowler",
        } for r in rows]
        store_findings_for_engine(db, findings, "prowler", engine_run_id=run.id)
        version = _prowler_version()
        record_engine_version(
            db, "prowler", version,
            f"{summary['fail']} FAIL, {summary['manual']} MANUAL, "
            f"{summary['pass']} PASS of {summary['total']} checks "
            f"({provider}:{account})")
        check_cancelled(db, run)
        return finish_run(db, run, counts={
            "hosts": 1, "ips": 0, "results": stored})
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as exc:
        return fail_run(db, run, str(exc))
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        db.close()


def _split_list(value) -> list[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if isinstance(value, str):
        return [part.strip() for part in value.replace(";", ",").split(",")
                if part.strip()]
    return []


def _run_with_env(db, run, argv: list[str], timeout: int | None,
                  env_additions: dict[str, str]) -> subprocess.CompletedProcess:
    """run_process with a custom (vault-credential) environment.
    Same shape: 0.5 s cancel polling, SIGTERM + 10 s grace then
    SIGKILL on cancel or timeout."""
    import time
    from scanner.engine_common import _terminate
    env = _child_env(env_additions)
    try:
        proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=env, start_new_session=True)
    except FileNotFoundError:
        raise RuntimeError(
            "prowler is not installed — rebuild the scanner image "
            "(scanner/Dockerfile)")
    deadline = time.monotonic() + timeout if timeout is not None else None
    try:
        while True:
            try:
                stdout, stderr = proc.communicate(timeout=0.5)
                return subprocess.CompletedProcess(
                    argv, proc.returncode, stdout, stderr)
            except subprocess.TimeoutExpired:
                pass
            if is_cancelled(db, run):
                _terminate(proc)
                raise RunCancelled("run cancelled")
            if deadline is not None and time.monotonic() > deadline:
                _terminate(proc)
                raise RuntimeError(
                    f"prowler timed out after {timeout}s (hard timeout — "
                    "the tool was killed; this is a safety bound, not a "
                    "scan cap)")
    finally:
        if proc.poll() is None:
            _terminate(proc)
