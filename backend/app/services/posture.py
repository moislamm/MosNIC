"""Security posture scoring (WS-B).

Transparent formula — start at 100, subtract for real problems found
by scans. Every deduction appears in the breakdown so the UI can show
exactly why a device scored what it did.

Formula (documented in the UI under "How is this scored?"):
  start at 100
  findings (by severity): critical -20, high -10, medium -5, low -2,
      info 0 — total finding deductions capped at -60
  proven pen-test findings: extra -10 each, capped at -20. A finding
      is "proven" when it was produced by Metasploit with a session
      (source 'metasploit' + session_id set) or by ZAP at high severity
      or above. Detection is generic — severity + source + session_id
      only — so a new source added by another workstream cannot break
      the scorer; an unknown source simply never counts as proven.
  risky open ports: telnet 23 -10, FTP 21 -8, SMB 445 -8, RDP 3389 -8,
      VNC 5900 -8, SNMP 161 -5; every other open port -1, capped at -10
  default-credential finding: -15 each (matched generically on the
      finding's name / template id / description containing
      "default credential", "default password" or "default login")
  device not seen in >30 days: -5 ("stale — low confidence")
  patch status (1.28.0, Q4): worst state for the device, supplied by
      the caller from services/patch.py as `patch_state` — vulnerable
      with a KEV CVE -25, vulnerable -15, ok / unknown / not-covered
      0. ONE deduction per device on the worst state only, a SEPARATE
      component outside the -60 findings cap (like proven extras).
      Patch matching NEVER creates VulnerabilityFinding rows (Mo's
      yes was to the score, not to findings), so this is the only
      way patch status reaches the score. Gated by the
      patch_score_enabled setting (default "true"); no patch_state
      passed (or the setting off) means no patch deduction.
  score is clamped to 0..100.

Network score = the mean of the device scores (rounded to 1 decimal),
stated in the UI. A device with no findings and no risky ports scores
100 with the note "no issues found yet" — never a faked number.
"""
from __future__ import annotations

import logging
from datetime import datetime, timedelta

logger = logging.getLogger("mosnic.posture")

SEVERITY_POINTS = {"critical": 20, "high": 10, "medium": 5, "low": 2, "info": 0}
FINDING_DEDUCTION_CAP = 60
PROVEN_EXTRA_PER_FINDING = 10
PROVEN_EXTRA_CAP = 20
RISKY_PORTS = {23: 10, 21: 8, 445: 8, 3389: 8, 5900: 8, 161: 5}
OTHER_PORT_PER = 1
OTHER_PORT_CAP = 10
DEFAULT_CRED_POINTS = 15
STALE_DAYS = 30
STALE_POINTS = 5
# 1.28.0 patch component (Q4): ONE deduction per device on the
# worst patch state only, outside the -60 findings cap.
PATCH_DEDUCTION_KEV = 25
PATCH_DEDUCTION_VULNERABLE = 15

_DEFAULT_CRED_PHRASES = ("default credential", "default password", "default login")


def _finding_text(f) -> str:
    parts = []
    for attr in ("name", "template_id", "description"):
        v = getattr(f, attr, None)
        if isinstance(v, str):
            parts.append(v)
    if isinstance(f, dict):
        for k in ("name", "template_id", "description"):
            v = f.get(k)
            if isinstance(v, str):
                parts.append(v)
    return " ".join(parts).lower()


def _get(obj, attr, default=None):
    if isinstance(obj, dict):
        return obj.get(attr, default)
    return getattr(obj, attr, default)


def _is_proven(f) -> bool:
    """A finding counts as PROVEN (exploited, not just detected) when a
    Metasploit session proved it, or ZAP reported it at high+ severity.
    Generic on source/session/severity — no hard-coded source list."""
    source = str(_get(f, "source") or "").lower()
    severity = str(_get(f, "severity") or "").lower()
    session_id = _get(f, "session_id")
    if source == "metasploit" and session_id is not None:
        return True
    if source == "zap" and severity in ("critical", "high"):
        return True
    return False


def _is_default_cred(f) -> bool:
    text = _finding_text(f)
    return any(p in text for p in _DEFAULT_CRED_PHRASES)


def compute_device_score(device, findings, ports, now: datetime | None = None,
                         patch_state=None) -> dict:
    """Score one device. `findings` are VulnerabilityFinding rows (or
    dicts with the same keys); `ports` are Port rows (or dicts) — only
    ports with state 'open' count. `patch_state` is the device's
    worst patch state from services/patch.py (a dict with
    "state"/"top_cve"/"vulnerable_count", or a plain state string) —
    None means no patch deduction (backward compatible). Returns
    {score, breakdown: [{points, reason}]} where points are negative
    deductions; an empty breakdown means a clean 100."""
    now = now or datetime.utcnow()
    breakdown: list[dict] = []
    score = 100

    findings = list(findings or [])
    finding_deduction = 0
    proven_deduction = 0
    for f in findings:
        # 1.35.3: aggregated finding dicts may carry "count" (topology
        # groups findings in SQL instead of hydrating every row);
        # score maths is identical, breakdown lines are per-group.
        try:
            n = max(1, int(_get(f, "count") or 1))
        except (TypeError, ValueError):
            n = 1
        sev = str(_get(f, "severity") or "info").strip().lower()
        pts = SEVERITY_POINTS.get(sev, 0) * n
        if pts:
            finding_deduction += pts
            ref = _get(f, "reference") or ""
            label = ref if isinstance(ref, str) and ref.startswith("CVE-") else (_get(f, "name") or _get(f, "template_id") or sev)
            breakdown.append({"points": -pts, "reason": f"{sev} finding: {label}"})
        if _is_proven(f):
            proven_deduction += PROVEN_EXTRA_PER_FINDING * n
            breakdown.append({"points": -PROVEN_EXTRA_PER_FINDING * n,
                              "reason": f"proven exploit: {_get(f, 'name') or _get(f, 'template_id') or 'finding'}"})
        if _is_default_cred(f):
            breakdown.append({"points": -DEFAULT_CRED_POINTS * n,
                              "reason": f"default credentials: {_get(f, 'name') or _get(f, 'template_id') or 'finding'}"})
    # Cap the severity deductions at -60 (proven + default-cred extras
    # are separate, per the formula). Rebuild the breakdown so the cap
    # is visible as a single capped line rather than silently trimming.
    if finding_deduction > FINDING_DEDUCTION_CAP:
        sev_lines = [b for b in breakdown if b["reason"].split(" finding:")[0] in SEVERITY_POINTS]
        other_lines = [b for b in breakdown if b not in sev_lines]
        breakdown = other_lines + [{"points": -FINDING_DEDUCTION_CAP,
                                     "reason": f"findings total capped at -{FINDING_DEDUCTION_CAP} "
                                               f"(raw total -{finding_deduction})"}]
        finding_deduction = FINDING_DEDUCTION_CAP
    if proven_deduction > PROVEN_EXTRA_CAP:
        proven_lines = [b for b in breakdown if b["reason"].startswith("proven exploit:")]
        breakdown = [b for b in breakdown if b not in proven_lines] + [
            {"points": -PROVEN_EXTRA_CAP,
             "reason": f"proven exploits capped at -{PROVEN_EXTRA_CAP}"}]
        proven_deduction = PROVEN_EXTRA_CAP

    open_ports = [p for p in (ports or [])
                  if str(_get(p, "state") or "open").lower() == "open"]
    other_count = 0
    for p in open_ports:
        num = _get(p, "port")
        try:
            num = int(num)
        except (TypeError, ValueError):
            continue
        if num in RISKY_PORTS:
            pts = RISKY_PORTS[num]
            svc = _get(p, "service_name") or ""
            breakdown.append({"points": -pts,
                              "reason": f"risky port open: {num}/tcp"
                                        + (f" ({svc})" if svc else "")})
        else:
            other_count += 1
    other_deduction = min(other_count * OTHER_PORT_PER, OTHER_PORT_CAP)
    if other_deduction:
        breakdown.append({"points": -other_deduction,
                          "reason": f"{other_count} other open port(s) "
                                    f"(-{OTHER_PORT_PER} each, capped at -{OTHER_PORT_CAP})"})

    last_seen = _get(device, "last_seen")
    if isinstance(last_seen, str):
        try:
            last_seen = datetime.fromisoformat(last_seen)
        except ValueError:
            last_seen = None
    if last_seen and (now - last_seen) > timedelta(days=STALE_DAYS):
        breakdown.append({"points": -STALE_POINTS,
                          "reason": "stale — low confidence (not seen in >30 days)"})

    # 1.28.0 patch component (Q4): one deduction on the worst
    # state only, outside the -60 findings cap. `patch_state` is a
    # dict from services/patch.py or a plain state string.
    _patch_state = None
    _patch_top_cve = None
    _patch_count = None
    if isinstance(patch_state, dict):
        _patch_state = str(patch_state.get("state") or "")
        _patch_top_cve = patch_state.get("top_cve")
        _patch_count = patch_state.get("vulnerable_count")
    elif isinstance(patch_state, str):
        _patch_state = patch_state
    if _patch_state == "vulnerable-kev":
        breakdown.append({"points": -PATCH_DEDUCTION_KEV,
                          "reason": ("patch: vulnerable-kev "
                                     f"({_patch_top_cve})" if _patch_top_cve
                                     else "patch: vulnerable-kev "
                                          "(known exploited CVE)")})
    elif _patch_state == "vulnerable":
        if isinstance(_patch_count, int) and _patch_count > 1:
            _patch_reason = f"patch: vulnerable ({_patch_count} CVEs)"
        elif _patch_top_cve:
            _patch_reason = f"patch: vulnerable ({_patch_top_cve})"
        else:
            _patch_reason = "patch: vulnerable"
        breakdown.append({"points": -PATCH_DEDUCTION_VULNERABLE,
                          "reason": _patch_reason})
    # ok / unknown / not-covered / None: no deduction.

    total = sum(b["points"] for b in breakdown)
    score = max(0, min(100, 100 + total))
    return {"score": score, "breakdown": breakdown}


def score_band(score: int) -> str:
    """Colour band used by backend + frontend alike."""
    if score >= 80:
        return "good"
    if score >= 60:
        return "fair"
    if score >= 40:
        return "poor"
    return "critical"


def record_posture_history(db, device_id=None, score: int = 100, breakdown=None) -> None:
    """Insert one posture_history row. Failure-proof by design — the
    caller wraps this; it never raises into the scan pipeline."""
    from backend.app.models import PostureHistory

    db.add(PostureHistory(device_id=device_id, score=int(score),
                          computed_at=datetime.utcnow(),
                          breakdown=breakdown or []))
    db.commit()


def record_all_posture(db, now: datetime | None = None) -> dict | None:
    """Score every non-archived device and record one history row per
    device plus one network row (device_id NULL). Returns
    {score, device_count, devices: [{device_id, score, breakdown}]}.
    Returns None on any error — callers must never let posture break a
    scan. Pure DB work; imports are local to avoid cycles."""
    from backend.app.models import Device, Port, VulnerabilityFinding

    try:
        now = now or datetime.utcnow()
        devices = db.query(Device).filter(Device.archived == False).all()  # noqa: E712
        findings = db.query(VulnerabilityFinding).filter(
            VulnerabilityFinding.archived == False).all()  # noqa: E712
        ports = db.query(Port).filter(Port.state == "open").all()
        # 1.28.0: join the worst patch state per device when the
        # patch-score setting is on. The nightly patch step calls
        # this only when a state changed (refresh_patch_advisories);
        # a failure here degrades to no patch component, never a
        # failed posture recording.
        patch_states: dict = {}
        try:
            from backend.app.services import patch as _patch_svc
            if _patch_svc.patch_score_enabled(db):
                patch_states = _patch_svc.compute_patch_states(db) or {}
        except Exception:
            logger.warning("patch states unavailable for posture "
                           "(scores computed without patch component)")
            patch_states = {}
        by_device_findings: dict = {}
        for f in findings:
            if f.device_id:
                by_device_findings.setdefault(f.device_id, []).append(f)
        by_device_ports: dict = {}
        for p in ports:
            by_device_ports.setdefault(p.device_id, []).append(p)
        results = []
        for d in devices:
            _ps = patch_states.get(str(d.id))
            r = compute_device_score(d, by_device_findings.get(d.id, []),
                                     by_device_ports.get(d.id, []), now=now,
                                     patch_state=_ps)
            results.append({"device_id": str(d.id), "ip": d.ip,
                            "hostname": d.hostname, "score": r["score"],
                            "breakdown": r["breakdown"]})
            record_posture_history(db, device_id=d.id, score=r["score"],
                                   breakdown=r["breakdown"])
        network = round(sum(r["score"] for r in results) / len(results), 1) if results else 100.0
        record_posture_history(db, device_id=None, score=int(round(network)),
                               breakdown=[{"points": 0,
                                           "reason": f"network mean of {len(results)} device score(s)"}])
        return {"score": network, "device_count": len(results), "devices": results}
    except Exception:
        logger.exception("posture recording failed (scan unaffected)")
        try:
            db.rollback()
        except Exception:
            pass
        return None


def record_posture_after_scan(db) -> None:
    """Failure-proof hook for the scanner: record per-device + network
    history rows. A posture error must never fail a scan."""
    try:
        record_all_posture(db)
    except Exception:
        logger.exception("posture recording after scan failed (scan unaffected)")
