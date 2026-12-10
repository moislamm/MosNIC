"""BloodHound CE runner (MosNIC 1.33.0, bloodhound-brief.md §2).

Four phases, each fail-loud, none faked:
  1. collect — bloodhound-ce-python (pinned 1.9.1, scanner image)
     with a FIXED argv built from the policy's scope->method map.
     The domain/DC are re-validated private-LAN at execution time
     before any argv carrying a password is built. The collector
     ZIP lives in a per-run temp dir that is always cleaned up.
  2. upload — the ZIP goes to BloodHound CE (pinned 9.10.1) over
     the internal Docker network: POST /api/v2/login, then the
     verified three-step file-upload job (start / POST zip / end).
     The job-status poll route was NOT verified in the probe, so
     MosNIC records the ingest job id and does not claim ingest
     completion it cannot prove. If CE is unavailable the run
     FAILS with the reason named — ingest is never faked.
  3. analyse — the preset questions Q1-Q12 are answered locally
     from the collector ZIP's graph edges/properties (the same
     data CE ingests), so answers are real even while CE analysis
     runs. No invented data: a question whose data the collect did
     not gather says so.
  4. store — answer/path/principal/finding rows (top 5 per
     question; the full directory never lands in MosNIC's results
     table) plus findings via store_findings_for_engine (no CVE,
     no CVSS — the house rule).

Credentials travel only as the transient task arg / collector argv;
they are scrubbed from every stored string.
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import tempfile
import time
import zipfile
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from scanner.bloodhound_policy import (
    QUESTIONS, SCOPE_METHODS, validate_bloodhound_request,
    validate_dc_private, validate_domain_name,
)
from scanner.engine_common import (
    RunCancelled, _ensure_project_root, cancel_run, check_cancelled,
    engine_setting, fail_run, finish_run, load_run, record_engine_version,
    run_process, scrub_secrets, start_run, store_findings_for_engine,
    store_results,
)

BLOODHOUND_CE_VERSION = "9.10.1"
COLLECTOR_VERSION = "1.9.1"
COLLECTOR_BIN = "bloodhound-ce-python"

# Collector JSON "meta.type" values (SharpHound CE / bloodhound-ce-
# python output). Anything else in a ZIP is not collector output.
KNOWN_TYPES = frozenset({
    "users", "groups", "computers", "domains", "gpos", "ous",
    "containers", "certtemplates", "enterprisecas", "rootcas",
    "aiacas", "ntauthstores", "issuancepolicies",
})
_TYPE_BY_FILENAME = (
    ("certtemplates", "certtemplates"), ("enterprisecas", "enterprisecas"),
    ("rootcas", "rootcas"), ("aiacas", "aiacas"),
    ("ntauthstores", "ntauthstores"), ("computers", "computers"),
    ("domains", "domains"), ("groups", "groups"), ("users", "users"),
    ("gpos", "gpos"), ("ous", "ous"), ("containers", "containers"),
)
_NODE_TYPE = {
    "users": "user", "groups": "group", "computers": "computer",
    "domains": "domain", "gpos": "gpo", "ous": "ou",
    "containers": "container", "certtemplates": "certtemplate",
    "enterprisecas": "enterpriseca", "rootcas": "rootca",
    "aiacas": "aiaca", "ntauthstores": "ntauthstore",
    "issuancepolicies": "issuancepolicy",
}
# ZIP safety bounds (a zip bomb is not a collect): generous, named.
MAX_ZIP_FILES = 200
MAX_ZIP_UNCOMPRESSED = 512 * 1024 * 1024

_PRIVILEGED_GROUP_NAMES = frozenset({
    "DOMAIN ADMINS", "ENTERPRISE ADMINS", "SCHEMA ADMINS",
    "ADMINISTRATORS", "ACCOUNT OPERATORS", "BACKUP OPERATORS",
    "SERVER OPERATORS", "PRINT OPERATORS", "DOMAIN CONTROLLERS",
    "ENTERPRISE DOMAIN CONTROLLERS", "GROUP POLICY CREATOR OWNERS",
    "DNSADMINS", "CERT PUBLISHERS",
})
_EDGE_LABELS = {
    "MemberOf": "is in", "AdminTo": "is admin on",
    "HasSession": "has a session for", "CanRDP": "can RDP to",
    "CanPSRemote": "can PSRemote to", "ExecuteDCOM": "can DCOM to",
    "GenericAll": "has full control of",
    "GenericWrite": "can write to", "WriteDacl": "can change the ACL of",
    "WriteOwner": "can take ownership of", "Owns": "owns",
    "ForceChangePassword": "can reset the password of",
    "AddMember": "can add members to", "AddSelf": "can add itself to",
    "GetChanges": "can replicate changes from",
    "GetChangesAll": "can replicate all changes from",
    "GetChangesInFilteredSet": "can replicate filtered changes from",
    "Enroll": "can enrol in", "AllExtendedRights": "has extended rights on",
    "AddAllowedToAct": "can set delegation on",
    "AllowedToDelegate": "can delegate to",
    "AllowedToAct": "can act on behalf of users on",
    "ReadLAPSPassword": "can read the LAPS password of",
    "ReadGMSAPassword": "can read the gMSA password of",
    "SQLAdmin": "is SQL admin on", "HasSIDHistory": "has SID history of",
    "TrustedBy": "is trusted by", "Contains": "contains",
    "GPLink": "applies a GPO to",
}
# Edges that can carry a principal towards Domain Admin (Q1).
_CONTROL_EDGES = frozenset({
    "MemberOf", "AdminTo", "HasSession", "GenericAll", "GenericWrite",
    "WriteDacl", "WriteOwner", "Owns", "ForceChangePassword",
    "AddMember", "AddSelf", "CanRDP", "CanPSRemote", "ExecuteDCOM",
    "AllExtendedRights", "AddAllowedToAct", "AllowedToAct",
    "ReadLAPSPassword", "ReadGMSAPassword", "SQLAdmin",
})
_SECRET_JSON_KEYS = frozenset({
    "password", "passwd", "ntlm", "ntlmhash", "hash", "pwdhash",
    "cleartextpassword", "unicodepwd", "supplementalcredentials",
})


class BloodhoundCEUnavailable(RuntimeError):
    """BloodHound CE could not be reached / refused the upload.
    The run fails with this reason named — ingest is never faked."""


def collector_bin() -> str:
    return os.environ.get("BLOODHOUND_COLLECTOR_PATH") or COLLECTOR_BIN


def build_argv(domain: str, dc: str, username: str, password: str,
               scope: str, prefix: str) -> list[str]:
    """The FIXED collector argv (contract): no user-supplied flag can
    ever join it. Method comes only from the policy scope map."""
    method = SCOPE_METHODS[scope]
    return [collector_bin(), "-d", domain, "-dc", dc,
            "-u", username, "-p", password,
            "-c", method, "--zip", "-op", prefix]


def _redact(text: str, secrets) -> str:
    out = text or ""
    for secret in secrets or []:
        if secret:
            out = out.replace(str(secret), "[redacted]")
    return out


# ---------------------------------------------------------------------------
# Collector ZIP parsing
# ---------------------------------------------------------------------------

def _type_from_filename(name: str) -> str | None:
    base = Path(name).name.lower()
    for needle, type_name in _TYPE_BY_FILENAME:
        if needle in base:
            return type_name
    return None


def _check_no_credential_material(value, path: str = "") -> None:
    """A collector ZIP never contains passwords/hashes. One that
    does is a credential dump — refused, never imported/stored."""
    if isinstance(value, dict):
        for key, val in value.items():
            lowered = re.sub(r"[^a-z]", "", str(key).lower())
            if lowered in _SECRET_JSON_KEYS and val not in (None, "", False):
                raise ValueError(
                    f"import refused: this file contains credential "
                    f"material ({path}{key}) — MosNIC never imports "
                    "passwords or hashes")
            _check_no_credential_material(val, f"{path}{key}.")
    elif isinstance(value, list):
        for item in value:
            _check_no_credential_material(item, path)


def parse_bloodhound_zip(data: bytes) -> dict:
    """Parse a SharpHound / bloodhound-ce-python ZIP.

    Returns {domain, counts, manifest, objects} where objects maps
    meta.type -> list of raw collector objects. Validates the JSON
    manifest counts (meta.count must match the data length when
    present) and refuses credential material / non-collector files.
    Raises ValueError naming the problem — never a silent zero.
    """
    if not data:
        raise ValueError("the BloodHound ZIP is empty")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError(
            "not a BloodHound collector ZIP — import the ZIP that "
            "SharpHound or bloodhound-ce-python produced")
    infos = [i for i in archive.infolist() if not i.is_dir()]
    if not infos:
        raise ValueError("the BloodHound ZIP contains no files")
    if len(infos) > MAX_ZIP_FILES:
        raise ValueError(
            f"the BloodHound ZIP has {len(infos)} files (max "
            f"{MAX_ZIP_FILES}) — that is not collector output")
    if sum(i.file_size for i in infos) > MAX_ZIP_UNCOMPRESSED:
        raise ValueError(
            "the BloodHound ZIP expands past the safety bound — "
            "refusing to parse it")
    objects: dict[str, list] = {}
    manifest: list[dict] = []
    for info in infos:
        name = info.filename
        lowered = name.lower()
        if any(word in lowered for word in
               ("credential", "password", "hash", "ntds", "secretsdump")):
            raise ValueError(
                f"import refused: {Path(name).name!r} looks like a "
                "credential dump — MosNIC never imports credentials")
        if not lowered.endswith(".json"):
            raise ValueError(
                f"import refused: {Path(name).name!r} is not collector "
                "JSON — a BloodHound ZIP holds JSON files only")
        try:
            payload = json.loads(archive.read(info).decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(
                f"{Path(name).name} is not valid JSON: {exc}")
        if not isinstance(payload, dict) or not isinstance(
                payload.get("data"), list):
            raise ValueError(
                f"{Path(name).name} has no collector 'data' list — "
                "that is not SharpHound/bloodhound-ce-python output")
        meta = payload.get("meta") or {}
        type_name = str(meta.get("type") or "").strip().lower() \
            or _type_from_filename(name)
        if type_name not in KNOWN_TYPES:
            raise ValueError(
                f"{Path(name).name} has unknown collector type "
                f"{type_name!r} — refusing to guess what it is")
        rows = payload["data"]
        declared = meta.get("count")
        if declared is not None:
            try:
                declared_int = int(declared)
            except (TypeError, ValueError):
                raise ValueError(
                    f"{Path(name).name} manifest count {declared!r} "
                    "is not a number")
            if declared_int != len(rows):
                raise ValueError(
                    f"{Path(name).name} manifest says {declared_int} "
                    f"object(s) but the file holds {len(rows)} — the "
                    "ZIP is inconsistent, refusing it")
        _check_no_credential_material(rows, f"{type_name}.")
        objects.setdefault(type_name, []).extend(rows)
        manifest.append({"file": Path(name).name, "type": type_name,
                         "count": len(rows),
                         "methods": meta.get("methods")})
    if not objects:
        raise ValueError("no collector objects found in the ZIP")
    domain = _zip_domain(objects)
    if not domain:
        raise ValueError(
            "no domain found in the collector ZIP — cannot tell "
            "which domain this collect belongs to")
    counts = {t: len(rows) for t, rows in sorted(objects.items())}
    return {"domain": domain, "counts": counts, "manifest": manifest,
            "objects": objects}


def _props(obj: dict) -> dict:
    props = obj.get("Properties") or obj.get("properties") or {}
    return props if isinstance(props, dict) else {}


def _prop(obj: dict, *names, default=None):
    props = _props(obj)
    lowered = {str(k).lower(): v for k, v in props.items()}
    for name in names:
        if name.lower() in lowered and lowered[name.lower()] not in (None, ""):
            return lowered[name.lower()]
    return default


def _zip_domain(objects: dict) -> str:
    for obj in objects.get("domains") or []:
        name = _prop(obj, "name", "domain")
        if name:
            return str(name).strip().lower().rstrip(".")
    seen: dict[str, int] = {}
    for rows in objects.values():
        for obj in rows:
            if isinstance(obj, dict):
                dom = _prop(obj, "domain")
                if dom:
                    key = str(dom).strip().lower().rstrip(".")
                    seen[key] = seen.get(key, 0) + 1
    if seen:
        return max(seen, key=seen.get)
    return ""


# ---------------------------------------------------------------------------
# Graph build + Q1-Q12 analysis (from the ZIP, no invented data)
# ---------------------------------------------------------------------------

def _node_name(obj: dict, type_name: str, domain: str) -> str:
    name = _prop(obj, "name", "displayname", "samaccountname")
    if name:
        return str(name).strip()
    oid = obj.get("ObjectIdentifier") or obj.get("objectidentifier") or ""
    return str(oid)


def build_graph(parsed: dict) -> dict:
    """Nodes/edges from collector objects. Edge direction is
    principal -> thing it controls (MemberOf, AdminTo, Aces), except
    HasSession which is computer -> user, exactly as BloodHound
    models it, so a path reads user -> group -> computer -> DA."""
    domain = parsed["domain"]
    nodes: dict[str, dict] = {}
    for type_name, rows in parsed["objects"].items():
        for obj in rows:
            if not isinstance(obj, dict):
                continue
            oid = str(obj.get("ObjectIdentifier")
                      or obj.get("objectidentifier") or "").strip()
            if not oid:
                continue
            nodes[oid] = {
                "id": oid, "type": _NODE_TYPE.get(type_name, type_name),
                "name": _node_name(obj, type_name, domain),
                "domain": str(_prop(obj, "domain", default=domain)).lower(),
                "props": _props(obj), "raw": obj,
            }
    edges: list[dict] = []
    seen_edges: set[tuple] = set()

    def add_edge(src, dst, relation):
        src, dst = str(src or "").strip(), str(dst or "").strip()
        if not src or not dst or src == dst:
            return
        key = (src, dst, relation)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append({"from": src, "to": dst, "relation": relation,
                      "label": _EDGE_LABELS.get(relation, relation)})

    def results_of(obj, *keys):
        for key in keys:
            block = obj.get(key)
            if isinstance(block, dict):
                rows = block.get("Results") or block.get("results") or []
                return rows if isinstance(rows, list) else []
            if isinstance(block, list):
                return block
        return []

    for node in nodes.values():
        obj, oid = node["raw"], node["id"]
        # Group membership: member -> group.
        for member in obj.get("Members") or []:
            if isinstance(member, dict):
                add_edge(member.get("ObjectIdentifier"), oid, "MemberOf")
        # Primary group (implicit membership).
        primary = obj.get("PrimaryGroupSID") or obj.get("primarygroupsid")
        if primary:
            add_edge(oid, primary, "MemberOf")
        # ACLs: principal -> this object with the named right.
        for ace in obj.get("Aces") or []:
            if isinstance(ace, dict) and ace.get("RightName"):
                add_edge(ace.get("PrincipalSID"), oid,
                         str(ace["RightName"]))
        if node["type"] == "computer":
            for key, relation in (
                    ("LocalAdmins", "AdminTo"),
                    ("RemoteDesktopUsers", "CanRDP"),
                    ("DcomUsers", "ExecuteDCOM"),
                    ("PSRemoteUsers", "CanPSRemote")):
                for entry in results_of(obj, key):
                    if isinstance(entry, dict):
                        add_edge(entry.get("ObjectIdentifier"), oid, relation)
            for key in ("Sessions", "PrivilegedSessions",
                        "RegistrySessions"):
                for entry in results_of(obj, key):
                    if isinstance(entry, dict):
                        user_sid = entry.get("UserSID") or \
                            entry.get("ObjectIdentifier")
                        add_edge(oid, user_sid, "HasSession")
        # Delegation targets named on the object itself.
        for entry in obj.get("AllowedToDelegate") or []:
            if isinstance(entry, dict):
                add_edge(oid, entry.get("ObjectIdentifier"),
                         "AllowedToDelegate")
            elif isinstance(entry, str):
                add_edge(oid, entry, "AllowedToDelegate")
    return {"domain": domain, "nodes": nodes, "edges": edges,
            "counts": parsed["counts"], "manifest": parsed["manifest"]}


def _short_name(name: str) -> str:
    return str(name or "").split("@")[0].strip().upper()


def _is_privileged_group(node: dict) -> bool:
    return node["type"] == "group" and \
        _short_name(node["name"]) in _PRIVILEGED_GROUP_NAMES


def _adjacency(graph: dict, relations=None) -> dict[str, list[dict]]:
    adj: dict[str, list[dict]] = {}
    for edge in graph["edges"]:
        if relations is not None and edge["relation"] not in relations:
            continue
        adj.setdefault(edge["from"], []).append(edge)
    return adj


def _reachable(graph: dict, start: str, relations) -> set[str]:
    adj = _adjacency(graph, relations)
    seen, queue = {start}, deque([start])
    while queue:
        current = queue.popleft()
        for edge in adj.get(current, []):
            if edge["to"] not in seen:
                seen.add(edge["to"])
                queue.append(edge["to"])
    return seen


def _members_of(graph: dict, group_id: str) -> set[str]:
    """Transitive MemberOf members of a group (users/groups/computers)."""
    reverse: dict[str, list[str]] = {}
    for edge in graph["edges"]:
        if edge["relation"] == "MemberOf":
            reverse.setdefault(edge["to"], []).append(edge["from"])
    seen, queue = set(), deque([group_id])
    while queue:
        current = queue.popleft()
        for member in reverse.get(current, []):
            if member not in seen:
                seen.add(member)
                queue.append(member)
    return seen


def _privileged_user_ids(graph: dict) -> set[str]:
    privileged: set[str] = set()
    for node in graph["nodes"].values():
        if _is_privileged_group(node):
            privileged |= _members_of(graph, node["id"])
    return {uid for uid in privileged
            if graph["nodes"].get(uid, {}).get("type") == "user"}


def _epoch(value) -> float | None:
    """AD timestamps arrive as epoch seconds (or ISO strings, or
    Windows FILETIME in some collectors). Normalise to epoch."""
    if value in (None, "", 0, -1, "0", "-1"):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
        if number > 1e17:  # FILETIME (100ns since 1601)
            return number / 1e7 - 11644473600
        if number > 1e12:  # milliseconds
            return number / 1000.0
        return number
    text = str(value).strip()
    try:
        return float(text)
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except ValueError:
        return None


def _truthy(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("true", "1", "yes")
    return bool(value)


def _finding(template_id, severity, host, name, plain, remediation,
             sensitivity=True):
    return {"template_id": template_id, "severity": severity,
            "host": host, "name": name, "plain_summary": plain,
            "description": plain, "remediation": remediation,
            "sensitivity": "sensitive" if sensitivity else "facts"}


def _answer(qid, count, top, summary, note=None):
    return {"question": qid, "title": QUESTIONS[qid]["question"],
            "count": count, "top": top[:5], "summary": summary,
            "note": note, "sensitive": QUESTIONS[qid]["sensitive"]}


def _item(node, **extra):
    item = {"principal": node["name"], "type": node["type"]}
    item.update(extra)
    return item


def analyse_graph(graph: dict, questions, *, computer: str = "",
                  previous_snapshot: dict | None = None,
                  now: float | None = None) -> dict:
    """Answer the picked questions from the graph. Returns
    {answers, paths, findings, snapshot}. Every count/top item is
    read from collector data; an empty answer is a completed answer
    ("no path found"), never a failure and never invented."""
    now = now if now is not None else time.time()
    nodes, domain = graph["nodes"], graph["domain"]
    users = [n for n in nodes.values() if n["type"] == "user"]
    computers = [n for n in nodes.values() if n["type"] == "computer"]
    da_groups = [n for n in nodes.values()
                 if n["type"] == "group"
                 and _short_name(n["name"]) == "DOMAIN ADMINS"]
    privileged_users = _privileged_user_ids(graph)
    answers: list[dict] = []
    paths: list[dict] = []
    findings: list[dict] = []

    # Snapshot for Q12 drift on the NEXT collect (privileged
    # membership + admin/session edges + path starts, by name).
    snapshot = {
        "privileged_members": sorted(
            nodes[uid]["name"] for uid in privileged_users if uid in nodes),
        "admin_edges": sorted(
            f"{nodes[e['from']]['name']} -> {nodes[e['to']]['name']}"
            for e in graph["edges"] if e["relation"] == "AdminTo"
            and e["from"] in nodes and e["to"] in nodes),
        "session_edges": sorted(
            f"{nodes[e['from']]['name']} -> {nodes[e['to']]['name']}"
            for e in graph["edges"] if e["relation"] == "HasSession"
            and e["from"] in nodes and e["to"] in nodes),
        "path_starts": [],
    }

    for qid in questions:
        if qid == "Q1":
            found = _q1_paths(graph, da_groups, privileged_users)
            snapshot["path_starts"] = sorted(
                p["start"] for p in found)
            paths = found[:5]
            top = [{"principal": p["start"], "steps": p["steps"],
                    "length": p["length"]} for p in found[:5]]
            summary = (
                f"{len(found)} user(s) can become Domain Admin "
                f"(shortest path: {found[0]['length']} step(s))"
                if found else
                "No path to Domain Admin was found in this collect")
            answers.append(_answer(qid, len(found), top, summary))
            for path in found:
                findings.append(_finding(
                    "bloodhound-path-to-da", "critical", domain,
                    f"{path['start']} can become Domain Admin",
                    f"{path['start']} can become a Domain Admin in "
                    f"{path['length']} step(s): "
                    + " → ".join(path["step_text"]),
                    "Break the chain at a named step — remove the "
                    "user from the group, or the group as admin on "
                    "the computer."))
        elif qid in ("Q2", "Q3"):
            relations = ("AdminTo",) if qid == "Q2" else (
                "AdminTo", "CanRDP", "CanPSRemote", "ExecuteDCOM")
            rows = []
            for edge in graph["edges"]:
                if edge["relation"] not in relations:
                    continue
                src, dst = nodes.get(edge["from"]), nodes.get(edge["to"])
                if not src or not dst or dst["type"] != "computer":
                    continue
                if computer and computer.lower() not in dst["name"].lower():
                    continue
                rows.append(_item(src, computer=dst["name"],
                                  relation=edge["label"]))
            rows.sort(key=lambda r: (r["computer"], r["principal"]))
            verb = "admin" if qid == "Q2" else "get to"
            answers.append(_answer(
                qid, len(rows), rows,
                f"{len(rows)} principal(s) can {verb} "
                f"{computer or 'a computer'} in this collect"
                if rows else
                f"No principal can {verb} {computer or 'a computer'} "
                "in this collect (session/local-admin data may not "
                "have been collected)"))
        elif qid == "Q4":
            rows = []
            for user in users:
                spns = _prop(user["raw"], "serviceprincipalnames",
                             "spns", default=[]) or []
                if _truthy(_prop(user["raw"], "hasspn")) or spns:
                    if _prop(user["raw"], "enabled") is False:
                        continue
                    rows.append(_item(user, spn_count=len(spns) or 1))
                    findings.append(_finding(
                        "bloodhound-kerberoastable", "high", domain,
                        f"{user['name']} can be Kerberoasted",
                        f"{user['name']}'s service ticket can be "
                        "requested and cracked offline.",
                        "Give the account a long, random password and "
                        "review whether it needs a Service Principal "
                        "Name."))
            rows.sort(key=lambda r: r["principal"])
            answers.append(_answer(
                qid, len(rows), rows,
                f"{len(rows)} account(s) can be Kerberoasted"))
        elif qid == "Q5":
            rows = []
            for user in users:
                if _truthy(_prop(user["raw"], "dontreqpreauth",
                                 "donotrequirepreauth")):
                    if _prop(user["raw"], "enabled") is False:
                        continue
                    rows.append(_item(user))
                    findings.append(_finding(
                        "bloodhound-asrep-roastable", "high", domain,
                        f"{user['name']} can be AS-REP roasted",
                        f"{user['name']}'s login can be attacked "
                        "without knowing its password first.",
                        "Turn on 'require pre-authentication' for "
                        "the account."))
            rows.sort(key=lambda r: r["principal"])
            answers.append(_answer(
                qid, len(rows), rows,
                f"{len(rows)} account(s) can be AS-REP roasted"))
        elif qid == "Q6":
            stale_before = now - 180 * 86400
            rows = []
            for user in users:
                enabled = _prop(user["raw"], "enabled")
                last_logon = _epoch(_prop(user["raw"], "lastlogon",
                                          "lastlogontimestamp"))
                stale = enabled is False or (
                    last_logon is not None and last_logon < stale_before)
                if not stale:
                    continue
                rights = []
                if user["id"] in privileged_users:
                    rights.append("privileged group member")
                for edge in graph["edges"]:
                    if edge["from"] == user["id"] and edge["relation"] in (
                            "AdminTo", "GenericAll", "WriteDacl"):
                        target = nodes.get(edge["to"], {})
                        rights.append(
                            f"{edge['label']} {target.get('name', '')}")
                if not rights:
                    continue
                reason = "disabled" if enabled is False else "stale"
                rows.append(_item(user, reason=reason,
                                  rights=sorted(set(rights))[:5]))
                findings.append(_finding(
                    "bloodhound-stale-privilege", "medium", domain,
                    f"{user['name']} is {reason} but still has rights",
                    f"A {reason} account ({user['name']}) still "
                    "holds privilege.",
                    "Remove the rights, then remove the account.",
                    sensitivity=False))
            rows.sort(key=lambda r: r["principal"])
            answers.append(_answer(
                qid, len(rows), rows,
                f"{len(rows)} stale or disabled account(s) still "
                "have rights"))
        elif qid == "Q7":
            old_before = now - 365 * 86400
            rows = []
            for user in users:
                never = _truthy(_prop(user["raw"],
                                      "passwordneverexpires",
                                      "pwdneverexpires"))
                pwd_set = _epoch(_prop(user["raw"], "pwdlastset",
                                       "passwordlastset"))
                old = pwd_set is not None and pwd_set < old_before
                if not (never or old):
                    continue
                reason = ("password never expires" if never
                          else "password over a year old")
                rows.append(_item(user, reason=reason))
                if never:
                    findings.append(_finding(
                        "bloodhound-password-never-expires", "medium",
                        domain,
                        f"{user['name']}'s password never expires",
                        f"{user['name']}'s password never expires.",
                        "Turn off 'password never expires' and set a "
                        "new password.", sensitivity=False))
            rows.sort(key=lambda r: r["principal"])
            answers.append(_answer(
                qid, len(rows), rows,
                f"{len(rows)} user(s) have old or never-expiring "
                "passwords"))
        elif qid == "Q8":
            rows, seen_rows = [], set()
            domain_nodes = [n for n in nodes.values()
                            if n["type"] == "domain"]
            rights_by_principal: dict[str, set] = {}
            for edge in graph["edges"]:
                if edge["to"] in {d["id"] for d in domain_nodes}:
                    rights_by_principal.setdefault(
                        edge["from"], set()).add(edge["relation"])
            for pid, rights in rights_by_principal.items():
                principal = nodes.get(pid)
                if not principal:
                    continue
                if {"GetChanges", "GetChangesAll"} <= rights:
                    key = (principal["name"], "DCSync")
                    if key not in seen_rows:
                        seen_rows.add(key)
                        rows.append(_item(principal, right="DCSync"))
                        findings.append(_finding(
                            "bloodhound-dcsync", "critical", domain,
                            f"{principal['name']} can DCSync the domain",
                            f"{principal['name']} can copy the whole "
                            "directory, including every password hash.",
                            "Remove the replication rights from the "
                            "account."))
                if "GenericAll" in rights:
                    key = (principal["name"], "GenericAll")
                    if key not in seen_rows:
                        seen_rows.add(key)
                        rows.append(_item(principal,
                                          right="GenericAll on domain"))
                        findings.append(_finding(
                            "bloodhound-genericall-domain", "critical",
                            domain,
                            f"{principal['name']} controls the domain",
                            f"{principal['name']} can change who is a "
                            "Domain Admin.",
                            "Remove the GenericAll right on the "
                            "domain object."))
            for edge in graph["edges"]:
                target = nodes.get(edge["to"])
                principal = nodes.get(edge["from"])
                if not target or not principal:
                    continue
                if _is_privileged_group(target) and edge["relation"] in (
                        "WriteDacl", "GenericAll", "WriteOwner"):
                    key = (principal["name"], edge["relation"],
                           target["name"])
                    if key in seen_rows:
                        continue
                    seen_rows.add(key)
                    rows.append(_item(
                        principal,
                        right=f"{edge['relation']} on {target['name']}"))
                    findings.append(_finding(
                        "bloodhound-genericall-domain", "critical",
                        domain,
                        f"{principal['name']} can rewrite "
                        f"{target['name']}",
                        f"{principal['name']} holds {edge['relation']} "
                        f"on {target['name']} and can change who is "
                        "privileged.",
                        "Remove the dangerous right on the "
                        "privileged group."))
            rows.sort(key=lambda r: (r["principal"], r["right"]))
            answers.append(_answer(
                qid, len(rows), rows,
                f"{len(rows)} dangerous right(s) on the domain or "
                "privileged groups"))
        elif qid == "Q9":
            dc_ids = set()
            for node in nodes.values():
                if node["type"] == "group" and _short_name(
                        node["name"]) == "DOMAIN CONTROLLERS":
                    dc_ids |= _members_of(graph, node["id"])
            rows = []
            for comp in computers:
                if not _truthy(_prop(comp["raw"],
                                     "unconstraineddelegation")):
                    continue
                if comp["id"] in dc_ids:
                    continue  # DCs are unconstrained by design
                rows.append(_item(comp))
                findings.append(_finding(
                    "bloodhound-unconstrained-delegation", "high",
                    comp["name"].split("@")[0],
                    f"{comp['name']} has unconstrained delegation",
                    "Any login on this computer can be reused as "
                    "that user elsewhere.",
                    "Turn off unconstrained delegation on the "
                    "computer."))
            rows.sort(key=lambda r: r["principal"])
            answers.append(_answer(
                qid, len(rows), rows,
                f"{len(rows)} computer(s) have unconstrained "
                "delegation (domain controllers excluded)"))
        elif qid == "Q10":
            rows = []
            for edge in graph["edges"]:
                if edge["relation"] != "HasSession":
                    continue
                comp, user = nodes.get(edge["from"]), nodes.get(edge["to"])
                if not comp or not user:
                    continue
                if user["id"] not in privileged_users:
                    continue
                rows.append({"principal": user["name"],
                             "type": "user", "computer": comp["name"]})
                findings.append(_finding(
                    "bloodhound-privileged-session", "high",
                    comp["name"].split("@")[0],
                    f"Privileged session on {comp['name']}",
                    f"A privileged account ({user['name']}) was "
                    f"logged on to {comp['name']} at collect time.",
                    "Log the admin off, and do not use Domain Admin "
                    "accounts on ordinary computers."))
            rows.sort(key=lambda r: (r["computer"], r["principal"]))
            answers.append(_answer(
                qid, len(rows), rows,
                f"{len(rows)} session(s) expose a privileged account"
                if rows else
                "No privileged session was found in this collect "
                "(session data is only as fresh as the collect)"))
        elif qid == "Q11":
            rows = _q11_cert_templates(graph, privileged_users)
            for row in rows:
                findings.append(_finding(
                    "bloodhound-cert-template-abuse", "high", domain,
                    f"Certificate template {row['principal']} can be "
                    "abused",
                    "This certificate template lets a low-privilege "
                    "user get a certificate for a privileged account "
                    f"({row.get('reason', 'weak template settings')}).",
                    "Fix the template's enrolment rights and "
                    "settings — the finding names which template."))
            has_cert_data = any(
                n["type"] == "certtemplate" for n in nodes.values())
            answers.append(_answer(
                qid, len(rows), rows,
                f"{len(rows)} certificate template(s) an attacker "
                "could abuse" if has_cert_data else
                "No certificate template data in this collect — "
                "nothing to judge (the collector did not gather "
                "AD CS data)"))
        elif qid == "Q12":
            rows, drift_findings = _q12_drift(
                snapshot, previous_snapshot, domain)
            findings.extend(drift_findings)
            if previous_snapshot is None:
                summary = ("No previous collect to compare — collect "
                           "again to see what changed")
            else:
                summary = f"{len(rows)} change(s) since the last collect"
            answers.append(_answer(qid, len(rows), rows, summary))
    return {"answers": answers, "paths": paths, "findings": findings,
            "snapshot": snapshot}


def _q1_paths(graph: dict, da_groups, privileged_users) -> list[dict]:
    """Shortest control-edge path from each non-privileged user to
    Domain Admins. BFS per user over control edges only."""
    if not da_groups:
        return []
    nodes = graph["nodes"]
    da_ids = {g["id"] for g in da_groups}
    adj = _adjacency(graph, _CONTROL_EDGES)
    found = []
    for user in sorted((n for n in nodes.values() if n["type"] == "user"),
                       key=lambda n: n["name"]):
        if user["id"] in privileged_users:
            continue
        if _prop(user["raw"], "enabled") is False:
            continue
        # BFS to any DA group.
        prev: dict[str, tuple[str, dict] | None] = {user["id"]: None}
        queue = deque([user["id"]])
        target = None
        while queue and target is None:
            current = queue.popleft()
            for edge in adj.get(current, []):
                nxt = edge["to"]
                if nxt in prev:
                    continue
                prev[nxt] = (current, edge)
                if nxt in da_ids:
                    target = nxt
                    break
                queue.append(nxt)
        if target is None:
            continue
        chain, cursor = [], target
        while prev[cursor] is not None:
            parent, edge = prev[cursor]
            chain.append(edge)
            cursor = parent
        chain.reverse()
        steps, step_text = [], []
        for edge in chain:
            src = nodes.get(edge["from"], {}).get("name", edge["from"])
            dst = nodes.get(edge["to"], {}).get("name", edge["to"])
            steps.append({"from": src, "relation": edge["relation"],
                          "label": edge["label"], "to": dst})
            step_text.append(f"{src} {edge['label']} {dst}")
        found.append({"start": user["name"], "steps": steps,
                      "step_text": step_text, "length": len(steps),
                      "target": "Domain Admins"})
    found.sort(key=lambda p: (p["length"], p["start"]))
    return found


def _q11_cert_templates(graph: dict, privileged_users) -> list[dict]:
    nodes = graph["nodes"]
    enrollee_by_template: dict[str, list[str]] = {}
    for edge in graph["edges"]:
        if edge["relation"] in ("Enroll", "GenericAll", "GenericWrite"):
            target = nodes.get(edge["to"])
            principal = nodes.get(edge["from"])
            if target and principal and \
                    target["type"] == "certtemplate":
                enrollee_by_template.setdefault(
                    target["id"], []).append(principal["name"])
    rows = []
    for node in nodes.values():
        if node["type"] != "certtemplate":
            continue
        raw = node["raw"]
        enrollee_supplies = _truthy(_prop(
            raw, "enrolleesuppliessubject", "subjectaltrequireupn",
            "enrolleesuppliessubjectaltname"))
        auth = _truthy(_prop(raw, "authenticationenabled",
                             "clientauthentication"))
        ekus = _prop(raw, "ekus", "extendedkeyusage",
                     "certificateapplicationpolicy", default=[]) or []
        eku_text = " ".join(str(e) for e in ekus).lower() \
            if isinstance(ekus, list) else str(ekus).lower()
        any_purpose = "any purpose" in eku_text or \
            "2.5.29.37.0" in eku_text
        manager_approval = _truthy(_prop(
            raw, "requiresmanagerapproval", "managerapproval"))
        signatures = _prop(raw, "authorizedsignatures", default=0)
        try:
            signatures = int(signatures or 0)
        except (TypeError, ValueError):
            signatures = 0
        weak = (enrollee_supplies and (auth or any_purpose)) or any_purpose
        if not weak or manager_approval or signatures > 0:
            continue
        enrollees = enrollee_by_template.get(node["id"], [])
        if not enrollees:
            continue
        reason = ("enrollee supplies the subject and the template "
                  "allows authentication" if enrollee_supplies
                  else "any-purpose EKU")
        rows.append({"principal": node["name"], "type": "certtemplate",
                     "reason": reason,
                     "enrollees": sorted(set(enrollees))[:5]})
    rows.sort(key=lambda r: r["principal"])
    return rows


def _q12_drift(snapshot: dict, previous: dict | None, domain: str):
    if not previous:
        return [], []
    rows, findings = [], []
    new_members = sorted(set(snapshot["privileged_members"])
                         - set(previous.get("privileged_members") or []))
    for name in new_members:
        rows.append({"principal": name, "type": "user",
                     "change": "new privileged group member"})
        findings.append(_finding(
            "bloodhound-new-privileged-member", "high", domain,
            f"{name} joined a privileged group",
            f"Someone new ({name}) joined a privileged group since "
            "the last collect.",
            "Check whether the new member should be there; remove "
            "them if not.", sensitivity=False))
    new_paths = sorted(set(snapshot["path_starts"])
                       - set(previous.get("path_starts") or []))
    for name in new_paths:
        rows.append({"principal": name, "type": "user",
                     "change": "new path to Domain Admin"})
        findings.append(_finding(
            "bloodhound-new-path-to-da", "critical", domain,
            f"New path to Domain Admin for {name}",
            f"A new path to Domain Admin appeared for {name} since "
            "the last collect.",
            "Break the chain at the named step — this is drift, "
            "not a first-time finding."))
    for key, label in (("admin_edges", "new local-admin edge"),
                       ("session_edges", "new privileged session edge")):
        for edge_text in sorted(set(snapshot[key])
                                - set(previous.get(key) or [])):
            rows.append({"principal": edge_text, "type": "edge",
                         "change": label})
    return rows, findings


def result_rows_for(parsed: dict, analysis: dict, *, scope: str,
                    ingest: dict | None = None) -> list[dict]:
    """Stored result rows: domain + one answer per question (top 5)
    + top-5 paths + mentioned principals + finding mirrors. The
    full directory is never stored here."""
    domain = parsed["domain"]
    counts = parsed["counts"]
    rows: list[dict] = [{
        "kind": "domain", "value": domain, "source": "bloodhound",
        "extra": {
            "scope": scope, "objects_collected": sum(counts.values()),
            "users": counts.get("users", 0),
            "groups": counts.get("groups", 0),
            "computers": counts.get("computers", 0),
            "manifest": parsed["manifest"],
            "ingest": ingest or {},
            "drift_snapshot": analysis["snapshot"],
            "sensitivity": "facts",
        }}]
    principals: dict[str, dict] = {}
    for answer in analysis["answers"]:
        rows.append({
            "kind": "answer", "value": answer["question"],
            "source": "bloodhound",
            "extra": {"question": answer["question"],
                      "title": answer["title"],
                      "summary": answer["summary"],
                      "count": answer["count"],
                      "top": answer["top"][:5],
                      "note": answer.get("note"),
                      "sensitivity": "sensitive"
                      if answer["sensitive"] else "facts"}})
        for item in answer["top"][:5]:
            name = item.get("principal")
            if name and item.get("type") in ("user", "group", "computer"):
                principals.setdefault(name, {
                    "kind": "principal", "value": str(name)[:500],
                    "source": answer["question"],
                    "extra": {"type": item["type"],
                              "sensitivity": "sensitive"
                              if answer["sensitive"] else "facts"}})
    for path in analysis["paths"][:5]:
        rows.append({
            "kind": "path",
            "value": f"Q1 {path['start']}"[:500],
            "source": "bloodhound",
            "extra": {"steps": path["steps"],
                      "step_text": path["step_text"],
                      "length": path["length"],
                      "target": path["target"],
                      "sensitivity": "sensitive"}})
    rows.extend(principals.values())
    for finding in analysis["findings"]:
        rows.append({
            "kind": "finding", "value": str(finding["host"])[:500],
            "source": finding["template_id"],
            "extra": {"template_id": finding["template_id"],
                      "severity": finding["severity"],
                      "name": finding["name"],
                      "plain_summary": finding["plain_summary"],
                      "remediation": finding["remediation"],
                      "sensitivity": finding["sensitivity"]}})
    return rows


# ---------------------------------------------------------------------------
# BloodHound CE upload (verified routes only — probe-notes.md §4)
# ---------------------------------------------------------------------------

def _default_http(method: str, url: str, headers: dict,
                  body: bytes | None):
    import urllib.error
    import urllib.request
    request = urllib.request.Request(url, data=body, method=method,
                                     headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, dict(response.headers), \
                response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read()


def upload_to_bloodhound_ce(zip_bytes: bytes, *, env=None,
                            http_client=None,
                            filename: str = "mosnic-collect.zip") -> dict:
    """Login + three-step file-upload job against BloodHound CE.

    Env: BLOODHOUND_API_URL, BLOODHOUND_ADMIN_USER (default admin),
    BLOODHOUND_ADMIN_PASSWORD. Raises BloodhoundCEUnavailable with
    the reason named when CE is unconfigured, unreachable, refuses
    the login, or rejects the upload. Returns the ingest job record
    {job_id, status: "submitted", ...} — the poll route is not
    verified upstream, so completion is never claimed here.
    """
    env = os.environ if env is None else env
    base = str(env.get("BLOODHOUND_API_URL") or "").strip().rstrip("/")
    username = str(env.get("BLOODHOUND_ADMIN_USER") or "admin").strip()
    password = str(env.get("BLOODHOUND_ADMIN_PASSWORD") or "")
    if not base or not password:
        raise BloodhoundCEUnavailable(
            "BloodHound CE is not configured (BLOODHOUND_API_URL / "
            "BLOODHOUND_ADMIN_PASSWORD are not set) — the collect "
            "cannot be ingested, so the run fails rather than "
            "pretending the graph was updated")
    http = http_client or _default_http

    def call(method, path, headers, body):
        try:
            status, _resp_headers, payload = http(
                method, f"{base}{path}", headers, body)
        except Exception as exc:
            raise BloodhoundCEUnavailable(
                f"BloodHound CE is unavailable at {base} "
                f"({type(exc).__name__}: {exc}) — check the "
                "mosnic-bloodhound container is running")
        return status, payload

    status, payload = call(
        "POST", "/api/v2/login",
        {"Content-Type": "application/json"},
        json.dumps({"login_method": "secret", "username": username,
                    "secret": password}).encode())
    if status != 200:
        raise BloodhoundCEUnavailable(
            f"BloodHound CE login failed (HTTP {status}) — check "
            "BLOODHOUND_ADMIN_USER / BLOODHOUND_ADMIN_PASSWORD")
    try:
        data = (json.loads(payload or b"{}") or {}).get("data") or {}
    except ValueError:
        data = {}
    token = data.get("session_token")
    if not token:
        raise BloodhoundCEUnavailable(
            "BloodHound CE login returned no session token")
    if data.get("auth_expired"):
        raise BloodhoundCEUnavailable(
            "BloodHound CE admin password is expired / must be "
            "changed on first login — set a fresh "
            "BLOODHOUND_ADMIN_PASSWORD and recreate the "
            "mosnic-bloodhound container")
    auth = {"Authorization": f"Bearer {token}"}

    status, payload = call("POST", "/api/v2/file-upload/start",
                           dict(auth), b"")
    if status not in (200, 201):
        raise BloodhoundCEUnavailable(
            f"BloodHound CE refused to start a file-upload job "
            f"(HTTP {status})")
    try:
        job = (json.loads(payload or b"{}") or {}).get("data") or {}
    except ValueError:
        job = {}
    job_id = job.get("id")
    if job_id is None:
        raise BloodhoundCEUnavailable(
            "BloodHound CE file-upload start returned no job id")

    status, _payload = call(
        "POST", f"/api/v2/file-upload/{job_id}",
        {**auth, "Content-Type": "application/zip",
         "X-File-Upload-Name": filename}, zip_bytes)
    if status not in (200, 201, 202, 204):
        raise BloodhoundCEUnavailable(
            f"BloodHound CE rejected the collector ZIP upload "
            f"(HTTP {status}, job {job_id})")
    status, _payload = call(
        "POST", f"/api/v2/file-upload/{job_id}/end", dict(auth), b"")
    if status not in (200, 201, 202, 204):
        raise BloodhoundCEUnavailable(
            f"BloodHound CE refused to end file-upload job "
            f"{job_id} (HTTP {status})")
    return {"job_id": job_id, "status": "submitted",
            "note": "ingest job submitted to BloodHound CE; "
                    "completion is not polled (no verified poll "
                    "route) — answers come from the collector ZIP"}


# ---------------------------------------------------------------------------
# Run entry point
# ---------------------------------------------------------------------------

def _previous_snapshot(db, domain: str, current_run_id):
    from backend.app.models import engine_result_model, engine_run_model
    run_model = engine_run_model("bloodhound")
    result_model = engine_result_model("bloodhound")
    previous = (db.query(run_model)
                .filter(run_model.target == domain,
                        run_model.status == "completed",
                        run_model.id != current_run_id)
                .order_by(run_model.created_at.desc()).first())
    if previous is None:
        return None
    row = (db.query(result_model)
           .filter(result_model.run_id == previous.id,
                   result_model.kind == "domain").first())
    if row is None:
        return None
    snapshot = (row.extra or {}).get("drift_snapshot")
    return snapshot if isinstance(snapshot, dict) else None


def run_bloodhound(run_id: str, target=None, options: dict | None = None,
                   credential: dict | None = None, *,
                   db_factory=None, http_client=None,
                   resolver=None) -> dict:
    """Run one BloodHound collect row to completion.

    Contract: run_bloodhound(run_id, target, options, credential)
    where credential is the transient {username, password} dict.
    Secrets are never read from the DB and never stored.
    """
    _ensure_project_root()
    from backend.app.database import SessionLocal
    from backend.app.models import (
        BloodhoundDomain, engine_result_model, engine_run_model)
    db = (db_factory or SessionLocal)()
    run = None
    password = str((credential or {}).get("password") or "")
    ce_password = os.environ.get("BLOODHOUND_ADMIN_PASSWORD") or ""
    try:
        run = load_run(db, engine_run_model("bloodhound"), run_id)
        start_run(db, run)
        merged = {**dict(run.options or {}), **dict(options or {})}
        domain = validate_domain_name(target or run.target)
        normalised = validate_bloodhound_request(merged, domain)
        scope = normalised["scope"]
        questions = normalised["questions"]

        domain_row = (db.query(BloodhoundDomain)
                      .filter(BloodhoundDomain.domain == domain)
                      .first())
        if domain_row is None:
            raise RuntimeError(
                f"domain {domain!r} is not in the BloodHound "
                "domains table — add the domain (with its DC) "
                "first; MosNIC never collects an unlisted domain")
        dc = domain_row.dc_ip or domain_row.dc_host
        # Re-validate private-LAN at execution, before any argv
        # carrying a password is built (brief §3.3).
        validate_dc_private(dc, resolver=resolver)
        if domain_row.dc_host and domain_row.dc_host != dc:
            validate_dc_private(domain_row.dc_host, resolver=resolver)

        username = str((credential or {}).get("username")
                       or normalised.get("username") or "").strip()
        if not username or not password:
            raise RuntimeError(
                "BloodHound collect needs a read-only domain login "
                "(username + password, typed in or from a saved "
                "credential set) — none was supplied")
        previous_snapshot = _previous_snapshot(db, domain, run.id)
        if previous_snapshot:
            members = {str(m).split("@")[0].lower() for m in
                       previous_snapshot.get("privileged_members") or []}
            if username.split("@")[0].split("\\")[-1].lower() in members:
                raise RuntimeError(
                    "that account is in a privileged group — use a "
                    "read-only domain account for collection, never "
                    "a Domain Admin credential")

        binary = collector_bin()
        if shutil.which(binary) is None and not os.path.isfile(binary):
            raise RuntimeError(
                f"{binary} is not installed — rebuild the scanner "
                "image (scanner/Dockerfile)")

        timeout = normalised["timeout_seconds"]
        if not timeout:
            try:
                timeout = int(engine_setting(
                    db, "bloodhound_timeout_seconds", "0") or 0)
            except ValueError:
                timeout = 0
        proc_timeout = timeout if timeout and timeout > 0 else None

        check_cancelled(db, run)
        run.stage = "collect"
        run.progress_note = (
            f"Collecting {domain} ({scope} — "
            f"{SCOPE_METHODS[scope]}) from {dc}")
        db.commit()

        with tempfile.TemporaryDirectory(
                prefix="mosnic-bloodhound-") as temp_dir:
            os.chmod(temp_dir, 0o700)
            prefix = str(Path(temp_dir) / "collect")
            argv = build_argv(domain, dc, username, password,
                              scope, prefix)
            proc = run_process(db, run, argv, proc_timeout,
                               cwd=temp_dir)
            combined = _redact(
                (proc.stdout or "") + "\n" + (proc.stderr or ""),
                [password, ce_password])
            out_dir = Path(os.environ.get(
                "SCAN_OUTPUT_DIR", "/app/reports/scans"))
            try:
                out_dir.mkdir(parents=True, exist_ok=True)
                log_file = out_dir / f"{run.id}.bloodhound.txt"
                log_file.write_text(combined, errors="replace")
                os.chmod(log_file, 0o600)
                run.raw_output_path = str(log_file)
                db.commit()
            except Exception:
                pass
            if proc.returncode != 0:
                tail = "\n".join(combined.strip().splitlines()[-5:])
                raise RuntimeError(
                    f"bloodhound-ce-python failed (exit "
                    f"{proc.returncode}) collecting {domain}: "
                    f"{tail or 'no output'}")
            zip_files = sorted(Path(temp_dir).glob("*.zip"))
            if not zip_files:
                tail = "\n".join(combined.strip().splitlines()[-5:])
                raise RuntimeError(
                    "bloodhound-ce-python produced no ZIP — the "
                    f"collect cannot be reported as a clean zero. "
                    f"{tail}")
            zip_bytes = zip_files[0].read_bytes()

        check_cancelled(db, run)
        parsed = parse_bloodhound_zip(zip_bytes)
        if parsed["domain"] != domain:
            raise RuntimeError(
                f"collector ZIP is for domain {parsed['domain']!r}, "
                f"not {domain!r} — refusing to ingest or analyse "
                "another domain's data")

        run.stage = "upload"
        run.progress_note = "Uploading collector ZIP to BloodHound CE"
        db.commit()
        ingest = upload_to_bloodhound_ce(
            zip_bytes, http_client=http_client,
            filename=f"{domain}-collect.zip")

        check_cancelled(db, run)
        run.stage = "analyse"
        db.commit()
        graph = build_graph(parsed)
        analysis = analyse_graph(
            graph, questions,
            computer=normalised.get("computer", ""),
            previous_snapshot=previous_snapshot)
        rows = result_rows_for(parsed, analysis, scope=scope,
                               ingest=ingest)
        for row in rows:
            row["extra"] = scrub_secrets(row.get("extra") or {})
        stored = store_results(
            db, run, rows, engine_result_model("bloodhound"))
        findings = analysis["findings"]
        if findings:
            store_findings_for_engine(db, findings, "bloodhound",
                                      engine_run_id=run.id)
        domain_row.last_collect_at = datetime.utcnow()
        domain_row.last_object_count = sum(parsed["counts"].values())
        db.commit()
        record_engine_version(
            db, "bloodhound", BLOODHOUND_CE_VERSION,
            f"BloodHound CE {BLOODHOUND_CE_VERSION} · collector "
            f"bloodhound-ce {COLLECTOR_VERSION} · {scope} collect "
            f"of {domain}, ingest job {ingest.get('job_id')}",
            status="current")
        result = finish_run(db, run, counts={
            "hosts": parsed["counts"].get("computers", 0),
            "results": stored,
        })
        result.update({
            "objects_collected": sum(parsed["counts"].values()),
            "questions_answered": len(analysis["answers"]),
            "paths_found": len(analysis["paths"]),
            "findings": len(findings),
            "ingest_job_id": ingest.get("job_id"),
        })
        return result
    except RunCancelled:
        return cancel_run(db, run)
    except Exception as exc:
        message = _redact(str(exc), [password, ce_password])
        record_engine_version(
            db, "bloodhound", BLOODHOUND_CE_VERSION,
            f"BloodHound CE {BLOODHOUND_CE_VERSION} · collector "
            f"bloodhound-ce {COLLECTOR_VERSION}",
            status="failed", error=message[:500])
        if run is None:
            raise RuntimeError(message) from exc
        return fail_run(db, run, message)
    finally:
        db.close()


def run_bloodhound_run(run_id: str, secrets: dict | None = None) -> dict:
    """Generic engine-task shape (worker inventory)."""
    credential = dict((secrets or {}).get("bloodhound_credential") or {})
    return run_bloodhound(run_id, credential=credential)
