"""Graph builders + handoffs for the 1.10.0 engines.

Graphs reuse the existing ForceGraph component (frontend/src/components/
ForceGraph.tsx) with namespaced node ids, honest edges only, and the
200-node render cap (the backend returns total_nodes/total_edges and
truncated so the UI banner is driven by the API, not guessed).

Handoffs:
- harvester/amass subdomains -> one-click Nmap scan (resolved IPs
  only; blocked IPs refuse loudly) + add-to-inventory (external hosts
  added untrusted with the rogue notification SUPPRESSED + a UI note).
- masscan/zmap open ports -> one-click Nmap service-detection scan
  of the found host:port pairs; hosts auto-appear in inventory via
  the masscan/zmap upsert itself (no button).
"""
from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

GRAPH_LIMIT = 200

# Node colours by kind (colour = node kind for engine graphs, not
# posture — the harvester brief §8.2).
KIND_COLORS = {
    "domain": "#7c3aed",
    "host": "#2563eb",
    "ip": "#059669",
    "email": "#db2777",
    "url": "#d97706",
    "technology": "#0ea5e9",
    "finding": "#dc2626",
    "path": "#0891b2",
    "param": "#65a30d",
    "vhost": "#2563eb",
    "community": "#dc2626",
    "oid": "#64748b",
    "port": "#059669",
    "asn": "#64748b",
    "name": "#db2777",
    # 1.14.0 Prowler: account -> failing check -> affected resource.
    "account": "#7c3aed",
    "check": "#dc2626",
    "resource": "#d97706",
    # 1.32.0 NetExec.
    "share": "#0891b2",
    # 1.33.0 BloodHound.
    "answer": "#0891b2",
    "principal": "#db2777",
    "computer": "#2563eb",
    "user": "#db2777",
    "group": "#7c3aed",
    "device": "#2563eb",
}

KIND_RADIUS = {"domain": 26, "host": 16, "ip": 14, "email": 12, "url": 12,
               "technology": 14, "finding": 12, "path": 12, "param": 12,
               "vhost": 14, "community": 14, "oid": 10, "port": 12,
               "account": 26, "check": 14, "resource": 12,
               "share": 12, "user": 12, "group": 14, "device": 16,
               "answer": 14, "principal": 12, "computer": 14}


def _node(kind: str, value: str, *, sublabel: str | None = None,
          source: str | None = None) -> dict:
    return {"id": f"{kind}:{value}", "kind": kind, "label": value,
            "sublabel": sublabel, "source": source,
            "device_type": kind,
            "color": KIND_COLORS.get(kind, "#64748b"),
            "radius": KIND_RADIUS.get(kind, 12)}


def _edge(frm: str, to: str, kind: str, label: str) -> dict:
    return {"id": f"{frm}->{to}:{kind}", "from": frm, "to": to,
            "kind": kind, "label": label}


def build_engine_graph(engine: str, run, rows: list, db=None) -> dict:
    """Derive nodes/edges from stored result rows at request time —
    no separate graph table, no stored positions (positions are
    ephemeral sim state; the JSON export captures them client-side).

    Edge rules (honest only):
    - domain -> host (subdomain, 'found by <source>')
    - host -> ip (resolves, ONLY when the ip row's extra carries
      resolves_host == that host — never inferred by string matching)
    - domain -> email ('found by <source>'; theHarvester returns flat
      email lists per domain, so the honest edge is domain->email)
    - host -> technology/path/finding/param (runs/responds/found)
    - host -> community/oid (SNMP)
    - domain -> host -> ip (amass/gobuster-dns, resolved IPs only)
    - name -> ip (massdns: the queried name resolves to the answer
      IPs in extra.answers)
    - account -> check -> resource (Prowler: the cloud account, the
      failing check_id, the affected resource id)
    No host<->host, email<->email or ip<->ip edges.
    """
    target = run.target
    nodes: list[dict] = []
    edges: list[dict] = []
    seen: set[str] = set()

    def add(node: dict) -> None:
        if node["id"] not in seen:
            seen.add(node["id"])
            nodes.append(node)

    # Prowler's graph is account -> check -> resource, not host-based.
    if engine == "prowler":
        root_id = f"account:{target}"
        add(_node("account", target, sublabel=f"prowler run {str(run.id)[:8]}"))
        for row in rows:
            if row.kind != "finding":
                continue
            extra = dict(row.extra or {})
            check_id = extra.get("check_id") or row.value.split(" :: ")[0]
            resource = extra.get("resource_id") or ""
            add(_node("check", check_id, sublabel=str(extra.get("severity") or ""),
                      source=row.source))
            edges.append(_edge(root_id, f"check:{check_id}", "check",
                               f"failing check ({extra.get('severity') or 'no severity'})"))
            if resource:
                add(_node("resource", resource, source=row.source))
                edges.append(_edge(f"check:{check_id}", f"resource:{resource}",
                                   "affects", "affects"))
        total_nodes = len(nodes)
        total_edges = len(edges)
        truncated = total_nodes > GRAPH_LIMIT
        if truncated:
            nodes = nodes[:GRAPH_LIMIT]
            keep = {n["id"] for n in nodes}
            edges = [e for e in edges if e["from"] in keep and e["to"] in keep]
        return {
            "nodes": nodes, "edges": edges,
            "total_nodes": total_nodes, "total_edges": total_edges,
            "truncated": truncated,
            "edge_meaning": (
                "account → check: the failing Prowler check in this "
                "account; check → resource: the affected resource. "
                "PASS results are counted, not stored, so only failing "
                "checks appear. No invented links."),
        }


    # 1.32.0 NetExec: host -> share / host -> user, and
    # user -> host ("can log on to") for successful logins only
    # (brief §2.6). A host matching a device IP becomes a device
    # node when db is supplied. Honest edges only: every edge
    # comes from a stored row naming that host.
    if engine == "netexec":
        device_ips: set[str] = set()
        if db is not None:
            try:
                from backend.app.models import Device
                device_ips = {d.ip for d in db.query(Device.ip).all()}
            except Exception:
                device_ips = set()

        def _host_node(host: str) -> str:
            kind = "device" if host in device_ips else "host"
            add(_node(kind, host))
            return f"{kind}:{host}"

        for row in rows:
            extra = dict(row.extra or {})
            host = str(extra.get("host") or extra.get("ip") or "").strip()
            if row.kind == "host":
                _host_node(str(row.value))
            elif row.kind == "share" and host:
                hid = _host_node(host)
                add(_node("share", str(row.value),
                          sublabel=str(extra.get("access") or "") or None,
                          source=row.source))
                edges.append(_edge(hid, f"share:{row.value}", "share",
                                   f"share ({extra.get('access') or 'checked'})"))
            elif row.kind == "user":
                add(_node("user", str(row.value), source=row.source))
                if host:
                    hid = _host_node(host)
                    edges.append(_edge(hid, f"user:{row.value}", "user",
                                       "user enumerated"))
            elif row.kind == "group":
                add(_node("group", str(row.value), source=row.source))
                if host:
                    hid = _host_node(host)
                    edges.append(_edge(hid, f"group:{row.value}", "group",
                                       "group enumerated"))
                for member in extra.get("members") or []:
                    add(_node("user", str(member)))
                    edges.append(_edge(f"user:{member}",
                                       f"group:{row.value}", "member",
                                       "member of"))
            elif row.kind == "session" and host:
                hid = _host_node(host)
                user = str(extra.get("user") or "").strip()
                if user:
                    add(_node("user", user, source=row.source))
                    edges.append(_edge(hid, f"user:{user}", "session",
                                       "logged on"))
            elif row.kind == "login" and host:
                hid = _host_node(host)
                user = str(extra.get("user") or "").strip()
                if user and extra.get("success"):
                    add(_node("user", user, source=row.source))
                    edges.append(_edge(
                        f"user:{user}", hid, "can_log_on",
                        "can log on to"
                        + (" (admin)" if extra.get("admin") else "")))
            elif row.kind == "finding":
                _host_node(str(extra.get("host") or row.value))
        # Dedupe identical edges (same user/host from two presets).
        seen_edges: set[str] = set()
        unique_edges = []
        for e in edges:
            if e["id"] not in seen_edges:
                seen_edges.add(e["id"])
                unique_edges.append(e)
        edges = unique_edges
        total_nodes = len(nodes)
        total_edges = len(edges)
        truncated = total_nodes > GRAPH_LIMIT
        if truncated:
            nodes = nodes[:GRAPH_LIMIT]
            keep = {n["id"] for n in nodes}
            edges = [e for e in edges if e["from"] in keep and e["to"] in keep]
        return {
            "nodes": nodes, "edges": edges,
            "total_nodes": total_nodes, "total_edges": total_edges,
            "truncated": truncated,
            "edge_meaning": (
                "host → share: share enumerated on that host; "
                "host → user: user enumerated / logged on there; "
                "user → host: that login works on that host "
                "('can log on to'). No invented links."),
        }


    # 1.33.0 BloodHound: domain root -> answer nodes -> mentioned
    # principals, plus the stored top path steps as plain-word
    # edges. Only stored top answers/paths/principals render —
    # never the whole domain (brief §5). Sensitivity filtering
    # happens in the factory before this builder runs.
    if engine == "bloodhound":
        root_id = f"domain:{target}"
        add(_node("domain", target,
                  sublabel=f"bloodhound run {str(run.id)[:8]}"))
        device_names: set[str] = set()
        if db is not None:
            try:
                from backend.app.models import Device
                for d in db.query(Device).all():
                    if d.hostname:
                        device_names.add(d.hostname.lower())
                    if d.ip:
                        device_names.add(d.ip)
            except Exception:
                device_names = set()

        def _principal_node(name: str, ptype: str = "") -> str:
            short = name.split("@")[0].rstrip("$").lower()
            if ptype == "computer" and (
                    short in device_names or name.lower() in device_names):
                add(_node("device", name))
                return f"device:{name}"
            kind = ptype if ptype in ("user", "group", "computer") \
                else "principal"
            add(_node(kind, name))
            return f"{kind}:{name}"

        for row in rows:
            extra = dict(row.extra or {})
            if row.kind == "answer":
                qid = str(extra.get("question") or row.value)
                add(_node("answer", qid,
                          sublabel=str(extra.get("summary") or "")[:80]
                          or None, source=row.source))
                edges.append(_edge(root_id, f"answer:{qid}", "answer",
                                   str(extra.get("title") or qid)))
                for item in (extra.get("top") or [])[:5]:
                    name = str(item.get("principal") or "").strip()
                    if not name:
                        continue
                    pid = _principal_node(
                        name, str(item.get("type") or ""))
                    edges.append(_edge(f"answer:{qid}", pid, "answer",
                                       "in top answers"))
            elif row.kind == "principal":
                _principal_node(str(row.value),
                                str(extra.get("type") or ""))
            elif row.kind == "path":
                for step in extra.get("steps") or []:
                    src = _principal_node(str(step.get("from") or ""))
                    dst = _principal_node(str(step.get("to") or ""))
                    if src and dst:
                        edges.append(_edge(
                            src, dst, str(step.get("relation") or "path"),
                            str(step.get("label") or "can reach")))
            elif row.kind == "finding":
                add(_node("finding", str(extra.get("name") or row.value),
                          sublabel=str(extra.get("severity") or "")
                          or None, source=row.source))
        seen_edges: set[str] = set()
        unique_edges = []
        for e in edges:
            if e["id"] not in seen_edges:
                seen_edges.add(e["id"])
                unique_edges.append(e)
        edges = unique_edges
        total_nodes = len(nodes)
        total_edges = len(edges)
        truncated = total_nodes > GRAPH_LIMIT
        if truncated:
            nodes = nodes[:GRAPH_LIMIT]
            keep = {n["id"] for n in nodes}
            edges = [e for e in edges if e["from"] in keep and e["to"] in keep]
        return {
            "nodes": nodes, "edges": edges,
            "total_nodes": total_nodes, "total_edges": total_edges,
            "truncated": truncated,
            "edge_meaning": (
                "domain → answer: one plain-language question from "
                "this collect; answer → principal: in that "
                "question's top answers; principal → principal: one "
                "stored path step in plain words. Only the top "
                "answers/paths are drawn — never the whole domain. "
                "No invented links."),
        }

    root_kind = "domain" if engine in ("harvester", "amass", "gobuster", "subfinder") else "host"
    if engine == "massdns":
        # The target may be a list of names — the root is the first
        # one (a whole newline-joined list would be a nonsense node).
        target = (target or "").splitlines()[0].strip() if target else target
    root_id = f"{root_kind}:{target}"
    add(_node(root_kind, target, sublabel=f"{engine} run {str(run.id)[:8]}"))
    # For URL-target engines the root is the target host.
    if engine in ("whatweb", "nikto", "ffuf", "snmp"):
        from urllib.parse import urlparse
        host = urlparse(target).hostname or target
        root_id = f"host:{host}"
        if root_id != f"host:{target}":
            add(_node("host", host))

    hosts: dict[str, dict] = {}
    ips: dict[str, dict] = {}
    for row in rows:
        kind = row.kind
        value = row.value
        extra = dict(row.extra or {})
        if kind == "host":
            hosts[value] = row
            add(_node("host", value, source=row.source))
            if engine in ("harvester", "amass", "gobuster", "subfinder"):
                edges.append(_edge(root_id, f"host:{value}", "subdomain",
                                   f"found by {row.source or 'unknown'}"))
            if extra.get("ips"):
                for ip in extra["ips"]:
                    add(_node("ip", ip))
                    edges.append(_edge(f"host:{value}", f"ip:{ip}",
                                       "resolves", "resolves to"))
        elif kind == "ip":
            ips[value] = row
            add(_node("ip", value, source=row.source))
            host = extra.get("resolves_host")
            if host:
                add(_node("host", host))
                edges.append(_edge(f"host:{host}", f"ip:{value}",
                                   "resolves", "resolves to"))
        elif kind in ("a", "aaaa", "cname", "mx", "txt", "ns"):
            # massdns: the queried name -> its answer IPs (A/AAAA) or
            # answer names (CNAME/NS/MX/TXT shown as name nodes).
            add(_node("host", value, source=row.source))
            if engine == "massdns" and f"host:{value}" != root_id:
                edges.append(_edge(root_id, f"host:{value}", "queried",
                                   f"massdns {kind.upper()}"))
            for ans in extra.get("answers") or []:
                if kind in ("a", "aaaa"):
                    add(_node("ip", ans))
                    edges.append(_edge(f"host:{value}", f"ip:{ans}",
                                       "resolves", "resolves to"))
                else:
                    add(_node("host", str(ans), source=row.source))
                    edges.append(_edge(f"host:{value}", f"host:{ans}",
                                       kind, f"{kind.upper()} answer"))
        elif kind in ("nxdomain", "timeout"):
            # massdns evidence rows: the name, unlinked (it resolved
            # to nothing) — shown so the run's dead ends are visible.
            add(_node("host", value, sublabel=kind, source=row.source))
        elif kind == "email":
            add(_node("email", value, source=row.source))
            edges.append(_edge(root_id, f"email:{value}", "email",
                               f"found by {row.source or 'unknown'}"))
        elif kind in ("technology", "path", "param", "vhost", "finding",
                      "community", "oid"):
            add(_node(kind, value,
                      sublabel=str(extra.get("status") or extra.get("name") or "") or None,
                      source=row.source))
            label = {"technology": "runs", "path": "responds",
                     "param": "accepts", "vhost": "vhost",
                     "finding": "found", "community": "SNMP responds",
                     "oid": "has OID"}.get(kind, "found")
            edges.append(_edge(root_id, f"{kind}:{value}", kind, label))
    total_nodes = len(nodes)
    total_edges = len(edges)
    truncated = total_nodes > GRAPH_LIMIT
    if truncated:
        # Priority: root -> hosts -> resolved IPs, then emails, then rest.
        order = {"domain": 0, "host": 1, "ip": 2, "email": 3}
        nodes.sort(key=lambda n: (order.get(n["kind"], 4), n["label"]))
        nodes = nodes[:GRAPH_LIMIT]
        keep = {n["id"] for n in nodes}
        edges = [e for e in edges if e["from"] in keep and e["to"] in keep]
    return {
        "nodes": nodes, "edges": edges,
        "total_nodes": total_nodes, "total_edges": total_edges,
        "truncated": truncated,
        "edge_meaning": (
            "domain → host: subdomain found by the named source; "
            "host → ip: the host resolves to that IP (only when the run "
            "resolved it); domain → email: address found for the domain; "
            "host → technology/path/finding: detected on that host; "
            "massdns name → ip: the queried name resolves to that IP; "
            "Prowler account → check → resource: the failing check and "
            "its affected resource. "
            "No invented links — a node with no edge is unlinked."),
    }


def create_nmap_scan_for_ips(db: Session, user, ips: list[str],
                             ports: list[int] | None = None):
    """Create a normal Nmap scan (service detection) for resolved IPs.

    Reuses the scans creation path's validation: scope.enforce runs
    inside (blocked IPs refuse loudly), the concurrency cap is
    checked by the caller, and the scan is enqueued via
    scans._enqueue_scan. Returns the Scan row.
    """
    from backend.app.models import Scan, ScanStatus
    from backend.app.services.scope import enforce
    from backend.app.api.v1.scans import _enqueue_scan
    enforce(list(ips), db=db)
    # scan_type 'service' is the service-detection scan: build_nmap_args
    # emits -sS -sV for it, so the handoff fingerprints the found ports.
    scan = Scan(scan_type="service", targets=list(ips),
                ports=",".join(str(p) for p in (ports or [])) or None,
                status=ScanStatus.PENDING, created_by=user.id)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    _enqueue_scan(scan.id, db)
    return scan


def add_engine_hosts_to_inventory(db: Session, pairs: list[tuple[str, str | None]]) -> int:
    """Upsert Device rows for (hostname, ip) pairs from an engine run.

    External hosts are added UNTRUSTED (Device default) but the rogue
    notification is SUPPRESSED for this path (harvester brief §1) —
    these are not LAN discoveries. No DeviceHistory port events, no
    port closure. Returns the number of devices created/updated.
    """
    from backend.app.models import Device
    from datetime import datetime
    now = datetime.utcnow()
    count = 0
    for hostname, ip in pairs:
        if not ip:
            continue
        dev = db.query(Device).filter(Device.ip == ip).first()
        if dev is None:
            dev = Device(ip=ip, hostname=hostname, status="active",
                         first_seen=now, last_seen=now)
            db.add(dev)
            count += 1
        else:
            dev.hostname = hostname or dev.hostname
            dev.last_seen = now
            count += 1
    db.commit()
    return count


# 1.18.0 syslog ingest: source IP -> dst port/action flow graph.
KIND_COLORS["syslog_source"] = "#7c3aed"
KIND_RADIUS["syslog_source"] = 18


def build_syslog_graph(db: Session, *, hours: int = 24) -> dict:
    """Flow graph from minute rollups (§11): source IP -> dst port /
    dst IP nodes, honest edges only (a rollup row is an edge). The
    200-node render cap applies — the backend returns total_nodes /
    total_edges and truncated so the UI banner is driven by the API,
    not guessed."""
    from datetime import datetime, timedelta

    from sqlalchemy import func

    from backend.app.models import SyslogMinuteRollup

    now = datetime.utcnow()
    since = now - timedelta(hours=hours)
    rows = db.query(
        SyslogMinuteRollup.src_ip, SyslogMinuteRollup.dst_ip,
        SyslogMinuteRollup.dst_port, SyslogMinuteRollup.action,
        SyslogMinuteRollup.protocol, SyslogMinuteRollup.ownership,
        func.sum(SyslogMinuteRollup.count).label("total"),
    ).filter(SyslogMinuteRollup.minute >= since).group_by(
        SyslogMinuteRollup.src_ip, SyslogMinuteRollup.dst_ip,
        SyslogMinuteRollup.dst_port, SyslogMinuteRollup.action,
        SyslogMinuteRollup.protocol,
        SyslogMinuteRollup.ownership).order_by(
        func.sum(SyslogMinuteRollup.count).desc()).limit(500).all()
    nodes: list[dict] = []
    edges: list[dict] = []
    seen: set[str] = set()

    def add(node: dict) -> None:
        if node["id"] not in seen:
            seen.add(node["id"])
            nodes.append(node)

    for src_ip, dst_ip, dst_port, action, protocol, ownership, total in rows:
        add(_node("ip", src_ip, sublabel=ownership))
        if dst_port is not None:
            port_id = f"port:{dst_port}"
            add(_node("port", str(dst_port),
                      sublabel=f"{protocol or ''} {action or ''}".strip()))
            edges.append(_edge(f"ip:{src_ip}", port_id, "talks_to",
                               f"{int(total or 0)} msgs"
                               + (f" ({action})" if action else "")))
        if dst_ip:
            add(_node("ip", dst_ip))
            edges.append(_edge(f"ip:{src_ip}", f"ip:{dst_ip}", "talks_to",
                               f"{int(total or 0)} msgs"))
    total_nodes = len(nodes)
    total_edges = len(edges)
    truncated = total_nodes > GRAPH_LIMIT
    if truncated:
        nodes = nodes[:GRAPH_LIMIT]
    return {"nodes": nodes, "edges": edges, "total_nodes": total_nodes,
            "total_edges": total_edges, "truncated": truncated,
            "hours": hours}
