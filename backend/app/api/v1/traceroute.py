"""Traceroute router (1.34.0): generic factory + compare."""
from __future__ import annotations

import uuid
from fastapi import Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ...database import get_db
from ...models import engine_result_model, engine_run_model
from ...permissions import require_permission
from ...services.owner_scope import apply_owner_scope
from ._engine_factory import _require_enabled, _run_out_for, make_engine_router

router = make_engine_router("traceroute")


def _load(db, user, run_id):
    model = engine_run_model("traceroute")
    try:
        rid = uuid.UUID(str(run_id))
    except ValueError:
        raise HTTPException(status_code=404, detail="traceroute run not found")
    q = apply_owner_scope(db.query(model).filter(model.id == rid), model, db, user)
    run = q.first()
    if run is None:
        raise HTTPException(status_code=404, detail="traceroute run not found")
    return run


def _hops(db, run):
    model = engine_result_model("traceroute")
    rows = db.query(model).filter(model.run_id == run.id).all()
    out = []
    for row in rows:
        extra = dict(row.extra or {})
        out.append({"id": str(row.id), "kind": row.kind, "value": row.value,
                    "source": row.source, "extra": extra, **extra})
    return sorted(out, key=lambda x: (x.get("ttl") or 0, x.get("responder_ip") or ""))


@router.get("/traceroute/runs/{run_id}/compare")
def compare_runs(run_id: str, with_id: str = Query(..., alias="with"),
                 db: Session = Depends(get_db),
                 user=Depends(require_permission("traceroute.view"))):
    _require_enabled(db, "traceroute")
    left, right = _load(db, user, run_id), _load(db, user, with_id)
    lo, ro = dict(left.options or {}), dict(right.options or {})
    warnings = []
    for key, label in (("destination_ip", "destination"),
                       ("probe_type", "probe type"),
                       ("source_label", "source")):
        if lo.get(key) != ro.get(key):
            warnings.append(f"Runs differ by {label}: {lo.get(key)!r} vs {ro.get(key)!r}; compare with care.")
    lh, rh = _hops(db, left), _hops(db, right)
    def by_ttl(hops):
        result = {}
        for hop in hops:
            result.setdefault(hop.get("ttl"), []).append(hop)
        return result
    lm, rm = by_ttl(lh), by_ttl(rh)
    changes = []
    for ttl in sorted(set(lm) | set(rm), key=lambda x: x or 0):
        l_ips = sorted(str(h.get("responder_ip") or "*") for h in lm.get(ttl, []))
        r_ips = sorted(str(h.get("responder_ip") or "*") for h in rm.get(ttl, []))
        def avg(hops):
            vals = [h["avg_ms"] for h in hops if h.get("avg_ms") is not None]
            return round(sum(vals) / len(vals), 3) if vals else None
        la, ra = avg(lm.get(ttl, [])), avg(rm.get(ttl, []))
        if l_ips != r_ips or la != ra:
            changes.append({"ttl": ttl, "left_responders": l_ips,
                            "right_responders": r_ips,
                            "left_avg_ms": la, "right_avg_ms": ra,
                            "avg_delta_ms": round(ra - la, 3) if la is not None and ra is not None else None})
    return {"left": _run_out_for(db, left), "right": _run_out_for(db, right),
            "warnings": warnings, "comparable": not warnings,
            "changes": changes, "left_hops": lh, "right_hops": rh,
            "summary": {"changed_ttls": len(changes),
                        "left_hop_count": max(lm, default=0),
                        "right_hop_count": max(rm, default=0)}}


@router.get("/traceroute/runs/{run_id}/path")
def run_path(run_id: str,
             destination: str | None = Query(None),
             ip: str | None = Query(None),
             subnet: str | None = Query(None),
             protocol: str | None = Query(None),
             status: str | None = Query(None),
             reached: str | None = Query(None),
             asn: str | None = Query(None),
             isp: str | None = Query(None),
             country: str | None = Query(None),
             city: str | None = Query(None),
             keyword: str | None = Query(None),
             search: str | None = Query(None),
             min_loss: str | None = Query(None),
             max_loss: str | None = Query(None),
             min_latency: str | None = Query(None),
             max_latency: str | None = Query(None),
             hop_scope: str | None = Query(None),
             destination_only: str | None = Query(None),
             db: Session = Depends(get_db),
             user=Depends(require_permission("traceroute.view"))):
    """Geo-map path for one run: ordered hops with plotted/not-plotted
    classification and honest reasons, plus optional hop filters.
    Filtering never falsifies the path — counts report how many hops
    were filtered out. Owner scope matches the results endpoint."""
    from ...services.traceroute_path import (
        classify_hop, hop_matches, parse_filters)
    _require_enabled(db, "traceroute")
    try:
        filters = parse_filters({
            "destination": destination, "ip": ip, "subnet": subnet,
            "protocol": protocol, "status": status, "reached": reached,
            "asn": asn, "isp": isp, "country": country, "city": city,
            "keyword": keyword, "search": search, "min_loss": min_loss,
            "max_loss": max_loss, "min_latency": min_latency,
            "max_latency": max_latency, "hop_scope": hop_scope,
            "destination_only": destination_only})
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    run = _load(db, user, run_id)
    hops = _hops(db, run)
    out = []
    for hop in hops:
        extra = hop.get("extra") or {}
        if not hop_matches(extra, filters):
            continue
        out.append({**hop, "classification": classify_hop(extra)})
    options = dict(run.options or {})
    summary = options.get("summary") or {}
    asn_path = []
    for hop in hops:
        asn_value = (hop.get("extra") or {}).get("asn")
        if asn_value and (not asn_path or asn_path[-1] != asn_value):
            asn_path.append(asn_value)
    return {
        "run": _run_out_for(db, run),
        "destination_input": options.get("destination_input") or run.target,
        "destination_ip": options.get("destination_ip"),
        "probe_type": options.get("probe_type"),
        "destination_port": options.get("destination_port"),
        "transport": options.get("transport"),
        "source_label": options.get("source_label") or "This MosNIC server",
        "reached": summary.get("reached"),
        "asn_path": summary.get("asn_path") or asn_path,
        "geo_attribution": summary.get("geo_attribution")
        or "IP Geolocation by DB-IP",
        "hops": out,
        "counts": {
            "total": len(hops),
            "shown": len(out),
            "filtered_out": len(hops) - len(out),
            "plotted": sum(1 for h in out if h["classification"]["plotted"]),
            "not_plotted": sum(
                1 for h in out if not h["classification"]["plotted"]),
        },
    }
