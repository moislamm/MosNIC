"""1.35.1 performance/stability regressions.

Live root cause: combined topology loaded every flow_records ORM
row (761k) to derive at most a few dozen known-device edges,
ballooning the backend to its memory cap and restarting it.
"""
import json

from backend.app.database import SessionLocal
from backend.app.models import Device, FlowRecord
from backend.app.services import patch as patch_svc
from backend.app.services.discovery_topology import discovery_edges


def test_flow_edges_are_distinct_known_pairs_only(db):
    s = SessionLocal()
    try:
        a = Device(ip="192.168.1.10", hostname="a")
        b = Device(ip="192.168.1.11", hostname="b")
        s.add_all([a, b])
        s.flush()
        # Duplicates, reverse pair, self-pair and unknown endpoints:
        # only the two known-device directions may become edges.
        for _ in range(50):
            s.add(FlowRecord(src_ip=a.ip, dst_ip=b.ip,
                             flow_version="netflow9"))
        s.add_all([
            FlowRecord(src_ip=b.ip, dst_ip=a.ip, flow_version="netflow9"),
            FlowRecord(src_ip=a.ip, dst_ip=a.ip, flow_version="netflow9"),
            FlowRecord(src_ip=a.ip, dst_ip="203.0.113.9",
                       flow_version="netflow9"),
            FlowRecord(src_ip="203.0.113.9", dst_ip=b.ip,
                       flow_version="netflow9"),
        ])
        s.commit()
        edges, _nodes = discovery_edges(s, [a, b], view="combined")
        flow = [e for e in edges if e["kind"] == "flow"]
        # _add de-duplicates undirected pairs: one flow edge total.
        assert len(flow) == 1
        assert {flow[0]["from"], flow[0]["to"]} == {str(a.id), str(b.id)}
        assert all(e["flow_version"] == "netflow9" for e in flow)
    finally:
        s.close()


def test_patch_cache_is_reused_until_file_changes(tmp_path, monkeypatch):
    path = tmp_path / "patch_cache.json"
    path.write_text(json.dumps({"products": {"openssh": {"cves": []}}}))
    monkeypatch.setenv("PATCH_CACHE_PATH", str(path))
    first = patch_svc.load_patch_cache()
    second = patch_svc.load_patch_cache()
    assert first is second  # no re-parse per device/request
    path.write_text(json.dumps(
        {"products": {"openssh": {"cves": [{"id": "CVE-2026-1"}]}}}))
    third = patch_svc.load_patch_cache()
    assert third is not first
    assert third["products"]["openssh"]["cves"][0]["id"] == "CVE-2026-1"
