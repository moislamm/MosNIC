"""Masscan router (MosNIC 1.10.0) — thin wrapper over the scan-engine factory (see _scan_engine_factory.py). Masscan reuses the scans table."""
from ._scan_engine_factory import make_scan_engine_router

router = make_scan_engine_router("masscan")
