"""MosNIC FastAPI application — Mo's Network Intelligence Centre.

Mounts /api/v1, CORS, /health, OpenAPI at /docs. On startup creates tables
(Alembic is the migration path; create_all is the first-run fallback) and
seeds the 8 built-in scan profiles. Rate limiting (slowapi) on auth + scan
start; secure-headers middleware; JSON-ish stdout logging.
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from .config import get_settings
from .database import Base, SessionLocal, engine
from .permissions import ensure_builtin_roles
from .ratelimit import limiter
from .services.seed import seed_asset_classes, seed_profiles

settings = get_settings()
logging.basicConfig(level=logging.INFO, format='{"time":"%(asctime)s","level":"%(levelname)s","msg":"%(message)s"}')
logger = logging.getLogger("mosnic")


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        # RBAC (roles coordinator's design — see permissions.py):
        # seed the four built-in roles so role lookups by name work on
        # a fresh install (create_all path, before any migration runs).
        ensure_builtin_roles(db)
        n = seed_profiles(db)
        if n:
            logger.info("Seeded %d built-in scan profiles", n)
        n_classes = seed_asset_classes(db)
        if n_classes:
            logger.info("Seeded %d default asset classes", n_classes)
        # Syslog ingest (1.18.0): if the receiver's config volume is
        # mounted and empty (fresh install, or a volume recreated
        # without the backend ever generating a config), write the
        # safe default now so the receiver never starts with no
        # config at all. Only when rsyslog.conf is missing —
        # generate_syslog_config always bumps config_version, and a
        # restart must not do that when nothing changed.
        try:
            import os
            from .services.syslog_ingest import (
                SYSLOG_CONFIG_DIR, generate_syslog_config)
            if not os.path.exists(os.path.join(
                    SYSLOG_CONFIG_DIR, "rsyslog.conf")):
                generate_syslog_config(db)
        except Exception:
            logger.exception("syslog ingest config generation at startup failed")
        # 1.30.1 D4: migrate the legacy credential settings into
        # the vault (one global snmp_v1v2c row for the stored
        # community, one global wmi row when a login is stored).
        # Idempotent, never touches an existing vault row, and
        # never raises — the resolvers fall back to the legacy
        # settings when the backfill has not run.
        # 1.30.1 post-deploy fix (2026-12-05): these MUST be
        # relative imports. The absolute `from app.services...`
        # form fails live — the container runs
        # `uvicorn backend.app.main:app` (WORKDIR /app), so the
        # top-level package is `backend`, not `app`, and both
        # lifespan imports died with ModuleNotFoundError at every
        # startup (the syslog one since 1.18.0, silently, because
        # it only matters on a fresh install; the D4 backfill the
        # same way, which is why the 1.30.1 deploy's §7d found 0
        # snmp_v1v2c rows). Tests never caught it: conftest puts
        # backend/ on sys.path, so `app` resolves there.
        try:
            from .services.credentials import backfill_legacy_credentials
            backfill_legacy_credentials(db)
        except Exception:
            logger.exception("legacy credential backfill at startup failed")
    finally:
        db.close()
    # 1.30.14 geo location data: auto-download the DB-IP Lite files
    # when they are missing (fresh install / first upgrade). Best
    # effort only — enqueueing must never block or fail startup, and
    # the helper itself skips under pytest / MOSNIC_GEO_AUTODOWNLOAD=0
    # and when the files are already present or a download is running.
    try:
        from .services.geo import ensure_geo_databases_async
        if ensure_geo_databases_async(trigger="startup"):
            logger.info("Geo location data missing — download queued")
    except Exception:
        logger.exception("geo auto-download enqueue at startup failed")
    # 1.30.19: pre-warm the IOC store in a background thread. The
    # first wide-range topology-map load otherwise parses the
    # ~130k-indicator cache inline (~10 s CPU), starving the
    # health check until the watchdog restarts the backend
    # (seen live 2026-12-07). Best effort, never blocks startup.
    try:
        import os
        import threading
        if "PYTEST_CURRENT_TEST" not in os.environ:
            def _warm_ioc():
                try:
                    from .services.ioc import load_cache
                    load_cache()
                except Exception:
                    logger.exception("IOC cache pre-warm failed")
            threading.Thread(target=_warm_ioc, daemon=True,
                             name="ioc-prewarm").start()
    except Exception:
        logger.exception("IOC pre-warm enqueue at startup failed")
    yield


app = FastAPI(title="MosNIC", version=settings.APP_VERSION,
              description="Mo's Network Intelligence Centre",
              lifespan=lifespan)
app.state.limiter = limiter
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def secure_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-XSS-Protection"] = "1; mode=block"
    return resp


# Rate limits are applied per-route in the routers via @limiter.limit;
# the limiter instance is registered here so slowapi works app-wide.
from slowapi.errors import RateLimitExceeded  # noqa: E402
from slowapi.middleware import SlowAPIMiddleware  # noqa: E402
from fastapi.responses import JSONResponse  # noqa: E402

app.add_middleware(SlowAPIMiddleware)


@app.exception_handler(RateLimitExceeded)
async def _rate_limit_handler(request: Request, exc: RateLimitExceeded):
    return JSONResponse(status_code=429, content={"detail": "Rate limit exceeded"})


from .api.v1 import (  # noqa: E402
    amass, api_keys, arp_sources, auth, banner, bloodhound, branding, classification, config_drift, dashboard, dashboard_widgets, devices, engine_credentials, engines, exposure, ffuf, findings, firewall, firewall_detail, flow, gobuster, harvester, health, intel, inventory_columns, inventory_views, ioc, logs, masscan, massdns, master_scans, my_settings, neighbours, neighbour_capture, netbox, netbox_writeback, netexec, nikto, notifications, patch, ports, posture,
    profile, profiles, prowler, radius_server, reports, roles, scheduled_reports, schedules, scans, search, seed_discovery, settings as settings_router, setup, snmp, ssh, subfinder, sweep, syslog, syslog_ingest, system, tacacs_server, traceroute,
    target_presets, timeline, topology, traffic, upgrades, users, vuln_updates, watchlist, webhooks, whatweb, wmi, zeroconf, zmap,
)
from .api.v1 import correlation as correlation_router  # noqa: E402
from .websocket import router as ws_router  # noqa: E402

app.include_router(health.router, prefix="/api/v1", tags=["health"])
app.include_router(setup.router, prefix="/api/v1", tags=["setup"])
app.include_router(auth.router, prefix="/api/v1", tags=["auth"])
app.include_router(dashboard.router, prefix="/api/v1", tags=["dashboard"])
app.include_router(dashboard_widgets.router, prefix="/api/v1", tags=["dashboard"])
app.include_router(profile.router, prefix="/api/v1", tags=["profile"])
app.include_router(classification.router, prefix="/api/v1", tags=["classification"])
app.include_router(scans.router, prefix="/api/v1", tags=["scans"])
app.include_router(watchlist.router, prefix="/api/v1", tags=["watchlist"])
app.include_router(findings.router, prefix="/api/v1", tags=["findings"])
app.include_router(exposure.router, prefix="/api/v1", tags=["exposure"])
app.include_router(devices.router, prefix="/api/v1", tags=["devices"])
app.include_router(inventory_columns.router, prefix="/api/v1", tags=["inventory"])
app.include_router(seed_discovery.router, prefix="/api/v1", tags=["seed-discovery"])
app.include_router(inventory_views.router, prefix="/api/v1", tags=["inventory-views"])
app.include_router(posture.router, prefix="/api/v1", tags=["posture"])
app.include_router(topology.router, prefix="/api/v1", tags=["topology"])
app.include_router(ports.router, prefix="/api/v1", tags=["ports"])
app.include_router(profiles.router, prefix="/api/v1", tags=["profiles"])
app.include_router(schedules.router, prefix="/api/v1", tags=["schedules"])
app.include_router(target_presets.router, prefix="/api/v1", tags=["target-presets"])
app.include_router(reports.router, prefix="/api/v1", tags=["reports"])
app.include_router(branding.router, prefix="/api/v1", tags=["branding"])
app.include_router(scheduled_reports.router, prefix="/api/v1", tags=["scheduled_reports"])
app.include_router(api_keys.router, prefix="/api/v1", tags=["api_keys"])
app.include_router(webhooks.router, prefix="/api/v1", tags=["webhooks"])
app.include_router(syslog.router, prefix="/api/v1", tags=["syslog"])
app.include_router(syslog_ingest.router, prefix="/api/v1", tags=["syslog-ingest"])
app.include_router(users.router, prefix="/api/v1", tags=["users"])
app.include_router(roles.router, prefix="/api/v1", tags=["roles"])
app.include_router(logs.router, prefix="/api/v1", tags=["logs"])
app.include_router(settings_router.router, prefix="/api/v1", tags=["settings"])
app.include_router(system.router, prefix="/api/v1", tags=["system"])
app.include_router(upgrades.router, prefix="/api/v1", tags=["upgrades"])
app.include_router(vuln_updates.router, prefix="/api/v1", tags=["vuln_updates"])
app.include_router(patch.router, prefix="/api/v1", tags=["patch"])
app.include_router(notifications.router, prefix="/api/v1", tags=["notifications"])
app.include_router(netbox.router, prefix="/api/v1", tags=["netbox"])
app.include_router(netbox_writeback.router, prefix="/api/v1", tags=["netbox"])
app.include_router(my_settings.router, prefix="/api/v1", tags=["my_settings"])
app.include_router(timeline.router, prefix="/api/v1", tags=["timeline"])
# 1.10.0 engines: seven table-engines + two scan-table engines.
# 1.14.0 engine pack: prowler, massdns, subfinder (table engines) +
# the engine registry endpoint + the credentials vault.
app.include_router(engines.router, prefix="/api/v1", tags=["engines"])
app.include_router(engine_credentials.router, prefix="/api/v1", tags=["engine-credentials"])
app.include_router(harvester.router, prefix="/api/v1", tags=["harvester"])
app.include_router(amass.router, prefix="/api/v1", tags=["amass"])
app.include_router(whatweb.router, prefix="/api/v1", tags=["whatweb"])
app.include_router(nikto.router, prefix="/api/v1", tags=["nikto"])
app.include_router(gobuster.router, prefix="/api/v1", tags=["gobuster"])
app.include_router(ffuf.router, prefix="/api/v1", tags=["ffuf"])
app.include_router(snmp.router, prefix="/api/v1", tags=["snmp"])
app.include_router(prowler.router, prefix="/api/v1", tags=["prowler"])
app.include_router(massdns.router, prefix="/api/v1", tags=["massdns"])
app.include_router(subfinder.router, prefix="/api/v1", tags=["subfinder"])
# 1.27.0 Deep Discovery: six new table engines + the flow listener.
app.include_router(neighbours.router, prefix="/api/v1", tags=["neighbours"])
app.include_router(wmi.router, prefix="/api/v1", tags=["wmi"])
# 1.28.0 authenticated deep scan: the SSH collector (generic factory).
app.include_router(ssh.router, prefix="/api/v1", tags=["ssh"])
# 1.32.0 NetExec (generic factory, tier-gated).
app.include_router(netexec.router, prefix="/api/v1", tags=["netexec"])
# 1.33.0 BloodHound CE (generic factory + domains CRUD).
app.include_router(bloodhound.router, prefix="/api/v1", tags=["bloodhound"])
app.include_router(traceroute.router, prefix="/api/v1", tags=["traceroute"])
# RADIUS server (managed FreeRADIUS, 1.37.0): default
# OFF, no ports published until explicitly enabled via compose profile.
app.include_router(radius_server.router, prefix="/api/v1", tags=["radius-server"])
# TACACS+ server (managed tac_plus-ng, placeholder): default OFF.
app.include_router(tacacs_server.router, prefix="/api/v1", tags=["tacacs-server"])
app.include_router(sweep.router, prefix="/api/v1", tags=["sweep"])
app.include_router(zeroconf.router, prefix="/api/v1", tags=["zeroconf"])
app.include_router(banner.router, prefix="/api/v1", tags=["banner"])
app.include_router(firewall.router, prefix="/api/v1", tags=["firewall"])
app.include_router(firewall_detail.router, prefix="/api/v1", tags=["firewall"])
app.include_router(flow.router, prefix="/api/v1", tags=["flow"])
# 1.30.5 NetFlow traffic analysis (rollups over flow_records).
app.include_router(traffic.router, prefix="/api/v1", tags=["traffic"])
app.include_router(correlation_router.router, prefix="/api/v1", tags=["correlation"])
app.include_router(neighbour_capture.router, prefix="/api/v1", tags=["neighbours"])
app.include_router(masscan.router, prefix="/api/v1", tags=["masscan"])
app.include_router(zmap.router, prefix="/api/v1", tags=["zmap"])
# 1.30.11 Master Scan (brief §3/§6/§8): the orchestrated multi-engine run.
app.include_router(master_scans.router, prefix="/api/v1", tags=["master-scans"])
# 1.10.7 ARP sync.
app.include_router(arp_sources.router, prefix="/api/v1", tags=["arp-sources"])
# 1.29.0 Config drift.
app.include_router(config_drift.router, prefix="/api/v1", tags=["config-drift"])
# 1.17.0 global search.
app.include_router(search.router, prefix="/api/v1", tags=["search"])
# 1.17.9 WHOIS + DNS info.
app.include_router(intel.router, prefix="/api/v1", tags=["intel"])
app.include_router(ioc.router, prefix="/api/v1", tags=["ioc"])
app.include_router(ws_router, tags=["websocket"])


@app.get("/")
def root():
    return {"app": "MosNIC", "version": settings.APP_VERSION, "docs": "/docs"}


@app.get("/health")
async def health_root():
    return {"status": "ok"}
