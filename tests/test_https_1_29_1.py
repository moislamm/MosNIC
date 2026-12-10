"""TCP DNS fallback + PortExplorer limit fix (1.17.10) — version pin + HTTPS :8443 regression tests.
Renamed for 1.27.0 (Deep Discovery): the pin now asserts the current
version and migration 0038. Updated for 1.27.2 (flow session ports normalisation).
Renamed for 1.28.0 (authenticated deep scan): version 1.28.0, migration 0039.
1.28.1 (firewall API credential fix): version 1.28.1, migration head stays 0040.
1.28.2 (patch list-vs-detail fix): version 1.28.2, migration head stays 0040.
1.29.0 (config drift): version 1.29.0, migration 0041.
1.29.1 (migration 0041 checkfirst fix): version 1.29.1, migration head stays 0041.

This build adds Firefox-style dashboard tabs (Global + 13 engine
tabs). It must NOT contain any sign-in / SSO / TACACS+ / Entra code,
migration, or new RBAC key, and HTTPS :8443 from 1.17.6 stays as-is:
plain HTTP :8080 keeps working (no redirect, no HSTS — see the HSTS
note in nginx/default.conf: HSTS is host-based and would
force-upgrade http://<host>:8080/ to https on port 8080, which
serves plain HTTP).

No DB, no Docker: pure file assertions against the tree.
"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _uncommented_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if not ln.strip().startswith("#")]


def test_https_server_block_enabled():
    conf = _read("nginx/default.conf")
    lines = _uncommented_lines(conf)
    assert sum(1 for ln in lines if ln.strip() == "listen 443 ssl;") == 1
    assert sum(1 for ln in lines if ln.strip().startswith("ssl_certificate")) == 2
    assert sum(1 for ln in lines if ln.strip() == "server {") == 2
    # Both server blocks proxy the upgrader and the liveness route.
    assert conf.count("location /upgrader/") == 2
    assert conf.count("location = /api/health") == 2
    # Plain HTTP stays a working route: no redirect anywhere uncommented.
    assert not any("return 301 https" in ln for ln in lines)


def test_no_hsts_while_http_stays():
    conf = _read("nginx/default.conf")
    lines = _uncommented_lines(conf)
    assert not any("Strict-Transport-Security" in ln for ln in lines), (
        "HSTS must stay off while HTTP :8080 is a supported route"
    )
    assert "NO Strict-Transport-Security header here, deliberately" in conf


def test_sso_landed_in_1_36_0():
    # The 1.17.10-era guard asserted no SSO/TACACS code; that build
    # landed in 1.36.0, so the guard now asserts the opposite: the
    # services exist and HTTPS stays the SSO transport.
    assert (ROOT / "backend/app/services/tacacs.py").exists()
    assert (ROOT / "backend/app/services/entra.py").exists()
    assert "Sign in with Microsoft" in _read("frontend/src/pages/Login.tsx")


def test_certs_volume_mounted():
    compose = _read("docker-compose.yml")
    lines = _uncommented_lines(compose)
    assert any(ln.strip() == "- ./nginx/certs:/etc/nginx/certs:ro" for ln in lines)
    assert '"${HTTPS_PORT:-8443}:443"' in compose


def test_upgrade_script_root_cause_fix():
    upgrade = _read("scripts/upgrade.sh")
    assert "docker compose up -d --force-recreate nginx" in upgrade
    # Cert pre-flight: a missing cert fails with a named message before
    # nginx is recreated, never as a mysterious nginx death.
    assert "ssl_certificate" in upgrade
    assert "nginx cert missing" in upgrade
    rollback = _read("scripts/rollback.sh")
    assert 'health through nginx: ok' in rollback


def test_version_is_1_31_0_and_migration_0048():
    from backend.app.version import get_app_version

    assert _read("VERSION").strip() == "1.38.0"
    assert get_app_version() == "1.38.0"
    migrations = sorted(p.name for p in (ROOT / "backend/alembic/versions").glob("*.py"))
    assert migrations, "no migration files found"
    assert migrations[-1].startswith("0057_"), f"newest migration is {migrations[-1]}, want 0057"
    assert re.search(r'APP_VERSION: str = "1\.38\.0"', _read("backend/app/config.py"))


def test_reports_grid_items_can_shrink():
    """1.17.17: the /reports 390px overflow. The reports table's min-content
    is ~946px; the `lg:grid-cols-3` grid's items default to min-width: auto,
    so the table blew the grid track (and the page) to ~948px at 390px. The
    grid must give its items min-w-0 so the table's `overflow-x-auto`
    wrapper actually contains it and the table scrolls inside its card."""
    src = _read("frontend/src/pages/Reports.tsx")
    grid_lines = [ln for ln in src.splitlines()
                  if "lg:grid-cols-3" in ln and "grid " in ln]
    assert grid_lines, "the /reports lg:grid-cols-3 grid is gone — re-check the layout"
    assert any("[&>*]:min-w-0" in ln for ln in grid_lines), (
        "the /reports grid must carry [&>*]:min-w-0 on its items, "
        "or the 390px overflow comes back"
    )
    # The table must still scroll inside its card, not be unwrapped.
    assert '<div className="overflow-x-auto">' in src
