"""NetBox integration (read-only) for MosNIC.

MosNIC talks to the user's own NetBox instance — a separate stack on the
same server (~/Downloads/netbox-custom, published port 8000 by default,
so the usual base URL is http://netbox.example.com:8000) — to browse its
device inventory and turn selected devices into scan targets.

Rules:
- Read-only against NetBox: only GETs (/api/, /api/dcim/devices/).
  MosNIC never writes to NetBox, never touches its containers, images,
  config or data.
- The API token is stored like the other secrets (settings table,
  ``netbox_token``; env NETBOX_TOKEN as fallback) and is NEVER logged
  and NEVER returned to the frontend — GET /settings masks it with
  ``MASKED_SECRET`` and the backend only ever sends it server-side in
  the ``Authorization: Token ...`` header to NetBox.
- "Scan these" resolves selected devices' primary IPs and runs them
  through the SAME scope validation as typed targets
  (services/scope.validate_preview — blocked ranges + host cap;
  1024-host cap). A target that fails validation is never scanned;
  the caller gets the accepted/rejected split and POSTs /scans with
  the accepted targets (no public confirmation any more).
- Per-user NetBox (Alembic 0025): each user may connect their OWN
  NetBox (user_settings netbox_url / netbox_token, masked on GET).
  Resolution order is per-user rows > global settings rows > env
  vars, so the global rows are the system default for users who
  never set their own. load_netbox_config(db, user=...) takes the
  calling user; callers that pass no user get the system default.
  (The URL + token used to live only in the settings table — the
  global rows are kept as that system default, not deleted.)
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field

import httpx
from sqlalchemy.orm import Session

from ..models import Setting
from .user_settings import get_user_setting

logger = logging.getLogger("mosnic.netbox")

# Placeholder shown by GET /settings when a token is stored. PUT treats
# this exact value (and "") as "keep the stored token" (same convention
# as the SMTP app password and the RADIUS shared secret).
MASKED_SECRET = "********"

DEFAULT_TIMEOUT = 10.0


class NetBoxNotConfigured(Exception):
    """NetBox URL and/or API token are not configured yet."""


class NetBoxError(Exception):
    """NetBox answered with an error, or could not be reached at all.

    ``status`` is the NetBox HTTP status when one was received, else
    None (unreachable / timeout / bad URL). The detail never contains
    the token.
    """

    def __init__(self, detail: str, status: int | None = None):
        super().__init__(detail)
        self.detail = detail
        self.status = status


@dataclass
class NetBoxConfig:
    url: str = ""
    token: str = ""
    # Where the effective config came from: "mine" (the calling
    # user's own rows), "system_default" (the global settings rows /
    # env), or "none" (nothing configured anywhere). The token itself
    # is never exposed — this only tells the UI which connection the
    # caller is using.
    source: str = "none"

    @property
    def configured(self) -> bool:
        return bool(self.url and self.token)


@dataclass
class NetBoxDevice:
    """One NetBox device, reduced to what the browser page shows."""

    id: int
    name: str
    primary_ip: str | None = None
    site: str | None = None
    role: str | None = None
    status: str | None = None
    tags: list[str] = field(default_factory=list)


def _setting_rows(db: Session | None) -> dict:
    if db is None:
        return {}
    try:
        return {r.key: r.value for r in db.query(Setting).all()}
    except Exception:
        return {}


def load_netbox_config(db: Session | None = None, user=None) -> NetBoxConfig:
    """Effective NetBox config for `user` (None = system default).

    Resolution order: the user's own user_settings rows win; the
    global settings rows are the system default; env vars fill gaps
    only when neither has a value. A per-user value wins per-field:
    a user who set only a URL keeps the system token, and vice versa.
    """
    rows = _setting_rows(db)
    user_url = user_token = ""
    if user is not None:
        user_url = get_user_setting(db, user.id, "netbox_url") or ""
        user_token = get_user_setting(db, user.id, "netbox_token") or ""
        # The masked placeholder is never a real token.
        if user_token == MASKED_SECRET:
            user_token = ""
    url = (user_url or rows.get("netbox_url")
           or os.environ.get("NETBOX_URL") or "").strip().rstrip("/")
    token = (user_token or rows.get("netbox_token")
             or os.environ.get("NETBOX_TOKEN") or "").strip()
    source = "mine" if (user_url or user_token) else (
        "system_default" if (rows.get("netbox_url") or rows.get("netbox_token")
                             or os.environ.get("NETBOX_URL")
                             or os.environ.get("NETBOX_TOKEN")) else "none")
    return NetBoxConfig(url=url, token=token, source=source)


def _parse_device(raw: dict) -> NetBoxDevice:
    primary = raw.get("primary_ip4") or raw.get("primary_ip") or {}
    address = primary.get("address") if isinstance(primary, dict) else None
    # NetBox returns CIDR notation ("10.0.0.5/24"); scan targets want
    # the bare host address.
    ip = address.split("/")[0] if address else None
    site = raw.get("site")
    role = raw.get("device_role") or raw.get("role")
    status = raw.get("status")
    if isinstance(status, dict):
        status_label = status.get("label") or status.get("value")
    else:
        status_label = str(status) if status else None
    tags = raw.get("tags") or []
    tag_names = [
        t.get("name") if isinstance(t, dict) else str(t)
        for t in tags if t
    ]
    return NetBoxDevice(
        id=int(raw.get("id", 0)),
        name=str(raw.get("name") or raw.get("display") or ""),
        primary_ip=ip,
        site=site.get("name") if isinstance(site, dict) else (str(site) if site else None),
        role=role.get("name") if isinstance(role, dict) else (str(role) if role else None),
        status=status_label,
        tags=tag_names,
    )


class NetBoxClient:
    """Thin read-only client over the NetBox REST API (httpx)."""

    def __init__(self, config: NetBoxConfig, timeout: float = DEFAULT_TIMEOUT):
        if not config.url or not config.token:
            raise NetBoxNotConfigured(
                "NetBox URL and API token must be configured before connecting")
        self.base_url = config.url
        self._token = config.token
        self._timeout = timeout

    def _get(self, path: str, params: dict | None = None) -> dict:
        # The token goes only into this server-side header, never into
        # a URL, a log line or a response body.
        headers = {"Authorization": f"Token {self._token}",
                   "Accept": "application/json"}
        try:
            with httpx.Client(base_url=self.base_url, headers=headers,
                              timeout=self._timeout) as client:
                resp = client.get(path, params=params)
        except httpx.TimeoutException:
            raise NetBoxError(f"NetBox did not answer within {self._timeout:g}s — "
                              f"check the URL and that NetBox is running")
        except httpx.RequestError as e:
            raise NetBoxError(f"Could not reach NetBox at {self.base_url}: {e}")
        if resp.status_code in (401, 403):
            raise NetBoxError(
                "NetBox rejected the API token (HTTP "
                f"{resp.status_code}) — check the token has read access "
                "to devices", status=resp.status_code)
        if resp.status_code == 404:
            raise NetBoxError(f"NetBox has no such resource ({path}) — "
                              "check the base URL", status=404)
        if resp.status_code >= 400:
            raise NetBoxError(f"NetBox returned HTTP {resp.status_code}",
                              status=resp.status_code)
        try:
            return resp.json()
        except ValueError:
            raise NetBoxError("NetBox returned a response that was not JSON")

    def test_connection(self) -> dict:
        """GET /api/ — the NetBox API root. 200 with a valid token proves
        the URL is right and the token works."""
        data = self._get("/api/")
        return {"ok": True, "status_code": 200,
                "sections": sorted(k for k in data.keys())}

    def list_devices(self, *, site: str | None = None, role: str | None = None,
                     status: str | None = None, tag: str | None = None,
                     search: str | None = None,
                     limit: int = 50, offset: int = 0) -> dict:
        """GET /api/dcim/devices/ with NetBox-side filters. Returns
        {devices, count, next_offset} — NetBox pagination is followed
        by offset, so the frontend pages with limit/offset."""
        params: dict[str, str | int] = {"limit": limit, "offset": offset}
        if site:
            params["site"] = site
        if role:
            params["role"] = role
        if status:
            params["status"] = status
        if tag:
            params["tag"] = tag
        if search:
            params["q"] = search
        data = self._get("/api/dcim/devices/", params=params)
        results = data.get("results") or []
        count = int(data.get("count") or len(results))
        next_offset = offset + len(results) if data.get("next") else None
        return {"devices": [_parse_device(r) for r in results],
                "count": count, "next_offset": next_offset}

    def get_device(self, device_id: int) -> NetBoxDevice:
        data = self._get(f"/api/dcim/devices/{int(device_id)}/")
        return _parse_device(data)
