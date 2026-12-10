# MosNIC — API Reference

Base URL (via nginx): **http://<host>:8080/api/v1**
Direct backend (dev/diagnostics): **http://<host>:8001**
Interactive docs (FastAPI): **http://<host>:8080/docs**
OpenAPI schema: **http://<host>:8080/openapi.json**

> **The live OpenAPI schema is authoritative.** This page covers
> authentication, roles, errors and the endpoint groups at a
> high level only. For exact paths, methods, parameters and
> payload shapes, use `/docs` (interactive) or `/openapi.json`
> on your running instance — if this page and the live schema
> disagree, the live schema wins.

## Authentication

All `/api/v1/*` routes require authentication except setup,
login and health. Send the JWT as:

```
Authorization: Bearer <access_token>
```

API keys are also accepted where the schema says so; a key's
effective permissions are the owner's role permissions
intersected with the key's scopes.

Login is **OAuth2 form-encoded only**
(`application/x-www-form-urlencoded`, fields `username` +
`password`) — JSON login bodies are not accepted. Five failed
logins lock the account for 15 minutes (`429`). Passwords are
hashed with argon2. TOTP two-factor authentication is
supported; see the auth endpoints in `/docs`.

Key entry points:

| Method & path | Purpose |
|---|---|
| `POST /api/v1/auth/login` | Log in (form: `username`, `password`). Returns `{access_token, token_type: "bearer"}`. |
| `POST /api/v1/auth/logout` | Log out (audit-logged). |
| `GET  /api/v1/auth/me` | Current user profile + role. |
| `GET  /api/v1/setup/status` | `{"setup_completed": bool}` — public; `true` once any user exists. |
| `POST /api/v1/setup` | Create the first account (superadmin). Refused once any user exists. |
| `GET  /api/health` | Liveness via nginx. (`/health` through nginx is the web UI's System Health page, not the API.) |
| `GET  /api/v1/logs` | Audit log entries. There is no `/api/v1/alerts` endpoint. |

## Roles and permissions

Four built-in roles, plus per-engine permission keys (each
engine has its own view/run/manage-style keys):

- **junior** — view only.
- **senior** — junior, plus run and manage engines/scans.
- **manager** — senior, plus user management and approvals.
- **superadmin** — every permission, including settings and
  upgrades. User management and settings changes are
  superadmin/manager territory — check `/docs` for the exact
  key each endpoint requires.

Legacy role names are aliases only: `admin` → `superadmin`,
`network_admin` → `senior`, `readonly` → `junior`. When
creating a user, use one of the four current role names.

## Target scope

Scan targets are **not** restricted to an RFC1918 allowlist.
Any IP, CIDR, range, hostname, domain or wildcard is accepted
except always-blocked loopback/link-local/multicast/reserved
addresses, capped at `MAX_SCAN_HOSTS` expanded hosts (default
1024, settable in Settings). Scope failures return `400`. The
legacy `ALLOWED_TARGET_NETWORKS` / `ALLOW_PUBLIC_TARGETS`
settings are inert. Only scan networks you own or are
authorised to test — see [SECURITY.md](SECURITY.md) §1.

## Endpoint groups

All groups live under `/api/v1` unless noted. This list is
high-level; `/docs` has the exact routes. (For the avoidance
of doubt: devices can be deleted — `DELETE
/api/v1/devices/{device_id}` exists — and there is a topology
endpoint, `GET /api/v1/topology`.)

- **Core:** setup, auth (incl. TOTP), users, roles, API keys,
  profile, my-settings, settings, dashboard + dashboard
  widgets, health, system, logs (audit), search, timeline,
  notifications, webhooks, branding.
- **Scanning & inventory:** scans, profiles, schedules,
  target presets, devices, ports, findings, reports (PDF and
  CSV only), topology, classification, inventory
  columns/views, watchlist, exposure, posture, seed discovery,
  netbox.
- **Scan engines:** engines (registry), harvester, amass,
  whatweb, nikto, gobuster, ffuf, snmp, masscan, zmap,
  prowler, massdns, subfinder.
- **Deep Discovery:** neighbours, neighbour capture, wmi, ssh,
  sweep, zeroconf, banner, firewall + firewall detail, flow,
  correlation, arp sources. See
  [DEEP_DISCOVERY.md](DEEP_DISCOVERY.md).
- **Log & traffic ingest:** syslog, syslog ingest, traffic
  (NetFlow/sFlow/IPFIX). See [FEATURES.md](FEATURES.md).
- **Config & patch:** config drift, patch, engine credentials
  (the credentials home is Settings → Credentials in the UI).
- **Threat intel:** ioc, intel, vuln updates.
- **Operations:** upgrades, scheduled reports.
- **WebSocket:** live scan progress under `/ws/` (via nginx);
  see `/docs` for the exact path.

## Errors

| Status | Meaning |
|---|---|
| `400` | Validation error — including scan-target scope failures (blocked range, over the host cap, unresolvable/invalid target). |
| `401` | Missing / expired / invalid token or API key, or bad credentials. |
| `403` | Authenticated but not allowed (missing permission key, setup already completed, account disabled). |
| `404` | Unknown id. |
| `422` | Request body failed validation (check the field names in `/openapi.json`). |
| `429` | Too many scans running (`MAX_CONCURRENT_SCANS` reached) or account locked after 5 failed logins. |

Error bodies follow FastAPI's convention: `{"detail": "…"}`.

Newer API areas (see live `/openapi.json` for the contract):
Master Scan, multi-vendor firewall, NetExec, BloodHound, Nuclei
Full, traceroute, NetBox write-back, CVE watch, dashboard widgets,
topology display, `/radius-server/...` and `/tacacs-server/...`.
