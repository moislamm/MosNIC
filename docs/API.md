# MosNIC — API Reference

Base URL (via nginx): **http://localhost:8080/api/v1**
Direct backend (dev/diagnostics only): **http://localhost:8001**
Interactive docs (FastAPI): **http://localhost:8080/docs**
OpenAPI schema: **http://localhost:8080/openapi.json**

> **Verified against the backend code** (`backend/app/`, 2026-11-27),
> not yet against a live server. Route paths, methods and payload
> shapes below were read from the routers themselves. **`/openapi.json`
> is still authoritative once the backend runs** — if it disagrees
> with this page, the live schema wins and this page must be corrected.

## Authentication

All `/api/v1/*` routes require a JWT except setup and login.
Send it as:

```
Authorization: Bearer <access_token>
```

Login is **OAuth2 form-encoded only** (`application/x-www-form-urlencoded`,
fields `username` + `password`) — JSON login bodies are NOT accepted.
5 failed logins lock the account for 15 minutes (`429`).

| Method & path | Purpose |
|---|---|
| `POST /api/v1/auth/login` | Log in (form: `username`, `password`). Returns `{access_token, token_type: "bearer"}`. |
| `POST /api/v1/auth/logout` | Log out (audit-logged). |
| `GET  /api/v1/auth/me` | Current user profile + role. |
| `POST /api/v1/auth/change-password` | Change the current user's password. |

Roles in `backend/app/models.py`: **junior**, **senior**,
**manager** and **superadmin** (36 permission keys; see the Roles
page in the UI). Creating a scan requires a role with the
scan-create permission.

## Setup

| Method & path | Purpose |
|---|---|
| `GET  /api/v1/setup/status` | `{"setup_completed": bool}` — public; `true` once any user exists. The frontend redirects to `/setup` when `false`. |
| `POST /api/v1/setup` | Create the first admin (`{username, email, password}`, `201`). Refused `403` once any user exists. |

## Health

| Method & path | Purpose |
|---|---|
| `GET /health` | `{"status": "ok"}` — public, on the backend itself; used by the compose healthcheck, `scripts/healthcheck.sh`, and the upgrader's `backend_healthy()` (all hit the backend directly, never via nginx). |
| `GET /api/health` | Same payload via nginx — this is the public liveness path. It is `/api/health`, NOT `/health`: `/health` through nginx is the SPA's System Health page, and a proxied `/health` hijacked it (direct visit/refresh returned backend JSON instead of `index.html` — found live 2026-11-28, fixed in `nginx/default.conf`). |
| `GET /api/v1/health` | Same payload under the API prefix. |
| `GET /api/v1/system/health` | System health detail (DB/Redis/worker status). |

## Scans

Create body (`ScanCreate`): `targets` (list of IPs/CIDR/hostnames,
required), `profile_id` (UUID, optional), `scan_type` (default
`"standard"`), `ports`, `timing`, `service_detection`,
`os_detection`, `traceroute`, `dns_resolution`, `exclude`,
`nse_scripts`, `extra_args`, `vulnerability_scan` (bool, default
`false` — when true, a Nuclei vulnerability stage runs after Nmap
against the hosts/ports this scan discovered; scan type
`"vuln"`/`"vulnerability"` implies `true` and also keeps the NSE
`--script vuln` pass). Targets are validated against
`ALLOWED_TARGET_NETWORKS` before the scan is created (`400` if
invalid); creating a scan needs role `admin` or `network_admin`.
If `MAX_CONCURRENT_SCANS` are already pending/running, creation
returns `429`. (Role names above reflect the 1.8.x RBAC model; the
live `/openapi.json` schema is authoritative if this page drifts.) (Role names above reflect the 1.8.x RBAC model; the
live `/openapi.json` schema is authoritative if this page drifts.) (Role names above reflect the 1.8.x RBAC model; the
live `/openapi.json` schema is authoritative if this page drifts.)

| Method & path | Purpose |
|---|---|
| `GET  /api/v1/scans` | List scans (newest first; `?status=`, `?scan_type=`, `?skip=`, `?limit=` up to 500). |
| `POST /api/v1/scans` | Start a scan. Returns `201` with the scan record. |
| `GET  /api/v1/scans/{scan_id}` | One scan + progress + summary. |
| `POST /api/v1/scans/{scan_id}/cancel` | Cancel a running scan. |
| `POST /api/v1/scans/{scan_id}/restart` | Re-run a scan. Returns `201`. |
| `GET  /api/v1/scans/{scan_id}/output` | Live/streamed nmap output for a scan. |

Scan statuses: `pending`, `running`, `completed`, `failed`,
`cancelled`. There is no `/scans/{id}/stop`, `/results` or
`/report` endpoint — reports live under `/reports` (below) and
scan output under `/output`.

## Devices

| Method & path | Purpose |
|---|---|
| `GET  /api/v1/devices` | List discovered devices. |
| `GET  /api/v1/devices/{device_id}` | One device: IPs, MAC, OS guess, first/last seen. |
| `PATCH /api/v1/devices/{device_id}` | Update a device record (e.g. name/notes). |
| `GET  /api/v1/devices/{device_id}/history` | Discovery history for a device. |
| `GET  /api/v1/devices/{device_id}/ports` | Open ports/services for a device. |

Device deletion is via the bulk-delete endpoints (typed
confirmation required); topology is served from `/api/v1/topology`.
There is no `/targets` endpoint; saved targets are expressed as
**schedules** (below).

## Ports & services

| Method & path | Purpose |
|---|---|
| `GET /api/v1/ports` | List observed open ports across devices. |
| `GET /api/v1/services` | Service summary (service name → host/port counts). |

## Vulnerability findings (Nuclei)

Findings are created only by the scan pipeline (Nuclei stage after
Nmap); there is no POST endpoint. Severity is a plain string
(`critical`|`high`|`medium`|`low`|`info`). All endpoints need an
authenticated user; `readonly` may read.

| Method & path | Purpose |
|---|---|
| `GET /api/v1/findings` | List findings, newest first. Filters: `?scan_id=`, `?device_id=`, `?severity=`, `?search=` (template id, name, host or matched URL), `?skip=`, `?limit=`. Total in `X-Total-Count`. |
| `GET /api/v1/findings/{finding_id}` | One finding. |
| `GET /api/v1/findings/summary` | Severity counts: `{"critical":n,"high":n,"medium":n,"low":n,"info":n,"total":n,"by_source":{"nuclei":n,"zap":n,"metasploit":n,"nse":n}}`. Optional `?scan_id=` / `?device_id=`. |
| `GET /api/v1/scans/{scan_id}/findings` | Findings for one scan (same filters/pagination). |
| `GET /api/v1/devices/{device_id}/findings` | Findings for one device (same filters/pagination). |

A finding carries `id`, `scan_id`, `device_id`, `host`, `port`,
`protocol`, `template_id`, `name`, `severity`, `description`,
`matched_at`, `reference`, `remediation`, `created_at`, plus `source`
(`nuclei` | `zap` | `metasploit` | `nse` | `default-creds` — `nse`
findings come from the Nmap `--script vuln` pass, whose `<script>`
output the scanner parses into findings; see
`scanner/nmap_runner.py`). CVE/CVSS enrichment
(`backend/app/services/cvss.py`, no migration — file cache in the
reports dir): `cve_ids` (from `reference`, CVE regex), `cvss_score` /
`cvss_severity` (NVD, cached; `null` when the finding has no CVE or
NVD is unreachable — never invented), `nvd_link`
(`https://nvd.nist.gov/vuln/detail/CVE-…`), `affected_software`
(from the Port row for the finding's host/port, or `null`),
`remediation_links` (NVD + vendor URLs from `reference`),
`remediation_source` (`vendor` when the finding carries vendor
remediation, else `general` — generic guidance, labelled as such).
The findings API reads the cache only (never fetches NVD in the
request path); report generation fetches lazily for uncached CVEs
(3 s timeout, max 20 per report). Nuclei runs
the default template set with the tags
`dos,intrusive,fuzz,bruteforce,local,txt-service,default-login`
excluded, only against hosts/ports the scan itself discovered, and
only inside `ALLOWED_TARGET_NETWORKS`. Reports include a Findings
section in PDF and findings rows in CSV. **Reports are PDF and CSV
only** (xlsx/json/xml removed 2026-11-28).

## Scan profiles

8 built-in profiles are seeded on first boot.

| Method & path | Purpose |
|---|---|
| `GET    /api/v1/profiles` | List profiles. |
| `POST   /api/v1/profiles` | Create a profile (`201`). |
| `GET    /api/v1/profiles/{profile_id}` | One profile. |
| `PUT    /api/v1/profiles/{profile_id}` | Update a profile. |
| `DELETE /api/v1/profiles/{profile_id}` | Delete a profile. |

## Schedules (recurring scans)

| Method & path | Purpose |
|---|---|
| `GET    /api/v1/schedules` | List schedules. |
| `POST   /api/v1/schedules` | Create a schedule (`201`). |
| `GET    /api/v1/schedules/{schedule_id}` | One schedule. |
| `PUT    /api/v1/schedules/{schedule_id}` | Update a schedule. |
| `DELETE /api/v1/schedules/{schedule_id}` | Delete a schedule. |
| `POST   /api/v1/schedules/{schedule_id}/run-now` | Trigger an immediate run. |
| `GET    /api/v1/schedules/{schedule_id}/runs` | Past runs of a schedule. |

Beat checks due schedules every 60 s (`check_schedules` task).

## Reports

Reports are **PDF and CSV only** (`format: "pdf" | "csv"`; `xlsx`,
`json` and `xml` return `400`). A report takes optional
`tier` (`executive` | `senior` | `junior`, default `senior`),
`scope` (`all` | `scan` | `device`, with `scan_id` / `device_id`),
`date_from` / `date_to`, `sections` (subset of `summary`, `devices`,
`ports`, `services`, `vulnerabilities`, `port_changes`,
`recommendations`, `risks`, `changes`, `trends`), and
`min_severity` (findings below it are excluded).

Report types: `inventory` (all devices, OS, ports, services),
`scan` (one scan: metadata, targets, hosts/ports found, duration,
status — devices are the hosts that scan actually found, linked from
its stored nmap XML when available), `vulnerability` (findings only,
grouped by severity then host), `executive` (1–2 page leadership
summary, plain language, no raw ports/CVEs), `ports` (one row per
open port), `port-changes` (new/closed ports from device history).
`scan_summary` is kept as an alias of `scan`.

| Method & path | Purpose |
|---|---|
| `GET /api/v1/reports` | List generated reports. |
| `POST /api/v1/reports` | Generate a report (`201`; runs as a Celery task on the `reports` queue). |
| `GET /api/v1/reports/{report_id}/download` | Download a report file. `?format=pdf|csv` regenerates it in the other format with the same options. |

## Users (admin only)

| Method & path | Purpose |
|---|---|
| `GET    /api/v1/users` | List users. |
| `POST   /api/v1/users` | Create a user (`201`, `{username, email, password, role}`). |
| `GET    /api/v1/users/{user_id}` | One user. |
| `PUT    /api/v1/users/{user_id}` | Update a user. |
| `DELETE /api/v1/users/{user_id}` | Delete a user. |

## Dashboard, logs, settings, notifications

| Method & path | Purpose |
|---|---|
| `GET /api/v1/dashboard/stats` | Dashboard counters (devices, open ports, scans…). |
| `GET /api/v1/logs` | Audit log entries. |
| `GET /api/v1/settings` | Current settings. |
| `PUT /api/v1/settings` | Update settings (admin). |
| `GET  /api/v1/notifications/settings` | Notification channel settings. |
| `POST /api/v1/notifications/settings` | Create a notification setting (`201`). |
| `POST /api/v1/notifications/test` | Send a test notification. |

## WebSocket

| Path | Purpose |
|---|---|
| `GET /ws/scans/{scan_id}` (via nginx `/ws/`) | Live scan progress events. Upgrade headers required; nginx proxies `/ws/` to the backend with `Connection: upgrade`. |

There is no `/ws/notifications` endpoint in the current backend.

## Errors

| Status | Meaning |
|---|---|
| `400` | Validation error (bad target format, username taken…). |
| `401` | Missing / expired / invalid token, or bad credentials. |
| `403` | Authenticated but not allowed (setup already completed, wrong role, account disabled). |
| `404` | Unknown id / profile not found. |
| `422` | Request body failed validation (check the field names in `/openapi.json`). |
| `429` | Too many scans running (`MAX_CONCURRENT_SCANS` reached) or account locked after 5 failed logins. |

Error bodies follow FastAPI's convention: `{"detail": "…"}`.
