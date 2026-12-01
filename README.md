# MosNIC — Mo's Network Intelligence Centre

<img src="frontend/public/mo-icon.png" alt="Mo" width="128" />

MosNIC turns network scanning into a living inventory: discover the
devices on your networks, map their open ports and services, check
them for known vulnerabilities, score the posture of each device,
and report on it all — from a web UI, on your own hardware.

The scan engine is **Nmap** (host discovery, port scans, service /
version detection, OS detection). The GUI is deliberately
**nmap-free by design** — you will not see the word "nmap" in the
interface; scans are described in plain language (host discovery,
port scan, service detection, OS detection). Under the hood, the
engine is Nmap, and this README names it as such rather than
pretending otherwise.

> **Only scan networks you own or are authorised to scan.**
> MosNIC is a defensive tool for your own infrastructure. See
> [Security](#security) and [docs/SECURITY.md](docs/SECURITY.md).

> Current version: **1.17.17**.

## Screenshots

All screenshots below were taken against **demo data** — fake hosts on
the documentation IP range `203.0.113.0/24` with `*.corp.example`
hostnames, a fake admin account, and public CVE findings. No real
network, device, or person is shown.

### Dashboard

![Dashboard](docs/screenshots/dashboard.png)

Customisable dashboard with one tab per engine, KPIs, a network
posture score, vulnerability summary, and charts.

### Inventory

![Inventory](docs/screenshots/inventory.png)

Discovered hosts and devices — 23 selectable columns, asset classes,
and a per-device posture score.

### Reports

![Reports](docs/screenshots/reports.png)

Generate and download network reports (PDF/CSV).

![Report detail](docs/screenshots/report-detail.png)

A vulnerability report with charts: findings by severity and by host,
with CVSS scores and CVE links.

### Vulnerabilities

![Vulnerabilities](docs/screenshots/vulnerabilities.png)

Findings from Nuclei, ZAP and Metasploit across all scans, with
severity counts and per-host breakdowns.

### Engine page — Nikto

![Nikto engine page](docs/screenshots/engine-nikto.png)

Each engine has its own page in plain language, with a run form and
run history.

A small sample findings export (same demo data) is in
[docs/samples/demo-findings.csv](docs/samples/demo-findings.csv).

## Features

- **Network discovery & inventory** — every host found, with IPs,
  MAC addresses, OS guesses, open ports and services, first/last
  seen. Grouped and paginated inventory that stays usable with
  thousands of hosts, with 23 selectable columns you can show,
  hide and reorder.
- **Port & service explorer** — server-side search, filter and sort
  across all discovered ports, plus a summary grouped by port.
- **Interactive topology** — subnets and hosts as a graph you can
  pan, zoom and click through to a host's detail page.
- **Vulnerability scanning** — staged, plain-language tiers:
  [Nuclei](https://github.com/projectdiscovery/nuclei) templates
  (~14,500), OWASP ZAP web scanning, and Metasploit modules
  (curated catalogue with tier policy), plus default-credential
  checks against common services. Findings carry CVSS scores and
  bands (from the NVD, cached) with clickable NVD links, affected
  software in plain words, and mitigations.
- **More engines** — twelve more, all plain-language staged
  like the rest: theHarvester, Amass, WhatWeb, Nikto, Gobuster,
  ffuf, SNMP, ZMap and Masscan (1.10.0), plus Prowler (cloud
  security checks), massdns and subfinder (1.14.0) for
  subdomain/DNS discovery.
- **Posture scoring** — a per-device and per-network score from
  findings, open ports and exposures, so the riskiest hosts sort
  to the top.
- **Change timeline & rogue-device alerts** — new hosts, new open
  ports, hosts going down, and devices that appear without being
  expected; alerts via email and Telegram.
- **Reports (PDF / CSV)** — report types: inventory, scan,
  scan summary, vulnerability, executive, ports and port-changes,
  in Executive / Senior / Junior tiers with genuinely different
  content per tier (Executive is a 1–2 page summary with no CVE
  IDs by design; Junior is full detail with one CSV row per
  finding/port). Reports can be customised by type, scope, tier,
  sections and severity filter, and scheduled for emailed
  delivery. Senior and Executive reports include charts
  (findings by severity, open ports, posture distribution);
  Executive stays within 1–2 pages.
- **Dashboard, your way** — a customisable dashboard (drag
  widgets, add/remove, per-widget settings) with one tab per
  engine plus a Global tab, and badges showing what changed
  since your last visit.
- **Global search** — one search box across devices, scans,
  findings, ports and reports.
- **WHOIS & DNS intel** — public IPs and domains get WHOIS and
  DNS records (A/AAAA/MX/NS/TXT) in the host detail view.
- **ARP sync** — the ARP table is pulled from the firewall on a
  schedule (or on demand), so new neighbours appear in the
  inventory without a scan; sync runs are listed with per-run
  counts, and old runs are pruned automatically.
- **Scheduled scans & scan profiles** — recurring scans via Celery
  beat, 8 built-in scan profiles, saved target presets, and a
  watchlist of external targets to keep an eye on.
- **Target flexibility** — scan by IP, CIDR, IP range, hostname,
  domain or wildcard (`*.example.com`). Domains and wildcards are
  expanded via Certificate Transparency plus a small wordlist;
  every resolved address is still subject to the scope rules in
  [Security](#security).
- **Roles & access control** — four built-in roles
  (junior / senior / manager / superadmin) with 128 granular
  permissions, plus custom roles you can create, clone and edit.
  Role changes apply immediately. A denied action tells you
  exactly which permission is missing.
- **Authentication** — first-run setup wizard (no default admin,
  no default password), JWT sessions, TOTP two-factor auth with
  backup codes, and RADIUS login with local fallback and
  RADIUS-group → role mapping.
- **NetBox integration** — browse NetBox devices by tag/label and
  scan the ones you select (needs a NetBox URL + API token in
  Settings).
- **Webhooks & API keys** — HMAC-signed webhook deliveries for
  scan completion and other events, plus per-user API keys for
  scripted access. Full API documented at `/docs` (OpenAPI) and
  in [docs/API.md](docs/API.md).
- **External exposure check** — checks which of your ports are
  reachable from the internet.
- **Health & Docker status** — container list and stats
  (read-only, via the Docker socket) on the Health page.
- **Nightly vulnerability-data updates** — Nuclei templates
  refreshed in place, CVE cache warmed from NVD, CISA KEV feed
  pulled (findings matching known-exploited CVEs get a badge),
  Metasploit module cache reloaded and its image tag checked
  against Docker Hub. Runs nightly (03:00 by default); a manual
  "Update now" button lives on the Updates page (superadmin).
- **In-UI upgrades with snapshot / rollback** — apply release
  bundles from the Updates page; every upgrade snapshots the
  database, images and config first, and can be rolled back.
  See [UPGRADER_CONTRACT.md](UPGRADER_CONTRACT.md).
- **Live progress** — scan progress streams to the UI over
  WebSocket; scans can be cancelled, and cancellation actually
  stops the scan.

## Requirements

- **Linux** with **Docker Engine + Compose v2** (`docker compose`).
  Ubuntu 24.04 is the tested platform; other distributions work
  as long as Docker is available (the installer warns on other
  OSes but continues).
- **~10 GB free disk** for images + build cache (the ZAP and
  Metasploit image pulls peak at ~6 GB together).
- **~4 GB RAM** free. The scanner service needs 2 GB on its own
  for a full vulnerability scan.
- Outbound internet for the first image pull/build.
- A user in the `docker` group (or run the installer with `sudo`).

## Quickstart

```bash
git clone https://github.com/moislamm/MosNIC.git MosNIC
cd mosnic
./install.sh
```

What the installer does: checks Docker + Compose v2 (and offers
to install them via apt on Ubuntu/Debian if missing); copies
`.env.example` → `.env` if there is no `.env` yet — it never
overwrites an existing `.env` or touches existing data, so
re-running it is safe; generates `SECRET_KEY`, `ZAP_API_KEY`,
`METASPLOIT_RPC_PASSWORD` and `POSTGRES_PASSWORD` with
`openssl rand -hex 32` wherever `.env` still holds a placeholder,
and keeps `DATABASE_URL` in sync with the generated database
password; generates a self-signed TLS certificate
(`nginx/certs/fullchain.pem` + `privkey.pem`, CN `mosnic.local`)
if none exists, so HTTPS on :8443 works on first boot (an existing
pair is never overwritten); detects the host `docker` group id (`DOCKER_GROUP_ID`);
warns about any MosNIC port already in use; validates the compose
file, builds and starts the stack, waits for postgres + backend to
report healthy, and prints the URLs.

Then:

1. Open the setup wizard URL the installer printed
   (http://&lt;your-server&gt;:8080/setup) and **create your admin
   account**. This is the only way an admin is created — there is
   no default password, and no installer or script creates one.
2. Log in at http://&lt;your-server&gt;:8080/.
3. Add a target (an IP, CIDR, range, hostname, domain or
   wildcard) and run your first scan.

Manual install, if you prefer:

```bash
cp .env.example .env
# Edit .env: replace every CHANGE-ME value (see Configuration below).
docker compose config -q
docker compose up -d --build
docker compose ps
```

Full install guide, ports, first scan, backup/restore, upgrade and
HTTPS: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Architecture

Eleven services, one Docker Compose project (`mosnic`), one bridge
network (`mosnic-net`), named volumes with the legacy `nnic_*`
prefix (kept for compatibility with existing installs).

| Service | Image / build | Host port | Notes |
|---|---|---|---|
| `postgres` | postgres:18-alpine | **5433** → 5432 | App database (`nnic_pgdata`, `nnic_backups`) |
| `redis` | redis:7-alpine | — (internal only) | Celery broker + result backend |
| `backend` | FastAPI (built) | **8001** → 8000 | REST API + WebSocket, JWT auth, RBAC |
| `nmap-scanner` | Celery worker (built) | — | `scans` queue; Nmap + Nuclei + ZAP + Metasploit runners; the **only** service with `cap_add: NET_RAW, NET_ADMIN`; 2 GB memory limit |
| `zap` | zaproxy/zap-bare | — (internal :8090) | OWASP ZAP API daemon, key-authenticated |
| `metasploit` | metasploitframework/metasploit-framework:${MSF_IMAGE_TAG:-6.5.13} | — (internal :55553) | msfrpcd (MessagePack-RPC, password-authenticated) |
| `worker` | Celery worker (built) | — | `reports,notifications` queues (report generation, email/Telegram) |
| `scheduler` | Celery beat (worker image) | — | Scheduled scans, scheduled reports, nightly vulnerability-data updater |
| `upgrader` | Sidecar (built) | — (internal :8899) | Safe upgrades / rollback; mounts `./` and the Docker socket |
| `frontend` | React + Vite + Tailwind (built) | **3001** → 80 | Single-page app |
| `nginx` | nginx:alpine | **8080** → 80, **8443** → 443 | Reverse proxy: `/` → frontend, `/api/`, `/docs`, `/ws/` → backend, `/upgrader/` → upgrader |

MosNIC deliberately avoids the common host ports 80, 443, 3000,
8000 and 5432 so it can share a host with other services. Redis,
the scanner, ZAP and Metasploit have no host ports at all — they
are reachable only inside `mosnic-net`. Nothing runs
`privileged: true`.

```
  browser ──► nginx :8080 ──┬──► frontend :3001 (SPA)
                            ├──► backend :8001 (/api, /docs, /ws)
                            └──► upgrader :8899 (/upgrader)
  backend ──► postgres :5433, redis (internal)
  backend ──► nmap-scanner ──► zap :8090, metasploit :55553 (internal)
  worker/scheduler ──► postgres, redis
```

## Configuration

All settings live in `.env` — see `.env.example` for the full
list with comments. `.env` is git-ignored and must never be
committed. The important variables:

| Variable | Default | Notes |
|---|---|---|
| `POSTGRES_USER` / `POSTGRES_DB` | `nnic` | |
| `POSTGRES_PASSWORD` | `CHANGE-ME` | Generated by `install.sh`; required by compose |
| `POSTGRES_PORT` | `5433` | Direct DB access (psql) |
| `DATABASE_URL` | `postgresql+psycopg2://…` | **Must** use `postgresql+psycopg2://`, never bare `postgresql://` — the psycopg (v3) driver is not in the images and the backend will crash-loop |
| `SECRET_KEY` | `CHANGE-ME` | Generated by `install.sh`; required. Also the JWT signing key — there is no separate `JWT_SECRET_KEY` in the current backend |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | `60` | Token lifetime |
| `CORS_ORIGINS` | `http://localhost:3001,http://localhost:8080` | Direct browser → `:8001` API calls |
| `BACKEND_PORT` / `FRONTEND_PORT` | `8001` / `3001` | |
| `HTTP_PORT` / `HTTPS_PORT` | `8080` / `8443` | |
| `MAX_SCAN_HOSTS` | `1024` | Expanded host-count cap per scan (CIDR/ranges are expanded and de-duplicated before counting) |
| `MAX_CONCURRENT_SCANS` | `3` | Also the scanner Celery concurrency; the backend returns `429` beyond it |
| `DOCKER_GROUP_ID` | (detected) | Host `docker` group id; written by `install.sh` |
| `NUCLEI_UPDATE_TEMPLATES` | `true` | Set `false` for fully offline operation |
| `NUCLEI_TIMEOUT_SECONDS` | `1800` | Hard bound on one Nuclei run |
| `ZAP_API_KEY` | `CHANGE-ME` | Generated by `install.sh`; required |
| `ZAP_TIMEOUT_SECONDS` | `900` | Hard bound on one ZAP target |
| `METASPLOIT_RPC_PASSWORD` | `CHANGE-ME` | Generated by `install.sh`; required |
| `METASPLOIT_RPC_USER` | `msf` | |
| `MSF_IMAGE_TAG` | `6.5.13` | Pinned Metasploit image tag; the nightly updater checks Docker Hub and updates this pin via the upgrader when a newer tag is published |
| `VULN_UPDATE_HOUR` / `VULN_UPDATE_MINUTE` | `3` / `0` | Nightly vulnerability-data updater run time (scheduler restart required to change) |
| `NVD_API_KEY` | (empty) | Optional; authenticated NVD allows 50 req/30 s vs 5 req/30 s unauthenticated. The `nvd_api_key` row in Settings wins over this when set |
| `GITHUB_TOKEN` | (empty) | Optional; lets `nuclei -update-templates` use authenticated GitHub API calls (5,000/hr instead of 60/hr) |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASSWORD` / `SMTP_USE_TLS` / `SMTP_FROM` | `smtp.example.com` / `587` / … | Optional alert channel. SMTP can also be configured in Settings (the settings-table row wins over env). Set a real SMTP host before expecting any email to send |
| `ENVIRONMENT` / `LOG_LEVEL` | `production` / `INFO` | |

Many settings (SMTP, Telegram, report branding, the nightly
update time, scan defaults) can also be changed from the UI in
Settings — the settings-table value wins over the `.env` value
where both exist.

## Security

- **LAN-only by default.** The UI is served on the host's LAN
  address (`http://<your-server>:8080/`). There is no
  port-forwarding or public exposure in this design. For anything
  beyond the trusted LAN, enable TLS on :8443 first (see
  [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) §11) — credentials
  cross the wire on login.
- **No default admin.** The first admin is created only through
  the setup wizard. There is no default password and no script
  creates an admin.
- **Target scope.** You may scan any IP, CIDR, range, hostname,
  domain or wildcard you enter. Two limits always apply:
  loopback (127.0.0.0/8), link-local and multicast addresses are
  always blocked, and each scan is capped at 1024 hosts by
  default (`MAX_SCAN_HOSTS`). Only scan networks you own or are
  authorised to scan.
- **Secrets live only in `.env`** on the host (generated there by
  `./install.sh` with `openssl rand -hex 32`). `.env` is
  git-ignored and never committed; `.env.example` holds only
  `CHANGE-ME` placeholders. Backups (`backups/*.tar.gz`) contain
  a copy of `.env` — treat them as secret material.
- **Least privilege.** Only `nmap-scanner` holds capabilities
  (`NET_RAW` + `NET_ADMIN`, for raw SYN/ICMP probes and OS
  detection). Nothing runs `privileged: true`. The backend's
  Docker-socket access is GET-only (list/inspect/stats, filtered
  to this project's containers) for the Health page. ZAP and
  Metasploit RPC are reachable only inside the Docker network,
  authenticated by generated secrets.
- **TLS.** HTTP on :8080 is the default. HTTPS on :8443 is live
  out of the box: `install.sh` generates a self-signed
  certificate (`nginx/certs/fullchain.pem` + `privkey.pem`, CN
  `mosnic.local`) on first run, and the HTTPS server block in
  `nginx/default.conf` is already enabled — trust it once in the
  browser (the certificate is self-signed, so the browser warns
  on first visit). Replace the pair in `nginx/certs/` with your
  own certificate any time; there is deliberately no redirect
  from HTTP to HTTPS and no HSTS header.
- **Audit.** Scan starts/stops, logins and admin actions are
  recorded in the backend audit log (`GET /api/v1/logs`).
  Container logs are the fallback audit trail
  (`docker compose logs backend nmap-scanner`).

Full detail: [docs/SECURITY.md](docs/SECURITY.md).

## Updates

Two separate mechanisms:

- **Nightly vulnerability-data updater** (03:00 by default,
  `VULN_UPDATE_HOUR`/`VULN_UPDATE_MINUTE`): refreshes Nuclei
  templates in place, reloads the Metasploit module cache and
  checks Docker Hub for a newer Metasploit image tag, warms the
  CVE/CVSS cache from NVD, and pulls the CISA KEV feed. It never
  interrupts a running scan — it defers instead. Status per data
  source (last updated, version/count) is on the Updates page,
  with a superadmin-only manual "Update now" button. Note:
  Metasploit *modules* are not updated in place — a genuinely
  newer image tag triggers a snapshot + recreate of the
  Metasploit service via the upgrader; the UI says so plainly.
- **App upgrades** — in-UI upgrader (Updates page) applies
  release bundles with a snapshot taken first and rollback
  support; see [UPGRADER_CONTRACT.md](UPGRADER_CONTRACT.md).
  Command-line equivalent: `./scripts/update.sh` (backup →
  pull → rebuild → migrate → health check), with rollback via
  `./scripts/restore.sh backups/mosnic-backup-<ts>.tar.gz`.

## Operations

```bash
docker compose ps                  # service states
docker compose logs -f backend     # follow backend logs
docker compose logs -f nmap-scanner
./scripts/healthcheck.sh           # nginx :8080, backend :8001/health, postgres :5433
docker compose restart backend     # restart one service
docker compose up -d --build       # rebuild after a code change
./scripts/backup.sh                # full backup (pg_dump + reports + config); newest 7 kept
./scripts/backup.sh --db-only      # database dump only
./scripts/restore.sh backups/mosnic-backup-<ts>.tar.gz   # asks for RESTORE confirmation
./scripts/update.sh                # backup -> pull -> rebuild -> migrate
./scripts/uninstall.sh             # down -v; keeps ./backups unless --delete-backups
```

Disk hygiene: `docker image prune -f` removes dangling images;
`docker builder prune -af` reclaims build cache.

## Docs

| Doc | Contents |
|---|---|
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Full install, ports, env vars, first login, first scan, backup/restore, upgrade, HTTPS |
| [docs/SECURITY.md](docs/SECURITY.md) | Target scope, RBAC, secrets, least privilege |
| [docs/API.md](docs/API.md) | Endpoint contract (verify against live `/openapi.json`) |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Postgres 18 PGDATA, psycopg2 driver, kombu/redis, healthcheck `::1`, disk space, port clashes |
| [UPGRADER_CONTRACT.md](UPGRADER_CONTRACT.md) | Upgrader/snapshot/rollback contract |

## Contributing

Issues and pull requests are welcome. Please:

- Keep the GUI free of engine jargon (plain-language labels for
  scan types and findings).
- Add or update tests with behaviour changes (`tests/` is a
  pytest suite; run it before submitting).
- Never commit secrets, real scan data, or personal information.
  `.env`, `backups/`, `snapshots/`, `releases/` and `nginx/certs/`
  are git-ignored for exactly that reason.
- Note any database migration (Alembic) and whether it is
  reversible — the upgrader refuses bundles it cannot roll back.

## License

MosNIC is released under the MIT License — see
[LICENSE](LICENSE).
