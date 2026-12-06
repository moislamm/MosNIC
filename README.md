# MosNIC — Mo's Network Intelligence Centre

<img src="frontend/public/mo-icon.png" alt="Mo" width="128" />

MosNIC turns network scanning into a living inventory: discover the
devices on your networks, map their open ports and services, check
them for known vulnerabilities, score the posture of each device,
collect their logs and traffic flows, watch their configurations for
drift, and report on it all — from a web UI, on your own hardware.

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

> Current version: **1.30.10**.

## What's new — update since 1.17.17

If you last looked at MosNIC at 1.17.17, a lot has landed since.
The headline changes, in the order they arrived:

- **Syslog ingest (1.18–1.19)** — MosNIC now *receives* logs as
  well as sending them. A dedicated receiver service collects
  syslog from your own devices (UDP/TCP on host port 5514, TLS on
  6514), rolls it up by the minute, and keeps raw messages for no
  more than a day. The Syslog ingest page covers sources, events,
  alerts and ownership reviews, with filtering across the event
  rollups. Source kinds cover OPNsense, pfSense, Suricata, Unbound
  and generic senders, plus enterprise vendor formats: Cisco IOS /
  NX-OS / ASA, Palo Alto, FortiGate, Juniper, Check Point, Sophos,
  Meraki, Aruba, VMware, Windows and Linux (CEF and JSON formats
  are recognised too). Outbound syslog/SIEM streaming from earlier
  releases is still there.
- **Per-user scan visibility (1.21)** — users see their own scans
  and runs; findings follow the visibility of the scan that
  produced them. Superadmins still see everything.
- **Date filters (1.22)** — scan history and related lists can be
  narrowed to a date range instead of scrolling everything.
- **Threat intelligence — MISP light IOC feeds (1.23)** — MosNIC
  can download public indicator feeds (CIRCL OSINT, botvrij.eu
  OSINT and the Spamhaus DROP list) and match them locally against
  what it sees in logs and traffic. It is a light consumer, not a
  MISP server: nothing about your network is sent to a feed
  provider, matching happens on your hardware, and known-benign
  warning lists suppress false positives. Off by default; enable
  it in Settings.
- **Dashboard UX (1.24, 1.26)** — visible drag-to-arrange widgets
  with mouse resize, display modes, adjustable text and KPI sizes,
  and columns-per-page control, on top of the existing per-engine
  dashboard tabs.
- **Settings UX (1.25)** — collapsible sections and a filter box
  to find a setting quickly, instead of one long page.
- **Report branding templates (1.26)** — up to three branding
  templates (the Default plus two of your own), each with its own
  logo, organisation name, header/footer text, accent colour and
  per-report-type section choices. A report keeps the template it
  was generated with.
- **Deep Discovery (1.27)** — Netdisco-class discovery built into
  MosNIC: neighbours (CDP/LLDP), WMI/WinRM for Windows, LAN sweep,
  mDNS/SSDP, banner grabbing, flow observation, firewall
  (OPNsense) discovery and SNMP, cross-checked into one device
  record. Every field carries provenance (which engine supplied
  it, with what confidence), and disagreements land in a
  Correlation queue for a human decision — nothing is silently
  overwritten and devices are never auto-merged. Topology gained
  combined / L2 / L3 views with confirmed, inferred and observed
  links drawn differently. See
  [docs/DEEP_DISCOVERY.md](docs/DEEP_DISCOVERY.md).
- **Authenticated deep scan & patch tracking (1.28)** — a
  read-only SSH collector inventories Linux hosts (packages,
  services, configs) alongside WMI for Windows, and version
  signals from SSH/WMI/SNMP/banner sources are matched against
  NVD advisories (with distro-tracker data for backported fixes)
  to show which devices are behind on updates and which CVE makes
  it urgent. No version signal means "unknown", never "ok".
- **Config drift (1.29)** — read-only collection of network-gear
  configurations (collector models for common switch, firewall,
  router and wireless-controller families, plus cloud network
  config), compared nightly against an approved baseline you seed
  from each device's own config. Differences are listed as
  findings in plain words. No write logins, and no config is ever
  pushed back to a device.
- **Unification (1.30.0–1.30.3)** — one consistent product across
  engines: an engine that is switched off stays visible in the
  navigation, greyed out with an "Off" badge, instead of
  vanishing; Deep Discovery is a single dashboard tab; all engine
  credentials live in one Credentials home in Settings (scoped
  run-form → device → group → engine → global, most specific
  wins); executive reports roll up recommendations, summary,
  risks, changes, log ingest, config drift, patch and flow
  summaries by default; and the flow listener auto-resumes after
  a restart, with a staleness warning when no records have
  arrived for a while.
- **Help guides (1.30.4)** — 61 built-in guides, one per page,
  each in five sections (what it does, what it needs, how to run
  it, reading the results, common problems), linked from the page
  itself and indexed on the Help page.
- **NetFlow traffic analysis (1.30.5–1.30.8)** — a Traffic page
  over NetFlow / sFlow / IPFIX exporters (UDP 2055 / 6343 /
  4739): flows rolled up every five minutes into top talkers,
  applications, domains, unidentified devices and collectors,
  with domains joined from DNS/SNI evidence in the syslog
  rollups and optional IOC matching against the threat feeds.
  Raw flow records are a bounded ring; the page shows rollups,
  never raw records. Off by default; one toggle in Settings owns
  both the listener and the aggregator.
- **Memory hardening (1.30.9)** — the backend's threat-feed cache
  is now stored in a compact form, the syslog and traffic
  aggregators process their backlogs in bounded chunks, saved-log
  imports stream instead of loading whole files, and a
  superadmin-only process-metrics endpoint reports the backend's
  memory shape. Large feeds and busy receivers no longer need a
  bigger memory cap to stay up.
- **Diagnostics fix (1.30.10)** — process-metrics now estimates
  the threat-feed cache size structurally instead of traversing
  roughly 130,000 records on every call, so checking backend
  memory no longer inflates the process being measured. Snapshot
  and release artefacts are also excluded from Docker build
  contexts.

Everything from 1.17.17 and earlier — inventory, vulnerability
scanning, posture scoring, reports, roles, scheduled scans and
the rest — is still there; see [Features](#features).

## Screenshots

All screenshots below were taken in **dark mode** against **demo
data** — fake hosts on the documentation IP range
`203.0.113.0/24` with `*.corp.example` hostnames, a fake admin
account, and public CVE findings. No real network, device, or
person is shown.

### Dashboard

![Dashboard](docs/screenshots/dashboard.png)

Customisable dashboard with Global and Deep Discovery tabs, KPIs,
a network posture score, vulnerability summary, and charts.

### Inventory

![Inventory](docs/screenshots/inventory.png)

Discovered hosts and devices, with selectable columns, asset
classes, and a per-device posture score.

### Deep Discovery

![Deep Discovery](docs/screenshots/deep-discovery.png)

The Deep Discovery dashboard tab: patch status, config drift,
syslog ingest and flow widgets in one place.

### Traffic

![Traffic](docs/screenshots/traffic.png)

NetFlow / sFlow / IPFIX traffic rolled up into top talkers,
applications and domains.

### Syslog ingest

![Syslog ingest](docs/screenshots/syslog-ingest.png)

Syslog collected from your own devices, rolled up by the minute,
with sources, events and alerts.

### Reports

![Reports](docs/screenshots/reports.png)

Generate and download network reports (PDF/CSV).

![Report detail](docs/screenshots/report-detail.png)

A report with charts and findings in detail.

### Vulnerabilities

![Vulnerabilities](docs/screenshots/vulnerabilities.png)

Findings across all scans, with severity counts and per-host
breakdowns.

### Help

![Help](docs/screenshots/help.png)

Built-in help guides, one per page.

### Settings

![Settings](docs/screenshots/settings.png)

Settings with collapsible sections, a filter to find options
quickly, appearance themes, and the one Credentials home.

A small sample findings export (same demo data) is in
[docs/samples/demo-findings.csv](docs/samples/demo-findings.csv).

## Features

- **Network discovery & inventory** — every host found, with IPs,
  MAC addresses, OS guesses, open ports and services, first/last
  seen. Grouped and paginated inventory that stays usable with
  thousands of hosts, with selectable columns you can show, hide
  and reorder.
- **Deep Discovery** — neighbours (CDP/LLDP), WMI/WinRM, SSH,
  LAN sweep, mDNS/SSDP, banner, flow, firewall and SNMP evidence
  cross-checked into one device record with per-field provenance
  and a Correlation queue for conflicts. See
  [docs/DEEP_DISCOVERY.md](docs/DEEP_DISCOVERY.md).
- **Port & service explorer** — server-side search, filter and sort
  across all discovered ports, plus a summary grouped by port.
- **Interactive topology** — subnets and hosts as a graph you can
  pan, zoom and click through to a host's detail page, with
  combined / L2 / L3 views and confirmed / inferred / observed
  links.
- **Vulnerability scanning** — staged, plain-language tiers:
  [Nuclei](https://github.com/projectdiscovery/nuclei) templates
  (~14,500), OWASP ZAP web scanning, and Metasploit modules
  (curated catalogue with tier policy), plus default-credential
  checks against common services. Findings carry CVSS scores and
  bands (from the NVD, cached) with clickable NVD links, affected
  software in plain words, and mitigations.
- **More engines** — twelve more, all plain-language staged
  like the rest: theHarvester, Amass, WhatWeb, Nikto, Gobuster,
  ffuf, SNMP, ZMap and Masscan, plus Prowler (cloud
  security checks), massdns and subfinder for
  subdomain/DNS discovery.
- **Authenticated deep scan & patch tracking** — read-only SSH
  (Linux) and WMI (Windows) inventory, matched against NVD and
  distro-tracker data to show which devices are behind on
  updates. Silence is "unknown", never "ok".
- **Config drift** — read-only config collection from network
  gear, compared nightly against your approved baselines;
  differences listed as findings. Nothing is ever pushed back.
- **Syslog ingest & SIEM streaming** — receive syslog from your
  own devices (enterprise vendor formats included), rolled up by
  the minute with event filtering, alerts and ownership reviews;
  and/or stream MosNIC events out to your SIEM.
- **Traffic analysis** — NetFlow / sFlow / IPFIX flows rolled up
  every five minutes: top talkers, applications, domains,
  unidentified devices and collectors.
- **Threat intelligence** — optional MISP-format IOC feeds
  (CIRCL, botvrij.eu, Spamhaus DROP) matched locally against logs
  and traffic; nothing about your network leaves the box.
- **Posture scoring** — a per-device and per-network score from
  findings, open ports and exposures, so the riskiest hosts sort
  to the top.
- **Change timeline & rogue-device alerts** — new hosts, new open
  ports, hosts going down, and devices that appear without being
  expected; alerts via email and Telegram.
- **Reports (PDF / CSV)** — report types: inventory, scan,
  scan summary, vulnerability, executive, ports and port-changes,
  in Executive / Senior / Junior tiers with genuinely different
  content per tier (Executive is a summary with no CVE
  IDs by design; Junior is full detail with one CSV row per
  finding/port). Reports can be customised by type, scope, tier,
  sections and severity filter, branded with one of up to three
  branding templates, and scheduled for emailed delivery.
  Executive reports roll up log ingest, config drift, patch and
  flow summaries alongside recommendations, risks and changes.
- **Dashboard, your way** — a customisable dashboard (drag and
  resize widgets, add/remove, per-widget settings, display modes
  and text/KPI sizes) with one tab per engine plus Global and
  Deep Discovery tabs, and badges showing what changed since
  your last visit.
- **Help guides** — 61 built-in guides, one per page, in five
  plain-language sections each.
- **Global search** — one search box across devices, scans,
  findings, ports and reports.
- **Date filters & per-user visibility** — lists narrow by date
  range, and users see their own scans and runs (superadmins see
  all).
- **WHOIS & DNS intel** — public IPs and domains get WHOIS and
  DNS records (A/AAAA/MX/NS/TXT) in the host detail view.
- **ARP sync** — the ARP table is pulled from the firewall on a
  schedule (or on demand), so new neighbours appear in the
  inventory without a scan; sync runs are listed with per-run
  counts, and old runs are pruned automatically.
- **Scheduled scans & scan profiles** — recurring scans via Celery
  beat, built-in scan profiles, saved target presets, and a
  watchlist of external targets to keep an eye on.
- **Target flexibility** — scan by IP, CIDR, IP range, hostname,
  domain or wildcard (`*.example.com`). Domains and wildcards are
  expanded via Certificate Transparency plus a small wordlist;
  every resolved address is still subject to the scope rules in
  [Security](#security).
- **Roles & access control** — four built-in roles
  (junior / senior / manager / superadmin) with 212 granular
  permissions, plus custom roles you can create, clone and edit.
  Role changes apply immediately. A denied action tells you
  exactly which permission is missing. Engines that are switched
  off stay visible in the navigation, greyed out, rather than
  disappearing.
- **Authentication** — first-run setup wizard (no default admin,
  no default password), JWT sessions, TOTP two-factor auth with
  backup codes, and RADIUS login with local fallback and
  RADIUS-group → role mapping.
- **One credentials home** — engine and discovery credentials
  live in Settings → Credentials, encrypted and masked on read,
  scoped run-form → device → group → engine → global.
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
git clone https://github.com/moislamm/MosNIC.git mosnic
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

Optional extras are switched on in Settings when you want them:
syslog ingest (point your devices at host port 5514 — the
receiver binds to all interfaces by default; set `HOST_LAN_IP`
in `.env` to the host's LAN address to restrict it to the LAN), traffic analysis (point a
NetFlow / sFlow / IPFIX exporter at UDP 2055 / 6343 / 4739),
threat-intelligence feeds, Deep Discovery methods, patch
tracking and config drift. Each has a help guide on its page.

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

Twelve services, one Docker Compose project (`mosnic`), one bridge
network (`mosnic-net`), named volumes with the legacy `nnic_*`
prefix (kept for compatibility with existing installs).

| Service | Image / build | Host port | Notes |
|---|---|---|---|
| `postgres` | postgres:18-alpine | **5433** → 5432 | App database (`nnic_pgdata`, `nnic_backups`) |
| `redis` | redis:7-alpine | — (internal only) | Celery broker + result backend |
| `backend` | FastAPI (built) | **8001** → 8000 | REST API + WebSocket, JWT auth, RBAC |
| `nmap-scanner` | Celery worker (built) | **2055, 6343, 4739** (UDP) | `scans` queue; Nmap + Nuclei + ZAP + Metasploit runners and the NetFlow/sFlow/IPFIX listener; the **only** service with `cap_add: NET_RAW, NET_ADMIN`; 2 GB memory limit |
| `zap` | zaproxy/zap-bare | — (internal :8090) | OWASP ZAP API daemon, key-authenticated |
| `metasploit` | metasploitframework/metasploit-framework:${MSF_IMAGE_TAG:-6.5.13} | — (internal :55553) | msfrpcd (MessagePack-RPC, password-authenticated) |
| `worker` | Celery worker (built) | — | `reports,notifications` queues (report generation, email/Telegram) |
| `scheduler` | Celery beat (worker image) | — | Scheduled scans, scheduled reports, nightly vulnerability-data updater, nightly config-drift collection |
| `upgrader` | Sidecar (built) | — (internal :8899) | Safe upgrades / rollback; mounts `./` and the Docker socket |
| `frontend` | React + Vite + Tailwind (built) | **3001** → 80 | Single-page app |
| `nginx` | nginx:alpine | **8080** → 80, **8443** → 443 | Reverse proxy: `/` → frontend, `/api/`, `/docs`, `/ws/` → backend, `/upgrader/` → upgrader |
| `mosnic-syslog` | rsyslog receiver (built) | **5514** → 514 (UDP+TCP), **6514** → 6514 (TLS) | Syslog ingest receiver; writes rollups straight to Postgres; ports bind to `${HOST_LAN_IP}` (default `0.0.0.0`, all interfaces; set it to your LAN address to restrict) |

MosNIC deliberately avoids the common host ports 80, 443, 3000,
8000 and 5432 so it can share a host with other services. Redis,
ZAP and Metasploit have no host ports at all — they
are reachable only inside `mosnic-net`. The scanner's UDP flow
ports and the syslog receiver's ports are the deliberate
exceptions: your exporters and devices send to them. Nothing runs
`privileged: true`.

```
  browser ──► nginx :8080 ──┬──► frontend :3001 (SPA)
                            ├──► backend :8001 (/api, /docs, /ws)
                            └──► upgrader :8899 (/upgrader)
  devices ──► mosnic-syslog :5514/:6514 ──► postgres
  exporters ──► nmap-scanner :2055/:6343/:4739 (UDP flows)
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
| `DATABASE_URL` | built from `POSTGRES_*` | Kept in sync by `install.sh`; compose builds the service URLs from the `POSTGRES_*` values |
| `SECRET_KEY` | `CHANGE-ME` | Generated by `install.sh`; required. Also the JWT signing key — there is no separate `JWT_SECRET_KEY` in the current backend |
| `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` | `60` | Token lifetime |
| `CORS_ORIGINS` | `http://localhost:3001,http://localhost:8080` | Direct browser → `:8001` API calls |
| `BACKEND_PORT` / `FRONTEND_PORT` | `8001` / `3001` | |
| `HTTP_PORT` / `HTTPS_PORT` | `8080` / `8443` | |
| `HOST_LAN_IP` | `0.0.0.0` | Address the syslog receiver binds to (5514/6514). The default listens on all interfaces; set it to the host's LAN address to restrict the receiver to the LAN |
| `MAX_SCAN_HOSTS` | `1024` | Expanded host-count cap per scan (CIDR/ranges are expanded and de-duplicated before counting). Note: compose does not pass this into the containers — in the compose deployment the cap is the Settings `max_scan_hosts` value |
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
| `CONFIG_DRIFT_HOUR` / `CONFIG_DRIFT_MINUTE` | `3` / `30` | Nightly config-drift collection run time. Note: compose does not pass these into the containers, so collection stays at 03:30 in the compose deployment |
| `NVD_API_KEY` | (empty) | Optional; authenticated NVD allows 50 req/30 s vs 5 req/30 s unauthenticated. The `nvd_api_key` row in Settings wins over this when set |
| `GITHUB_TOKEN` | (empty) | Optional; lets `nuclei -update-templates` use authenticated GitHub API calls (5,000/hr instead of 60/hr) |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASSWORD` / `SMTP_USE_TLS` / `SMTP_FROM` | `smtp.example.com` / `587` / … | Optional alert channel. SMTP can also be configured in Settings (the settings-table row wins over env). Set a real SMTP host before expecting any email to send |
| `ENVIRONMENT` / `LOG_LEVEL` | `production` / `INFO` | |

Many settings (SMTP, Telegram, report branding, the nightly
update time, scan defaults, and the on/off toggles for syslog
ingest, traffic analysis, threat feeds, Deep Discovery, patch
tracking and config drift) can also be changed from the UI in
Settings — the settings-table value wins over the `.env` value
where both exist. Engine credentials live in
Settings → Credentials.

## Security

- **Keep it on a trusted network.** Published ports bind to all
  host interfaces by default (nginx 8080/8443, frontend 3001,
  backend 8001, postgres 5433, syslog 5514/6514, flow UDP
  2055/6343/4739), so firewall the host: MosNIC is designed for
  your LAN, not the public internet, and there is no
  port-forwarding in this design. Set `HOST_LAN_IP` to restrict
  the syslog receiver to the LAN address. For anything beyond
  the trusted LAN, use TLS on :8443 (see
  [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)) — credentials cross
  the wire on login.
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
  a copy of `.env` — treat them as secret material. Engine
  credentials entered in the UI are stored encrypted, masked on
  read, and every use is audit-logged.
- **Least privilege.** Only `nmap-scanner` holds capabilities
  (`NET_RAW` + `NET_ADMIN`, for raw SYN/ICMP probes and OS
  detection). Nothing runs `privileged: true`. The backend's
  Docker-socket access is GET-only (list/inspect/stats, filtered
  to this project's containers) for the Health page. ZAP and
  Metasploit RPC are reachable only inside the Docker network,
  authenticated by generated secrets. Discovery, patch and
  config-drift collection are read-only: MosNIC never writes to
  a device or pushes a configuration back.
- **Threat feeds are download-only.** Indicator feeds are fetched
  and matched locally; nothing about your network is sent to a
  feed provider.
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
  Config-drift collection runs nightly too (03:30 by default,
  `CONFIG_DRIFT_HOUR`/`CONFIG_DRIFT_MINUTE`) when enabled.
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
| [docs/DEEP_DISCOVERY.md](docs/DEEP_DISCOVERY.md) | Deep Discovery operator guide: credentials, topology views, correlation |
| [docs/FEATURES.md](docs/FEATURES.md) | Syslog ingest, NetFlow traffic analysis, config drift, in-app help guides |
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
