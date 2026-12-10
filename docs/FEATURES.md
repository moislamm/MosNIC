# MosNIC — Features beyond scanning

MosNIC 1.38.0 is more than a scanner. This page covers the
ingest and monitoring features that need a sender or exporter
pointed at MosNIC, plus the in-app help. For Deep Discovery
(SNMP/WMI/SSH/neighbours/firewall discovery) see
[DEEP_DISCOVERY.md](DEEP_DISCOVERY.md); for ports and install
see [DEPLOYMENT.md](DEPLOYMENT.md).

## Syslog ingest

MosNIC runs a syslog receiver (the `mosnic-syslog` service)
that collects logs from your own devices into per-minute
rollups. Raw logs are not kept past a day; what stays is the
rollup — how many messages, from where, about what — with
overview, sources, events, alerts and ownership-review views
in the UI.

- **Ports:** send to **`<host>:5514`** over UDP or TCP, or
  **`<host>:6514`** for syslog over TLS. (The receiver listens
  on 514 inside its container; 5514 is the published host
  port — senders must target 5514, not 514.)
- **Bind address:** the receiver listens on all interfaces by
  default. Set `HOST_LAN_IP` in `.env` to your LAN address to
  restrict it to that interface, and restart the stack.
  `SYSLOG_HOSTNAME` (default `mosnic`) is the hostname stamped
  on received messages.
- **Sender setup:** add a source in the UI (Syslog ingest →
  Sources: name, kind, sender address/CIDR, protocol), then
  point the device's syslog target at `<host>:5514` (or 6514
  for TLS). Messages from senders that do not match a
  configured source are not accepted as that source.
- MosNIC can also stream its own events **out** to a SIEM as
  syslog (the separate Syslog / SIEM page).

## Traffic analysis (NetFlow / sFlow / IPFIX)

The Traffic page analyses flow records from your exporters:
5-minute rollups of top talkers, applications and domains,
unidentified devices, and collectors. Raw flow records are a
bounded ring (7 days / 1,000,000 rows); the page shows
rollups, not raw records.

- **Collector ports (UDP, all interfaces):** **2055** for
  NetFlow v5/v9, **6343** for sFlow, **4739** for IPFIX.
- **Exporter setup:** switch Traffic on in
  **Settings → Traffic (NetFlow)**, then point your exporter
  (for example OPNsense softflowd, a switch, or any
  NetFlow/sFlow/IPFIX exporter) at `<host>` on the matching
  port. While the toggle is off, nothing is collected.
- Flows enrich the topology as "observed traffic" only — a
  flow never creates a device or upgrades a link. Addresses
  seen in traffic but not in the inventory are listed as
  unidentified devices for review; nothing is added
  automatically.
- Threat-feed (IOC) matching on flows only happens when
  threat intelligence itself is switched on in Settings.

## Config drift

Config drift watches network-device configurations for
changes since an approved baseline. MosNIC collects device
configs **read-only** — no write login, and no config is ever
pushed back to a device — compares each copy with the
baseline, and lists every difference as a finding.

- **Switch it on** in **Settings → Config drift**; while it is
  off, no configs are collected.
- **Baselines** are seeded from each device's own config with
  your approval. Approving a change updates the baseline in
  MosNIC only (manager/superadmin); dismissing a finding
  leaves the baseline untouched.
- **Schedule:** collection runs nightly at **03:30** by
  default, and can also be triggered per device from the UI.
- Credentials for collectors live in
  **Settings → Credentials**, like every other engine's.

## In-app help guides

Every page has a built-in help guide, and the **Help** page
(`/help`) indexes them all in one place. The guides are the
most detailed operator documentation MosNIC ships — start
there for per-engine setup, how to read results, and common
problems. These docs ([DEPLOYMENT.md](DEPLOYMENT.md),
[SECURITY.md](SECURITY.md), [API.md](API.md),
[DEEP_DISCOVERY.md](DEEP_DISCOVERY.md),
[TROUBLESHOOTING.md](TROUBLESHOOTING.md)) cover install,
security posture and the API; day-to-day feature use lives in
the in-app Help.

## Master Scan, firewall, NetExec, BloodHound, traceroute

Master Scan stages several engines in one orchestrated run.
The firewall engine collects read-only from twelve families
(OPNsense, Palo Alto PAN-OS, Fortinet FortiOS, Cisco ASA,
Cisco FTD, Juniper SRX, Check Point, Sophos, SonicWall,
WatchGuard, Meraki MX, pfSense), fingerprint-first: a vendor
mismatch is recorded, never collected under. NetExec runs
authenticated Windows/SMB checks in Check / Prove / Full
tiers. BloodHound CE analyses AD attack paths using
internal-only services. Nuclei Full is an opt-in
full-template run. Traceroute offers probe types, Paris
mode, run comparison and a geographic hop map. All of these
are off by default; enable them in Settings and supply your
own credentials/targets. Vendor and Windows collectors
beyond OPNsense are harness-tested — validate against your
own lab before relying on them.

## NetBox write-back and CVE watch

Write-back pushes discovered devices into NetBox
review-first: approve the diff before anything is written,
with per-run site selection, slug overrides, object filters,
scan-IP scope and scheduled runs (off by default). CVE watch
follows advisories for the vendors/technologies you select,
with advanced filters, saved defaults and a header ticker.

## Authentication: TACACS+ client and Entra ID

Logins can use RADIUS, TACACS+ (PAP/ASCII; no CHAP) and
Microsoft Entra ID SSO (OIDC + PKCE, group→role, JIT users),
in RADIUS → TACACS+ → local order with local fall-through.
All off by default; Entra needs an app registration and the
HTTPS base URL.

## RADIUS and TACACS+ servers

MosNIC can run managed FreeRADIUS (compose profile
`radius`, UDP 1812/1813) and tac_plus-ng (profile `tacacs`,
TCP 49): users, groups, clients, policies, config versions
and accounting, with masked/write-only secrets. Both are
off by default and publish no listener until you start the
profile. Bind `HOST_LAN_IP` to your LAN address, never
WAN-forward them, and keep a local break-glass admin on
every network device.
