# Deep Discovery — operator guide (MosNIC 1.30.10)

Deep Discovery finds what is really on the network — switches, routers, access points, printers,
Windows hosts, firewalls — and cross-checks every engine's evidence into one device record.
It is built into MosNIC: same login, same roles, same reports, same audit trail.

## Adding credentials (least privilege)

Credentials live in **Settings → Credentials** (the one credentials home; the vault). Secrets are encrypted,
masked on read (`********`), never logged, never shown in full, and every use is audit-logged.
One Windows credential covers DCOM, WinRM and PowerShell remoting.

| Method | Minimum rights |
|---|---|
| SNMP v1/v2c | A read-only community string. Never leave `public`/`private` on a device — a host answering with a default community is a high-severity finding. |
| SNMP v3 | A v3 user with a read-only view (noAuthNoPriv, authNoPriv or authPriv; MD5/SHA auth, DES/3DES/AES priv). The user, protocols, security level, context and engine ID are stored; the passwords live only in the vault. |
| WMI / WinRM | A domain account in **no admin group**, or a local account with remote WMI rights only. WinRM: a non-admin Remote Management Users member. |
| Firewall API (OPNsense) | A read-only API key + secret for the OPNsense API. MosNIC never writes to the firewall. |
| SSH | A read-only login on the target (key or password from the vault) for the authenticated SSH collector — it reads version/config facts over SSH and never changes anything on the device. |

**Test button:** each credential row has Test — it tries the credential against its target and
reports success/failure and what it could read, without revealing the secret. A credential can
be replaced in place (same name, new secret); runs already in flight keep the old value.

## Reading the topology: L2 vs L3

Switch views at the top of the **Topology** page: **Combined** (default), **L2** or **L3**.

- **L2** — switches, hosts, APs. Edges from MAC/FDB tables + CDP/LLDP neighbours; VLAN shown as
  edge label / filter; STP root and blocked ports marked; port-channels bundled.
- **L3** — devices + subnet nodes. Device→subnet membership, gateway links, routes, ARP bindings,
  OSPF/BGP links, VRFs. Subnet nodes come from device routes and interface masks — never a
  hardcoded /24.
- **Combined** — both, with the legend below.

### The legend — confirmed / inferred / observed

| Line | Meaning | Basis |
|---|---|---|
| Solid | **Confirmed** | CDP/LLDP advertisement, or an FDB entry (a device MAC on a specific switch port). |
| Dashed, muted | **Inferred** | Same subnet + ARP binding only — no neighbour/FDB evidence. |
| Dotted | **Observed** | Flow record only. Never upgrades a link, never creates a device. |

Nothing is silently upgraded: an inferred link never becomes confirmed because a flow was seen.
Click a device for its detail page; click a link for the evidence behind it (the neighbour row,
FDB row or flow summary that produced it). Hover (or keyboard-focus, or tap) a node for live
data — hostname, IPs, MAC, vendor/model, switch/port, VLANs, neighbours, status, last seen.
No secrets ever appear in a tooltip.

### Expand in place

Double-click a node — or use the **Expand** button on the selected node's panel — to open it
out inside the graph, hop by hop to the endpoint:

- Firewall → zones (WAN / LAN / DMZ / per-VLAN) + interfaces + VPN tunnels as links to peers.
- Switch → ports + the devices on each port. Router → interfaces + routes + connected subnets.
- Access point → clients. Subnet node → the devices in that subnet.
- Endpoint → the UI says plainly **"endpoint — nothing further"**.

The breadcrumb above the graph shows the expansion path; clicking a step collapses everything
below it. **Expand to endpoint** follows the first confirmed path — if several exist it offers
the choice, never guesses. Expanded nodes are real graph nodes with the same honesty, icons,
tooltips and click-through. Expanded state is session-only and resets on reload. The 200-node
cap still applies: expanding past it shows only the requested branch, with a plain notice.

## Scheduling discovery + polling

- **One-off runs:** each method's page under **Deep Discovery** (Neighbours, WMI, SSH, LAN sweep,
  mDNS/SSDP, Banner, Flow, Firewall, SNMP). The run form shows its options; the SNMP page has
  a **MIB groups** tab (all groups on by default).
- **Polling:** **Settings → Discovery polling**. Off by default. When on, the seed targets are
  re-polled every N minutes (default 5), snapshots are stored, and one change row is written
  per difference. Firewall polling is hourly (rules change rarely).
- **"Timeout: No Response"** is a completed run with 0 results for that host — never an error,
  never a finding. A host that answers no transport says so plainly, with the reason in plain words.
- **Empty is a visibility note, never proof of absence.** ARP sweeps, CDP/LLDP raw capture and
  mDNS/SSDP cannot reach the home LAN from the scanner container; without the host capture
  helper the UI says so ("raw capture not installed — neighbours come from SNMP only") and
  never fakes results from another source.
- **Related pages:** syslog ingest, traffic (NetFlow) analysis and config drift have their
  own pages and are summarised in [FEATURES.md](FEATURES.md); per-page guidance is in the
  in-app **Help**.

## Reading the change timeline

**Timeline** and each device's **Changes** tab list poll-confirmed changes: new device, device
disappeared (not seen for 3 polls, never one missed poll), port up/down, VLAN change, neighbour
change, firmware/software change, interface speed/duplex change, firewall rule added/removed/
changed, NAT change, VPN tunnel down, HA failover, correlation conflict opened. Traps and flow
anomalies may *suggest* a change, but a change is only recorded when a poll confirms it.
Changes can be acknowledged; acknowledged changes stay visible but stop alerting.

## Correlation — provenance and resolving a conflict

Every field value carries provenance: which engine supplied it, with what confidence
(high = the device itself via an authenticated/read-only channel; medium = an infrastructure
table; low = inferred/banner/flow) and when it was last seen. The device page shows the source
next to each field ("OS — from WMI", "MAC — from SNMP").

When sources disagree, the stored value follows the precedence
WMI > SNMP > CDP/LLDP > ARP/FDB/DHCP/DNS > Nmap > sweep > banner > flow — and the disagreement
becomes an open row in **Deep Discovery → Correlation**. **Nothing auto-resolves**, not even
DHCP churn. Each row shows the device, the field, every source's value with confidence and
timestamp, and the stored value. Your actions:

- **Accept new** — the stored value becomes the new value; the old value stays in provenance.
- **Keep old** — the stored value stays; the new evidence is marked superseded, not deleted.
- **Merge devices** — `duplicate_device` only, with a typed MERGE confirmation; the merge is
  audit-logged. Devices are never auto-merged.
- **Dismiss** — with a reason, audit-logged. Both values stay in provenance.

The device page shows an **"Open conflicts (n)"** banner linking to the queue.

## Picking a theme + icon set

**My settings → Appearance** (or **System settings → Appearance**): your theme and topology
icon set — yours only, never another user's.

- **Themes:** MosNIC (current, default — exactly as today), Midnight teal, Daylight,
  Graphite violet. Switching changes shared colours only; no page is restyled. If a theme
  fails to load, MosNIC falls back to the current theme.
- **Icon sets:** Standard/generic (default), Cisco stencils, Graphic/photo-style. Mapping is
  by device type/vendor/model, not per device. A device with no matching stencil falls back
  to the standard generic icon for its type — never blank, never a wrong vendor's stencil.

## The OPNsense firewall — what MosNIC will and will not do

- **Will:** fingerprint the firewall first (never trust the user's word alone); read rules,
  NAT, objects and VPN tunnels via the read-only API, then SNMP, then read-only SSH; flag
  any-any rules, management ports open from WAN, shadowed/duplicate rules, rules with 0 hits
  in 30/90 days, rules with logging off, NAT rules with no matching firewall rule, and VPN
  tunnels down — each as a finding with a link to the exact rule.
- **Will not:** push, edit, delete or reorder a rule, ever, in this release. OPNsense only
  in v1 — other vendors are a future list, not a setting.
- **Who sees what:** rule/NAT/VPN contents are senior/manager/superadmin only
  (`firewall.rules`). Junior sees only that a firewall exists, its interfaces and up/down
  status. Every firewall credential use and every rule view/export is audit-logged.
- **Credential:** an OPNsense API key + secret on a read-only role, in the vault
  (§ Adding credentials). Firewall API discovery requires an OPNsense API key + secret
  supplied by the operator; SNMP interface/route discovery works without it.
