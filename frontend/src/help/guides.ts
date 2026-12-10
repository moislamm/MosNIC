/**
 * Help guide content registry (MosNIC 1.30.4, help-guides brief Rev. 1).
 *
 * Frontend-only static content: one guide per page, five sections each
 * ("What it does" / "What it needs" / "How to run it" / "Reading the
 * results" / "Common problems"). No backend, no API, no new RBAC key.
 *
 * Engine guides: section 1 is the engine config's `description`,
 * referenced — never copied — so the guide and the config can never
 * drift apart. The other sections are written from the runner code,
 * the config fields/notes and the brief's per-engine facts.
 *
 * A page with no entry here renders no Help guide link at all — never
 * a dead link. The build-time test (guides.test.ts) asserts every
 * routed page except Login, Setup and NotFound has an entry, and that
 * no entry points at a missing page.
 */
import {
  amassConfig,
  bannerConfig,
  bloodhoundConfig,
  ffufConfig,
  firewallConfig,
  gobusterConfig,
  harvesterConfig,
  masscanConfig,
  massdnsConfig,
  neighboursConfig,
  netexecConfig,
  niktoConfig,
  prowlerConfig,
  snmpConfig,
  sshConfig,
  subfinderConfig,
  sweepConfig,
  tracerouteConfig,
  whatwebConfig,
  wmiConfig,
  zeroconfConfig,
  zmapConfig,
} from '../pages/engines/engineConfigs'
import type { EngineConfig } from '../pages/engines/EnginePage'
import { GUIDE_SECTION_HEADINGS } from './guideMeta'

export { GUIDE_SECTION_HEADINGS, guideIdForPath } from './guideMeta'

export interface GuideSection {
  heading: string
  paragraphs: string[]
}

export type GuideGroup = 'Overview' | 'Engines' | 'Output' | 'System'

export interface GuideEntry {
  id: string
  title: string
  subtitle: string
  /** The page the guide belongs to (used by the Help index). */
  route: string
  group: GuideGroup
  /** Exactly five sections, in the fixed order below. */
  sections: GuideSection[]
  versionLine: string
}

/** "Updated …" date for every guide written in this build. */
const UPDATED = '10 December 2026'

function appVersionLine(): string {
  return `Guide covers MosNIC 1.38.0 · Updated ${UPDATED}`
}

/** Build an engine guide: section 1 is the config description,
 *  referenced live from the config (never duplicated). */
function engineGuide(config: EngineConfig, rest: GuideSection[]): GuideEntry {
  return {
    id: config.slug,
    title: config.title,
    subtitle: config.subtitle,
    route: config.slug === 'firewall' ? '/firewall-engine' : `/${config.slug}`,
    group: 'Engines',
    sections: [{ heading: 'What it does', paragraphs: [config.description] }, ...rest],
    versionLine: `Guide covers ${config.versionNote} · Updated ${UPDATED}`,
  }
}

function s(heading: string, ...paragraphs: string[]): GuideSection {
  return { heading, paragraphs }
}

// ---------------------------------------------------------------------------
// Engine guides (21)
// ---------------------------------------------------------------------------

const ENGINE_GUIDES: GuideEntry[] = [
  engineGuide(harvesterConfig, [
    s(
      'What it needs',
      'A domain you own, or one you are authorised to investigate. Nothing else is needed to start — every source is keyless by default.',
      'Some sources need an API key before they answer. Add those keys in Settings → Credentials; without a key, that source is simply skipped.',
    ),
    s(
      'How to run it',
      'Type the domain, pick the sources to query (all of them are picked by default), and set how many results to take from each source. Tick “Resolve found names to IPs” if you want IP addresses back — the Nmap handoff needs them.',
      'Start the run. Progress shows which source is running, because a run with many sources takes a while — one invocation runs per source, one after another.',
    ),
    s(
      'Reading the results',
      'Each result is a host, an IP address, an email address, a URL, an ASN or a name. Hosts that resolved to IPs can be handed off to a one-click Nmap scan or added to the inventory.',
    ),
    s(
      'Common problems',
      'A run with many sources is slow. That is how the tool works — one invocation per source — so wait for the progress line to move on.',
      'A source that fails (rate-limited, or down) is skipped with a note and the run still completes with the other sources’ results.',
      'DNS brute-forcing is never used: only the public sources listed on the form are queried, and “Resolve found names to IPs” only looks up names those sources already returned.',
    ),
  ]),
  engineGuide(masscanConfig, [
    s(
      'What it needs',
      'Targets on your own network only — an IP, a CIDR, a range, or a hostname, one per line. Ranges larger than the 1024-host cap are refused.',
      'Masscan needs raw sockets, which the scanner container already has. The engine is switched on and off in Settings → Engines.',
    ),
    s(
      'How to run it',
      'Type the targets, set the ports (1–1024 by default) and the rate in packets per second (100 by default). Use Resolve first to see what a hostname expands to. Then start the run — a whole subnet takes seconds.',
    ),
    s(
      'Reading the results',
      'Masscan reports open ports only. A found port appears in the inventory and Port Explorer exactly like an Nmap result, and can be handed off to Nmap for service detection.',
    ),
    s(
      'Common problems',
      'A high rate can flood a small local network, so start low on fragile gear. The rate is yours to choose — there is no cap.',
      'A host that stops answering is not marked lost: it simply has no open ports in the next run.',
      'The masscan --version command exits 1 by design. That is an upstream quirk, not a failure.',
    ),
  ]),
  engineGuide(amassConfig, [
    s(
      'What it needs',
      'A domain you own. Nothing else is needed for the keyless sources.',
      'Keyed sources (for example VirusTotal or Shodan) need API keys in Settings → Credentials. Without them, Amass uses the keyless sources only.',
    ),
    s(
      'How to run it',
      'Type the domain. “Passive only” is on by default and uses public sources only. Tick “Brute-force subdomains” to try common subdomain names against your DNS, and “Active techniques” only for a domain you control — it attempts zone transfers and certificate grabs against your own DNS. Then start the run.',
    ),
    s(
      'Reading the results',
      'Each result is a subdomain. Discovered subdomains can be handed off to a one-click Nmap scan or added to the inventory.',
    ),
    s(
      'Common problems',
      'Amass is slow and thorough — a full run can take many minutes. Progress shows the stage it is in.',
      'If a run finds far fewer names than you expected, check whether the keyed sources have keys. Without keys, only the keyless sources answer.',
    ),
  ]),
  engineGuide(whatwebConfig, [
    s(
      'What it needs',
      'A URL on your own network, or a site you own. WhatWeb only reads pages — it changes nothing on the target.',
    ),
    s(
      'How to run it',
      'Type the URL and pick an aggression level: 1 is a light touch, 2 is normal, 3–4 make many requests per target. Then start the run.',
    ),
    s(
      'Reading the results',
      'Each detected technology — web server, CMS, framework, JavaScript library, analytics — becomes one finding at severity “info”, so it shows up in the vulnerability report too. “Info” means “this is what is running”, not “this is a vulnerability”.',
    ),
    s(
      'Common problems',
      'Aggression 3–4 sends many requests. Use it on your own sites, not on shared services other people depend on.',
      'A site that answers nothing gives no findings. That means it did not answer — not that it runs nothing.',
    ),
  ]),
  engineGuide(niktoConfig, [
    s(
      'What it needs',
      'A URL on your own network, or a site you are allowed to test. Nikto sends many probing requests, so only scan sites you are allowed to test.',
    ),
    s(
      'How to run it',
      'Type the URL. Optionally limit the checks with tuning categories (for example 89 for cross-site scripting plus SQL injection); leave it blank for all checks. Then start the run.',
    ),
    s(
      'Reading the results',
      'Findings land in the vulnerability list and report with a severity. Nikto has no CVSS scores, so none are shown — and none are invented. Severity comes from the tuning category when a single category is scanned; for a full scan it comes from the finding text.',
    ),
    s(
      'Common problems',
      'Nikto is noisy by design — thousands of requests. Run it against your own sites, not shared services.',
      'A finding with no CVSS is normal for Nikto. The list says so instead of making a score up.',
    ),
  ]),
  engineGuide(gobusterConfig, [
    s(
      'What it needs',
      'A target you own: a URL for dir and vhost mode, a domain for dns mode. A wordlist — “default” uses the built-in list, or pick one of your uploaded lists (manage them on the page).',
    ),
    s(
      'How to run it',
      'Pick a mode — dir (directories and files on a website), dns (subdomains) or vhost (virtual hosts) — then type the target. Set the threads (10 by default; more is faster and noisier), the file extensions to try in dir mode, and which status codes to keep. Then start the run.',
    ),
    s(
      'Reading the results',
      'Each found path, subdomain or virtual host is a result. Paths that look sensitive (admin, login, backup, config and the like) are flagged as low-severity findings in the vulnerability list.',
    ),
    s(
      'Common problems',
      'A wildcard response aborts the run with a clear error: the server answers 200 for anything, so brute-forcing it is meaningless. That is the run working as designed, not a failure — turn “Allow wildcard responses” on only if you understand why you are doing it.',
      'No results usually means the wordlist had nothing the site answers to — try a different wordlist or, in dir mode, different extensions.',
    ),
  ]),
  engineGuide(ffufConfig, [
    s(
      'What it needs',
      'A URL on your own network containing FUZZ where the word goes — in the path, a parameter, or the host. A wordlist — “default” uses the built-in list, or pick one of your uploaded lists.',
    ),
    s(
      'How to run it',
      'Type the URL with its FUZZ marker, pick the wordlist, and set the threads (10 by default) and which status codes to keep (200, 301, 302, 403 by default). Auto-calibration is on by default. Tick “Recurse into found directories” only if you want ffuf to follow discovered directories deeper — it can make a run much longer. Then start the run.',
    ),
    s(
      'Reading the results',
      'Each kept response is a result: a hidden path, a parameter, or a virtual host, depending on where FUZZ sat. Auto-calibration learns what a “not found” response looks like and filters it out, so you see real hits, not noise.',
    ),
    s(
      'Common problems',
      'ffuf runs non-interactively: the run finishes on its own and the results are stored. There is no live console to watch — check the run when it finishes.',
      'If everything is filtered out, the site may answer every guess the same way. Check the match status codes and the auto-calibration result before re-running.',
    ),
  ]),
  engineGuide(snmpConfig, [
    s(
      'What it needs',
      'A target on your own network — a host, a CIDR or a range. SNMP is UDP, so hosts that do not answer are skipped, not errors.',
      'Community strings: type them on the run form, use the ones saved in Settings → Credentials, or tick “Also try well-known defaults” (public / private). A hit on a default community is a high-severity finding. The engine is switched on and off in Settings → Engines.',
    ),
    s(
      'How to run it',
      'Type the target and the community strings to try, one per line. Pick the SNMP version (2c by default; 1 is also offered; 3 needs authentication the runner does not send yet, so it will fail loudly). All MIB groups are walked by default — system, interfaces, IP, ARP, bridge, VLAN, STP, LACP, PoE, LLDP/CDP, OSPF/BGP, host resources and wireless. Then start the run: onesixtyone sweeps for working community strings first, then snmpwalk reads each responding host.',
    ),
    s(
      'Reading the results',
      'Each responding device shows its system details: name, description, uptime and interfaces. A default community (public/private) is flagged high; a custom one is flagged medium. The community string itself is never stored or shown — results carry only a short fingerprint.',
      'Discovered devices are added to the inventory with their SNMP details. No rogue alert is raised for them.',
    ),
    s(
      'Common problems',
      'Community strings are secrets: they travel to the scanner only for this run, are passed to onesixtyone through a file only its owner can read, and are never stored, logged or shown.',
      'A host that answers nothing is skipped silently — SNMP over UDP has no “connection refused”, so silence just means no answer.',
      'SNMPv3 will fail loudly. The runner does not send v3 authentication yet, so pick 2c or 1.',
    ),
  ]),
  engineGuide(zmapConfig, [
    s(
      'What it needs',
      'Targets on your own network only — an IP, a CIDR, a range, or a hostname, one per line. Ranges larger than the 1024-host cap are refused. ZMap needs raw sockets, which the scanner container already has.',
    ),
    s(
      'How to run it',
      'Type the targets and one port (22 by default). ZMap scans exactly one port per run — that is how it is so fast. Set the rate (10,000 packets per second by default) and use Resolve first to see what a hostname expands to. Then start the run.',
    ),
    s(
      'Reading the results',
      'Found open ports appear in the inventory and Port Explorer exactly like Nmap results, and can be handed off to Nmap for service detection.',
    ),
    s(
      'Common problems',
      'A high rate can flood a small local network, so start low on fragile gear. The rate is yours to choose — there is no cap.',
      'ZMap can hang on some networks even with a timeout set. MosNIC applies a hard timeout and fails the run loudly instead of hanging forever.',
      'For several ports, run ZMap once per port — or use Masscan, which takes a port list.',
    ),
  ]),
  engineGuide(prowlerConfig, [
    s(
      'What it needs',
      'A read-only cloud credential set, picked on the run form from Settings → Credentials: AWS SecurityAudit, Azure Reader, or GCP Security Reviewer. Prowler never runs with ambient credentials — no credential set, no run can be created.',
      'The provider and account to audit, as provider:account — for example aws:123456789012, azure:<subscription-id>, gcp:<project-id>. Only your own accounts.',
    ),
    s(
      'How to run it',
      'Type the provider and account, pick the credential set, and optionally narrow the run: check ids, services, a severity filter, a compliance framework, or regions. Leave them blank for a full-account scan. Then start the run — a full-account scan is long, and the run shows which service is being checked.',
    ),
    s(
      'Reading the results',
      'Only FAIL (and MANUAL) findings are stored as result rows — PASS results are counted, not stored, because a full account produces thousands of them. Failing findings also appear in the Vulnerabilities page and the vulnerability report, with severity from Prowler. Findings have no CVE, so no CVSS is ever shown for them.',
    ),
    s(
      'Common problems',
      '“No credential set” means what it says: pick one on the form. Prowler never falls back to credentials lying around on the server.',
      'A full-account scan is long — the default timeout is 3600 seconds (0 means no timeout). A run that is still going is not a stuck run; watch the service it is checking.',
      'Prowler never writes anything to the account. It reads configuration through the provider’s APIs with a read-only identity.',
    ),
  ]),
  engineGuide(massdnsConfig, [
    s(
      'What it needs',
      'One domain, or a list of names separated by commas or new lines (10,000 names at most per run). Only your own domains. The 1024-host cap does not apply — massdns resolves names, it does not scan hosts.',
    ),
    s(
      'How to run it',
      'Type the names, pick the record types (A and AAAA by default; CNAME, MX, TXT and NS are offered — one massdns run per type, back to back), pick the resolvers (system DNS by default, public resolvers, or your own list from Settings), and set the resolve attempts per name (50 by default). Then start the run.',
    ),
    s(
      'Reading the results',
      'Each answer is a resolved (name, IP) pair, searchable by name or by answer IP — “which names resolve to this IP?” is the question this engine answers. Resolved pairs can be added to the inventory or handed off to a one-click Nmap scan, like the OSINT engines.',
      'A name that does not exist is stored as evidence (NXDOMAIN), not dropped, and a name that times out is stored too. massdns produces no findings — a resolved name is not a vulnerability.',
    ),
    s(
      'Common problems',
      'Public resolvers at high volume can look like abuse from the home IP. The system (LAN) DNS is the polite default.',
      'Timeouts are stored, not hidden. A name that timed out is evidence the resolver did not answer, not proof the name does not exist.',
    ),
  ]),
  engineGuide(subfinderConfig, [
    s(
      'What it needs',
      'A domain you own, or one you are authorised to investigate. subfinder never contacts the domain itself.',
      'Without keys, 12 sources work (certificate transparency, crt.sh, and other no-key sources). With keys in Settings → Credentials, 40+ sources are active.',
    ),
    s(
      'How to run it',
      'Type the domain. Leave the sources unpicked for the fast set, or pick sources yourself — sources marked as needing a key are skipped without one, and the run says so. “Use all sources” is slower and more complete; “Recursive enumeration” enumerates under found subdomains too, which multiplies the results and the time. Then start the run.',
    ),
    s(
      'Reading the results',
      'Each result is a subdomain. The run summary records how many sources answered and how many were skipped for lack of a key. Discovered subdomains can be resolved with massdns, added to the inventory, or handed off to Nmap.',
    ),
    s(
      'Common problems',
      'A run that returns nothing because every source needed a key fails loudly with that reason — it never pretends the domain has no subdomains.',
      'The Nmap handoff only works for subdomains massdns has resolved, because subfinder itself never touches the target. Use “Resolve with massdns” first.',
    ),
  ]),
  engineGuide(neighboursConfig, [
    s(
      'What it needs',
      'Seed devices whose neighbour tables are read — switches and routers first — on your own network.',
      'SNMP communities saved in Settings → Credentials are tried unless “Also use saved communities” is unticked (it is on by default). Raw CDP/LLDP frame capture needs the host capture helper, which is not installed — until then, neighbours come from SNMP only, and the page says so.',
    ),
    s(
      'How to run it',
      'Type the seed IPs, ranges or CIDR. Pick the protocols (CDP and LLDP by default) and whether to also try the well-known default communities. Then start the run.',
    ),
    s(
      'Reading the results',
      'Each neighbour is a link between two devices, and the links are CONFIRMED in the topology — a CDP/LLDP advertisement is the device speaking for itself, not an inference.',
    ),
    s(
      'Common problems',
      'No neighbours found usually means no saved community answered the seed devices. Check the communities in Settings → Credentials and that the seeds are switches or routers that speak CDP or LLDP.',
      'The host capture helper is not installed, so raw frame capture is not available. The page never fakes capture results — what you see is SNMP only.',
    ),
  ]),
  engineGuide(wmiConfig, [
    s(
      'What it needs',
      'A Windows account from Settings → Credentials — a domain account in no admin group, or a local account with remote WMI rights only. No WMI account supplied means no collection at all.',
      'A Windows host on your own network. The engine is switched on and off in Settings → Engines.',
    ),
    s(
      'How to run it',
      'Type the target host and pick the credential set. The transport preference is WinRM/CIM first, then WMI over DCOM, then PowerShell remoting. Then start the run — the transport that actually answered is recorded on the run.',
    ),
    s(
      'Reading the results',
      'A collected host shows its OS and build, hardware, network cards, installed software, services, shares, users and patches. Read-only throughout — nothing is changed on the host.',
    ),
    s(
      'Common problems',
      'A host that answers no transport says so plainly. Check the account, the WinRM service state, and the DCOM ports (135 + 445 + ephemeral RPC).',
      'No plaintext password is ever logged, stored on a run row, or shown in a report.',
    ),
  ]),
  engineGuide(sweepConfig, [
    s(
      'What it needs',
      'A range on your own network — IPs, ranges or a CIDR. Ranges larger than the 1024-host cap are refused.',
      'ARP data comes from polling ARP tables over SNMP on the router and switches: a direct ARP sweep cannot reach the home LAN from the scanner container.',
    ),
    s(
      'How to run it',
      'Type the range and start the run. The sweep checks who is alive (ICMP), what names resolve (DNS), what NetBIOS answers, and which DHCP leases exist — the fast census of the range.',
    ),
    s(
      'Reading the results',
      'Each row is an answer: alive, an ARP row, a DNS name, a NetBIOS name, or a DHCP lease. Every ARP row is labelled with its source, so an empty sweep is never misread.',
      'A bare ICMP reply with no other data is recorded as “alive, unidentified” — it is not a device, and it is offered for a follow-up Nmap, SNMP or WMI run.',
    ),
    s(
      'Common problems',
      'An empty sweep does not mean an empty network. Check the ARP row sources: a direct ARP sweep cannot reach the home LAN from the scanner container, so ARP comes from polled tables.',
      'MosNIC never runs a DHCP server and never modifies a lease. DHCP lease polling only reads the lease table where the server exposes one.',
    ),
  ]),
  engineGuide(zeroconfConfig, [
    s(
      'What it needs',
      'A segment to listen on. This is a timed listen, not a scan — nothing is sent to the targets.',
      'Multicast does not reach the scanner container, so without the host capture helper this capability reports “not visible from this container” and offers no results. The helper is not installed.',
    ),
    s(
      'How to run it',
      'Type the listen segment and how long to listen (30 seconds by default), then start the run. The run listens for the services devices advertise about themselves, then finishes.',
    ),
    s(
      'Reading the results',
      'Each result is an advertised service — printers, AirPlay, Chromecast, UPnP — including devices that never answer a scan.',
    ),
    s(
      'Common problems',
      'Without the host capture helper this completes with 0 results and a note — never an error, and never proof the network is empty.',
      '0 results with the helper missing is the expected outcome, not a failure. Install the helper first if you want real results.',
    ),
  ]),
  engineGuide(bannerConfig, [
    s(
      'What it needs',
      'A host or URL on your own network. Nothing else — banner reading needs no login and no credential.',
    ),
    s(
      'How to run it',
      'Type the host or URL and the ports to read: SSH ports (22 by default) and HTTP ports (80, 443, 8080, 8443 by default). Then start the run. Only banners are read — nothing on the target is changed.',
    ),
    s(
      'Reading the results',
      'For SSH: the banner string, the host-key type and the SHA-256 fingerprint. For HTTP(S): the status, server header, title and favicon hash. The key fingerprint is stored; the key itself is never stored. Favicon hashes only — the icon bytes are not stored.',
    ),
    s(
      'Common problems',
      'Banner-only evidence is capped at “unknown” — it is never judged vulnerable from a banner alone. If a host looks risky, that judgement belongs on the Patch tracking page, from version data.',
      'No login is ever attempted here. Logging in to try credentials is the default-credentials engine’s job, not this one.',
    ),
  ]),
  engineGuide(firewallConfig, [
    s(
      'What it needs',
      'A firewall on your own network: OPNsense, Palo Alto, FortiOS, Cisco ASA or FTD (via FMC), Juniper SRX, Check Point (via its management server), Sophos, SonicWall, WatchGuard (via WatchGuard Cloud), Meraki MX or pfSense.',
      'A read-only credential for the picked vendor from Settings → Credentials (the run form only offers that vendor\'s rows). For OPNsense the base URL is https://192.168.1.1:8443 — port 443 is dead. Every use is audit-logged.',
    ),
    s(
      'How to run it',
      'Pick the vendor for the box, type the firewall host and pick the credential set. Collection is tried in order — API, then SNMP, then read-only SSH — and you can narrow the methods on the form. Then start the run.',
    ),
    s(
      'Reading the results',
      'Rules, NAT, objects and VPN tunnels, read-only. Rule contents are senior, manager and superadmin only — junior sees only that a firewall exists, its interfaces and up/down status.',
      'Overly permissive, shadowed, unused and unlogged rules are flagged as findings, with a link to the exact rule.',
    ),
    s(
      'Common problems',
      'If the fingerprint disagrees with your vendor pick, nothing is collected and the run says so — check the pick. WatchGuard needs WatchGuard Cloud (a locally-managed Firebox reports rules as not collected); FTD is read via FMC, not the on-box FDM.',
      'MosNIC NEVER pushes, edits, deletes or reorders a rule in this release. If a rule needs changing, change it on the firewall itself.',
    ),
  ]),
  engineGuide(sshConfig, [
    s(
      'What it needs',
      'An SSH account from Settings → Credentials — a normal account that can read, not root. Sudo is only needed for two steps (reading the SSH server config and listing listening services); without it those steps are reported as “not collected — needs sudo”, never silently missing.',
      'A Linux host on your own network. Non-standard ports work as host:port (default 22).',
    ),
    s(
      'How to run it',
      'Type the target host and pick the credential set — one credential set per run, so for a different login on another host, run it separately. Set the SSH port if it is not 22. Then start the run.',
    ),
    s(
      'Reading the results',
      'A collected host shows its OS and patch level, installed packages, running services, SSH server config and listening services. Read-only throughout — it never installs anything, never changes a config, never runs a package manager in install mode.',
      'The fingerprint each host presents is recorded on the run, and a fingerprint that changed since the last run is flagged. Package versions are judged against CVE data on the Patch tracking page — a version match there is MosNIC’s own judgement, not a finding.',
    ),
    s(
      'Common problems',
      'A host that does not answer, refuses the login, or times out records the failure on the run with the reason, and the run continues to the next host. A failed login is logged with the vault row name, never the password.',
      'Host-key checks are ignored by design: the run never refuses a host over its key and there is no accept-once store. A changed fingerprint is flagged — worth a note, not a silent pass.',
    ),
  ]),
  engineGuide(netexecConfig, [
    s(
      'What it needs',
      'Computers on your own network only — typed, picked from the inventory, or added from the shared scan list / watchlist. NetExec is off by default; turn it on in Settings → Engines first.',
      'Check needs no login. Prove needs one login — typed for the run, or a saved test-account set from Settings → Credentials. Full also needs the accounts and weak password(s) to check. Use test accounts, never a real admin login.',
    ),
    s(
      'How to run it',
      'Three steps: pick the computers, pick what you want to find out (plain-language checks such as “Find shares anyone can read”), then supply a login once if a check needs one. You never pick a protocol, a module or a flag — MosNIC builds the command on the server.',
      'Check reads only. Prove tries the login you supplied, and each try is logged on that computer, so it asks you to confirm by typing one picked computer exactly. Full checks for weak / common passwords and can lock an account if it guesses wrong too many times — it needs the same confirmation, and the safety limits in Advanced stop it early by default. Advanced is collapsed; a run never needs it opened.',
    ),
    s(
      'Reading the results',
      'Each result is a computer, a share, a user, a group, a session, a login that worked or failed, or a finding. A working guest or blank-password login, a readable share, a guessed weak password and an admin login are findings with plain-language fixes; a failed login is just a result, never a finding.',
      'The graph shows computer → share and computer → user, and “can log on to” where a login worked. Exports never contain a password. A run where every computer is unreachable fails loudly with the reason; hosts that answer but refuse every login are a completed run.',
    ),
    s(
      'Common problems',
      'A check that says “Needs a login” cannot be picked until step 3 has a username and password, or a saved login. The domain check needs a domain controller among the picked computers — on a workgroup-only network there is nothing for it to check.',
      'If an account refuses logins after a Full run, it may be locked — check the account and unlock it there; MosNIC cannot unlock it for you. NetExec never dumps credentials, never runs code on a computer, and never writes to one, in any tier — there is no setting that turns those on.',
    ),
  ]),
  engineGuide(bloodhoundConfig, [
    s(
      'What it needs',
      'Your own Active Directory domain, added on the BloodHound page with one domain controller (hostname or IP — MosNIC never guesses it). BloodHound is off by default; turn it on in Settings → Engines first. At home with no domain controller there is nothing to map, and a collect with no domain configured is refused rather than returning an empty green result.',
      'One read-only login: a plain domain user is enough, typed for the run or saved in Settings → Credentials. Never use a Domain Admin login for collection. Junior roles can view answers but cannot start a collect or ask sensitive questions.',
    ),
    s(
      'How to run it',
      'Three steps: pick the domain, pick how much of the domain to collect (domain controllers only, standard, or deep) and the plain-language questions you want answered, then supply the login once. You never pick a collection method or write a query — MosNIC collects and answers on the server. Advanced is collapsed; a run never needs it opened.',
      'A deep collect contacts every computer in the domain and is noisy, so it asks you to confirm by typing the domain exactly. A question that needs a bigger collect, or a sensitive question your role cannot ask, says why on its card instead of failing after you run.',
    ),
    s(
      'Reading the results',
      'Each question gets an answer in plain words. A path to Domain Admin is shown as numbered steps — who is in which group, who is admin where, whose session is exposed — with the fix being to break the chain at a named step. “No path found in this collect” is a completed answer, not a failure.',
      'Findings land on the Vulnerabilities page with a severity and a plain-language fix; they have no CVE, so no CVSS score is shown or invented. The graph shows one answer at a time, never the whole domain. Exports never contain a password or a full directory list, and executive reports carry counts only — no account names, no full paths.',
    ),
    s(
      'Common problems',
      '“Not collected yet” means that domain has never been collected; “What changed since the last collect?” needs two collects to compare. Session answers need the account to reach the computers — if it cannot, the run note says session data was not collected rather than pretending there are no sessions.',
      'A wrong password or an unreachable domain controller fails the run loudly with the reason named. BloodHound never writes to the domain, never dumps credentials or hashes, and never collects a domain that is not in the domains list. Azure is not in this version.',
    ),
  ]),
  {
    ...engineGuide(tracerouteConfig, [
    s(
      'What it needs',
      'One destination — a hostname or IP address — and Traceroute switched on in Settings → Engines (it is off by default). LAN destinations work straight away. Public internet destinations also need “Allow public destinations” switched on in Settings → Engines → Traceroute and the traceroute.run.public permission (senior and above by default); junior roles can view runs and trace LAN destinations. No login or credential is needed, and no web page is fetched.',
      'Provider and place details for public hops come from the DB-IP Lite data already on the server. If that data is missing, the path still completes and simply shows no location. City locations for provider routers are approximate — IP Geolocation by DB-IP.',
    ),
    s(
      'How to run it',
      'Type the destination (a pasted http:// or https:// address is reduced to its host), pick a probe type — ICMP, UDP, TCP, HTTP (TCP/80), HTTPS (TCP/443) or DNS (port 53) — and run. The source is always shown: today that is this MosNIC server, and the path is measured from there. Advanced is collapsed and holds the destination port, address family, max hops, probes per hop, timeout, probe interval, packet size, first TTL, Paris mode and reverse DNS; a run never needs it opened.',
      'A public-looking destination asks you to tick a confirmation and type the destination exactly before it will run. The server resolves the name and checks the real address, so a name that resolves to a blocked address (loopback, link-local, multicast, reserved or CGNAT) is refused even if it looks harmless.',
    ),
    s(
      'Reading the results',
      'The path is shown as hop cards from source to destination with a detail table underneath: responder name and IP, provider (ASN) and approximate place, probes sent and received, probe-reply loss, and last / average / best / worst latency plus jitter. Selecting a card highlights its table row. The interpretation panel says in plain words whether the destination was reached, which hops stayed silent, where traffic left the local network and which providers it crossed. Earlier runs stay in the history and can be compared hop by hop.',
      'While a run probes, hops appear on the Geo map as they are discovered (numbered in TTL order, destination in green, amber rings where the network/ASN changes); a completed run can replay the path without re-probing. The map reuses the Topology world map and DB-IP Lite data — locations are approximate, country-only placements are dashed and labelled, and private, CGNAT, silent and no-geo hops are listed as “not plotted” with the reason, never given an invented position. Dashed segments cross hops that cannot be plotted or are filtered out; they are visual connectors, not proof of a direct route or the physical fibre path.',
      'Run filters narrow history by date/time, destination, IP/subnet, protocol, status, reached/not, owner, AS, ISP/network organisation, country/city, keyword and loss/latency. Hop filters do the same inside one path and always show how many hops are filtered out. Every card collapses/expands (remembered), the page search filters and highlights cards, and Expand/Collapse all works across the page. Selecting a hop shows AS number, network/ASN organisation (not a guaranteed consumer ISP name), approximate place and placement quality, and measurements; WHOIS organisation is fetched only when you ask for that hop. Map tiles come from OpenStreetMap in your browser (IP Geolocation by DB-IP; © OpenStreetMap contributors).',
      'This is the forward path from the MosNIC node shown. Replies may return by a different route. A hop shown as * did not reply — that is normal on the internet and does not mean the router is down, especially when later hops answer. Loss at a middle hop that does not continue to later hops is usually that router rate-limiting probes, not lost user traffic; loss that persists to the destination is the kind worth investigating. Jitter shown as “—” could not be measured (fewer than two replies), it is not zero.',
    ),
    s(
      'Common problems',
      '“Not reached” with a partial path usually means the destination or a firewall silently drops the probe type you picked — try HTTPS or TCP to a port the destination actually serves, or UDP if ICMP is filtered. HTTP/HTTPS here means TCP probes to ports 80/443; MosNIC does not fetch the web page or make a TLS handshake as part of the path probe, so a reached HTTPS path does not prove the website itself works.',
      'A LAN destination is usually one or two hops — that is correct, not a missing path. If IPv6 is picked explicitly and this server has no IPv6 route, the run fails saying so rather than silently falling back to IPv4. Several responders at one hop means parallel paths (ECMP); Paris mode keeps probes on one path, and turning it off may mix branches together.',
    ),
    ]),
    versionLine: 'Guide covers MosNIC 1.34.0 · off by default · Updated 8 December 2026',
  },
]

// ---------------------------------------------------------------------------
// Other pages (40 + the Help index itself)
// ---------------------------------------------------------------------------

const PAGE_GUIDES: GuideEntry[] = [
  {
    id: 'dashboard',
    title: 'Dashboard',
    subtitle: 'Network overview',
    route: '/',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'The Dashboard is the network at a glance: counts of devices, hosts, open ports, services, scans and vulnerabilities, plus charts, recent activity, the latest devices and engine status. The subtitle line says which date range is showing and how many widgets show live data.',
        'The tab strip switches between views: Global, one tab per engine (Nmap, Masscan, ZMap, Amass, subfinder, massdns, theHarvester, WhatWeb, Nikto, Gobuster, ffuf, SNMP, Prowler, NetExec, BloodHound), and Deep Discovery. Widgets exist for every engine and feature — including Neighbours, Firewall, LAN sweep, WMI, mDNS / SSDP, Banner, Correlation, Threat feeds, the Network map and Master Scan progress — but nothing shows until you add it.',
      ),
      s(
        'What it needs',
        'Nothing. The widgets read what MosNIC already knows. Some widgets need their permission to show: the findings widgets need findings.view, the patch widget needs patch.view, the Config drift widget needs config_drift.view, and so on — a widget you cannot see simply does not appear.',
      ),
      s(
        'How to run it',
        'Pick a tab to change the view, and pick a date range to change what the charts cover. Use “Add widget” to add one, drag a widget to move it, and resize it from its corner. A hidden widget keeps its size and position, so showing it again puts it back where it was.',
        'The Deep Discovery tab offers ten widgets: Config drift, Syslog ingest, Flow, Neighbours, Firewall, LAN sweep, WMI, mDNS / SSDP, Banner and Correlation — each a summary of its page, each gated by that page’s permission. Threat feeds and Network map can be added on any tab.',
        'Chart widgets can change their picture: where a widget offers more than one chart form, a Pie / Bar / Line / Trend switch sits next to Numbers / Picture / Both in the card header (it hides in Numbers mode). Only the forms that fit the data are offered — a timeline gets Trend, Line or Bar; a breakdown gets Pie or Bar. The same choice is in My Settings, beside the display mode.',
      ),
      s(
        'Reading the results',
        'The top row counts the network: total devices, active hosts, open ports, services, scans, vulnerabilities and unknown devices. The charts show hosts discovered, top open ports, OS distribution, scan outcomes, findings by severity and top services. “Recent activity” is the newest timeline events; “Latest devices” is the newest inventory.',
        'The per-engine tabs show that engine’s own summary widget. The Deep Discovery widgets summarise their latest run (status, when it ran, and result counts — firewall counts only, never rule contents); Correlation shows open conflicts, Threat feeds shows cached indicators per feed, and Network map counts devices, links and unlinked devices. The detail lives on their pages, through each widget’s View link.',
      ),
      s(
        'Common problems',
        'A widget that says “No data yet” is waiting on data, not broken: run a scan to populate the trend, the ports and the OS charts. A Deep Discovery widget that says its engine is off, or that there are no runs yet, is reporting honestly — enable the engine in Settings or start a run from its page. WMI also needs a Windows account in Settings → Credentials.',
        'The subfinder, massdns, Prowler, NetExec and BloodHound tabs hide while those engines are switched off. The other engine tabs stay visible.',
        'If the numbers look stale, check the date range in the subtitle — a narrow range hides older activity.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'new-scan',
    title: 'New Scan',
    subtitle: 'Configure and launch a network scan',
    route: '/scans/new',
    group: 'Engines',
    sections: [
      s(
        'What it does',
        'New Scan is the Nmap flow: a four-step wizard that turns targets into a scan. Step 1 is targets, step 2 is scan type and profile, step 3 is ports and options, step 4 is review and start. The same page serves the Nmap nav item.',
      ),
      s(
        'What it needs',
        'Targets on your own network only — IPs, CIDRs, ranges or hostnames. A saved scan profile is optional; without one, the wizard’s own defaults are used.',
      ),
      s(
        'How to run it',
        'Step 1: type the targets (one per line) — the wizard checks them against the scope rules before you can move on. Step 2: pick how deep the scan goes — “Check only — safe”, “Try to prove it — standard”, or “Full test — advanced” — and a profile if you have one. Step 3: pick the ports and options, including the vulnerability scan and the deeper checks, which only ever test the targets from step 1. Step 4: review the summary and start. The scan then runs in the background; watch it on Live Scans.',
      ),
      s(
        'Reading the results',
        'A started scan appears on Live Scans with live progress, then in Scan History when it finishes. Its hosts land in the Inventory, its open ports in Port Explorer, and any findings in Vulnerabilities. Open the scan’s detail page for its hosts, ports, findings and live output.',
      ),
      s(
        'Common problems',
        'A target the wizard refuses is a scope refusal: the target is outside your own network, or it failed to resolve. The message names the entry.',
        'The deeper checks only ever test the targets listed in step 1, on your own network. Adding a target means going back to step 1 — changing the targets clears the deeper-check choices.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'live-scans',
    title: 'Live Scans',
    subtitle: 'Scans currently running',
    route: '/scans',
    group: 'Engines',
    sections: [
      s(
        'What it does',
        'Live Scans is the running list: every scan that is pending or running right now, with live progress. When nothing is running it says so, and offers a New Scan.',
      ),
      s(
        'What it needs',
        'Nothing — it only shows scans. Starting one is the New Scan page’s job.',
      ),
      s(
        'How to run it',
        'Open a scan to see its detail and live output, or cancel a running scan from its row. “New Scan” starts a fresh one.',
      ),
      s(
        'Reading the results',
        'Progress arrives live over a WebSocket; if the live feed fails, the page falls back to polling, so the numbers keep moving either way. Each row shows the scan’s targets, status and progress; a finished scan leaves this list for Scan History.',
      ),
      s(
        'Common problems',
        'Progress that stops moving usually means the scan itself is slow, not the page — open the scan to see its live output and current stage.',
        'A scan that stays “pending” has not started yet. Cancel it from its row if you no longer want it.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'scan-detail',
    title: 'Scan',
    subtitle: 'One scan, in detail',
    route: '/scans/:id',
    group: 'Engines',
    sections: [
      s(
        'What it does',
        'One scan, in detail: its targets and start time, its live output while it runs, and its hosts, ports and findings when it finishes. The subtitle is the scan’s targets and when it started.',
      ),
      s(
        'What it needs',
        'Nothing — the scan already exists. This page only shows it.',
      ),
      s(
        'How to run it',
        'Open it from Live Scans or Scan History. While the scan runs, the live output updates as the scanner reports. “Restart scan” re-runs a finished, failed or cancelled scan; “All scans” goes back to Scan History.',
      ),
      s(
        'Reading the results',
        'The top of the page is the scan’s status, targets, elapsed time and owner. Below that are the hosts it found, the open ports, and the vulnerability findings — each finding links to its detail, and each host to its host detail.',
      ),
      s(
        'Common problems',
        'A scan that failed names its reason on the page. Restart it from here once the cause is fixed.',
        'A finished scan with no hosts found means the targets did not answer — check the targets and that the hosts were up.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'scan-history',
    title: 'Scan History',
    subtitle: 'All scans, past and present',
    route: '/history',
    group: 'Engines',
    sections: [
      s(
        'What it does',
        'Every scan MosNIC has run, newest first: Nmap scans and the fast engine scans together. It is the record of what was scanned, when, and what came back.',
      ),
      s(
        'What it needs',
        'Nothing — it only lists scans. Run one from New Scan or any engine page.',
      ),
      s(
        'How to run it',
        'Browse the list, page through it with Previous and Next, and open a row for its detail. “Refresh” reloads the list; “Purge scans” bulk-deletes old scans by age or status; “New Scan” starts a fresh one.',
      ),
      s(
        'Reading the results',
        'Each row shows the scan, its targets, status, hosts found, ports found, elapsed time, when it started and who started it. Status is one of pending, running, finished, failed or cancelled.',
      ),
      s(
        'Common problems',
        'Purging cannot be undone. It deletes the scan records you select — the devices and findings those scans found stay in the inventory and vulnerability list.',
        'A scan missing from the list may be archived. Archived scans are hidden until you show them.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'inventory',
    title: 'Inventory',
    subtitle: 'Discovered hosts and devices — click a row to open its host detail',
    route: '/inventory',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'The inventory is every device MosNIC knows about: what was found by scans and discovery, what it runs, and what it is called. Click a row to open that host’s detail page.',
      ),
      s(
        'What it needs',
        'Discovery data — from a scan, an engine run, ARP sync or a handoff. An empty inventory means nothing has discovered anything yet.',
      ),
      s(
        'How to run it',
        'Filter the list by search text, device type, asset class or tag, then open a row. “Save current view” keeps the filters for next time. The columns are yours: show, hide and reorder them, or reset to the standard columns. “Purge devices” bulk-deletes devices you select; archived devices sit on their own tab.',
      ),
      s(
        'Reading the results',
        'Each row is one device: IP, hostname, type, OS, open ports and more, depending on the columns you show. A device with a classification suggestion shows “Accept suggestion” — accepting it sets the device’s class. A device type of “Unclassified” means no type has been set yet.',
      ),
      s(
        'Common problems',
        'A device that never appears was never discovered: run a scan or an engine against it, or check ARP sync has its MAC.',
        'A wrong device type is usually a wrong suggestion. Correct it on the host detail page — the suggestion list is a guess, not a fact.',
        'Purging a device deletes the device record. Its past scan results stay in Scan History.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'tags',
    title: 'Tags & classes',
    subtitle: 'Asset classification and tagging',
    route: '/tags',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'Two lists that organise the inventory. Tags are free-form labels — a device can carry many (for example dmz, critical, lab). Asset classes are the device’s kind — a device has at most one. Both are used by the Inventory filters, the topology, reports, and scan-by-tag / scan-by-class.',
      ),
      s(
        'What it needs',
        'Nothing to start. Tags are created from the Inventory edit form or from here; classes are managed here.',
      ),
      s(
        'How to run it',
        '“Add tag” or “Add class” creates one. Rename or delete from the row’s buttons. “Merge…” folds one tag into another, so every device carrying the old tag ends up with the new one. Asset classes are superadmin only.',
      ),
      s(
        'Reading the results',
        'The Tags card lists every tag with how many devices carry it; the Asset classes card lists every class the same way. A device with no class shows as unclassified in the Inventory.',
      ),
      s(
        'Common problems',
        'Merging a tag cannot be undone — the old tag is gone and its devices carry the new one.',
        'If “Add class” is missing, your role cannot manage classes. Tags are open to anyone who can edit the inventory.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'host-detail',
    title: 'Host',
    subtitle: 'One device, in detail',
    route: '/devices/:id',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'One device, in detail: its IP and operating system, its open ports, what Deep Discovery knows about it, its vulnerability findings, and its history of port changes and scan events.',
      ),
      s(
        'What it needs',
        'Nothing — the device already exists in the inventory. This page only shows it.',
      ),
      s(
        'How to run it',
        'Open it from the Inventory, the Topology, a scan, or a finding. Edit the device’s notes and tags from here, accept a classification suggestion, or save its asset class. The port table lists every open port with its state, service, product and version, and banner where one was read.',
      ),
      s(
        'Reading the results',
        'The Deep Discovery card shows what each discovery method knows about this device — interfaces, VLANs, routes and neighbours — per method, so you can see which method said what. The findings card lists the device’s vulnerabilities; the history card lists port changes and scan events, newest first.',
      ),
      s(
        'Common problems',
        '“Unknown OS” means no scan has identified the operating system yet — run a scan with OS detection, or an SSH or WMI collection against the host.',
        'A device with no open ports may simply have been found by ARP or DNS only. A port scan is what fills the port table.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'port-explorer',
    title: 'Port Explorer',
    subtitle: 'Hosts grouped by discovered port — expand a port to see its hosts',
    route: '/ports',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'Every discovered port, with the hosts that have it open. It answers “which hosts have port 22 open?” at a glance, without running a scan.',
      ),
      s(
        'What it needs',
        'Discovered ports — from a scan or a fast engine run. No ports yet means nothing has scanned anything yet.',
      ),
      s(
        'How to run it',
        'Browse the port list, filter it, and expand a port to see its hosts. “Refresh” reloads the list; “Clear filters” resets the filter.',
      ),
      s(
        'Reading the results',
        'Each row is one port: the port number, protocol, service name, how many hosts have it open, and their IPs. Expanding the row lists those hosts — click one for its host detail. The “States” column shows which port states were seen.',
      ),
      s(
        'Common problems',
        'A port that is missing was never found open. Port Explorer only shows what scans found — it does not probe anything itself.',
        'A host that stopped answering keeps its last-seen ports until a new scan updates them. Re-scan to refresh.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'service-discovery',
    title: 'Service Discovery',
    subtitle: 'Services detected across the network',
    route: '/services',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'Every service MosNIC has detected — web servers, SSH, databases and the rest — grouped with host counts. The “Top services” chart shows the most common services by number of hosts; click a bar or a card to see its hosts.',
      ),
      s(
        'What it needs',
        'Service detection data — from a scan with service detection enabled. A scan without it finds ports, not services.',
      ),
      s(
        'How to run it',
        'Browse the services, search by name, and click a bar or a card to drill into the hosts running that service. “Close” returns to the full list.',
      ),
      s(
        'Reading the results',
        'Each service shows how many hosts expose it. The host table for a service lists the host, IP, OS, ports, product and version, and status. A service with no product or version means the probe could not identify it further.',
      ),
      s(
        'Common problems',
        '“No services discovered yet” means no scan has run with service detection enabled. Enable it in the scan profile or on the New Scan form.',
        'A service that looks wrong is a probe guess. The banner and the port table on the host detail page are the evidence behind it.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'timeline',
    title: 'Timeline',
    subtitle: 'Every change on the network — new devices, port changes, scans and findings, newest first',
    route: '/timeline',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'Every change on the network in one list, newest first: new devices, port changes, scans and findings. It is the “what happened” record.',
      ),
      s(
        'What it needs',
        'Nothing — it reads the change log MosNIC already keeps.',
      ),
      s(
        'How to run it',
        'Browse the list and filter it by type. “New Scan” starts a scan; “Clear filters” resets the filter.',
      ),
      s(
        'Reading the results',
        'Each entry is one event with when it happened and what changed. A firewall rule change, a NAT change or a VPN going down appears here too, with an alert.',
      ),
      s(
        'Common problems',
        'An empty timeline means nothing has been recorded yet — run a scan or a discovery method and events will appear.',
        'The timeline is a record, not a live feed. It shows what has happened, not what is happening right now — Live Scans is the live view.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'topology',
    title: 'Topology',
    subtitle: 'Network map',
    route: '/topology',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'The network as a map: devices as nodes, links as edges. The map is built from what discovery actually found — confirmed links, inferred links and observed traffic — and the edges are honest about which is which.',
        'The Map view is a world map: the public IP addresses MosNIC knows — your own public address, public targets you have scanned, public addresses in findings — plotted where they are, with arcs showing the traffic between them. Private LAN addresses are never plotted; traffic from your LAN is drawn from home.',
      ),
      s(
        'What it needs',
        'Discovery data: neighbours (CDP/LLDP) for confirmed links, ARP and subnet data for inferred links, flow records for observed traffic. A map with no links means no discovery method has found any yet.',
        'The Map view needs the location database (DB-IP Lite). It downloads itself — free, no account, no licence key — and updates monthly; the Updates page shows which edition is on the server and can download it on demand. Traffic arcs come from the flow data, so they need flows being collected, and lines from home need your public address looked up once (run External Exposure).',
      ),
      s(
        'How to run it',
        'Drag nodes to arrange the map; “Fit to screen” and “Reset layout” restore the view. Click a node for its detail and a link to its host page. “Refresh now” reloads the data. Export the map as PNG, SVG or JSON. Expanding a node is session-only and resets on reload.',
        'Display options change presentation only — they never start a scan. Use the Standard, Inventory, Risk, Services or Discovery preset, or choose the node label and sub-label, colour-by and group-by dimension (subnet, vendor/manufacturer, class, status, site, OS, source, scan/profile, services, vulnerability severity or KEV), badges and layers. Search covers IP, hostname, MAC, vendor, OS, site, source, scan/profile, service, port, VLAN and CVE. “Save as my default” remembers the display and filters for your account; “Reset default” returns to the standard view. Colour is paired with a marker letter and legend counts, so colour is never the only signal. Site comes only from a NetBox mapping rule or configured default site — otherwise it says Unassigned. KEV badges come from the cached CISA catalogue; if that data is unavailable MosNIC says so rather than calling a device safe.',
        'For the world map, choose Map in the view switcher (Combined / L2 / L3 / Map). Filter the arcs by time range, source, destination, minimum traffic and verdict; filter the markers by country, network (ASN organisation) and search. Click a marker for its place, network, WHOIS and device or finding link. “Save as my defaults” remembers the range and threshold for your next visit; the filter picks themselves reset on reload. Live updates re-polls every 30 seconds, as on the graph.',
      ),
      s(
        'Reading the results',
        'Edges are honest: confirmed links are solid (CDP/LLDP or the bridge forwarding table), inferred links are dashed (same subnet plus ARP only), observed links are dotted (flow only — traffic was seen, nothing more). Node size is the open-port count; a dashed outline means the device is not active. Device type is inferred from OS, vendor and open services.',
        'A flow edge is shown as “observed traffic” and never upgrades an inferred link. A flow from an unknown IP does not create a device.',
        'On the world map each arc is one source-to-destination pair over the chosen range: thicker means more data, red means malicious, teal-green means clean, and grey means not checked — unknown, never safe. Lines from home cover all traffic from your LAN; they are not one device’s traffic. A marker with a dashed outline is placed at the country centre, and city pins are approximate — the popup says which. An address with no coordinates is listed under the map as “Could not place”, never silently dropped.',
      ),
      s(
        'Common problems',
        '“No confirmed path from this node” means only inferred or observed links reach it. Confirmed links need CDP/LLDP neighbours or bridge data — run the Neighbours engine.',
        'A device missing from the map was never discovered with a link. The Inventory may still list it.',
        '“Location data is still downloading” means the database is not on the server yet — the map lights up once it lands; if the download failed, open the Updates page and try again. No arcs usually means no traffic in the range, or everything is below the minimum-traffic threshold — widen the range or lower the threshold. No lines from home means your public address has not been looked up yet.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'vulnerabilities',
    title: 'Vulnerabilities',
    subtitle: 'Findings from Nuclei, ZAP and Metasploit across all scans',
    route: '/vulnerabilities',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'Every vulnerability finding MosNIC has recorded, across all scans: from Nuclei, ZAP and Metasploit, plus the engine findings (WhatWeb, Nikto, Gobuster, Prowler, firewall rules). Click a number above the list to filter by severity; click a row for the full detail.',
      ),
      s(
        'What it needs',
        'Findings — from a scan with the vulnerability scan enabled, or an engine run that produces findings. No findings yet means nothing has run that produces them.',
      ),
      s(
        'How to run it',
        'Filter by severity, CVE, host or source, sort by severity, newest, name or host, and search. Open a row for its detail, with “View scan” and “View host” links. “Purge findings” bulk-deletes old findings by age or severity; a single finding can be deleted from its row. “New Scan” starts a scan with the vulnerability scan enabled.',
      ),
      s(
        'Reading the results',
        'Each row shows severity, source, the finding, its template, host, port, what matched, and the CVE where one applies. Severity runs critical, high, medium, low, info. CVSS is shown where the finding has a CVE; “No CVE — no CVSS applies” means there is no score to show, and none is invented.',
      ),
      s(
        'Common problems',
        'Purging findings cannot be undone. It deletes the finding records — the scans that found them stay in Scan History.',
        'A finding that will not go away is re-found by the next scan. Fix the underlying problem on the device, then re-scan.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'cve-watch',
    title: 'CVE watch',
    subtitle: 'New CVEs for your watched vendors and products',
    route: '/cve-watch',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'CVE watch checks NVD each night for newly published CVEs matching the vendors and products on your watch list. The newest matches appear in the feed button at the top of every page, next to “Network Operations Centre”, with a badge counting the ones you have not seen; this page shows the full list, 50 at a time. Each row shows the CVE, its severity and CVSS score where known, the watched term it matched, the published date and a one-line summary, and opens the NVD detail page in a new tab. The header also shows a scrolling ticker of the newest matches (it pauses when you hover or tab to it, stays still if your system prefers reduced motion, and scrolling past a CVE never marks it read — only opening the feed does). Each CVE carries labelled lookup links — NVD, CVE.org, CISA KEV lookup (a search of the Known Exploited Vulnerabilities catalogue, not a claim the CVE is in it), OSV and GitHub Advisory — plus vendor/advisory or reference links where the data carries them. The left menu has its own search box, and the − and + buttons beside “Collapse menu” collapse or expand every menu section at once.',
      ),
      s(
        'What it needs',
        'Choose vendors and technologies on this page — grouped catalogue options plus your own custom terms. Your selection is yours only: the header feed, this page and the unread badge then show only related CVEs, and the nightly check collects your selections. Clear removes your selection; Show all watched returns to the shared watch list. Settings → Threat intel still holds the shared alert watch list and severity floor. No NVD account or key is needed.',
      ),
      s(
        'How to run it',
        'There is nothing to run here — the check is part of the nightly update, and the page says when it last checked. Filter by published date (today, last 24 hours, 7, 30 or 90 days, all time, or a custom from/to range), keywords (comma-separated terms must all match; prefix a term with - or use Exclude keywords to hide matches), severity, CVSS score range, watched term and read/unread, and sort by newest, oldest, severity or CVSS. Published times are shown and filtered in your local time. Filters live in the page address, so a filtered view can be shared, bookmarked or reached with the back button; Clear filters resets them. Save as my default stores your filters for the header list and for opening this page without filters in the address — the unread badge always counts every unread CVE for your vendors, whatever your filters or defaults show. Personal filters never change alerts. Opening the header feed marks everything read and clears the badge. In Settings → Threat intel you can also set a minimum severity for CVE watch alerts; that floor affects alerts only, so this feed still shows every severity, and lowering it never sends alerts for CVEs already seen.',
      ),
      s(
        'Reading the results',
        'Catalogue matching uses vendor/product aliases and CPE data where NVD supplies it, with word-boundary checks to reduce mention-only matches; the matched term on each row shows why it appeared, and some matches will still be false positives. A match does not mean any of your devices runs the affected version; matching against the exact version on a device is a later step.',
      ),
      s(
        'Common problems',
        '“Nothing watched yet” means the watch list is empty. “Watch data unavailable” means the nightly update has not filled the feed in yet. This is not real-time: NVD publishing lag plus the nightly check mean the feed shows what was new since the last check, so a CVE disclosed today may not appear until tomorrow.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'patch-tracking',
    title: 'Patch tracking',
    subtitle: 'Which devices are behind on updates, and the CVE that makes it urgent.',
    route: '/patches',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'Which devices are behind on updates, and the CVE that makes it urgent. It reads the package versions the SSH collector and WMI found, and matches them against CVE data.',
      ),
      s(
        'What it needs',
        'Collected package versions — from the SSH engine on Linux hosts or WMI on Windows hosts. A device with no collected packages has nothing to match. Patch tracking itself is switched on in Settings → Updates; while it is off, no advisories are refreshed and the patch endpoints stay closed.',
      ),
      s(
        'How to run it',
        'Browse the list and filter it. Each row is one device. Open the device for its host detail, where the Patch status card links back to the run that collected the version.',
      ),
      s(
        'Reading the results',
        'Each row shows the device, its patch status, its worst version, the top CVE, the source of the version data, and how many advisories were checked. A version match is MosNIC’s own judgement — it never creates a finding. The top CVE is the most urgent match for that device, not a verdict that the device is exploitable.',
      ),
      s(
        'Common problems',
        'A device with no row has no collected package versions. Run the SSH or WMI engine against it first.',
        'A CVE listed against a version can be a false match where the vendor back-ported the fix. Check the CVE detail before treating it as urgent.',
        'If the page says the patch endpoints have not landed, the backend for this feature is still being deployed. Nothing is invented while it is missing.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'config-drift',
    title: 'Config drift',
    subtitle: 'What changed on your network gear since the approved baseline.',
    route: '/config-drift',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'What changed on your network gear since the approved baseline, in plain words. MosNIC collects device configurations read-only, compares each new copy with the approved baseline, and lists every difference as a finding.',
      ),
      s(
        'What it needs',
        'A baseline: the approved configuration for each device, seeded from the device’s own config with your approval. Collection is read-only — no write login, no config is ever pushed back. Config drift is switched on in Settings → Config drift; while it is off, no configs are collected and the drift endpoints stay closed.',
      ),
      s(
        'How to run it',
        'The Findings tab lists every drift finding: device, severity, what changed, status, and when it was first and last seen. The devices tab lists each device with its collector, when it was last collected, the config hash, its baseline, open drift and a Collect button. Approving a change updates the baseline in MosNIC only — nothing is ever written back to a device.',
      ),
      s(
        'Reading the results',
        'A finding is one change: what it was, what it is now, and how severe it is. “Open drift” on a device is how many findings are still unapproved. The config hash changes whenever the collected config changes, so a new hash with no finding means the change was already approved.',
      ),
      s(
        'Common problems',
        'No findings can mean no drift — or no baseline. A device with no baseline has nothing to compare against.',
        'Approving a change you did not expect hides it. Check the finding’s detail first: the change is on the device, and approving only tells MosNIC it is allowed.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'external-exposure',
    title: 'External Exposure',
    subtitle: 'Is anything on your network reachable from the internet?',
    route: '/exposure',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'Checks whether anything on your network answers from the internet. It tests your own public IP — looked up live — from outside, against the ports MosNIC already knows are open on your LAN devices.',
      ),
      s(
        'What it needs',
        'Known open LAN ports — from a scan. With no open ports known, there is nothing to test and the page says so.',
      ),
      s(
        'How to run it',
        'Leave the ports blank to check the ports MosNIC already knows are open on your LAN devices, or type specific ports. Run the check and wait for the result — it probes from outside, so it takes a little while.',
      ),
      s(
        'Reading the results',
        'Each row is one port: the port, the service, whether it is reachable from outside, whether it is open on the LAN, and the result. “Reachable from outside” on a port you did not intend to expose is the finding to act on.',
      ),
      s(
        'Common problems',
        'A port that is open on the LAN but not reachable from outside is behaving correctly — the firewall is doing its job.',
        'A check that finds nothing to test means no open LAN ports are known. Run a scan first to discover them.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'flow',
    title: 'Flow',
    subtitle: 'NetFlow / sFlow / IPFIX listener',
    route: '/flow',
    group: 'Engines',
    sections: [
      s(
        'What it does',
        'The flow listener collects flow records from your exporters. Flows enrich the topology — they never replace SNMP/CDP/LLDP truth. A flow edge is shown as “observed traffic” (dotted) and never upgrades an inferred link. A flow from an unknown IP does not create a device — it is listed as an unknown flow source until a discovery method identifies it.',
      ),
      s(
        'What it needs',
        'Exporters configured to send flows to MosNIC — the page shows the exact collector address to put on them (OPNsense softflowd, a switch, or any NetFlow, sFlow or IPFIX exporter). Flow is switched on in Settings → Traffic (NetFlow); while it is off, the listener cannot start and no flows are collected.',
      ),
      s(
        'How to run it',
        'Flow works in sessions, not runs: start a session to collect, stop it to stop collecting. Stored records remain until retention removes them. Filter the records by exact IP, or clear the filter to see everything. “Resume” restarts a session that stopped.',
      ),
      s(
        'Reading the results',
        'The session table shows each session’s status, ports, start and stop times and record count. The records table is newest first: time, source and destination IP, source and destination port, protocol, bytes, packets, the IOC verdict, the exporter and the flow version. The IOC verdict is the threat-feed match for that flow — the same IOC cache the syslog engine uses.',
        'A staleness warning means the session is still marked listening but no records have arrived for a while. The listener probably died — for example when the worker restarted — and the records it missed are gone.',
      ),
      s(
        'Common problems',
        'A stale listener often recovers on its own: MosNIC re-binds a dead listener automatically when the worker restarts and every 5 minutes. If it does not, resume it here, or stop the session and start a fresh one.',
        'No records at all usually means no exporter is sending. Check the exporter’s target address against the collector address on this page.',
        'A flow from an unknown IP is listed as an unknown flow source. It is not a device until a discovery method identifies it.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    // 1.30.5 NetFlow traffic analysis: rollups, not raw records.
    id: 'traffic',
    title: 'Traffic',
    subtitle: 'NetFlow / sFlow / IPFIX traffic analysis',
    route: '/traffic',
    group: 'Engines',
    sections: [
      s(
        'What it does',
        'Traffic rolls your network flows up every 5 minutes — top talkers, applications, domains, unidentified devices and collectors. The raw flow records are a bounded ring (7 days / 1,000,000 rows); this page only ever shows the rollups, never raw records.',
      ),
      s(
        'What it needs',
        'Traffic is switched on in Settings → Traffic (NetFlow) — one toggle owns the UDP listener and the aggregator, so they can never disagree. Exporters (OPNsense softflowd, a switch, any NetFlow / sFlow / IPFIX exporter) send to this host on ports 2055, 6343 or 4739. While it is off, nothing is collected and the page shows history only.',
      ),
      s(
        'How to run it',
        'Pick a range, then work the tabs: Overview for the shape of the traffic, Flow Explorer for the rollup rows (50 a page, newest first, with filters and CSV/JSON export of exactly the filtered rows), Applications and Domains for the ranked lists, Collectors for the sources sending summaries here.',
        'A collector is a source that sends 5-minute summaries — the OPNsense exporter, a remote node, or an agent feed. Each has its own token, shown once when created and rotatable afterwards. The collect endpoint is LAN-only; MosNIC never opens an inbound port to the internet for it.',
      ),
      s(
        'Reading the results',
        'Overview shows total bytes, packets and flows, traffic over time, top talkers by bytes, top applications and top domains. Flow Explorer is the rollup table — 50 rows a page, newest first — with filters for source, destination, domain, app, port, protocol and ownership, and CSV/JSON export of exactly the filtered rows.',
        'An application marked “(port guess)” was named from the port number only — it was not observed. “observed (Suricata)” means Suricata saw the same connection in the same 5 minutes. A guess never overrides an observed label, and “Unknown” is an honest answer.',
        'A domain is shown only when a DNS answer or a TLS SNI matched the flow in the same 5 minutes; unmatched flows show the bare IP. Full URLs are never shown: once a connection is secure, everything after the domain is encrypted.',
        'Addresses seen in traffic that are not in the inventory are listed as unidentified devices, for review. Nothing is added automatically — scan an address to bring it into the inventory, or ignore it. Ignored addresses stay hidden until you un-ignore them.',
      ),
      s(
        'Common problems',
        'No flows at all usually means no exporter is sending — check the exporter’s target address against the ports in Settings → Traffic (NetFlow), and that the Traffic toggle is on.',
        'Threat-feed matches on flows only happen when the threat-intel feature itself is on (Settings → Threat intelligence feeds) — the Traffic page’s IOC matching toggle is subordinate to it. A match raises a finding against your device, never against the bad address itself.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'correlation',
    title: 'Correlation',
    subtitle: 'Conflicts waiting for your decision',
    route: '/correlation',
    group: 'Engines',
    sections: [
      s(
        'What it does',
        'Correlation cross-checks IP, MAC, hostname, vendor/OS and neighbours from every engine — and can do the same on its own, from its own MAC/ARP suck, SNMP and CDP/LLDP. Merge key, in order: MAC, then IP, then hostname. A disagreement is always a row here; the losing value is kept in provenance and in the row — nothing is silently overwritten, and no device is ever auto-merged.',
      ),
      s(
        'What it needs',
        'Discovery data from the engines — or its own collection. Correlation is switched on in Settings → Correlation; while it is off, no conflicts are collected and the correlation endpoints stay closed.',
      ),
      s(
        'How to run it',
        'Each open conflict is a row. Filter by status — Open, All statuses, Accepted new, Kept old, Dismissed — and decide each row yourself: accept the new value, keep the old one, or dismiss it. “Re-correlate now” re-runs the cross-check; “Export CSV” downloads the list. Nothing here auto-resolves.',
      ),
      s(
        'Reading the results',
        'Each row shows the source, the value in dispute, the confidence, and when it was seen. The subtitle counts how many conflicts are shown. The losing value stays in the row’s provenance, so a decision can be checked later.',
      ),
      s(
        'Common problems',
        '“Every engine agrees” means what it says — or correlation has not run yet. Run a discovery method, or tap “Re-correlate now”.',
        'A conflict that keeps coming back means the sources genuinely disagree. Decide it, then fix the source that is wrong — the next correlation will raise it again otherwise.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'firewall-page',
    title: 'Firewall',
    subtitle: 'Multi-vendor firewall discovery — read-only',
    route: '/firewall',
    group: 'Engines',
    sections: [
      s(
        'What it does',
        'Firewalls are fingerprinted first — MosNIC never trusts the user’s word alone — and collected read-only: API first, then SNMP, then read-only SSH. The firewall sits as the L3 boundary in the topology, zones as subgraphs, VPN tunnels as links to their peers. A rule change, NAT change or VPN going down is a change-timeline event with an alert.',
      ),
      s(
        'What it needs',
        'A firewall of any supported vendor and a discovery run against it, which needs a read-only credential from the vault. Until one has been run, the page is empty.',
      ),
      s(
        'How to run it',
        '“Run a firewall discovery” opens the Firewall engine page, where the run is started. Back here, each discovered firewall is a row — open one for its detail: rules, NAT, objects and VPN.',
      ),
      s(
        'Reading the results',
        'Rule contents are senior, manager and superadmin only. A junior role sees only that a firewall exists, its interfaces and whether it is up or down — never rule contents. The detail page shows the rules in order (order is data, not insertion order), NAT, objects and VPN tunnels.',
      ),
      s(
        'Common problems',
        '“No firewalls discovered yet” means no discovery has run. Run one against your firewall, picking its vendor, with a read-only credential.',
        'Rule contents hidden from your role is by design, not a fault. Ask a senior to review the firewall with you.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'firewall-detail',
    title: 'Firewall',
    subtitle: 'One firewall, in detail',
    route: '/firewall/:id',
    group: 'Engines',
    sections: [
      s(
        'What it does',
        'One firewall, in detail: its rules, NAT, objects and VPN tunnels, and what MosNIC will and will not do to it. The subtitle is the vendor, firmware, status and high-availability state.',
      ),
      s(
        'What it needs',
        'A firewall discovery run that collected this firewall. Rule contents need the firewall.rules permission — junior sees only that the firewall exists, its interfaces and up/down status.',
      ),
      s(
        'How to run it',
        'Open it from the Firewall list. “All firewalls” goes back. The rules table lists every rule in order; the NAT, objects and VPN sections list those in turn.',
      ),
      s(
        'Reading the results',
        'Rules show source, destination, service/port, action, whether enabled, whether logged, hit count and description — in order, because order is data. NAT shows the translation; objects show aliases and groups; VPN shows each tunnel’s peer, status, uptime and bytes in and out. The “What MosNIC will and will not do” card states the read-only promise: MosNIC reads rules, NAT, objects and VPN tunnels via the vendor API, then SNMP, then read-only SSH where supported — and never edits or reorders them.',
      ),
      s(
        'Common problems',
        'A rule change, NAT change or VPN going down appears as a change-timeline event with an alert. Check the Timeline for when it happened.',
        'If the firewall’s data looks old, run a fresh firewall discovery — this page shows the last collection, not a live read.',
      ),
    ],
    versionLine: appVersionLine(),
  },
]
const PAGE_GUIDES_2: GuideEntry[] = [
  {
    id: 'reports',
    title: 'Reports',
    subtitle: 'Generate and download network reports',
    route: '/reports',
    group: 'Output',
    sections: [
      s(
        'What it does',
        'Generates and downloads network reports: inventory, one scan, vulnerability, executive, ports, port changes, topology and device detail. Each type has genuinely different content — the executive report is one or two pages in plain words with no CVE ids by design, the senior report groups findings with trends and recommendations, and the junior report has the full detail with a CSV of one row per finding or port.',
      ),
      s(
        'What it needs',
        'Data to report on: scans, findings or inventory. A report type that has nothing to cover will say so rather than invent content. A branding template is optional — pick one on the form, or use the default look.',
      ),
      s(
        'How to run it',
        'Pick the report type, the format (PDF or CSV), the tier (executive, senior or junior) and the scope — a scan, a date range, or an engine, depending on the type. Tick the sections to include, set the minimum severity where the type offers it, and generate. The report appears in the list below with View / Download; the list can be filtered, and a report can be deleted from its row.',
      ),
      s(
        'Reading the results',
        'The list shows each report’s title, type, detail, scope, format, status, when it was created and who created it. A report that covers no vulnerability findings says so — either the scan found none, or none meet the report’s minimum severity. The tier decides the depth: executive is the short plain-words version, senior adds grouping and trends, junior has everything.',
      ),
      s(
        'Common problems',
        'A report that generates with no findings usually has its minimum severity set too high, or the scan it covers found none. Widen the severity or pick a different scan.',
        'Only PDF and CSV are offered. XLSX, JSON and XML were removed — the download endpoint regenerates the requested format on demand.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'report-branding',
    title: 'Report branding',
    subtitle: 'Customise how generated reports look',
    route: '/reports/branding',
    group: 'Output',
    sections: [
      s(
        'What it does',
        'Sets how generated reports look: the logo, organisation name, header and footer text, accent colour, and which sections each report type shows by default. It applies to generated PDFs and CSVs.',
      ),
      s(
        'What it needs',
        'Nothing — the defaults already produce a branded report. A logo file is optional; “Remove logo” takes it off again.',
      ),
      s(
        'How to run it',
        'Change the fields and “Save branding”. The settings apply to reports generated after saving — reports already generated keep the look they were made with.',
      ),
      s(
        'Reading the results',
        'The form shows the current branding: the logo as it will appear, the organisation name, the header and footer text, the accent colour, and the default sections per report type. Different looks for different reports are templates, on the Report branding templates page.',
      ),
      s(
        'Common problems',
        'A report that looks unbranded was generated before the branding was saved. Generate it again.',
        'A logo that will not save is usually the wrong file: use a PNG or JPG. The page says the size it accepts.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'report-branding-templates',
    title: 'Report branding templates',
    subtitle: 'Different looks for different reports',
    route: '/reports/branding/templates',
    group: 'Output',
    sections: [
      s(
        'What it does',
        'Different looks for different reports: up to three branding templates, each with its own logo, organisation name, header and footer text and accent colour. Pick one on the report form when you generate a report.',
      ),
      s(
        'What it needs',
        'Nothing to start — the Default template already exists. A template is optional; without picking one, reports use the Default.',
      ),
      s(
        'How to run it',
        '“New template” creates one (three at most in this version). “Edit” changes a template’s look and which sections it shows by default; “Remove logo” takes its logo off. Pick a template on the Reports form when generating.',
      ),
      s(
        'Reading the results',
        'Each template card shows its look and its default sections. The Default template is the one reports use when no template is picked. A default executive report shows the roll-up sections — recommendations, summary, risks, changes, log ingest, config drift, patch and flow summaries.',
      ),
      s(
        'Common problems',
        'Three templates is the limit in this version. Delete one before adding another.',
        'The template Edit form only offers the four original executive sections as tick boxes — the roll-up sections cannot be edited in the form yet. They are set on the Default template by the system.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'scheduled-reports',
    title: 'Scheduled reports',
    subtitle: 'Reports emailed on a weekly or monthly schedule',
    route: '/reports/scheduled',
    group: 'Output',
    sections: [
      s(
        'What it does',
        'Reports emailed on a weekly or monthly schedule. This list shows only your own scheduled reports — every user manages theirs.',
      ),
      s(
        'What it needs',
        'An email destination that works, and a report type worth repeating. The mail itself goes through the system’s mail settings, set by a superadmin.',
      ),
      s(
        'How to run it',
        'Create a scheduled report with a name, the report it sends, how often (weekly or monthly) and who receives it. The list shows the schedule, the report, the recipients, the last run and the status. Edit or delete from the row.',
      ),
      s(
        'Reading the results',
        '“Last run” is when it last sent; “Status” is whether the schedule is active. A scheduled report that never ran has no last run — check the schedule and the recipients.',
      ),
      s(
        'Common problems',
        'A report that never arrives usually means the mail settings are wrong — the scheduled report still tries the placeholder mail host and fails. A superadmin needs to set a real mail host in System settings first.',
        'Only your own scheduled reports are listed here. Someone else’s schedule is on their own list, not yours.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'integrations',
    title: 'API',
    subtitle: 'API keys and outbound webhooks',
    route: '/integrations',
    group: 'System',
    sections: [
      s(
        'What it does',
        'Two ways MosNIC talks to the outside world: API keys, for scripts and tools that call MosNIC’s API, and outbound webhooks, for MosNIC to tell another system when something happens.',
      ),
      s(
        'What it needs',
        'Nothing to look. To create a key you need the integrations.manage permission; to receive webhooks you need a URL that accepts them.',
      ),
      s(
        'How to run it',
        'Create an API key with a name, the scopes it may use and an expiry. MosNIC shows the key once when it is created — copy it there and then, because it is never shown again. Create a webhook with a name, a URL, the events it fires on and a secret. Both lists have Edit and Delete on each row.',
      ),
      s(
        'Reading the results',
        'Keys show name, prefix, scopes, last used, expiry and status; webhooks show name, URL, events, secret and status. “Last used” is when the key last called the API — a key that has never been used shows no date. “Status” is whether the key or webhook is active.',
      ),
      s(
        'Common problems',
        'A key that stops working has usually expired, or its scopes do not cover the call. Check the expiry and the scopes, then create a fresh key.',
        'A webhook that never fires usually has the wrong URL or the wrong events picked. The secret is what the receiving end uses to check the call really came from MosNIC.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'netbox',
    title: 'NetBox',
    subtitle: 'Browse NetBox, look up IPAM, and write discoveries back (review-first)',
    route: '/netbox',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'Browses your NetBox device inventory and scans the devices you pick, answers IPAM questions, and — in the Write-back tab — writes SNMP/CDP/LLDP discoveries and scoped scan IP inventory back to NetBox as devices, interfaces, modules, platforms and IPs. Write-back is off by default and review-first: dry-run shows the diff, apply needs the approved diff, and nothing is ever deleted.',
      ),
      s(
        'What it needs',
        'A NetBox connection: the URL and a token, stored server-side and never shown here beyond “saved”. Set it up in My settings → Integrations — NetBox. Write-back additionally needs a separate write token, a mode (review/assisted/strict), a tag name/slug and site/role defaults in System settings → NetBox — sites and tenants are never invented from a scan.',
      ),
      s(
        'How to run it',
        'Browse the Devices list and filter it, pick the devices to scan, and start the scan. For IPAM, type an IP, CIDR, range or name and “Look up”. For write-back, run Preflight, then Dry-run, read the diff and unresolved queue (exact missing site/dependency reasons), resolve or map items, then tick the confirmation and Apply the approved diff.',
        'The “What to write back” filter (Write-back tab or System settings → NetBox) picks which discovery/inventory object types are planned: devices, interfaces, IP addresses, prefixes, VLANs, modules, platforms, CDP/LLDP neighbours, cables and supporting catalogue objects. Presets cover Devices only, Devices + IPs, IPAM only and Full inventory. Prerequisites are auto-included and shown locked — IP addresses also write their interfaces and devices, cables also write both endpoint interfaces and any neighbour-only device, and required catalogue objects (tag, site, manufacturer, device type, role) come along whenever a selected type needs them. Excluded types are not pulled from inventory or planned at all. Until you change a tick, write-back keeps its previous behaviour.',
        'The “Site” card on the Write-back tab chooses which NetBox site a run lands in. Auto keeps the usual resolution — mapping rule, containing prefix, existing device, then the configured default site. “Existing NetBox site…” picks from a read-only list of your NetBox sites; “New site…” lets you type a name (the slug fills in automatically and can be edited). A chosen site overrides Auto for every candidate in that run, and existing devices planned into a different site show a site change in the diff. The choice is bound into the approved diff hash. A new site shows as create in the dry-run and is created only when you approve and apply in review/assisted mode; in strict mode it queues unresolved, as does a name/slug that clashes with a different existing site or a picked site that has since been renamed or deleted — MosNIC never substitutes a site silently. Tick “Also save as the default site” (or “Save as default site now”) to make it the configured default for Auto runs; otherwise it applies to that run only. Scope presets remember the site choice too.',
        'Every card on the Write-back tab collapses/expands (the chevron in its header; Expand all / Collapse all above the cards, remembered in this browser). “Search this page” filters to matching cards — labels, help text, object types, site/slug values and preset/scope terms — expands the matches and highlights them without losing anything you typed; clear the search (or press Escape) to restore the previous layout.',
        'The “Slugs” card adds NetBox names/slugs for the supporting catalogue objects and applies them to the whole run at once — plain Dry-run, scoped dry-run and a saved schedule. Tag, tenant and role apply to every candidate (tenant is still never invented: it only applies when you type one); manufacturer, device type and platform set the placeholder used only when discovery has no evidence, so discovered values are never overwritten. The site row in this card is the same choice as the Site card. Leave a row empty to keep the configured setting; slugs fill in from the name and can be edited. An exact existing object is a no-op, a clashing name/slug queues unresolved and nothing is renamed, and missing objects are created only on approved apply in review/assisted mode (strict queues them). Tick “Also save as defaults” to store them as the configured defaults; scope presets remember slug choices too.',
        'The “Scheduled run” card runs write-back on a schedule — hourly, daily, weekly, monthly, every N minutes or a custom cron expression, in a timezone you pick, with the next run shown in that timezone and UTC. It is off and dry-run only by default. “Save schedule” captures a snapshot of the current page selections (scope, site, slugs, object types); editing the page afterwards does not change the saved schedule until you save again, and the saved snapshot summary is shown on the card. Auto-apply needs the schedule toggle plus its confirmation AND write-back enabled globally in assisted mode with the global auto-apply gate on — review and strict never auto-apply. “Run now” runs the saved snapshot immediately, dry-run unless auto-apply is on and you confirm it. Missed runs collapse to one catch-up run, a run that would overlap another write-back run is skipped, failures wait for the next occurrence (no retry storm), and every save/enable/disable/run/skip/failure is audit-logged. Recent scheduled and manual runs with counts are listed on the card.',
        'The “Scan IP inventory scope” card writes back IP inventory from MosNIC scans, not only SNMP/CDP/LLDP discoveries. Filter by date/time (presets or custom from/to, meaning first seen, last seen or scan time), single IPs, IP ranges and CIDR subnets to include/exclude, a scan, profile, scan type or source, device class, vendor or hostname, and alive/recent only. Preview shows counts and a sample page without contacting NetBox; save scopes as presets to reuse them. Object types picked in the scope card apply to that scoped run only, with prerequisites auto-included. Dry-run binds the exact scope into the diff hash, so approving one scope can never apply another. IPs without a known mask are written as /32, containing prefixes come only from interface masks or include CIDRs, and hostname/MAC/first/last-seen evidence rides in standard NetBox fields (DNS name, description, interface MAC, tag) — no custom fields are invented. A plain Dry-run without a scope keeps the previous discovery-only behaviour.',
      ),
      s(
        'Reading the results',
        'Devices show name, primary IP, site, role, status and tags. Write-back shows create/update/no-op/unresolved/conflict/held counts per object, field changes, and the unresolved queue. The custom tag is union-applied so existing NetBox tags are kept.',
      ),
      s(
        'Common problems',
        '“NetBox is not configured” means the URL or token is missing. Set it in My settings → Integrations — NetBox. “No site matched” in write-back means no mapping rule, containing prefix or enabled default site resolved — pick a site in the Site card, set a default site or add a mapping rule; MosNIC will not guess a site.',
        'A device that will not scan is usually a scope refusal. The same rules as typed targets apply, so check the address is on your own network.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'arp-sync',
    title: 'ARP sync',
    subtitle: 'MAC addresses from your router and firewall ARP tables.',
    route: '/arp-sync',
    group: 'Overview',
    sections: [
      s(
        'What it does',
        'Pulls MAC addresses from your router and firewall ARP tables, so devices show a vendor without a scan ever seeing Layer 2. Each sync run is recorded, and each MAC it saw is listed as an entry.',
      ),
      s(
        'What it needs',
        'An ARP source: OPNsense is live-verified — one API call covers every VLAN on this network. Every Cisco source (IOS, ASA, Catalyst, NX-OS) is stub-verified only: there is no live Cisco device on this network, so the Cisco paths were proven against canned outputs, not a real box. Live verification is due the day a Cisco box is added.',
      ),
      s(
        'How to run it',
        'Every card/section on this page collapses and expands — Sources (and each source card), Recent sync runs, Entries, Conflicts to review, Verification status and Data retention — with Expand all / Collapse all at the top. The choice is remembered in this browser; collapsing keeps your filters and the header still shows counts, pending conflicts and errors.',
        'Sync runs happen on their schedule, or start one from the page if you hold arpsync.sync. The runs table lists each run with what it saw; the entries table lists the MACs. A MAC that disagrees with what MosNIC already holds becomes a conflict to resolve. “Purge ARP entries” or “Purge sync runs” deletes in the scope you pick — purging cannot be undone, but devices keep the MAC addresses and vendors they already have, and pending conflicts and running runs are never deleted.',
      ),
      s(
        'Reading the results',
        'A run shows its source, when it started, its status, how many MACs it saw, how many were new or updated, how many conflicts it raised, how many it skipped, and any error. An entry shows IP, MAC, vendor, source, interface, hostname, and first and last seen. A conflict means a source disagrees with the stored MAC — decide it here.',
      ),
      s(
        'Common problems',
        'No entries at all means no source has synced yet, or no source is enabled. Check the sources — the page shows how many are enabled out of the total.',
        'If you cannot run a sync or resolve a conflict, your role lacks arpsync.sync. The page says so at the top.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'syslog',
    title: 'Syslog / SIEM',
    subtitle: 'Stream MosNIC events to a SIEM as syslog',
    route: '/syslog',
    group: 'System',
    sections: [
      s(
        'What it does',
        'Streams MosNIC events out to a SIEM as syslog. Each destination is a rule: which events go, in what format, to where.',
      ),
      s(
        'What it needs',
        'A SIEM (or any syslog receiver) that accepts the stream, and its address in the destination. Without one, there is nowhere to send events to.',
      ),
      s(
        'How to run it',
        'Add a destination with the events it should carry and the format. The list shows each destination’s status; delete one from its row.',
      ),
      s(
        'Reading the results',
        'Each row shows the event, the format, the status, how many send attempts were made, the last error, and when. An error with attempts climbing means the receiver is not answering — check its address and that it accepts syslog.',
      ),
      s(
        'Common problems',
        'Events that never arrive usually mean the receiver’s address is wrong or its firewall blocks the stream. The error column on the row names the failure.',
        'This page sends MosNIC events out. Logs coming in from your devices are Syslog ingest, a different page.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'syslog-ingest',
    title: 'Syslog ingest',
    subtitle: 'Logs from your own devices — collected here, rolled up by the minute, never kept raw past a day.',
    route: '/syslog-ingest',
    group: 'Engines',
    sections: [
      s(
        'What it does',
        'Collects syslog from your own devices into per-minute rollups. Raw logs are never kept past a day — what stays is the rollup: how many messages, from where, about what. The Overview tab is the summary, Sources is the senders, Events is the rollups, Alerts is the thresholds, and Reviews is the ownership decisions.',
      ),
      s(
        'What it needs',
        'Sources sending syslog to MosNIC. Add a source on the Sources tab (name, kind, sender, protocol) and point the device at MosNIC. The receiver listens on port 514 inside the container, published as 5514 on the host — a sender must target 192.168.1.23:5514, not 514. Nothing is collected until a source is sending.',
      ),
      s(
        'How to run it',
        'Add a source, then use “Test” to check it answers. Watch the Overview for messages arriving, and the top talkers for who is loudest — “Resolve top talkers” matches their IPs to devices. Export the shown rollups as CSV or JSON, or delete the shown rollups. Ownership is decided on the Reviews tab: which device a source IP belongs to.',
      ),
      s(
        'Reading the results',
        'A source shows its name, kind, sender, protocol, status, when it was last seen and how many messages it sent. A rollup shows the minute, source IP, destination, action, ownership, device, count and a sample. An alert row shows what was observed, the threshold, when it started and its status. A review row shows what was decided, by whom and when.',
      ),
      s(
        'Common problems',
        '“Nothing is being collected right now” means no source is sending. Check the device points at 192.168.1.23:5514, and that the source exists on the Sources tab.',
        'A source IP with no device is listed as an unknown source until its ownership is decided on the Reviews tab. Use “Resolve” to match it.',
        'Raw messages are gone after a day by design. Only the per-minute rollups remain — that is the retention rule, not data loss.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'scheduled-scans',
    title: 'Scheduled Scans',
    subtitle: 'Recurring scans on a schedule',
    route: '/schedules',
    group: 'Output',
    sections: [
      s(
        'What it does',
        'Recurring scans on a schedule: the same scan, run again on a timetable, without anyone starting it.',
      ),
      s(
        'What it needs',
        'A scan worth repeating — its targets, type and profile. A schedule with no targets runs against nothing.',
      ),
      s(
        'How to run it',
        '“New schedule” creates one: name it, set the targets and scan type, and pick when it repeats. “Run now” runs it once outside the timetable; “Edit” changes it; “Delete” removes it. The list shows each schedule’s name, targets, type, whether it is enabled, and its next and last runs.',
      ),
      s(
        'Reading the results',
        '“Next run” is when it runs next; “Last run” is when it last ran. A schedule that is disabled never runs — the Enabled column says so. A last run that failed links to the scan, where the reason is shown.',
      ),
      s(
        'Common problems',
        'A schedule that never runs is usually disabled. Check the Enabled column first, then the next-run time.',
        'A schedule whose targets changed needs editing. It keeps running the targets it was created with until you change it.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'scan-profiles',
    title: 'Scan Profiles',
    subtitle: 'Reusable scan configurations',
    route: '/profiles',
    group: 'Output',
    sections: [
      s(
        'What it does',
        'Reusable scan configurations: a named set of scan choices — ports, options, vulnerability scan and the rest — saved once and picked on the New Scan form, instead of setting them every time.',
      ),
      s(
        'What it needs',
        'Nothing — profiles are just saved choices. Create one from scratch with “New profile”.',
      ),
      s(
        'How to run it',
        '“New profile” creates one; “Edit” changes it; “Delete” removes it. Pick a profile on step 2 of the New Scan wizard to use it.',
      ),
      s(
        'Reading the results',
        'Each profile is a row with its name and what it sets. Changing a profile changes every future scan that picks it — scans already run keep the settings they ran with.',
      ),
      s(
        'Common problems',
        'A profile that seems to do nothing was not picked on the New Scan form. Profiles only apply when chosen on step 2.',
        'Deleting a profile that a scheduled scan uses leaves the schedule with the settings it was created with. Check the schedule after deleting.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'notifications',
    title: 'Notifications',
    subtitle: 'How MosNIC alerts you',
    route: '/notifications',
    group: 'System',
    sections: [
      s(
        'What it does',
        'How MosNIC alerts you: the system’s notification rules — email, Telegram and webhook alerts for scan events. These are the system’s rules; every user manages their own in My settings.',
      ),
      s(
        'What it needs',
        'A channel that works: an email destination, a Telegram chat, or a webhook URL. The mail and bot settings themselves live in System settings, set by a superadmin.',
      ),
      s(
        'How to run it',
        'Each row is one rule: the channel, the event, the destination, and whether it is enabled. Add, edit, delete or test a rule from its row — “Test” sends a test alert through that channel.',
      ),
      s(
        'Reading the results',
        'The table shows channel, event, destination, enabled and test. A rule that is disabled never fires. A test that never arrives means the channel is misconfigured — check the destination and the system mail or bot settings.',
      ),
      s(
        'Common problems',
        'Your own alerts are not here. This page is the system’s rules; your own notification, Telegram and report settings live in My settings.',
        'Email alerts that never arrive usually mean the mail host is the placeholder. A superadmin needs to set a real mail host in System settings first.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'user-management',
    title: 'User Management',
    subtitle: 'Accounts and roles',
    route: '/users',
    group: 'System',
    sections: [
      s(
        'What it does',
        'Every account on MosNIC: who can sign in, what role they hold, whether two-factor authentication is on, and when they last signed in.',
      ),
      s(
        'What it needs',
        'The users.manage permission to change anything. Without it you can see the list, but the page says your role does not include managing users — it needs the “Manage users” permission (users.manage). Ask a superadmin to create users or change roles.',
      ),
      s(
        'How to run it',
        '“New user” creates an account with a username, email and role. “Edit” changes it; “Reset 2FA” clears a user’s two-factor setup so they can set it up again; “Delete” removes the account.',
      ),
      s(
        'Reading the results',
        'Each row shows username, email, role, status, whether 2FA is on, when the account was created and the last login. A user who has never signed in has no last login.',
      ),
      s(
        'Common problems',
        'A user who cannot sign in may have the wrong role, a locked account, or a lost second factor. Reset 2FA from here; check the role and status on the row.',
        'Deleting a user does not delete the scans or reports they created. Those stay, with the user reference cleared — the history is preserved, not wiped with the account.',
        'You cannot delete your own account from here.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'roles',
    title: 'Roles',
    subtitle: 'Who can do what — roles and their permissions',
    route: '/roles',
    group: 'System',
    sections: [
      s(
        'What it does',
        'Who can do what: every role and the permissions it holds. The four built-in roles are junior, senior, manager and superadmin; custom roles can be added.',
      ),
      s(
        'What it needs',
        'The roles.manage permission to change anything. Without it, the page is read-only.',
      ),
      s(
        'How to run it',
        '“New role” creates one from scratch; “Clone” copies an existing role to edit; “Edit” changes a role’s permissions; “Delete” removes a custom role. “Save role” applies the changes. A role change applies to the very next request — the user does not need to sign in again.',
      ),
      s(
        'Reading the results',
        'Each role lists its permissions by group: Dashboard & System, Scans, Inventory, Vulnerabilities, Reports, Schedules & profiles, Notifications, Settings, Users & roles, Integrations, ARP sync and SIEM / syslog. Superadmin holds every permission in the catalogue (210 grantable).',
      ),
      s(
        'Common problems',
        'A permission that seems missing may belong to a role the user does not hold. Check the user’s role on User Management, then the role’s permissions here.',
        'Built-in roles cannot be deleted. Clone one if you need a variant.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'system-logs',
    title: 'System Logs',
    subtitle: 'Application and scanner audit logs',
    route: '/logs',
    group: 'System',
    sections: [
      s(
        'What it does',
        'The application and scanner audit logs: who did what and when, in one list. It is the record for checking a change after the fact.',
      ),
      s(
        'What it needs',
        'The audit.view permission. Without it, the page is not offered.',
      ),
      s(
        'How to run it',
        'Filter the logs, page through them, and “Refresh” for the latest. “Export logs” downloads the list.',
      ),
      s(
        'Reading the results',
        'Each row shows the time, the level, the component, the action, the message and the user. The level is how serious the entry is; the component is which part of MosNIC wrote it.',
      ),
      s(
        'Common problems',
        '“No logs found” means nothing matches the current filter, not that logging is off. Adjust the filters or check back later.',
        'An entry with no user is a system action, not a person — a scheduled job, a worker, or the system itself.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'system-settings',
    title: 'System settings',
    subtitle: 'Application and scanning defaults — system-wide, superadmin only.',
    route: '/settings',
    group: 'System',
    sections: [
      s(
        'What it does',
        'Application and scanning defaults — system-wide, superadmin only. Your own settings live in My settings. This is where the engines are switched on and off, the credentials live, scan defaults are set, and retention is managed.',
      ),
      s(
        'What it needs',
        'The settings.view permission to see it, and settings.edit to change it. Without edit, the page is read-only and says so.',
      ),
      s(
        'How to run it',
        'Use the filter box to find a section, or “Collapse all” / “Expand all” to see the shape of the page. The top “Save settings” button saves every section and every engine in one save; each section’s own Save saves only that section. Data retention has no Save — its purge buttons act immediately. Credentials are edited in the Credentials section — the one credentials home — with “Add credential”, “Edit” and “Delete” on each row. Which credential wins: a login entered on the run form first, then a credential scoped to that device, then one scoped to the device’s tag, then one scoped to the engine, then the global credential.',
      ),
      s(
        'Reading the results',
        'Sections include Scan defaults, Engines (one toggle per engine), Credentials, Seed discovery, the Deep Discovery methods, Authentication, and retention. Authentication holds local sign-in, the password method order (local always last), RADIUS, TACACS+, Entra ID Microsoft SSO and the two-factor role policy in one place. TACACS+ and SSO are off until you configure them: TACACS+ needs the server host, shared secret and what it returns for role; SSO needs an Entra app registration (tenant ID, client ID, client secret, redirect URI https://192.168.1.23:8443/auth/entra/callback — Entra rejects http redirect URIs, so use the HTTPS :8443 address and trust its certificate once). External sign-ins skip MosNIC two-factor; the provider owns the second factor. A section’s fields show the current values; a changed value that has not been saved is still just an edit on the page. Changes apply to new scans.',
      ),
      s(
        'Common problems',
        'An engine that is off greys out in the nav and its page shows the disabled notice. Turn it on here, in the Engines section.',
        'A credential that seems ignored is usually outranked: a run-form login beats a device credential, which beats a tag credential, which beats an engine credential, which beats the global one.',
        'The old community and Windows login settings rows are kept, inert — their values were copied into the vault on startup. Edit them in Credentials, not here.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'my-settings',
    title: 'My settings',
    subtitle: 'Your own notification, Telegram, report and integration settings',
    route: '/my-settings',
    group: 'System',
    sections: [
      s(
        'What it does',
        'Your own settings: your dashboard widgets, your theme, your notifications, your Telegram chat, your scheduled reports and your integrations — NetBox among them. Nothing here affects anyone else.',
      ),
      s(
        'What it needs',
        'Nothing — every user has these settings. The Telegram bot token itself is a system setting, set by a superadmin in System settings; your chat is yours.',
      ),
      s(
        'How to run it',
        'Each card saves on its own. Dashboard: switch on the widgets you want (a hidden widget keeps its size and position). Appearance: pick your theme and topology icon set — the theme applies to the whole of MosNIC. Notifications: pick which events alert you and how — turn everything off here to silence your own alerts without affecting anyone else. Telegram: link your own chat and test it. Reports: where your scheduled reports go and how detailed they are by default (the organisation’s logo and name are set by an admin in Report Branding, not here). Integrations — NetBox: the URL and token for your own NetBox connection.',
      ),
      s(
        'Reading the results',
        'Each card shows its current state: which widgets are on, which theme is picked, which events alert you, whether your Telegram chat is linked, and whether NetBox is configured. A test result appears under the card you tested.',
      ),
      s(
        'Common problems',
        'Alerts you never get are usually switched off here, or the channel is misconfigured. Check the Notifications card first, then test the channel.',
        'A Telegram test that fails usually means the chat is not linked yet, or the system bot token is not set. Link the chat here; the token is a superadmin’s job in System settings.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'profile',
    title: 'Profile',
    subtitle: 'Your name, photo and password',
    route: '/profile',
    group: 'System',
    sections: [
      s(
        'What it does',
        'Your name, photo, role and password — these are yours only. It is reached from the identity chip in the header and from My Settings.',
      ),
      s(
        'What it needs',
        'Nothing — it is your own account.',
      ),
      s(
        'How to run it',
        'Change your display name (it is shown in the header when set — your username is how you sign in), upload a photo (square photos look best; PNG or JPG, 1 MB or smaller), or change your password. Each card saves on its own.',
      ),
      s(
        'Reading the results',
        'The Role card shows what you are allowed to do in MosNIC. A message under a card confirms the change, or names the problem.',
      ),
      s(
        'Common problems',
        'Changing your password signs you out — sign in again with the new one.',
        'A photo that will not save is usually too big or the wrong type. Keep it square, PNG or JPG, 1 MB or smaller.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'system-health',
    title: 'System Health',
    subtitle: 'Service status and statistics',
    route: '/health',
    group: 'System',
    sections: [
      s(
        'What it does',
        'Live status of MosNIC services — refreshes every 15 seconds. Two views: the backend services, and the Docker containers MosNIC runs in.',
      ),
      s(
        'What it needs',
        'The system.view permission. The container list needs the backend to reach the Docker socket — the socket mount is added in docker-compose.yml and takes effect after the next deploy.',
      ),
      s(
        'How to run it',
        'Watch the page — it refreshes itself every 15 seconds. “Refresh now” reloads it immediately.',
      ),
      s(
        'Reading the results',
        'Services show each backend component and whether it is up. Containers show the container, image, state, uptime, CPU, memory and restarts. A container with many restarts is the one to look at first. “No MosNIC containers found” means the Docker daemon answered but reported no mosnic-* or nnic-zap containers.',
      ),
      s(
        'Common problems',
        '“The backend could not reach the Docker socket, so no container stats are available” means the socket mount is missing. It is added in docker-compose.yml and takes effect after the next deploy.',
        'A service that reports nothing has not returned per-service status. Refresh the page — if it stays empty, the backend is not reporting service health.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'updates',
    title: 'Updates',
    subtitle: 'Check for new versions, upgrade safely, and roll back from a snapshot.',
    route: '/updates',
    group: 'System',
    sections: [
      s(
        'What it does',
        'Checks for new versions, upgrades safely, and rolls back from a snapshot. A snapshot is taken before every upgrade, so an upgrade can be undone.',
      ),
      s(
        'What it needs',
        'The updates.manage permission (superadmin only in practice). The upgrader needs to reach the release source to check for a new version.',
      ),
      s(
        'How to run it',
        'Check for a new version first. If one is offered, upgrade from here — a snapshot is taken automatically before the upgrade starts. “Roll back” restores the app and data to a snapshot. If the main app is down, “Roll back (direct upgrader)” rolls back through the upgrader service itself.',
      ),
      s(
        'Reading the results',
        'Current version shows what is running. Data & engine updates show each source, when it was last updated, its version or count, and its status. Snapshots show the date, version, size, whether it was verified, and who created it. Upgrade history shows when, who, from which version to which, the result and how long it took.',
      ),
      s(
        'Common problems',
        'A snapshot is taken before every upgrade. If there are no snapshots, no upgrade has run yet — or take one now from this page.',
        'A failed upgrade leaves the previous version in place. Roll back to the snapshot taken before it, and check the upgrade history for the result.',
        '“No snapshots have been taken” is normal on a fresh install. One is taken automatically before every upgrade.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'help-index',
    title: 'Help index',
    subtitle: 'Every guide, in one place',
    route: '/help',
    group: 'System',
    sections: [
      s(
        'What it does',
        'Every Help guide in one place, grouped like the navigation: Overview, Engines, Output and System. Each card is one page’s guide — the same five sections every guide has.',
      ),
      s(
        'What it needs',
        'Nothing. A guide opens from its own page, which sits behind that page’s permission — help adds no permission of its own. The index itself lists every guide; a card for a page you cannot view still navigates there, and the page then shows the “You don’t have access” panel instead of the guide.',
      ),
      s(
        'How to run it',
        'Click a card. It takes you to that page and opens its guide. Or open a guide from its own page, with the “Help guide” link by the title or the “?” key.',
      ),
      s(
        'Reading the results',
        'Cards are grouped by area. The group label and “5-section guide” sit under each title, and “Read guide →” on the right. A card for a page you do not have permission to view navigates to that page’s access notice, not to its guide — that is the page’s permission working, not a broken card.',
      ),
      s(
        'Common problems',
        'A page with no card has no guide — Login, Setup and the not-found page have none, by design.',
        'If a card opens the wrong page, it is a registry mistake, not your navigation. The card’s title is the page’s real title.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'master-scan',
    title: 'Master Scan',
    subtitle: 'Run every tool in turn against your targets — one scan, one report',
    route: '/master-scans',
    group: 'Engines',
    sections: [
      s(
        'What it does',
        'A master scan runs every tool in turn against your targets and reports on the whole run: subdomain tools first, then a fast port sweep, then Nmap service detection, then website checks — each result deciding the next tool. One page, one combined report, instead of a dozen separate runs.',
        'You pick how the tools run: one by one in an order you set, at the same time (up to 3 at once, the rest queue), or as a smart chain where each result decides the next tool. The smart chain is the default, and the one the brief was written for.',
      ),
      s(
        'What it needs',
        'Targets on your own network — an IP, a CIDR, a range, a hostname or a domain, one per line. A domain runs the subdomain tools first and their results seed the port sweep; with IPs only, the subdomain tools are skipped.',
        'The masterscan.run permission to start one, and the run permission of every tool you pick — a tool you cannot run on its own cannot run inside a master scan either. Master Scan itself must be switched on in Settings; while it is off, the nav item hides and the page says so.',
      ),
      s(
        'How to run it',
        'Type the targets and press Validate — it shows what they resolve to and how many hosts they cover. Pick a mode (Smart chain is preselected), tick the tools to run, and open a tool’s Options to set its own settings (sources, rate, ports, wordlist). In smart mode, choose one fast scanner and set which hand-offs are on. The estimate is approximate — the smart chain’s fan-out is unknown until the subdomain tools answer.',
        'Press “Start master scan”. The run page opens immediately and refreshes every 5 seconds. Past master scans are listed below the form, with bulk delete for superadmins.',
      ),
      s(
        'Reading the results',
        'The run page lists every stage in order — done, in progress, waiting, failed or skipped — with the counts it produced, how long it took, and a link to that stage’s own run page. The Rules tab shows which hand-off rules fired with what data, and which did not fire and why. The Graph tab merges every stage’s graph into one, with stage nodes showing the chain itself.',
        'A failed stage stops only the stages that needed its results; the rest still ran, and their results are kept. Cancel keeps the completed stages too, and the combined report can still be made from them.',
      ),
      s(
        'Common problems',
        '“Disabled in Settings” on a tool means that tool is switched off — untick it or turn it on in Settings first. Prowler needs a cloud credential before it can be picked at all.',
        'A run that finds nothing at all is a failure, not an empty success — check the targets and whether the first tool (usually the subdomain tools or the fast scanner) reported an error.',
        'A domain that does not resolve fails validation loudly, naming it — fix the name rather than re-running. A wildcard domain makes Amass brute-forcing meaningless, so Amass stays a fallback for theHarvester finding nothing.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'master-scan-detail',
    title: 'Master scan',
    subtitle: 'One master scan, in detail',
    route: '/master-scans/:id',
    group: 'Engines',
    sections: [
      s(
        'What it does',
        'One master scan in detail: its stages in order, the hand-off rules that fired, and the combined graph. The page refreshes every 5 seconds while the run is live, and shows the current stage’s progress note word for word.',
      ),
      s(
        'What it needs',
        'The masterscan.view permission. Cancelling needs masterscan.cancel, restarting needs masterscan.restart, deleting needs masterscan.delete, and the combined report needs reports.generate.',
      ),
      s(
        'How to run it',
        'Watch the stages land — or cancel the whole run with the one Cancel button (completed stages keep their results). When the run is finished, Restart starts a new run from the same frozen plan, so the old run stays as an audit trail. Delete removes the run and its stage runs; devices, ports and reports made from it are kept.',
        '“Combined report” makes the report for the whole run — funnel first, then one section per stage — through the normal reports flow.',
      ),
      s(
        'Reading the results',
        'Stages show done, in progress, waiting, failed or skipped, with counts, time taken and a link to the stage’s own run page. A stage that never started has no link yet; a stage whose run is gone says so instead of failing. The Rules tab is the audit trail for the chain: which rule fired, what it passed on, and why the others did not fire.',
        'Warnings on the page are live fan-out warnings — for example, that the subdomain tools found hundreds of hosts and the port sweep will cover all of them.',
      ),
      s(
        'Common problems',
        'A stage that stays “Waiting” while others run is queued behind the shared 3-scan limit, or waiting for the stage it depends on — it is not stuck. A run that stops with “no stage completed” is a failure, and its error names the first thing that went wrong.',
        'Deleting a running master scan is refused — cancel it first. Bulk delete (from the Master Scan page) is superadmin only.',
      ),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'radius-server',
    title: 'RADIUS server',
    subtitle: 'Managed FreeRADIUS for OPNsense, Omada, VPN and Wi-Fi logins',
    route: '/radius-server',
    group: 'System',
    sections: [
      s('What it does', 'MosNIC manages a FreeRADIUS server: NAS clients (the devices that ask for login checks), network users and groups, ordered accept/reject policies, certificates, accounting sessions and the generated FreeRADIUS configuration. It is separate from signing in to MosNIC with RADIUS, and network users are separate from MosNIC login users.'),
      s('What it needs', 'Nothing to look around — the service is off by default and publishes no ports. To use it live you need a NAS device (OPNsense, Omada, a switch, access point or VPN gateway), a shared secret entered in both places, and a local break-glass admin on that device that does not depend on RADIUS. Enabling takes two steps: turn it on here, then start the compose radius profile on the host.'),
      s('How to run it', 'Add a NAS client (the shared secret is shown once), add users and groups, add an accepting policy (the default is reject), then preview the redacted config and validate and promote it. Use Test for local-harness authentication and the policy simulator — neither sends a live request. Prefer EAP-TLS for managed devices and PEAP/MS-CHAPv2 for user Wi-Fi; PAP is for trusted NAS/VPN use, and CHAP is legacy.'),
      s('Reading the results', 'Status shows desired state versus running state, config hash, last validation and counts. Sessions show accounting start/interim/stop records. Certificate cards show expiry and fingerprint; revoking a client certificate takes effect on the next config promotion.'),
      s('Common problems', 'If everyone is rejected, check for an accepting policy first — no matching policy means reject. If a NAS gets no answer, the service may still be off or the compose profile not started, so no ports are published. PAP/CHAP and MS-CHAPv2 need cleartext-equivalent password material, stored encrypted and masked; that is why EAP-TLS is preferred where devices support it. Never forward RADIUS from the WAN.'),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'tacacs-server',
    title: 'TACACS+ server',
    subtitle: 'Managed tac_plus-ng for switch, router and firewall admin AAA',
    route: '/tacacs-server',
    group: 'System',
    sections: [
      s('What it does', 'MosNIC manages a tac_plus-ng TACACS+ server: device-admin users and groups, device clients with per-device shared secrets, privilege levels and AV pairs, per-command authorisation policies with a simulator, and authentication/accounting/command logs. TACACS+ users are separate from MosNIC login users and their passwords are stored as one-way hashes.'),
      s('What it needs', 'Nothing to look around — the service is off by default and publishes no listener. Before enabling, complete the break-glass checklist: every device keeps a local admin independent of MosNIC, console access is known, and rollback is planned. Enabling takes two steps: turn it on here, then start the compose tacacs profile on the host (TCP/49 on the LAN address only). Legacy TACACS+ is obfuscation, not encryption — trusted management network only, never internet-exposed.'),
      s('How to run it', 'Add a command policy (templates are vendor-dependent examples; deny wins and the default is deny), a group with privilege/policy, users in that group, and a device client (secret shown once). Use the simulator to check a user/device/command before touching a device. Preview the redacted config summary, then validate and promote; a failed validation keeps the last known-good config. MosNIC never pushes AAA config to devices — adapt the example snippet in a maintenance window.'),
      s('Reading the results', 'Overview shows desired versus running state, daemon pin, config hash and recent auth failures. Accounting shows auth, authorisation and command records where devices send them; command authorisation only works when the device is configured to ask, so no records is not proof commands were authorised.'),
      s('Common problems', 'Unknown device addresses fail closed and are logged. If a user is rejected, check enabled state, expiry, group scope for that client and the command policy. Unknown mandatory AV pairs can prevent device login. A TACACS+ reject must not silently fall back to local login; local fallback is for when the server is unreachable, per vendor behaviour.'),
    ],
    versionLine: appVersionLine(),
  },
]

// ---------------------------------------------------------------------------
// Mode guides (1.30.12 engine re-arrangement): one explicit entry per
// mode route — these routes are not engine slugs, so no guide is
// generated for them automatically. Each renders New Scan with that
// mode pre-selected; the guide says what the mode does and what
// pre-selection does not do (it grants no permission and skips no
// confirmation).
// ---------------------------------------------------------------------------

const MODE_GUIDES: GuideEntry[] = [
  {
    id: 'nuclei-safe',
    title: 'Nuclei (Safe)',
    subtitle: 'Vulnerability checks — detection only',
    route: '/nuclei-safe',
    group: 'Engines',
    sections: [
      s('What it does', 'Opens New Scan with “Include vulnerability scan (Nuclei)” already ticked. Nuclei checks the services the scan discovers against its templates and reports known weaknesses. This is the safe mode: the disruptive template tags (denial of service, intrusive, fuzzing, brute-force, local, txt-service and default-login) stay excluded on every run. It finds weaknesses — it does not exploit them.'),
      s('What it needs', 'Targets on your own network, and the vuln.run permission. Without that permission this nav entry is hidden and the Nuclei box on the wizard is disabled and unticked.'),
      s('How to run it', 'Pick the targets in step 1, then review the scan type and options — the Nuclei box in step 3 is already ticked, and you can untick it. The default-credential check is not pre-selected from this entry. Start the scan from the review step as usual.'),
      s('Reading the results', 'Findings appear on the Vulnerabilities page and on the scan detail, with severity and the matched service. No findings means no template matched — not a guarantee that nothing is wrong.'),
      s('Common problems', 'A scan with no web or network services discovered gives Nuclei nothing to check. Widen the targets or ports, or run a fuller scan type first.'),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'nuclei-full',
    title: 'Nuclei (Full)',
    subtitle: 'Intrusive templates included — can disrupt',
    route: '/nuclei-full',
    group: 'Engines',
    sections: [
      s('What it does', 'Opens New Scan with Nuclei and its Full mode already ticked. Full mode also runs the template groups Safe mode excludes — dos, intrusive, fuzz, bruteforce, local, txt-service and default-login. These can slow or crash services, trigger account lockouts, and change device state. Safe mode remains the default everywhere else.'),
      s('What it needs', 'Targets on your own LAN only (public targets are refused), and the vuln.nuclei.full permission (manager and superadmin by default). Without that permission this nav entry is hidden and the Full box on the wizard is disabled.'),
      s('How to run it', 'Pick the targets in step 1. In step 3 the amber warning names the targets and the template groups; tick the confirmation for that exact target list — changing the targets clears it. Full mode is never stored on a profile, never scheduled, and never part of a Master Scan.'),
      s('Reading the results', 'Findings from a Full-mode scan carry a Full mode badge on the Vulnerabilities page, where you can filter to Full-mode findings only. Reports count how many findings came from Full-mode scans.'),
      s('Common problems', 'If the scan will not start, check the confirmation is ticked for the current targets. A public target is refused at creation; a Full stage that fails is reported — it never silently falls back to Safe mode.'),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'zap-active',
    title: 'ZAP (Active scan)',
    subtitle: 'Website checks with attack probes',
    route: '/zap-active',
    group: 'Engines',
    sections: [
      s('What it does', 'Opens New Scan with the OWASP ZAP website check already ticked. ZAP spiders the websites the scan discovers, runs its passive scan, and then a baseline active scan at low strength — it sends attack probes, which is why this entry sits in Active Discovery. There is no passive-only ZAP entry: the stage always includes the active scan.'),
      s('What it needs', 'Targets on your own network with websites on them, and the pentest.zap permission. Without that permission this nav entry is hidden and the ZAP box on the wizard is disabled and unticked.'),
      s('How to run it', 'Pick the targets in step 1, then review the options — the ZAP box in step 3 is already ticked, and you can untick it. Start the scan from the review step; ZAP runs after the network scan finds the web services.'),
      s('Reading the results', 'ZAP alerts appear as findings on the Vulnerabilities page and the scan detail, grouped by risk. Read the alert description before acting — some baseline alerts are informational.'),
      s('Common problems', 'No website found means no ZAP stage: check the targets actually serve HTTP or HTTPS on the scanned ports. A ZAP stage that fails is reported on the scan — it does not silently pass.'),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'metasploit-check',
    title: 'Metasploit (Check)',
    subtitle: 'Auxiliary probes only — no session',
    route: '/metasploit-check',
    group: 'Engines',
    sections: [
      s('What it does', 'Opens New Scan with Metasploit exploit checks on and the “Check only — safe” tier selected. Check mode runs auxiliary probes that test whether a weakness exists; it changes nothing on the target and opens no session. That is why it sits in Passive Discovery.'),
      s('What it needs', 'Targets on your own network, and the pentest.metasploit.check permission. Without it this nav entry is hidden and the Metasploit box on the wizard is disabled and unticked.'),
      s('How to run it', 'Pick the targets in step 1, then review step 3 — exploit checks are on with Check selected, and you can turn them off or pick a higher tier if your role allows it. Check mode needs no confirmation. Start from the review step.'),
      s('Reading the results', 'A positive check is reported as a finding: the weakness appears to be present. It is a probe result, not proof of exploitation — Prove mode is the tier that confirms it.'),
      s('Common problems', 'No matching service means no probe runs. The checks are the built-in set for the tier; choosing individual modules is not available.'),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'metasploit-prove',
    title: 'Metasploit (Prove)',
    subtitle: 'Safe exploitation to prove a weakness',
    route: '/metasploit-prove',
    group: 'Engines',
    sections: [
      s('What it does', 'Opens New Scan with Metasploit exploit checks on and the “Try to prove it — standard” tier selected. Prove mode attempts safe exploitation to confirm a weakness is real. It may briefly disrupt the tested service; no data is destroyed.'),
      s('What it needs', 'Targets on your own network that you can afford to briefly disrupt, and the pentest.metasploit.prove permission. Without it this nav entry is hidden and Prove is not pre-selected.'),
      s('How to run it', 'Pick the targets in step 1. In step 3 the tier is already selected, but the confirmation is not done for you: tick the confirmation box and type the first target exactly. Changing the targets or the tier clears the confirmation. Start from the review step.'),
      s('Reading the results', 'A proved weakness is reported as a finding with the evidence the check produced. A failed attempt does not prove the target is safe — only that this attempt did not succeed.'),
      s('Common problems', 'The scan will not start until the confirmation names the current first target. If the typed target does not match, the wizard says so next to the box.'),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'metasploit-full',
    title: 'Metasploit (Full)',
    subtitle: 'Full exploitation, with sessions',
    route: '/metasploit-full',
    group: 'Engines',
    sections: [
      s('What it does', 'Opens New Scan with Metasploit exploit checks on and the “Full test — advanced” tier selected. Full mode runs full exploitation, including opening sessions on the target and follow-up checks inside it. It can crash a service or device.'),
      s('What it needs', 'Targets on your own network that you can afford to disrupt, and the pentest.metasploit.full permission. Without it this nav entry is hidden and Full is not pre-selected.'),
      s('How to run it', 'Pick the targets in step 1. In step 3 the tier is already selected, but the confirmation is not done for you: tick the confirmation box and type the first target exactly. Changing the targets or the tier clears the confirmation. Start from the review step.'),
      s('Reading the results', 'Results are reported as findings on the scan detail and the Vulnerabilities page, including any session that was opened. Treat a session as proof the target needs fixing first.'),
      s('Common problems', 'The scan will not start until the confirmation names the current first target. Only run this tier against a target you can afford to disrupt — a crashed service is a known outcome, not a malfunction.'),
    ],
    versionLine: appVersionLine(),
  },
  {
    id: 'default-creds',
    title: 'Default credentials',
    subtitle: 'Well-known default logins, tried for real',
    route: '/default-creds',
    group: 'Engines',
    sections: [
      s('What it does', 'Opens New Scan with the default-credential check already ticked. It tries a small set of well-known default logins — at most 3 attempts per service, never a brute-force — on services the scan discovers open. Because it actually tries to log in, it sits in Active Discovery.'),
      s('What it needs', 'Targets on your own network, and the vuln.run permission. Without that permission this nav entry is hidden and the check is not pre-selected.'),
      s('How to run it', 'Pick the targets in step 1, then review step 3 — the default-credential box is already ticked, and you can untick it. Start the scan from the review step; the check runs against the services this scan finds open.'),
      s('Reading the results', 'A working default login is reported as a finding on the Vulnerabilities page. Change that password, then re-run to confirm the finding clears.'),
      s('Common problems', 'No open service with a known default login means nothing is tried. Three attempts per service is the cap by design — this check will not find a weak-but-not-default password.'),
    ],
    versionLine: appVersionLine(),
  },
]

// ---------------------------------------------------------------------------
// Registry assembly
// ---------------------------------------------------------------------------

export const GUIDES: GuideEntry[] = [...ENGINE_GUIDES, ...PAGE_GUIDES, ...PAGE_GUIDES_2, ...MODE_GUIDES]

const BY_ID = new Map(GUIDES.map((g) => [g.id, g]))

export function getGuide(id: string): GuideEntry | undefined {
  return BY_ID.get(id)
}

export const GUIDE_GROUPS: GuideGroup[] = ['Overview', 'Engines', 'Output', 'System']

export function guidesByGroup(group: GuideGroup): GuideEntry[] {
  return GUIDES.filter((g) => g.group === group)
}
