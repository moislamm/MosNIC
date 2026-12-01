/**
 * Per-engine configs for the generic EnginePage (MosNIC 1.10.0).
 * Field keys ARE the backend option keys (see
 * backend/app/api/v1/_engine_factory.py _validate_options and the
 * scanner/*_runner.py options reads) — keep them in sync.
 *
 * Notes are plain-language information only, never limits: no rate
 * caps, no thread caps, no wordlist-size caps, no source restrictions
 * (user instruction). Where a setting can be heavy, the note says so.
 */
import type { EngineConfig } from './EnginePage'

export const HARVESTER_SOURCES = [
  'certspotter',
  'crt-name',
  'shodanct',
  'thc',
  'hackertarget',
  'rapiddns',
  'robtex',
  'urlscan',
  'haveibeenpwned',
  'hudsonrock',
]

export const harvesterConfig: EngineConfig = {
  slug: 'harvester',
  title: 'theHarvester',
  subtitle: 'OSINT — emails, subdomains and hosts for a domain',
  description:
    'theHarvester gathers open-source intelligence about a domain: email addresses, subdomains, hosts and IP addresses, from public sources. Results can be handed off to a one-click Nmap scan (resolved IPs only) or added to the inventory.',
  versionNote: 'theHarvester 5.0.0 · Python 3.14 scanner image',
  isScanEngine: false,
  targetLabel: 'Domain',
  targetPlaceholder: 'example.com',
  targetHelp: 'Your own domain (or a domain you are authorised to investigate). Subdomains are found via public sources — nothing is sent to the domain itself.',
  fields: [
    {
      key: 'sources',
      label: 'Sources',
      kind: 'sources',
      help: 'Which public sources to query. All are keyless by default; keyed sources need keys in Settings first.',
      defaultValue: [...HARVESTER_SOURCES],
      options: HARVESTER_SOURCES.map((s) => ({ value: s, label: s })),
    },
    {
      key: 'limit',
      label: 'Results per source',
      kind: 'number',
      placeholder: '500',
      help: 'How many results to take from each source (1–5000).',
      defaultValue: 500,
    },
    {
      key: 'dns_lookup',
      label: 'Resolve found names to IPs',
      kind: 'checkbox',
      help: 'Resolve every found hostname to its IP addresses (needed for the Nmap handoff).',
      defaultValue: true,
    },
  ],
  notes: [
    'Runs one invocation per source, so a run with many sources takes a while — progress shows which source is running.',
    'A source that fails (rate-limited, down) is skipped with a note; the run still completes with the other sources’ results.',
    'DNS brute-forcing (-c) is never used — only the public sources above are queried. "Resolve found names to IPs" only looks up names those sources already returned.',
  ],
  importHelp: 'Import a theHarvester .json, .jsonl or .xml output file (10 MB max). IPs in the file are scope-checked the same way as scan targets.',
  importAccept: '.json,.jsonl,.xml',
  handoffs: 'osint',
  wordlists: false,
  resultKinds: ['host', 'ip', 'email', 'url', 'asn', 'name'],
}

export const masscanConfig: EngineConfig = {
  slug: 'masscan',
  title: 'Masscan',
  subtitle: 'Fast port scanner — whole subnets in seconds',
  description:
    'Masscan is the fastest port scanner available: it can sweep a whole subnet in seconds by sending raw packets. Found open ports appear in the inventory and Port Explorer exactly like Nmap results, and can be handed off to Nmap for service detection.',
  versionNote: 'masscan 1.3.2 · needs raw sockets (scanner caps)',
  isScanEngine: true,
  targetLabel: 'Targets',
  targetPlaceholder: '192.168.1.0/24\nwebserver',
  targetHelp: 'Your own network only — one target per line: IP, CIDR, range, or hostname (a short name like webserver, a full name, a domain, or *.corp.example). Ranges larger than the 1024-host cap are refused. Use Resolve to see what a name expands to before you run.',
  fields: [],
  notes: [
    'Masscan sends packets at the rate you set — a high rate can flood a small local network, so start low on fragile gear. There is no cap; the rate is yours to choose.',
    'Masscan reports open ports only. It does not close ports or mark hosts lost — a host that stops answering simply has no open ports in the next run.',
    'The masscan --version command exits 1 by design; that is an upstream quirk, not a failure.',
  ],
  importHelp: 'Import a masscan -oJ (.json) or -oX (.xml) output file (10 MB max). IPs in the file are scope-checked.',
  importAccept: '.json,.xml',
  handoffs: 'scan',
  wordlists: false,
  resultKinds: [],
  defaultPorts: '1-1024',
  defaultRate: '100',
  showBanners: true,
}

export const amassConfig: EngineConfig = {
  slug: 'amass',
  title: 'Amass',
  subtitle: 'Subdomain enumeration for a domain',
  description:
    'Amass enumerates subdomains for a domain using public sources, DNS brute-forcing and (optionally) active techniques. Discovered subdomains can be handed off to a one-click Nmap scan or added to the inventory.',
  versionNote: 'Amass v4.2.0 (v5 daemon is broken upstream)',
  isScanEngine: false,
  targetLabel: 'Domain',
  targetPlaceholder: 'example.com',
  targetHelp: 'Your own domain. Amass never attempts a zone transfer (AXFR) — subdomains come from public sources, certificate transparency and brute-forcing.',
  fields: [
    { key: 'passive', label: 'Passive only', kind: 'checkbox', help: 'Use public sources only (default).', defaultValue: true },
    { key: 'brute', label: 'Brute-force subdomains', kind: 'checkbox', help: 'Try common subdomain names against your DNS. Slower, finds names no public source knows.', defaultValue: false },
    { key: 'active', label: 'Active techniques', kind: 'checkbox', help: 'Zone-transfer attempts and certificate grabs against your own DNS. Only for domains you control.', defaultValue: false },
  ],
  notes: [
    'Amass is slow and thorough — a full run can take many minutes. Progress shows the stage it is in.',
    'Keyed sources (e.g. VirusTotal, Shodan) need API keys in Settings; without them Amass uses the keyless sources only.',
  ],
  importHelp: 'Import an Amass .txt output file — one subdomain per line (10 MB max).',
  importAccept: '.txt',
  handoffs: 'osint',
  wordlists: false,
  resultKinds: ['host', 'ip'],
}

export const whatwebConfig: EngineConfig = {
  slug: 'whatweb',
  title: 'WhatWeb',
  subtitle: 'Web fingerprinting — what a site is built with',
  description:
    'WhatWeb identifies what a website runs on: web server, CMS, frameworks, JavaScript libraries, analytics and more. Each detected technology becomes an info-level finding, so it shows up in the vulnerability report too.',
  versionNote: 'WhatWeb 0.6.4 (git) · 1,835 plugins',
  isScanEngine: false,
  targetLabel: 'URL',
  targetPlaceholder: 'https://192.168.1.18:8123',
  targetHelp: 'A URL on your own network or a site you own. WhatWeb only reads pages — it changes nothing on the target.',
  fields: [
    {
      key: 'aggression',
      label: 'Aggression',
      kind: 'select',
      help: '1 is a light touch; 3–4 make many requests per target and can be noisy on fragile sites.',
      defaultValue: 1,
      options: [
        { value: '1', label: '1 — Stealthy (default)' },
        { value: '2', label: '2 — Normal' },
        { value: '3', label: '3 — Aggressive' },
        { value: '4', label: '4 — Heavy' },
      ],
    },
  ],
  notes: [
    'WhatWeb findings are severity “info” — they describe what is running, not a vulnerability. One finding per detected technology.',
    'Aggression 3–4 sends many requests; use it on your own sites, not on shared services other people depend on.',
  ],
  importHelp: 'Import a WhatWeb --log-json file (10 MB max).',
  importAccept: '.json',
  handoffs: 'none',
  wordlists: false,
  resultKinds: ['technology', 'url'],
}

export const niktoConfig: EngineConfig = {
  slug: 'nikto',
  title: 'Nikto',
  subtitle: 'Web vulnerability scanner',
  description:
    'Nikto checks a website for known problems: outdated software, dangerous files, misconfigurations and common vulnerabilities. Findings land in the vulnerability list and report with a severity; Nikto has no CVSS scores, so none are shown (and none are invented).',
  versionNote: 'Nikto 2.6.1 (git) · 7,286 database checks',
  isScanEngine: false,
  targetLabel: 'URL',
  targetPlaceholder: 'https://192.168.1.18:8123',
  targetHelp: 'A URL on your own network or a site you own. Nikto sends many probing requests — only scan sites you are allowed to test.',
  fields: [
    {
      key: 'tuning',
      label: 'Tuning categories (optional)',
      kind: 'text',
      placeholder: 'e.g. 89 for XSS + SQL injection',
      help: 'Limit the checks to categories: 1 interesting file, 2 misconfiguration, 3 information disclosure, 4 injection, 5 remote file retrieval, 6 denial of service, 7 remote file retrieval (server-side), 8 command execution, 9 SQL injection, 0, a, b, x for the rest. Leave blank for all checks.',
    },
  ],
  notes: [
    'Severity comes from the tuning category when a single category is scanned; for a full scan it comes from the finding text. Nikto has no CVSS — the UI says so instead of inventing a score.',
    'Nikto is noisy by design (thousands of requests). Run it against your own sites, not shared services.',
  ],
  importHelp: 'Import a Nikto -Format xml file (10 MB max).',
  importAccept: '.xml',
  handoffs: 'none',
  wordlists: false,
  resultKinds: ['finding', 'url'],
}

export const gobusterConfig: EngineConfig = {
  slug: 'gobuster',
  title: 'Gobuster',
  subtitle: 'Content discovery — hidden paths, subdomains, vhosts',
  description:
    'Gobuster brute-forces hidden content: directories and files on a website (dir), subdomains (dns) or virtual hosts (vhost), using a wordlist. Paths that look sensitive (admin, login, backup, config…) are flagged as low-severity findings.',
  versionNote: 'Gobuster 3.8.2 · curated default wordlist in-repo',
  isScanEngine: false,
  targetLabel: 'Target',
  targetPlaceholder: 'dir: https://192.168.1.18:8123 · dns: example.com · vhost: https://example.com',
  targetHelp: 'Depends on the mode: a URL for dir/vhost, a domain for dns. Only your own sites and domains.',
  fields: [
    {
      key: 'mode',
      label: 'Mode',
      kind: 'select',
      defaultValue: 'dir',
      options: [
        { value: 'dir', label: 'dir — directories & files on a website' },
        { value: 'dns', label: 'dns — subdomains of a domain' },
        { value: 'vhost', label: 'vhost — virtual hosts on a web server' },
      ],
    },
    {
      key: 'wordlist',
      label: 'Wordlist',
      kind: 'text',
      placeholder: 'default',
      help: 'Name of an uploaded wordlist, or “default” for the built-in list. Manage lists below.',
    },
    {
      key: 'threads',
      label: 'Threads',
      kind: 'number',
      placeholder: '10',
      help: 'How many requests run at once. More is faster and noisier; there is no cap.',
      defaultValue: 10,
    },
    {
      key: 'extensions',
      label: 'Extensions (dir mode)',
      kind: 'text',
      placeholder: 'php,txt,html',
      help: 'Also try these file extensions for every word, comma-separated.',
    },
    {
      key: 'status_codes',
      label: 'Status codes to keep',
      kind: 'text',
      placeholder: '200,204,301,302,307,401,403',
      help: 'Only results with these HTTP status codes are kept. Leave blank for the defaults.',
    },
    {
      key: 'wildcard',
      label: 'Allow wildcard responses',
      kind: 'checkbox',
      help: 'Off by default: a wildcard response (server answers 200 for anything) aborts the run loudly instead of flooding the results.',
      defaultValue: false,
    },
  ],
  notes: [
    'A wildcard response aborts the run with a clear error — that means the server answers every name, so brute-forcing it is meaningless.',
    'Sensitive paths (admin, login, backup, .env, config…) become low-severity findings in the vulnerability list.',
  ],
  importHelp: 'Import a Gobuster -o text output file (10 MB max). Use ?mode=dir|dns|vhost in the import URL to set the mode — the page sends dir by default.',
  importAccept: '.txt',
  handoffs: 'none',
  wordlists: true,
  resultKinds: ['path', 'host', 'vhost'],
}

export const ffufConfig: EngineConfig = {
  slug: 'ffuf',
  title: 'ffuf',
  subtitle: 'Web fuzzing — hidden paths, parameters and vhosts',
  description:
    'ffuf (Fuzz Faster U Fool) fuzzes a URL: it replaces the FUZZ marker with words from a wordlist and keeps the responses that match. Use it for hidden paths, GET/POST parameters and virtual hosts.',
  versionNote: 'ffuf 2.3.0 · auto-calibration on by default',
  isScanEngine: false,
  targetLabel: 'URL with FUZZ marker',
  targetPlaceholder: 'https://192.168.1.18:8123/FUZZ',
  targetHelp: 'A URL on your own network containing FUZZ where the word goes (path, parameter or host). Only your own sites.',
  fields: [
    {
      key: 'wordlist',
      label: 'Wordlist',
      kind: 'text',
      placeholder: 'default',
      help: 'Name of an uploaded wordlist, or “default” for the built-in list. Manage lists below.',
    },
    {
      key: 'threads',
      label: 'Threads',
      kind: 'number',
      placeholder: '10',
      help: 'How many requests run at once. ffuf’s own default is 40; there is no cap.',
      defaultValue: 10,
    },
    {
      key: 'match_codes',
      label: 'Match status codes',
      kind: 'text',
      placeholder: '200,301,302,403',
      help: 'Keep responses with these status codes (ranges like 200-299 work).',
      defaultValue: '200,301,302,403',
    },
    {
      key: 'auto_calibrate',
      label: 'Auto-calibration (-ac)',
      kind: 'checkbox',
      help: 'On by default: ffuf learns what a “not found” response looks like and filters it out automatically.',
      defaultValue: true,
    },
    {
      key: 'filter_size',
      label: 'Filter by response size (optional)',
      kind: 'text',
      placeholder: 'e.g. 1234',
      help: 'Ignore responses of this size in bytes.',
    },
    {
      key: 'recursion',
      label: 'Recurse into found directories',
      kind: 'checkbox',
      help: 'Follow discovered directories deeper. Can make a run much longer.',
      defaultValue: false,
    },
  ],
  notes: [
    'Auto-calibration is on by default — ffuf filters out the “not found” page shape it learns, so you see real hits, not noise.',
    'ffuf runs non-interactively: the run finishes on its own and the results are stored — there is no live console to watch.',
  ],
  importHelp: 'Import an ffuf -of json output file (10 MB max).',
  importAccept: '.json',
  handoffs: 'none',
  wordlists: true,
  resultKinds: ['path', 'param', 'host'],
}

export const snmpConfig: EngineConfig = {
  slug: 'snmp',
  title: 'SNMP',
  subtitle: 'SNMP discovery — snmpwalk + onesixtyone',
  description:
    'SNMP discovery finds devices that answer SNMP and reads their system details (name, description, uptime, interfaces). onesixtyone first sweeps for working community strings, then snmpwalk reads each responding host. A default community (public/private) is flagged high; a custom one is flagged medium — the string itself is never stored or shown.',
  versionNote: 'snmpwalk 5.9 · onesixtyone 0.3.4',
  isScanEngine: false,
  targetLabel: 'Target host or network',
  targetPlaceholder: '192.168.1.0/24',
  targetHelp: 'Your own network only — a host, CIDR or range. SNMP is UDP; hosts that do not answer are skipped, not errors.',
  fields: [
    {
      key: 'communities',
      label: 'Community strings to try',
      kind: 'textarea',
      rows: 3,
      placeholder: 'public\nprivate\nmycommunity',
      help: 'One per line. These are secrets: they are sent to the scanner only for this run, never stored on the run, and never shown back — results carry only a fingerprint.',
    },
    {
      key: 'use_default_communities',
      label: 'Also try well-known defaults',
      kind: 'checkbox',
      help: 'Try public / private as well as your list. A hit on one of these is a high-severity finding.',
      defaultValue: false,
    },
    {
      key: 'use_saved_communities',
      label: 'Also use saved communities',
      kind: 'checkbox',
      help: 'Also try the communities saved in Settings (masked secret).',
      defaultValue: false,
    },
    {
      key: 'version',
      label: 'SNMP version',
      kind: 'select',
      defaultValue: '2c',
      options: [
        { value: '2c', label: 'SNMPv2c (default)' },
        { value: '1', label: 'SNMPv1' },
        { value: '3', label: 'SNMPv3 (needs auth the runner does not send yet — will fail loudly)' },
      ],
    },
  ],
  notes: [
    'Community strings are secrets: they travel to the scanner only for this run, are passed to onesixtyone via a 0600 file, and are never stored, logged or shown. Results carry only a short fingerprint.',
    'A host that answers with a default community (public/private) is a high-severity finding — change the community on that device.',
    'Discovered devices are added to the inventory with their SNMP details; no rogue alert is raised for them.',
  ],
  importHelp: 'Import onesixtyone or snmpwalk text output (10 MB max). Community strings in the file are redacted on import.',
  importAccept: '.txt',
  handoffs: 'none',
  wordlists: false,
  resultKinds: ['host', 'community', 'oid'],
}

export const zmapConfig: EngineConfig = {
  slug: 'zmap',
  title: 'ZMap',
  subtitle: 'Fast single-port scanner — one port, whole networks',
  description:
    'ZMap scans one port across a whole network at line rate. It is the right tool when you want to know “which hosts have port 22 open?” across a subnet, fast. Found open ports appear in the inventory and Port Explorer exactly like Nmap results, and can be handed off to Nmap for service detection.',
  versionNote: 'ZMap 2.1.1 · needs raw sockets (scanner caps)',
  isScanEngine: true,
  targetLabel: 'Targets',
  targetPlaceholder: '192.168.1.0/24\nwebserver',
  targetHelp: 'Your own network only — one target per line: IP, CIDR, range, or hostname (a short name like webserver, a full name, a domain, or *.corp.example). Ranges larger than the 1024-host cap are refused. One port per run. Use Resolve to see what a name expands to before you run.',
  fields: [],
  notes: [
    'ZMap scans exactly one port per run — that is how it is so fast. For several ports, run it once per port or use masscan.',
    'A high rate can flood a small local network, so start low on fragile gear. There is no cap; the rate is yours to choose.',
    'ZMap can hang on some networks even with a timeout set — MosNIC applies a hard timeout and fails the run loudly instead of hanging forever.',
  ],
  importHelp: 'Import a ZMap -O json output file (10 MB max). IPs in the file are scope-checked.',
  importAccept: '.json',
  handoffs: 'scan',
  wordlists: false,
  resultKinds: [],
  defaultPorts: '22',
  defaultRate: '10000',
  showBanners: false,
}

export const prowlerConfig: EngineConfig = {
  slug: 'prowler',
  title: 'Prowler',
  subtitle: 'Cloud security checks — AWS / Azure / GCP, read-only',
  description:
    'Prowler reads a cloud account’s configuration through its APIs with a read-only identity and reports every failing check as a finding, mapped to compliance frameworks. It never writes anything to the account. Findings have no CVE, so no CVSS is ever shown for them.',
  versionNote: 'Prowler 5.53.0 · AWS, Azure and GCP only in v1',
  isScanEngine: false,
  targetLabel: 'Provider + account',
  targetPlaceholder: 'aws:123456789012',
  targetHelp: 'Provider and account to audit, as provider:account — e.g. aws:123456789012, azure:<subscription-id>, gcp:<project-id>. Only your own accounts.',
  fields: [
    {
      key: 'credential_set_id',
      label: 'Credential set',
      kind: 'credential_set',
      help: 'The read-only credential for this provider, from Settings → Engine credentials. Prowler never runs with ambient credentials — no credential set, no run.',
    },
    {
      key: 'checks',
      label: 'Checks (optional)',
      kind: 'text',
      placeholder: 'e.g. s3_bucket_public_access, iam_root_mfa_enabled',
      help: 'Comma-separated check ids to run. Leave blank for all checks.',
    },
    {
      key: 'services',
      label: 'Services (optional)',
      kind: 'text',
      placeholder: 'e.g. s3, iam, ec2',
      help: 'Comma-separated services to check. Leave blank for all services.',
    },
    {
      key: 'severity',
      label: 'Severity filter',
      kind: 'select',
      defaultValue: '',
      options: [
        { value: '', label: 'All severities' },
        { value: 'critical', label: 'Critical' },
        { value: 'high', label: 'High' },
        { value: 'medium', label: 'Medium' },
        { value: 'low', label: 'Low' },
        { value: 'informational', label: 'Informational' },
      ],
    },
    {
      key: 'compliance',
      label: 'Compliance framework (optional)',
      kind: 'text',
      placeholder: 'e.g. cis_2.0_aws',
      help: 'Only run the checks in this compliance framework. Leave blank for no framework filter.',
    },
    {
      key: 'regions',
      label: 'Regions (optional)',
      kind: 'text',
      placeholder: 'e.g. eu-west-1, us-east-1',
      help: 'Comma-separated regions. Leave blank for all regions.',
    },
  ],
  notes: [
    'Only FAIL (and MANUAL) findings are stored as result rows — PASS results are counted, not stored, because a full account produces thousands of them.',
    'Failing findings also appear in the Vulnerabilities page and the vulnerability report, with severity from Prowler and no invented CVSS.',
    'A full-account scan is long — the default timeout is 3600 seconds (0 = no timeout). The run shows which service is being checked.',
  ],
  importHelp: 'Import a Prowler JSON-OCSF output file (.json — one object per line, or a JSON array). The provider and account are read from the file when the form leaves them blank.',
  importAccept: '.json',
  handoffs: 'none',
  wordlists: false,
  resultKinds: ['finding'],
}

export const massdnsConfig: EngineConfig = {
  slug: 'massdns',
  title: 'massdns',
  subtitle: 'Bulk DNS resolution — names to IPs in seconds',
  description:
    'massdns turns a list of names into IP answers at a speed per-name lookups cannot match. It resolves names only — it does not scan hosts. A name that does not exist is stored as evidence (NXDOMAIN), not dropped, and a name that times out is stored too.',
  versionNote: 'massdns 1.1.0 (built from source) · resolves names only',
  isScanEngine: false,
  targetLabel: 'Domain or list of names',
  targetPlaceholder: 'example.com, www.example.com, api.example.com',
  targetHelp: 'One domain, or a list of names separated by commas or new lines (max 10,000 names per run). Only your own domains. The 1024-host cap does not apply — massdns resolves names, it does not scan hosts.',
  fields: [
    {
      key: 'record_types',
      label: 'Record types',
      kind: 'text',
      placeholder: 'A,AAAA',
      help: 'Comma-separated: A, AAAA, CNAME, MX, TXT, NS. One massdns run per type, back to back.',
      defaultValue: 'A,AAAA',
    },
    {
      key: 'resolvers',
      label: 'Resolvers',
      kind: 'select',
      defaultValue: 'system',
      options: [
        { value: 'system', label: 'System (the LAN DNS — the polite default)' },
        { value: 'public', label: 'Public (1.1.1.1, 8.8.8.8, 9.9.9.9)' },
        { value: 'custom', label: 'Custom (your list, from Settings)' },
      ],
      help: 'Which DNS servers answer the queries. Public resolvers at high volume can look like abuse from the home IP.',
    },
    {
      key: 'retries',
      label: 'Resolve attempts per name',
      kind: 'number',
      placeholder: '50',
      help: 'How many times massdns tries a name before giving up (tool default 50).',
      defaultValue: 50,
    },
  ],
  notes: [
    'Search the results by name or by answer IP — “which names resolve to this IP?” is the question this engine answers.',
    'Resolved (name, IP) pairs can be added to the inventory or handed off to a one-click Nmap scan, like the OSINT engines.',
    'massdns produces no findings — a resolved name is not a vulnerability.',
  ],
  importHelp: 'Import a massdns NDJSON file (-o J, .ndjson or .json) or simple output (-o S, .txt). IPs in the file are scope-checked.',
  importAccept: '.ndjson,.json,.txt',
  handoffs: 'osint',
  wordlists: false,
  resultKinds: ['a', 'aaaa', 'cname', 'mx', 'txt', 'ns', 'nxdomain', 'timeout'],
}

export const SUBFINDER_SOURCES = [
  'anubis', 'commoncrawl', 'crtsh', 'digitorus', 'hudsonrock',
  'rapiddns', 'scanmalware', 'shodanct', 'sitedossier', 'thc',
  'threatcrowd', 'waybackarchive',
  'crtname', 'hackertarget', 'reconeer', 'subdomaincenter', 'submd',
  'alienvault', 'bevigil', 'bufferover', 'builtwith', 'c99', 'censys',
  'certspotter', 'chaos', 'chinaz', 'digitalyama', 'dnsdb',
  'dnsdumpster', 'dnsrepo', 'domainsproject', 'driftnet', 'fofa',
  'fullhunt', 'github', 'intelx', 'leakix', 'merklemap', 'netlas',
  'onyphe', 'profundis', 'pugrecon', 'quake', 'redhuntlabs', 'robtex',
  'rsecloud', 'securitytrails', 'shodan', 'threatbook', 'urlscan',
  'virustotal', 'whoisxmlapi', 'windvane', 'zoomeyeapi',
]

export const subfinderConfig: EngineConfig = {
  slug: 'subfinder',
  title: 'subfinder',
  subtitle: 'Passive subdomain discovery — 40+ sources, no packets to the target',
  description:
    'subfinder asks 40+ passive sources for a domain’s subdomains and returns them without sending a single packet to the target. Discovered subdomains can be resolved with massdns, added to the inventory, or handed off to Nmap.',
  versionNote: 'subfinder 2.17.0 · 12 keyless sources work out of the box',
  isScanEngine: false,
  targetLabel: 'Domain',
  targetPlaceholder: 'example.com',
  targetHelp: 'Your own domain (or a domain you are authorised to investigate). subfinder never contacts the domain itself.',
  fields: [
    {
      key: 'sources',
      label: 'Sources',
      kind: 'sources',
      help: 'Which passive sources to query. Leave all unpicked for the fast set. Sources marked with a key need API keys in Settings → Engine credentials; without a key they are skipped and the run says so.',
      defaultValue: [],
      options: SUBFINDER_SOURCES.map((s) => ({ value: s, label: s })),
    },
    {
      key: 'all',
      label: 'Use all sources (slow)',
      kind: 'checkbox',
      help: 'Query every source, not only the fast ones. Slower, more complete.',
      defaultValue: false,
    },
    {
      key: 'recursive',
      label: 'Recursive enumeration',
      kind: 'checkbox',
      help: 'Enumerate under found subdomains too. Multiplies the result set and the time — off by default.',
      defaultValue: false,
    },
  ],
  notes: [
    'Without keys, 12 sources work (certificate transparency, crtsh, and other no-key sources). With keys, 40+ are active — the run summary records how many sources answered and how many were skipped for lack of a key.',
    'A run that returns nothing because every source needed a key fails loudly with that reason — it never pretends the domain has no subdomains.',
    'subfinder itself never touches the target, so the Nmap handoff only works for subdomains massdns has resolved — use “Resolve with massdns” first.',
  ],
  importHelp: 'Import a subfinder -oJ JSON file (.json) or a plain list, one subdomain per line (.txt). Names in the file are scope-checked.',
  importAccept: '.json,.txt',
  handoffs: 'osint',
  wordlists: false,
  resultKinds: ['host'],
}

export const ENGINE_CONFIGS: Record<string, EngineConfig> = {
  harvester: harvesterConfig,
  masscan: masscanConfig,
  amass: amassConfig,
  whatweb: whatwebConfig,
  nikto: niktoConfig,
  gobuster: gobusterConfig,
  ffuf: ffufConfig,
  snmp: snmpConfig,
  zmap: zmapConfig,
  prowler: prowlerConfig,
  massdns: massdnsConfig,
  subfinder: subfinderConfig,
}
