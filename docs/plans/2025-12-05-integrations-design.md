# Integration Design — reconYa, web-check, NetAlertX

**Date:** 2025-12-05
**Status:** Approved for implementation
**Companion:** `2025-12-05-integrations-implementation-plan.md` (Phases 1–3)
**Phase 4 plan:** `2026-12-05-integrations-phase4-plan.md` (authoritative for remaining gaps; prefer over this doc on conflict)

---

## Overview

This document defines how three external projects are integrated into Atlas-Recon:

| Project | Type | Integration model |
|---|---|---|
| [reconYa](https://github.com/Dyneteq/reconya) | Go LAN monitor | Absorb capabilities natively into existing packages |
| [web-check](https://github.com/Lissy93/web-check) | Node.js OSINT / website analysis | Reimplement core checks natively in Go |
| [NetAlertX](https://github.com/netalertx/NetAlertX) | Python/Docker network asset platform | Suite catalog + API import + webhook bridge |

None of these projects run as subprocesses or dependencies of Atlas-Recon. The integration model for reconYa and web-check is to absorb their functionality as new Go packages and commands. NetAlertX is integrated at the data and notification layer.

---

## Project Analysis

### reconYa

A continuous LAN monitor written in Go. Its capabilities beyond Atlas-Recon's current LAN subsystem:

- **ARP + MAC resolution** — reads the OS ARP table to get hardware addresses alongside IP addresses
- **OUI vendor lookup** — offline IEEE OUI database maps MAC prefix to manufacturer
- **Multi-method hostname resolution** — DNS PTR, NetBIOS (nbtscan), mDNS (NDP cache / avahi)
- **Device type classification** — port pattern heuristics to guess printer, router, NAS, AP, etc.
- **IPv6 passive monitoring** — reads the system NDP neighbor cache without generating traffic
- **Persistent device inventory** — tracks first seen, last seen, status (online/idle/offline) across scans
- **Alerting** — new device, new open port, unreachable host, duplicate MAC, unidentified host
- **Scheduled scanning** — continuous background mode with configurable interval
- **Web service screenshots** — via headless browser (optional build tag)

### web-check

A Node.js OSINT tool performing 44 checks against a URL or domain. Checks not in Atlas-Recon today:

**Network / DNS:**
- Full SSL certificate chain (not just the leaf cert)
- DNSSEC validation (AD bit in DNS response)
- DNS SOA record
- IP geolocation for resolved IPs (ISP, ASN, country, city)
- ASN / BGP prefix information
- IP blocklist checks (Spamhaus, SURBL via DNS)
- Traceroute

**Web / HTTP:**
- HTTP security headers analysis (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, CORS)
- Cookie inspection (Secure, HttpOnly, SameSite flags)
- Full redirect chain reconstruction
- Technology fingerprinting (server headers, response body patterns)
- robots.txt fetching and parsing
- Sitemap.xml fetching and URL count
- Social tags (OpenGraph, Twitter Card meta)
- Carbon footprint estimate

**Mail:**
- SPF record parsing and policy evaluation
- DMARC record parsing and enforcement level
- DKIM record check for common selectors

**Other:**
- Domain reputation / blocklist status
- WHOIS with structured field parsing (beyond raw text)
- Page performance metrics (via Google PageSpeed API — optional key)
- Screenshot capture

### NetAlertX

A Python/Docker network asset intelligence platform. Its distinctive capabilities:

- Plugin-based scanner architecture (arp-scan, nmap, Pi-hole DB, DHCP leases, UniFi, SNMP)
- 80+ notification gateways (Telegram, Pushover, webhooks, ntfy.sh, etc.)
- Persistent device inventory with custom names, groups, notes
- Presence detection (is a known device currently online)
- Change detection alerting (new device, IP change, port change)
- Multi-site sync (distributed collectors → central hub)
- Workflow automation (auto-categorize by vendor, auto-delete aged devices)
- Prometheus metrics export
- REST API for device inventory

---

## Integration Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│  Atlas-Recon (ct binary)                                        │
│                                                                 │
│  New commands:                                                  │
│    ct web         → +headers, +chain, +cookies, +tech,         │
│                     +robots, +sitemap, +social, +blocklist      │
│    ct dns         → +dnssec, +soa, +asn, +mailsec              │
│    ct mailsec     → SPF, DMARC, DKIM                           │
│    ct lan discover → +MAC, +OUI vendor, +hostname, +IPv6        │
│                     +device type                               │
│    ct lan monitor → continuous scan loop + alerting            │
│    ct lan import  → NetAlertX / external inventory import      │
│                                                                 │
│  New packages:                                                  │
│    internal/oui        → OUI vendor lookup (embedded DB)        │
│    internal/mailsec    → SPF, DMARC, DKIM                      │
│    internal/ipgeo      → IP geolocation via ip-api.com          │
│    internal/techfp     → Technology fingerprinting              │
│    internal/monitor    → Scan loop, diff engine, event store    │
│    internal/webhook    → Outbound webhook for monitor events    │
│                                                                 │
│  Extended packages:                                             │
│    internal/web        → headers, cookies, redirects, SSL chain │
│    internal/dns        → DNSSEC, SOA, ASN                      │
│    internal/crawl      → MAC, ARP, IPv6, hostname, device type  │
│    internal/graph      → events table, device inventory fields  │
│    internal/suite      → new: lan_discover, lan_monitor cats    │
│    internal/config     → new: integrations, monitor sections   │
└─────────────────────────────────────────────────────────────────┘
            │ optional HTTP call
            ▼
┌─────────────────────────────────────┐
│  NetAlertX (external, if running)   │
│  REST API: GET /api/devices         │
│  Webhook receiver                   │
└─────────────────────────────────────┘
```

---

## Detailed Feature Design

### Group A — reconYa-Derived LAN Enhancements

#### A1 — OUI Vendor Lookup (`internal/oui`)

The IEEE publishes the OUI registry as a CSV at `standards-oui.ieee.org/oui/oui.csv`. The file is ~4MB when uncompressed. We embed a snapshot in the binary and provide an update command.

Package API:
```go
// Lookup returns the organization name for the given MAC address prefix.
// prefix is the first 3 bytes of a MAC address, formatted as "AA:BB:CC" or "AABBCC".
func Lookup(prefix string) string
// Load initializes the lookup table from the embedded CSV.
func Load() error
// LoadFromFile loads from an external file (for updates).
func LoadFromFile(path string) error
```

The embedded CSV is loaded lazily on first call. The in-memory structure is a `map[string]string` (hex prefix → org name). Lookup is O(1).

**Update command:** `ct oui update` fetches the latest CSV, writes it to the user cache dir, and loads it in preference to the embedded copy on next run.

#### A2 — MAC Address Resolution (`internal/crawl/discover.go`)

After TCP scanning identifies open ports on a host, ARP table is read to get the MAC address:
- **Linux/macOS:** parse `arp -n` output
- **Windows:** parse `arp -a` output

If `arp` binary is not available, skip silently (MAC field remains empty). MAC addresses are only resolvable for hosts on the same Layer 2 segment.

Add `MAC string` and `Vendor string` to `HostNode` and `PortNode`/`HostResult` structs. The graph store schema gains two new columns in `lan_hosts`: `mac TEXT NOT NULL DEFAULT ''` and `vendor TEXT NOT NULL DEFAULT ''`.

#### A3 — Enhanced Hostname Resolution (`internal/crawl/discover.go`)

For each discovered host, attempt resolution in this order and use the first success:
1. Reverse DNS (`net.LookupAddr(ip)`) — already partially done; promote to first-class field
2. mDNS via NDP neighbor cache (`dns-sd -q _services._dns-sd._udp.local.` on macOS, `avahi-browse --all` on Linux) — parse if binary available
3. NetBIOS via nbtscan — add as optional suite tool (`ct osint --suite --category lan_discover --source nbtscan`)

Add `Hostname string` to `HostNode`. Store in graph schema.

#### A4 — Device Type Classification (`internal/crawl/classify.go`)

Heuristic classifier based on open ports and OUI vendor. Returns one of a fixed set of types:
`router`, `switch`, `ap`, `nas`, `printer`, `camera`, `tv`, `phone`, `computer`, `server`, `iot`, `unknown`.

Port signals:
```
9100        → printer
548, 445    → computer (AFP/SMB)
7547        → router (TR-069)
5000, 32400 → nas (Synology/Plex)
554, 8554   → camera (RTSP)
1900 (SSDP) → iot
8080, 443   → server or ap
```

OUI vendor signals (substring match on vendor name): Apple/Samsung/Xiaomi → phone/tv, Cisco/Ubiquiti → router/switch, etc.

Add `DeviceType string` to `HostNode`.

#### A5 — IPv6 Passive Monitoring (`internal/crawl/ipv6.go`)

Reads the OS neighbor discovery (NDP) cache without generating any traffic:
- **Linux:** parse `ip -6 neigh` or read `/proc/net/ipv6_route`
- **macOS:** parse `ndp -an`

Returns `[]IPv6Neighbor{IP, MAC, State}` where State is `REACHABLE`, `STALE`, `DELAY`, `PROBE`, or `FAILED`. Associate with existing `HostNode` by MAC match when possible, or create new entries.

Add `IPv6Addresses []string` to `HostNode`.

The `lan discover` command gains a `--ipv6` flag (default true) that enables this. The IPv6 passive scan runs in parallel with the TCP scan.

#### A6 — Persistent Device Inventory (`internal/graph`)

Extend the graph store with a persistent device registry that survives across scans. This is distinct from `lan_scans` (which is per-run) — it's a canonical device list updated on each scan.

New table `lan_devices`:
```sql
CREATE TABLE IF NOT EXISTS lan_devices (
    mac     TEXT PRIMARY KEY,
    ip      TEXT NOT NULL,
    ipv6    TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    vendor  TEXT NOT NULL DEFAULT '',
    device_type TEXT NOT NULL DEFAULT 'unknown',
    custom_name TEXT NOT NULL DEFAULT '',
    custom_group TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    status  TEXT NOT NULL DEFAULT 'online'  -- online, idle, offline
);
```

New methods on `graph.Store`:
- `UpsertDevice(device)` — insert or update on MAC key
- `ListDevices()` — full inventory
- `GetDevice(mac)` — single device
- `UpdateDeviceStatus(mac, status)` — called by monitor loop

New CLI command: `ct lan devices` — lists the persistent inventory.

#### A7 — LAN Event Log (`internal/graph`)

New table `lan_events`:
```sql
CREATE TABLE IF NOT EXISTS lan_events (
    id         TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,  -- new_device, device_offline, new_port, duplicate_mac, unidentified
    device_mac TEXT NOT NULL DEFAULT '',
    device_ip  TEXT NOT NULL DEFAULT '',
    detail     TEXT NOT NULL DEFAULT '',
    scan_id    TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
```

New methods: `LogEvent(event)`, `ListEvents(limit, since)`.

New CLI command: `ct lan events` — shows recent events, with `--limit` and `--since` flags.
New GUI tab in LAN view: "Events" showing the event list with type badges.

#### A8 — Continuous Monitor (`internal/monitor`, new command `ct lan monitor`)

A persistent scan loop that:
1. Runs `lan discover` on the configured CIDR every N seconds (default 60)
2. Diffs results against the persistent `lan_devices` inventory
3. Logs events for: new device seen, device went offline, new port opened on known device, duplicate MAC on different IP
4. Calls `internal/webhook.Send(event)` if a webhook URL is configured
5. Reports progress via a persistent status output

New config section:
```yaml
monitor:
  interval_seconds: 60
  cidr: ""              # empty = use --local auto-detection
  ports: "80,443,22,8080,8443"
  webhook_url: ""
  alert_on:
    new_device: true
    device_offline: true
    new_port: true
    duplicate_mac: true
```

CLI: `ct lan monitor [--cidr 192.168.1.0/24] [--local] [--interval 60]`

The monitor runs until interrupted (ctrl+c). It prints event summaries as they occur.

---

### Group B — web-check-Derived Web / DNS Checks

#### B1 — HTTP Security Headers (`internal/web`)

Extend `ProbeResult` to include a `SecurityHeaders` struct:
```go
type SecurityHeaders struct {
    StrictTransportSecurity string `json:"strict_transport_security,omitempty"`
    ContentSecurityPolicy   string `json:"content_security_policy,omitempty"`
    XFrameOptions           string `json:"x_frame_options,omitempty"`
    XContentTypeOptions     string `json:"x_content_type_options,omitempty"`
    ReferrerPolicy          string `json:"referrer_policy,omitempty"`
    PermissionsPolicy       string `json:"permissions_policy,omitempty"`
    CORSOrigin              string `json:"cors_origin,omitempty"`
    // Grade: A+ A B C D F
    Grade   string            `json:"grade"`
    Missing []string          `json:"missing,omitempty"`
    Issues  []string          `json:"issues,omitempty"`
}
```

Grading logic: A+ = all headers present and correctly configured, downgrade by one grade for each missing critical header or misconfigured CSP.

CLI: `ct web example.com --headers` (default: included in all web probes)
GUI: `web` command renderer gains a "Security Headers" card with per-header rows and a grade badge.

#### B2 — Cookie Inspection (`internal/web`)

Extend `ProbeResult` with `Cookies []CookieInfo`:
```go
type CookieInfo struct {
    Name     string `json:"name"`
    Secure   bool   `json:"secure"`
    HttpOnly bool   `json:"http_only"`
    SameSite string `json:"same_site"`
    Domain   string `json:"domain"`
    Path     string `json:"path"`
    Expires  string `json:"expires,omitempty"`
    Issues   []string `json:"issues,omitempty"`
}
```

Issues flagged: missing `Secure`, missing `HttpOnly`, `SameSite=None` without `Secure`, broad `Domain=.example.com`, no expiry (session-only).

#### B3 — Full SSL Certificate Chain (`internal/web`, `internal/crawl/inspect.go`)

Extend TLS extraction to walk the full chain:
```go
type CertChain struct {
    Leaf         CertInfo   `json:"leaf"`
    Intermediates []CertInfo `json:"intermediates,omitempty"`
    Root         *CertInfo  `json:"root,omitempty"`
    Valid         bool       `json:"valid"`
    ExpiresInDays int        `json:"expires_in_days"`
}
```

Each `CertInfo`: subject, issuer, SANs, not_before, not_after, fingerprint_sha256, is_self_signed, key_algorithm, key_bits.

Existing `ServiceTLSInfo` in `inspect.go` and `TLSInfo` in `web.go` are consolidated into the new shared type (see also `review_notes.md` on this duplication).

#### B4 — DNSSEC Validation (`internal/dns`)

Using `miekg/dns` (already a dependency), send a DNS query with the DO (DNSSEC OK) bit set and check the AD (Authentic Data) bit in the response.

New function `ValidateDNSSEC(domain string) (DNSSECResult, error)`:
```go
type DNSSECResult struct {
    Domain    string `json:"domain"`
    Signed    bool   `json:"signed"`    // DNSKEY record exists
    Validated bool   `json:"validated"` // AD bit was set in response
    Chain     string `json:"chain"`     // "valid" | "broken" | "unsigned"
    Error     string `json:"error,omitempty"`
}
```

CLI: `ct dns example.com --dnssec`
Added as a field to `ct dns` output automatically when querying a domain.

#### B5 — Mail Security (`internal/mailsec`, new command `ct mailsec`)

New package. Functions:
- `CheckSPF(domain)` — queries `TXT` on the domain, parses the `v=spf1` record. Returns policy (pass/softfail/fail/neutral), mechanism list, `all` qualifier.
- `CheckDMARC(domain)` — queries `TXT` on `_dmarc.{domain}`. Returns `p=` policy (none/quarantine/reject), `rua` reporting address, `pct=` coverage percentage.
- `CheckDKIM(domain, selectors)` — queries `TXT` on `{selector}._domainkey.{domain}` for each selector. Returns key type, key bits, found/not found.
- `Format(result)` and `ToJSON(result)`.

Default DKIM selectors to probe: `default`, `google`, `mail`, `selector1`, `selector2`, `dkim`, `k1`.

CLI: `ct mailsec example.com`
GUI: new command `mailsec` in the Network group.

#### B6 — IP Geolocation for Resolved IPs (`internal/ipgeo`, new command `ct ipgeo`)

Queries `ip-api.com/json/{ip}` (free, no key, 45 req/min). Returns:
```go
type GeoResult struct {
    IP          string  `json:"ip"`
    ISP         string  `json:"isp"`
    Org         string  `json:"org"`
    ASN         string  `json:"as"`
    Country     string  `json:"country"`
    CountryCode string  `json:"country_code"`
    Region      string  `json:"region"`
    City        string  `json:"city"`
    Lat         float64 `json:"lat"`
    Lon         float64 `json:"lon"`
    Timezone    string  `json:"timezone"`
}
```

CLI: `ct ipgeo 8.8.8.8`
Also called automatically as an enrichment step in `ct dns` when `--geoip` flag is set.
GUI: new command `ipgeo` in the Network group.

#### B7 — Technology Fingerprinting (`internal/techfp`)

A lightweight embedded signature database (JSON file, ~200 entries) mapping observable signals to technology names.

Signals checked:
- `Server` header value (nginx, Apache, IIS, Caddy, Cloudflare, etc.)
- `X-Powered-By` header (PHP, ASP.NET, Express, etc.)
- `X-Generator` meta tag
- Response body patterns: `wp-content/` (WordPress), `/sites/default/files/` (Drupal), `Joomla!` meta, React root div ID, Vue `data-v-` attributes, Next.js `__NEXT_DATA__`, etc.
- Cookie names: `PHPSESSID` (PHP), `ASP.NET_SessionId`, `laravel_session`, etc.

Returns `[]Technology{Name, Category, Version (if detectable), Confidence}`.

CLI: `ct web example.com --fingerprint`
GUI: shown in `web` command renderer as a "Technologies" section.

#### B8 — Robots.txt and Sitemap (`internal/web`)

Extend `Probe` or add `ProbeSite(target, ProbeSiteOptions)`:
- Fetch `{base}/robots.txt` — parse Disallow rules count, User-agent entries, Sitemap: directives
- Fetch the first listed sitemap URL — count `<url>` entries, check for sitemap index, check gzip compression

Add `RobotsTxt` and `Sitemap` structs to `ProbeResult`.

CLI: `ct web example.com --site` (fetches robots + sitemap)
GUI: shown in `web` renderer as a collapsed "Site structure" section.

#### B8b — Robots.txt and Sitemap (`internal/web`)

Extend `Probe` to optionally fetch and parse site structure metadata.

```go
type RobotsTxt struct {
    Present      bool     `json:"present"`
    Crawlable    bool     `json:"crawlable"`    // false if Disallow: / for *
    DisallowCount int     `json:"disallow_count"`
    UserAgents   []string `json:"user_agents,omitempty"`
    SitemapURLs  []string `json:"sitemap_urls,omitempty"`
    Raw          string   `json:"raw,omitempty"`
}

type Sitemap struct {
    URL       string `json:"url"`
    URLCount  int    `json:"url_count"`
    IsIndex   bool   `json:"is_index"`    // sitemap index pointing to sub-sitemaps
    Compressed bool  `json:"compressed"` // served as gzip
    Error     string `json:"error,omitempty"`
}
```

CLI: `ct web example.com --site` fetches robots.txt and the first sitemap listed.
GUI: shown in the `web` renderer as a collapsed "Site structure" section showing crawl status, disallow count, and URL count.

#### B9 — Social Tags (`internal/web`)

Parse `<meta property="og:*">` and `<meta name="twitter:*">` tags from the response body.

```go
type SocialTags struct {
    OGTitle       string `json:"og_title,omitempty"`
    OGDescription string `json:"og_description,omitempty"`
    OGImage       string `json:"og_image,omitempty"`
    OGType        string `json:"og_type,omitempty"`
    TwitterCard   string `json:"twitter_card,omitempty"`
    TwitterTitle  string `json:"twitter_title,omitempty"`
}
```

Always included in `ct web` output.

#### B9b — Social Tags (`internal/web`) — Implementation Note

Social tag parsing is added as a sub-task within Task 8 of the implementation plan. The `SocialTags` struct is parsed from meta tags during `Probe` and attached to `ProbeResult`. No separate design section is needed beyond what B9 specifies.

#### B10 — Domain Blocklist Check (`internal/dns`)

DNS-based blocklist queries. For a given domain/IP, query:
- `{reversed_ip}.zen.spamhaus.org` — Spamhaus ZEN (spam/malware)
- `{reversed_ip}.multi.surbl.org` — SURBL (phishing/spam)
- `{reversed_ip}.dnsbl.sorbs.net` — SORBS

A non-NXDOMAIN response indicates listing. No external API key needed — these are DNS TXT lookups.

```go
type BlocklistResult struct {
    Listed   bool              `json:"listed"`
    Lists    []BlocklistEntry  `json:"lists"`
}
type BlocklistEntry struct {
    Name   string `json:"name"`
    Listed bool   `json:"listed"`
    Detail string `json:"detail,omitempty"`
}
```

**Blocklist checks are owned by `ct dns`**, not `ct web`. The blocklist lookup operates on resolved IP addresses, which `ct dns` already has after a lookup. `ct web` can invoke the blocklist via the DNS package after resolving the target, but the flag lives on `ct dns`.

CLI: `ct dns example.com --blocklist`
GUI: shown as a "Reputation" section in the `dns` renderer (and surfaced in the `web` renderer when the web probe includes DNS resolution).

#### B11 — WHOIS Structured Parsing (`internal/osint`)

Currently `osint.go` stores raw WHOIS text. Add a parser for common WHOIS field patterns:
- Registrar, registered date, expiry date, last updated, name servers, registrant (if public), status codes.

```go
type ParsedWhois struct {
    Registrar    string   `json:"registrar,omitempty"`
    Registered   string   `json:"registered,omitempty"`
    Expires      string   `json:"expires,omitempty"`
    Updated      string   `json:"updated,omitempty"`
    NameServers  []string `json:"name_servers,omitempty"`
    StatusCodes  []string `json:"status_codes,omitempty"`
    DaysToExpiry int      `json:"days_to_expiry,omitempty"`
}
```

Add this to the existing `osint.Lookup` output. GUI `osint` renderer gains structured WHOIS fields alongside the raw text.

---

### Group C — NetAlertX Integration

#### C1 — Suite Catalog: LAN Discovery Tools

Add a new `lan_discover` suite category for tools that discover hosts using techniques beyond TCP connect:

```go
{source: Source{"arp-scan", "lan_discover", "cli"}, build: func(in Input) []string {
    if in.Target == "" { return nil }
    return []string{"arp-scan", "--localnet"}
}},
{source: Source{"nbtscan", "lan_discover", "cli"}, build: func(in Input) []string {
    target := first(in.Target, in.CIDR)
    if target == "" { return nil }
    return []string{"nbtscan", target}
}},
{source: Source{"nmap-ping", "lan_discover", "cli"}, build: func(in Input) []string {
    target := first(in.Target, in.CIDR)
    if target == "" { return nil }
    return []string{"nmap", "-sn", target}
}},
```

#### C2 — NetAlertX Device Import (`internal/monitor` or new `internal/netalertx`)

New command: `ct lan import --source netalertx --url http://localhost:20211`

Fetches `GET /api/devices` from NetAlertX's REST API (unauthenticated by default on localhost). Maps NetAlertX device fields to Atlas-Recon's `HostNode` and `lan_devices` schema:
- `mac` → `MAC`
- `ip` → `IP`
- `name` → `CustomName`
- `vendor` → `Vendor`
- `network` → `CIDR`
- `first_connection` → `FirstSeen`
- `last_connection` → `LastSeen`
- `status` → `Status`

Merges (upserts) into the `lan_devices` table using MAC as the key.

Config in `default.yaml`:
```yaml
integrations:
  netalertx:
    url: ""          # e.g. http://localhost:20211
    api_key: ""      # optional, if NetAlertX is behind auth
    sync_on_start: false
```

#### C3 — Webhook Outbound (`internal/webhook`)

New package used by `ct lan monitor`. Sends a POST request with a JSON event payload to a configured URL.

```go
type Event struct {
    Type      string    `json:"type"`    // new_device, device_offline, new_port, duplicate_mac
    DeviceMAC string    `json:"mac,omitempty"`
    DeviceIP  string    `json:"ip,omitempty"`
    Hostname  string    `json:"hostname,omitempty"`
    Vendor    string    `json:"vendor,omitempty"`
    Detail    string    `json:"detail,omitempty"`
    OccurredAt time.Time `json:"occurred_at"`
}

func Send(ctx context.Context, webhookURL string, event Event) error
```

Retries once on failure. Timeout: 10 seconds. No authentication on the outbound call — the URL carries any secrets needed by the receiver.

Config: `monitor.webhook_url` in `default.yaml`.

#### C4 — arp-scan and NetAlertX in Suite Catalog: `lan_monitor` Category

```go
{source: Source{"netalertx", "lan_monitor", "http"}, url: ""},  // URL set from config
```

The `lan_monitor` category groups tools that report on persistent device inventory rather than doing a live scan. When `--source netalertx` is selected and no URL is configured, the tool is reported as `skipped` with a helpful message.

---

## Config Changes

New sections in `config.Config` and `configs/default.yaml`.

**`config.Config` struct additions:**
```go
type Config struct {
    // ...existing fields unchanged...
    Monitor      MonitorConfig      `yaml:"monitor"`
    Integrations IntegrationsConfig `yaml:"integrations"`
}

type MonitorConfig struct {
    IntervalSeconds int    `yaml:"interval_seconds"` // default: 60
    CIDR            string `yaml:"cidr"`
    Ports           string `yaml:"ports"`
    WebhookURL      string `yaml:"webhook_url"`
    AlertOn         struct {
        NewDevice     bool `yaml:"new_device"`
        DeviceOffline bool `yaml:"device_offline"`
        NewPort       bool `yaml:"new_port"`
        DuplicateMAC  bool `yaml:"duplicate_mac"`
    } `yaml:"alert_on"`
}

type IntegrationsConfig struct {
    NetAlertX struct {
        URL         string `yaml:"url"`
        APIKey      string `yaml:"api_key"`
        SyncOnStart bool   `yaml:"sync_on_start"`
    } `yaml:"netalertx"`
    OUIPath string `yaml:"oui_path"` // optional override for OUI database file
}
```

`config.Default()` initializes `Monitor.IntervalSeconds = 60`, all `AlertOn` booleans = true, and all string fields to "".

**`configs/default.yaml` additions:**

```yaml
monitor:
  interval_seconds: 60
  cidr: ""
  ports: "22,80,443,8080,8443"
  webhook_url: ""
  alert_on:
    new_device: true
    device_offline: true
    new_port: true
    duplicate_mac: true

integrations:
  netalertx:
    url: ""
    api_key: ""
    sync_on_start: false
  oui_path: ""    # optional override for OUI database file
```

**`engine.Request` additions:**
```go
// New fields added to engine.Request:
IPv6 bool `json:"ipv6"` // enable IPv6 passive monitoring in lan discover (default true)
```

`ApplyArgs` gains `case arg == "--ipv6": req.IPv6 = true` and `case arg == "--no-ipv6": req.IPv6 = false`. The `lan discover` `Info` entry in `Commands()` gains `"ipv6"` in its `Fields` slice. The `index.html` `specs` map gains `ipv6: { label: "IPv6 passive monitoring", key: "ipv6", check: true }`.

**`suite.Input` addition:**
```go
// New field added to suite.Input:
CIDR string
```

`assign()` gains: if the target matches CIDR notation (`strings.Contains(in.Target, "/")` and `net.ParseCIDR` succeeds), set `in.CIDR = in.Target`. This feeds `nbtscan` and `nmap-ping` build functions.

---

## New Commands Summary

| Command | Group | Description |
|---|---|---|
| `ct mailsec <domain>` | Network | SPF, DMARC, DKIM check |
| `ct ipgeo <ip>` | Network | IP geolocation and ASN info |
| `ct lan devices` | LAN | Persistent device inventory |
| `ct lan events` | LAN | LAN event log |
| `ct lan monitor` | LAN | Continuous scan loop with alerting |
| `ct lan import` | LAN | Import device inventory from external source |
| `ct oui update` | Utility | Update OUI vendor database |

Existing commands extended:
- `ct web` → `+--headers`, `+--fingerprint`, `+--site`, `+--blocklist` (headers and fingerprint on by default; `--site` and `--blocklist` are opt-in flags)
- `ct dns` → `+--dnssec`, `+--geoip`, `+--asn`, `+--blocklist`, `+SOA type added to default set`
- `ct osint` → structured WHOIS fields in output
- `ct lan discover` → `+MAC`, `+vendor`, `+hostname`, `+device type`, `+IPv6` (via `--ipv6` flag, default true), auto-updates `lan_devices`

---

## GUI Changes

### New command renderers
- `mailsec` → per-record table with pass/fail/warning badges for SPF, DMARC, DKIM
- `ipgeo` → card with ISP, ASN, country flag emoji, coordinates, link to map
- `lan devices` → sortable table with MAC, IP, hostname, vendor, type, last seen, status dot
- `lan events` → event log table with type badge, device, detail, timestamp

### Extended renderers
- `web` → Security Headers card (grade badge + per-header rows), Cookies table, Technologies list, Social Tags, Reputation section
- `dns` → DNSSEC badge alongside records, ASN info
- `osint` → structured WHOIS fields above raw text

### LAN map / events tab
- New "Events" sub-tab in the LAN view (alongside Graph and Text)
- LAN stepper gains a step 0: "Devices" that shows the persistent inventory before any scan

### Settings panel
- New "Integrations" section: NetAlertX URL and API key
- New "Monitor" section: interval, webhook URL, alert toggles

---

## File Changes

| File | Change |
|---|---|
| `internal/oui/oui.go` | New package — OUI lookup with embedded CSV |
| `internal/oui/oui.csv` | New embedded data file (IEEE OUI snapshot) |
| `internal/mailsec/mailsec.go` | New package — SPF/DMARC/DKIM |
| `internal/ipgeo/ipgeo.go` | New package — IP geolocation |
| `internal/techfp/techfp.go` | New package — technology fingerprinting |
| `internal/techfp/signatures.json` | New embedded signatures |
| `internal/monitor/monitor.go` | New package — scan loop, diff engine |
| `internal/webhook/webhook.go` | New package — outbound webhook |
| `internal/web/web.go` | +headers, +cookies, +SSL chain, +robots, +sitemap, +social tags, +blocklist (via DNS) |
| `internal/web/headers.go` | New file — header analysis and grading |
| `internal/web/tls.go` | New file — shared CertInfo / CertChain types, consolidates TLS extraction |
| `internal/dns/dns.go` | +DNSSEC, +SOA added to default record types, +ASN enrichment via ipgeo, +blocklist |
| `internal/dns/dnssec.go` | New file — DNSSEC validation |
| `internal/dns/blocklist.go` | New file — DNS-based IP reputation checks |
| `internal/osint/osint.go` | +structured WHOIS parsing |
| `internal/crawl/discover.go` | +ARP/MAC resolution, +IPv6 passive, +hostname |
| `internal/crawl/classify.go` | New file — device type classification |
| `internal/crawl/ipv6.go` | New file — NDP neighbor cache reader |
| `internal/crawl/arp.go` | New file — ARP table reader |
| `internal/graph/model.go` | +MAC, Vendor, Hostname, IPv6Addrs, DeviceType to HostNode |
| `internal/graph/store.go` | +lan_devices table, +lan_events table, new methods |
| `internal/suite/suite.go` | +lan_discover category, +lan_monitor category, +netalertx |
| `internal/engine/engine.go` | +mailsec, +ipgeo, +lan devices, +lan events, +lan monitor, +lan import commands |
| `internal/cli/cli.go` | +new subcommands |
| `internal/cli/native.go` | +run functions for new commands |
| `internal/config/config.go` | +Monitor, +Integrations config sections |
| `configs/default.yaml` | +monitor, +integrations sections |
| `internal/gui/static/index.html` | +new renderers, +events tab, +settings sections |
| `internal/gui/server.go` | +/api/lan/devices, +/api/lan/events endpoints |

---

## Constraints

- All new Go packages follow the existing `Search`/`SearchWith`/`Format` pattern where applicable (intelligence packages) or the `Lookup`/`LookupWith`/`Format` pattern (utility packages).
- The OUI database is embedded in the binary; a fresh checkout builds without any network access.
- IPv6 passive monitoring generates zero traffic — it only reads OS state.
- ARP MAC resolution is best-effort: missing `arp` binary or cross-segment scenarios result in empty MAC field, not an error.
- reconYa, web-check, and NetAlertX are never required to be installed; all integration paths degrade gracefully when the external system is absent.
- All external API calls (ip-api.com, blocklist DNS queries) respect the existing rate limiter (`internal/ratelimit`).
- The monitor loop uses the existing `internal/crawl` and `internal/scanner` packages — no new scan engine.
- Webhook outbound is fire-and-forget with one retry; a failed webhook does not interrupt the monitor loop.
