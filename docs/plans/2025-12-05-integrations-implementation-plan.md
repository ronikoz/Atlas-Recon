# Integration Implementation Plan

**Date:** 2025-12-05
**Status:** Approved for implementation
**Companion:** `2025-12-05-integrations-design.md`

---

## Overview

Three phases, 18 tasks, ~60 sub-tasks. Each task is self-contained and can be merged independently.

**Phase 1 — LAN Enhancements (reconYa-derived)**
Tasks 1–7: OUI vendor lookup, MAC resolution, hostname, IPv6, device type, persistent inventory, alerting + monitor loop.

**Phase 2 — Web / DNS Checks (web-check-derived)**
Tasks 8–14: Security headers, cookies, SSL chain, DNSSEC, mail security, IP geolocation, tech fingerprinting.

**Phase 3 — NetAlertX Integration**
Tasks 15–18: Suite catalog tools, device import, webhook outbound, GUI wiring.

---

## Phase 1 — LAN Enhancements

---

### Task 1: OUI Vendor Lookup Package

**Objective:** Provide offline MAC-to-vendor resolution using the IEEE OUI database, embedded in the binary.

**Files:**
- `internal/oui/oui.go` (new)
- `internal/oui/oui.csv` (new — embedded snapshot)
- `internal/oui/oui_test.go` (new)

**Sub-tasks:**

**1.1 — Obtain OUI data**
- Download `https://standards-oui.ieee.org/oui/oui.csv`
- Strip the header row and trim to columns: hex prefix (AA-BB-CC format), organization name
- Save as `internal/oui/oui.csv`
- The file will be embedded via `//go:embed oui.csv`

**1.2 — Implement the package**

```go
package oui

import (
    _ "embed"
    "encoding/csv"
    "strings"
    "sync"
)

//go:embed oui.csv
var embedded []byte

var (
    mu      sync.RWMutex
    table   map[string]string // "AABBCC" → "Apple, Inc."
    loaded  bool
    custom  map[string]string // loaded from optional file
)

// Lookup returns the organization name for a MAC address.
// mac may be in any common format: "AA:BB:CC:DD:EE:FF", "AA-BB-CC-DD-EE-FF", "aabbccddeeff".
// Returns "" if not found.
func Lookup(mac string) string

// Load initializes the in-memory table from the embedded CSV.
// Called automatically on first Lookup; safe to call multiple times.
func Load() error

// LoadFromFile loads an external OUI CSV, overriding the embedded data.
func LoadFromFile(path string) error

// normalize strips separators and returns the first 6 hex chars uppercase.
func normalize(mac string) string
```

`normalize` strips `:`, `-`, `.` separators, upper-cases, and returns the first 6 characters (3 bytes = OUI prefix).

`Load` parses the embedded CSV using `encoding/csv`. Each row: column 1 = hex prefix (e.g. `FC-FC-48`), column 3 = organization name. Store `strings.ReplaceAll(prefix, "-", "")` → name.

`Lookup` calls `Load` on first use (checked under RLock). Normalizes `mac`, looks up `table`, then `custom`.

**1.3 — Implement `ct oui update` CLI command**
- In `internal/cli/cli.go`, add `ouiCmd()` subcommand
- Fetches `https://standards-oui.ieee.org/oui/oui.csv` using `internal/httpclient`
- Writes to `$CACHE/atlas-recon/oui.csv`
- Calls `oui.LoadFromFile(path)` to hot-reload
- Prints: "Updated OUI database: N entries loaded"

**1.4 — Tests**
- `TestLookupApple`: MAC `00:17:F2:AA:BB:CC` → contains "Apple"
- `TestLookupCisco`: MAC `00:00:0C:AA:BB:CC` → contains "Cisco"
- `TestLookupUnknown`: random non-registered prefix → returns ""
- `TestNormalize`: table-driven test of all common MAC formats
- `TestLoadIdempotent`: call `Load()` three times in goroutines, no race (use `-race` flag)
- `TestLoadFromFile`: write a minimal 2-row CSV to temp file, verify lookup works

**Demo:** `ct oui update` completes; `ct lan discover --local` shows "Apple, Inc." in vendor column for a MacBook on the network.

---

### Task 2: ARP Table Reader

**Objective:** Read the OS ARP table to associate MAC addresses with discovered IP addresses.

**Files:**
- `internal/crawl/arp.go` (new)
- `internal/crawl/arp_test.go` (new)

**Sub-tasks:**

**2.1 — Implement `ReadARPTable() (map[string]string, error)`**

Returns `map[IP]MAC`. Parse platform-specific output:

Linux (`arp -n` output):
```
Address          HWtype  HWaddress           Flags Mask  Iface
192.168.1.1      ether   aa:bb:cc:dd:ee:ff   C           eth0
```
Parse: skip header, split fields, col 0 = IP, col 2 = MAC if `HWtype == "ether"`.

macOS (`arp -a` output):
```
router.local (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
```
Regex: `\(([^)]+)\) at ([0-9a-f:]+)`.

Windows (`arp -a` output):
```
  Interface: 192.168.1.100 --- 0x4
  192.168.1.1          aa-bb-cc-dd-ee-ff     dynamic
```
Parse: lines with two columns after whitespace, convert `-` to `:` in MAC.

If `arp` binary is not found (`exec.LookPath` fails), return empty map and nil error — not an error condition.

**2.2 — Integration into `RunDiscoveryProgress`**

After `s.ScanHost(ip, ports)` completes for each host, enrich the `HostResult`:
```go
if macTable != nil {
    if mac, ok := macTable[ip]; ok {
        hr.MAC = mac
        hr.Vendor = oui.Lookup(mac)
    }
}
```

Build the ARP table once before the host loop (not per-host). Pass it in or build it at the top of `RunDiscoveryProgress`.

**2.3 — Extend `HostResult` and `HostNode`**

`HostResult` in `crawl/discover.go`:
```go
type HostResult struct {
    IP            string
    OpenPorts     []scanner.PortResult
    ClosedCount   int
    FilteredCount int
    MAC           string
    Vendor        string
}
```

`HostNode` in `graph/model.go`:
```go
type HostNode struct {
    IP        string
    CIDR      string
    OpenPorts []PortNode
    Services  []ServiceNode
    MAC       string   `json:"mac,omitempty"`
    Vendor    string   `json:"vendor,omitempty"`
}
```

**2.4 — Graph store schema migration**

In `graph/store.go`, add columns to `lan_hosts` DDL:
```sql
mac    TEXT NOT NULL DEFAULT '',
vendor TEXT NOT NULL DEFAULT '',
```

Update `SaveScan` insert and `loadHosts` scan to include the new columns.

**2.5 — Tests**
- `TestReadARPTableLinux`: feed mock `arp -n` output via a replaceable exec function; verify IP→MAC mapping
- `TestReadARPTableMacOS`: same for macOS format
- `TestReadARPTableMissing`: binary absent → empty map, no error
- `TestReadARPTableIntegration`: (skipped if not on appropriate OS) calls real `arp` binary, verifies map is non-nil
- `TestHostNodeMACRoundtrip`: save a `ScanNode` with MAC set, load it, verify MAC preserved

**Demo:** `ct lan discover --local --json` output includes `"mac": "aa:bb:cc:dd:ee:ff"` and `"vendor": "Apple, Inc."` per host.

---

### Task 3: Enhanced Hostname Resolution

**Objective:** Resolve device hostnames via PTR DNS, mDNS, and NetBIOS, in that order.

**Files:**
- `internal/crawl/hostname.go` (new)
- `internal/crawl/hostname_test.go` (new)

**Sub-tasks:**

**3.1 — `ResolveHostname(ctx, ip string) string`**

Tries in order:
1. `net.LookupAddr(ip)` — returns PTR hostnames; use first result, strip trailing dot
2. mDNS: on macOS call `dns-sd -t 1 -Q {reverse_ip}.in-addr.arpa. PTR` and parse output; on Linux call `avahi-resolve-address {ip}` if avahi-daemon is running. If neither binary found, skip.
3. Returns "" if all methods fail.

Each method has a 2-second deadline via `context.WithTimeout`.

**3.2 — Integrate into `RunDiscoveryProgress`**

After ARP enrichment, for hosts with open ports:
```go
if hostname := ResolveHostname(ctx, ip); hostname != "" {
    hr.Hostname = hostname
}
```

Add `Hostname string` to `HostResult` and `HostNode`.

**3.3 — Graph schema**

Add `hostname TEXT NOT NULL DEFAULT ''` to `lan_hosts`.

**3.4 — Tests**
- `TestResolveHostnamePTR`: mock `net.LookupAddr` via injectable function; verify hostname returned
- `TestResolveHostnameFallback`: PTR fails (empty result), mDNS binary absent → returns ""
- `TestResolveHostnameTimeout`: slow resolver → returns "" within 2 seconds

**Demo:** `ct lan discover --local` shows `hostname: "router.local"` for the gateway.

---

### Task 4: IPv6 Passive Monitoring

**Objective:** Discover IPv6 devices on the LAN without generating any network traffic.

**Files:**
- `internal/crawl/ipv6.go` (new)
- `internal/crawl/ipv6_test.go` (new)

**Sub-tasks:**

**4.1 — `ReadIPv6Neighbors() ([]IPv6Neighbor, error)`**

```go
type IPv6Neighbor struct {
    IP    string
    MAC   string
    State string // REACHABLE, STALE, DELAY, PROBE, FAILED
    Iface string
}
```

Linux: parse `ip -6 neigh show`:
```
fe80::1%eth0 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
```
macOS: parse `ndp -an`:
```
fe80::1%en0                    aa:bb:cc:dd:ee:ff  en0  permanent
```
Windows: parse `netsh interface ipv6 show neighbors`:
```
1  fe80::1  aa-bb-cc-dd-ee-ff  Reachable
```

If binary absent or command fails, return empty slice and nil error.

**4.2 — Integrate into `RunDiscoveryProgress`**

Run `ReadIPv6Neighbors()` once at the start. For each neighbor:
- If its MAC matches an already-discovered host's MAC → append IPv6 address to that host
- Otherwise → create a new `HostResult` with the IPv6 IP and MAC populated, 0 open ports

Add `IPv6Addresses []string` to `HostResult` and `HostNode`. Rename no columns in the schema — serialize as JSON in a new `ipv6_addrs` column in `lan_hosts`.

**4.3 — `--ipv6` flag on `ct lan discover`**

Default `true`. Pass through engine and CLI. When false, skip the neighbor cache read.

**4.4 — Tests**
- `TestReadIPv6NeighborsLinux`: mock `ip -6 neigh` output → verify parsed
- `TestReadIPv6NeighborsMacOS`: mock `ndp -an` output → verify parsed
- `TestReadIPv6NeighborsMissing`: binary absent → empty slice, no error
- `TestIPv6MergeWithExisting`: two neighbors where one shares MAC with a discovered IPv4 host; verify IPv6 address appended

**Demo:** `ct lan discover --local` picks up IPv6-only devices (IoT sensors, Apple devices) that don't respond on TCP ports.

---

### Task 5: Device Type Classification

**Objective:** Classify discovered hosts into device types using port pattern and OUI vendor heuristics.

**Files:**
- `internal/crawl/classify.go` (new)
- `internal/crawl/classify_test.go` (new)

**Sub-tasks:**

**5.1 — `Classify(ports []int, vendor string) string`**

Returns one of: `router`, `switch`, `ap`, `nas`, `printer`, `camera`, `tv`, `phone`, `computer`, `server`, `iot`, `unknown`.

Port signals (priority order, first match wins):
```
9100              → printer
7547              → router (TR-069/CPE)
161               → switch or router (SNMP)
5000 | 32400      → nas (Synology DSM / Plex)
554 | 8554        → camera (RTSP)
5353              → iot (mDNS-only device)
548 | 445 | 3389  → computer (AFP / SMB / RDP)
22 + 80           → server
8080 | 443 | 80   → server or ap (depends on vendor)
```

Vendor substring signals (vendor lowercase contains):
```
"apple"           → computer or phone (port 548 → computer, else phone)
"samsung"         → tv or phone
"xiaomi" "huawei" → phone
"cisco" "ubiquiti" "mikrotik" "tp-link" "netgear" → router or ap or switch
"synology" "qnap" "buffalo" → nas
"hikvision" "dahua" "axis" → camera
"canon" "hp" "brother" "epson" → printer
```

**5.2 — Integrate into `RunDiscoveryProgress`**

After ARP and hostname enrichment:
```go
ports := make([]int, 0, len(hr.OpenPorts))
for _, p := range hr.OpenPorts {
    ports = append(ports, p.Port)
}
hr.DeviceType = classify.Classify(ports, hr.Vendor)
```

Add `DeviceType string` to `HostResult` and `HostNode`.

**5.3 — Graph schema**

Add `device_type TEXT NOT NULL DEFAULT 'unknown'` to `lan_hosts`.

**5.4 — Tests**
- `TestClassifyPrinter`: port 9100 → "printer"
- `TestClassifyRouter`: port 7547 → "router"
- `TestClassifyAppleComputer`: vendor "Apple, Inc.", port 548 → "computer"
- `TestClassifyUnknown`: no ports, unknown vendor → "unknown"
- `TestClassifyServerOverridesDefault`: ports 22+80, vendor "" → "server"
- 10+ additional table-driven cases covering all device types

**Demo:** `ct lan discover --local` shows `"device_type": "router"` for the gateway, `"device_type": "computer"` for Macs.

---

### Task 6: Persistent Device Inventory

**Objective:** Maintain a canonical device list that persists across scans, tracking first/last seen and status.

**Files:**
- `internal/graph/store.go` (extend)
- `internal/graph/model.go` (extend)
- `internal/cli/cli.go` (new subcommand)
- `internal/cli/native.go` (new run function)
- `internal/engine/engine.go` (new command)

**Sub-tasks:**

**6.1 — `lan_devices` table**

Add to `graph/store.go` schema const:
```sql
CREATE TABLE IF NOT EXISTS lan_devices (
    mac          TEXT PRIMARY KEY,
    ip           TEXT NOT NULL DEFAULT '',
    ipv6         TEXT NOT NULL DEFAULT '',
    hostname     TEXT NOT NULL DEFAULT '',
    vendor       TEXT NOT NULL DEFAULT '',
    device_type  TEXT NOT NULL DEFAULT 'unknown',
    custom_name  TEXT NOT NULL DEFAULT '',
    custom_group TEXT NOT NULL DEFAULT '',
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'online'
);
CREATE INDEX IF NOT EXISTS lan_devices_ip_idx ON lan_devices(ip);
CREATE INDEX IF NOT EXISTS lan_devices_status_idx ON lan_devices(status);
```

**6.2 — New Go type**

```go
type DeviceRecord struct {
    MAC         string    `json:"mac"`
    IP          string    `json:"ip"`
    IPv6        string    `json:"ipv6,omitempty"`
    Hostname    string    `json:"hostname,omitempty"`
    Vendor      string    `json:"vendor,omitempty"`
    DeviceType  string    `json:"device_type"`
    CustomName  string    `json:"custom_name,omitempty"`
    CustomGroup string    `json:"custom_group,omitempty"`
    FirstSeen   time.Time `json:"first_seen"`
    LastSeen    time.Time `json:"last_seen"`
    Status      string    `json:"status"` // online, idle, offline
}
```

**6.3 — New methods on `graph.Store`**
- `UpsertDevice(d DeviceRecord) error` — INSERT OR REPLACE on MAC key; if inserting: set first_seen = now; if updating: update ip, ipv6, hostname, vendor, device_type, last_seen, status
- `ListDevices() ([]DeviceRecord, error)`
- `GetDevice(mac string) (DeviceRecord, error)` — returns `sql.ErrNoRows` if not found
- `UpdateDeviceStatus(mac, status string) error` — sets status + last_seen
- `MarkDevicesOffline(seenMACs map[string]bool, threshold time.Duration) ([]string, error)` — marks devices not seen in `threshold` as offline; returns their MACs

**6.4 — Auto-update from `RunDiscoveryProgress`**

After saving the scan to `graph.Store`, call `store.UpsertDevice` for every discovered host that has a MAC address.

**6.5 — `ct lan devices` command**

CLI flags: `--json`, `--status online|offline|idle|all` (default `all`), `--limit`.
Output: table with MAC, IP, hostname, vendor, type, status, last seen.

Add to engine: `{Name: "lan devices", Group: "LAN", Description: "Persistent device inventory"}`.

**6.6 — Tests**
- `TestUpsertDeviceNew`: upsert a device not in table; verify first_seen set, status = online
- `TestUpsertDeviceUpdate`: upsert same MAC twice; verify first_seen unchanged, last_seen updated
- `TestListDevices`: insert 3 devices, list all, verify count
- `TestMarkDevicesOffline`: insert 3 devices, mark 1 as not-seen, verify status = offline
- `TestGetDeviceNotFound`: get non-existent MAC → `sql.ErrNoRows`

**Demo:** `ct lan devices` shows a table of all ever-seen devices with their current status. After disconnecting a device, `status` changes to `offline` on the next monitor run.

---

### Task 7: LAN Event Log and Monitor Command

**Objective:** Add an event log and a continuous monitor that diffs scans against the inventory and fires alerts.

**Files:**
- `internal/graph/store.go` (extend)
- `internal/monitor/monitor.go` (new)
- `internal/webhook/webhook.go` (new)
- `internal/cli/cli.go` (new subcommands)
- `internal/cli/native.go` (new run functions)
- `internal/engine/engine.go` (new commands)
- `internal/config/config.go` (extend)
- `configs/default.yaml` (extend)

**Sub-tasks:**

**7.1 — `lan_events` table and `EventRecord` type**

```sql
CREATE TABLE IF NOT EXISTS lan_events (
    id          TEXT PRIMARY KEY,
    event_type  TEXT NOT NULL,
    device_mac  TEXT NOT NULL DEFAULT '',
    device_ip   TEXT NOT NULL DEFAULT '',
    hostname    TEXT NOT NULL DEFAULT '',
    detail      TEXT NOT NULL DEFAULT '',
    scan_id     TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS lan_events_created_idx ON lan_events(created_at);
CREATE INDEX IF NOT EXISTS lan_events_type_idx ON lan_events(event_type);
```

```go
type EventRecord struct {
    ID        string    `json:"id"`
    EventType string    `json:"event_type"` // new_device, device_offline, new_port, duplicate_mac, unidentified
    DeviceMAC string    `json:"mac,omitempty"`
    DeviceIP  string    `json:"ip,omitempty"`
    Hostname  string    `json:"hostname,omitempty"`
    Detail    string    `json:"detail,omitempty"`
    ScanID    string    `json:"scan_id,omitempty"`
    CreatedAt time.Time `json:"created_at"`
}
```

New methods: `LogEvent(e EventRecord) error`, `ListEvents(limit int, since time.Time) ([]EventRecord, error)`.

**7.2 — `internal/webhook/webhook.go`**

```go
// Send POSTs event JSON to webhookURL.
// Returns nil if webhookURL is empty (noop).
// Retries once on 5xx or network error. Timeout: 10 seconds.
func Send(ctx context.Context, webhookURL string, event graph.EventRecord) error
```

Serializes `event` as JSON, POST to `webhookURL` with `Content-Type: application/json`. Response body is discarded. Any non-2xx after retry returns an error (logged to stderr; monitor loop continues).

**7.3 — `internal/monitor/monitor.go`**

```go
type Options struct {
    CIDRs        []*net.IPNet
    Ports        []int
    Interval     time.Duration
    Concurrency  int
    Timeout      time.Duration
    WebhookURL   string
    AlertOn      AlertConfig
    Progress     func(string)
}

type AlertConfig struct {
    NewDevice     bool
    DeviceOffline bool
    NewPort       bool
    DuplicateMAC  bool
}

// Run starts the monitor loop. Blocks until ctx is cancelled.
func Run(ctx context.Context, store *graph.Store, opts Options) error
```

Loop logic per tick:
1. Call `crawl.RunDiscoveryProgress` with the configured CIDRs/ports
2. For each discovered host with a MAC:
   - `store.UpsertDevice(...)` to update inventory
   - If device was not in inventory before this run → log `new_device` event
   - If device has a new open port not seen in the previous scan → log `new_port` event
3. `store.MarkDevicesOffline(seenMACs, 3*interval)` → for each newly-offline device → log `device_offline` event
4. Duplicate MAC check: if two IPs have the same MAC in the current scan → log `duplicate_mac` event
5. For each event: `webhook.Send(ctx, opts.WebhookURL, event)`
6. `opts.Progress(summary)` → "Scan complete: N hosts, N new devices, N events"
7. Sleep until next tick

**7.4 — Config extension**

`internal/config/config.go`:
```go
type Config struct {
    // ...existing fields...
    Monitor MonitorConfig `yaml:"monitor"`
}

type MonitorConfig struct {
    IntervalSeconds int      `yaml:"interval_seconds"`
    CIDR            string   `yaml:"cidr"`
    Ports           string   `yaml:"ports"`
    WebhookURL      string   `yaml:"webhook_url"`
    AlertOn         struct {
        NewDevice     bool `yaml:"new_device"`
        DeviceOffline bool `yaml:"device_offline"`
        NewPort       bool `yaml:"new_port"`
        DuplicateMAC  bool `yaml:"duplicate_mac"`
    } `yaml:"alert_on"`
}
```

Defaults: `interval_seconds=60`, `alert_on` all true.

`configs/default.yaml` — add:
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
```

**7.5 — `ct lan events` command**

Flags: `--limit 50`, `--since 24h`, `--type new_device|device_offline|new_port|duplicate_mac`, `--json`.
Output: table with type badge, IP, MAC, hostname, detail, timestamp.

**7.6 — `ct lan monitor` command**

Flags: `--cidr`, `--local`, `--ports`, `--interval`, `--webhook`.
Runs `monitor.Run(ctx, store, opts)` until ctrl+c.

**7.7 — GUI: `/api/lan/events` endpoint and Events tab**

Add `GET /api/lan/events?limit=&since=&type=` to `gui/server.go`. Add an "Events" sub-tab in the LAN view in `index.html`.

**7.8 — Tests**
- `TestLogEvent`: log an event, list events, verify it appears
- `TestListEventsFilter`: log 3 events of different types; filter by type, verify count
- `TestMonitorDetectsNewDevice`: run two monitor ticks; in second tick a new host appears; verify `new_device` event logged
- `TestMonitorDetectsOfflineDevice`: device seen in tick 1, not in tick 2 (beyond threshold); verify `device_offline` event
- `TestMonitorDetectsNewPort`: device seen with port 80 in tick 1, port 443 appears in tick 2; verify `new_port` event
- `TestWebhookSend`: httptest.Server receives POST; verify payload is valid JSON EventRecord
- `TestWebhookSendEmpty`: empty URL → no HTTP call, no error

**Demo:** `ct lan monitor --local` runs and prints "2 new devices, 1 device went offline" after each scan. A new device on the network triggers a webhook POST to the configured URL.

---

## Phase 2 — Web / DNS Checks

---

### Task 8: HTTP Security Headers

**Objective:** Analyze HTTP response headers for security posture and produce a letter grade.

**Files:**
- `internal/web/headers.go` (new)
- `internal/web/headers_test.go` (new)
- `internal/web/web.go` (extend ProbeResult)

**Sub-tasks:**

**8.1 — `AnalyzeHeaders(headers map[string]string) SecurityHeadersResult`**

```go
type SecurityHeadersResult struct {
    StrictTransportSecurity HeaderEntry `json:"strict_transport_security"`
    ContentSecurityPolicy   HeaderEntry `json:"content_security_policy"`
    XFrameOptions           HeaderEntry `json:"x_frame_options"`
    XContentTypeOptions     HeaderEntry `json:"x_content_type_options"`
    ReferrerPolicy          HeaderEntry `json:"referrer_policy"`
    PermissionsPolicy       HeaderEntry `json:"permissions_policy"`
    CORSOrigin              HeaderEntry `json:"cors_origin,omitempty"`
    Grade                   string      `json:"grade"`  // A+ A B C D F
    Issues                  []string    `json:"issues,omitempty"`
}

type HeaderEntry struct {
    Present bool   `json:"present"`
    Value   string `json:"value,omitempty"`
    Valid   bool   `json:"valid"`
    Notes   []string `json:"notes,omitempty"`
}
```

Grading: start at A+, deduct:
- Missing HSTS → D cap
- Missing CSP → B cap
- Missing X-Frame-Options → -1 grade
- Missing X-Content-Type-Options → -1 grade
- HSTS `max-age` < 180 days → -1 grade
- CSP contains `unsafe-inline` or `unsafe-eval` → note, -1 grade
- `Access-Control-Allow-Origin: *` → note (not a deduction by default)

Validation per header:
- HSTS: check `max-age` is a positive integer ≥ 15768000 (6 months); check for `includeSubDomains`
- CSP: check for `default-src`; flag `unsafe-inline`, `unsafe-eval`, wildcard `*` sources
- X-Frame-Options: valid values are `DENY`, `SAMEORIGIN`
- X-Content-Type-Options: valid value is `nosniff`
- Referrer-Policy: valid values are the standard set

**8.2 — Integrate into `Probe`**

Call `AnalyzeHeaders(resp.Headers)` and attach result to `ProbeResult.SecurityHeaders`.

**8.3 — Extend `ct web` output**

`FormatProbe` prints the grade and each header with a ✓/✗ indicator.

**8.4 — Tests (table-driven)**
- `TestGradeAPlus`: all headers present and correct
- `TestGradeDMissingHSTS`: no HSTS header
- `TestGradeCapCSP`: missing CSP caps at B
- `TestHSTSMaxAgeShort`: max-age < 180 days → note
- `TestCSPUnsafeInline`: flags unsafe-inline → note
- `TestXFrameOptionsInvalid`: value "ALLOW-FROM https://example.com" (deprecated) → invalid flag

**Demo:** `ct web https://example.com` output includes "Security Headers: B+ · Missing: Permissions-Policy".

---

### Task 9: Cookie Inspection

**Objective:** Inspect Set-Cookie headers for missing security attributes.

**Files:**
- `internal/web/web.go` (extend)
- `internal/web/web_test.go` (extend)

**Sub-tasks:**

**9.1 — `ParseCookies(resp *http.Response) []CookieInfo`**

```go
type CookieInfo struct {
    Name     string   `json:"name"`
    Secure   bool     `json:"secure"`
    HttpOnly bool     `json:"http_only"`
    SameSite string   `json:"same_site"`
    Domain   string   `json:"domain,omitempty"`
    Path     string   `json:"path,omitempty"`
    Session  bool     `json:"session"` // true if no Expires/Max-Age
    Issues   []string `json:"issues,omitempty"`
}
```

Use `resp.Cookies()` (stdlib). For each cookie:
- `Secure=false` over HTTPS → issue "Missing Secure flag"
- `HttpOnly=false` → issue "Missing HttpOnly flag"
- `SameSite=""` → issue "Missing SameSite attribute"
- `SameSite=None` && `!Secure` → issue "SameSite=None requires Secure"

**9.2 — Attach to `ProbeResult`**

`ProbeResult.Cookies []CookieInfo`.

**9.3 — Tests**
- `TestCookieMissingSecure`: cookie without Secure flag on HTTPS → issue flagged
- `TestCookieSameSiteNoneNoSecure`: SameSite=None without Secure → issue
- `TestCookieAllGood`: all flags set correctly → no issues

**Demo:** `ct web https://example.com --json` output includes `"cookies": [{...}]` with issues listed per cookie.

---

### Task 10: Full SSL Certificate Chain

**Objective:** Walk the full TLS certificate chain (leaf → intermediates → root) instead of just the leaf cert.

**Files:**
- `internal/web/tls.go` (new — consolidates TLS extraction from web.go and inspect.go)
- `internal/crawl/inspect.go` (refactor to use shared tls.go)
- `internal/web/web.go` (refactor to use shared tls.go)

**Sub-tasks:**

**10.1 — Shared `internal/web/tls.go`**

```go
type CertInfo struct {
    Subject           string    `json:"subject"`
    SubjectAltNames   []string  `json:"subject_alt_names,omitempty"`
    Issuer            string    `json:"issuer"`
    NotBefore         time.Time `json:"not_before"`
    NotAfter          time.Time `json:"not_after"`
    ExpiresInDays     int       `json:"expires_in_days"`
    FingerprintSHA256 string    `json:"fingerprint_sha256"`
    KeyAlgorithm      string    `json:"key_algorithm"` // RSA, ECDSA, Ed25519
    KeyBits           int       `json:"key_bits,omitempty"`
    SelfSigned        bool      `json:"self_signed"`
    IsCA              bool      `json:"is_ca"`
}

type CertChain struct {
    Leaf          CertInfo  `json:"leaf"`
    Intermediates []CertInfo `json:"intermediates,omitempty"`
    Root          *CertInfo  `json:"root,omitempty"`
    Valid          bool       `json:"valid"`
    ExpiresInDays  int        `json:"expires_in_days"`
    Issues         []string   `json:"issues,omitempty"`
}

func ExtractChain(tlsState *tls.ConnectionState) CertChain
func ExtractCert(cert *x509.Certificate) CertInfo
```

`ExtractChain` iterates `tlsState.PeerCertificates`:
- Index 0 = leaf
- Indices 1..N-1 = intermediates
- Last cert where `IsCA && SelfSigned` = root

Issues flagged: expired cert anywhere in chain, cert expiring within 30 days, weak key (RSA < 2048, ECDSA < 256), SHA-1 signature.

**10.2 — Refactor `inspect.go` and `web.go`**

Replace the two independent TLS extraction implementations with calls to `web.ExtractChain`. Remove `ServiceTLSInfo` from `inspect.go` (or keep as a type alias over `CertChain` for backward compat). Both files import `internal/web` for the shared type.

**10.3 — Tests**
- `TestExtractChainLeafOnly`: single cert → leaf populated, intermediates empty
- `TestExtractChainFull`: 3-cert chain → leaf + 1 intermediate + root
- `TestExtractChainExpiring`: cert expiring in 20 days → issue "Expiring soon"
- `TestExtractCertRSA2048`: RSA 2048 key → key_bits=2048, key_algorithm="RSA"
- `TestExtractCertECDSA`: P-256 key → correct fields

**Demo:** `ct web https://example.com --json` output includes `"cert_chain": {"leaf": {...}, "intermediates": [...], "valid": true, "expires_in_days": 87}`.

---

### Task 11: DNSSEC Validation

**Objective:** Determine whether a domain is signed with DNSSEC and whether the chain of trust validates.

**Files:**
- `internal/dns/dnssec.go` (new)
- `internal/dns/dnssec_test.go` (new)
- `internal/dns/dns.go` (extend)

**Sub-tasks:**

**11.1 — `ValidateDNSSEC(ctx context.Context, domain string) (DNSSECResult, error)`**

```go
type DNSSECResult struct {
    Domain    string `json:"domain"`
    HasDNSKEY bool   `json:"has_dnskey"`  // DNSKEY record exists
    Validated bool   `json:"validated"`   // AD bit set in response
    Chain     string `json:"chain"`       // "valid", "broken", "unsigned"
    Error     string `json:"error,omitempty"`
}
```

Using `miekg/dns` (already a dependency):
1. Query `{domain} DNSKEY` — if NXDOMAIN or no records → `HasDNSKEY=false`, `Chain="unsigned"`
2. Query `{domain} A` with `SetDo(true)` (DNSSEC OK bit) — check `Msg.AuthenticatedData` (AD bit) in response
3. If AD bit set → `Validated=true`, `Chain="valid"`; if DNSKEY exists but AD not set → `Chain="broken"`

Use `resolverServers()` from `internal/dns/ttl.go` for the resolver list.

**11.2 — Add to `dns.Lookup` output**

When `--dnssec` flag is set, run `ValidateDNSSEC` and include in the lookup result.

**11.3 — Tests**
- `TestValidateDNSSECUnsigned`: mock server returns NXDOMAIN for DNSKEY → "unsigned"
- `TestValidateDNSSECValid`: mock server returns DNSKEY and sets AD bit → "valid"
- `TestValidateDNSSECBroken`: DNSKEY exists but AD not set → "broken"

**Demo:** `ct dns cloudflare.com --dnssec` shows "DNSSEC: valid ✓".

---

### Task 12: Mail Security (SPF, DMARC, DKIM)

**Objective:** Check a domain's email authentication configuration.

**Files:**
- `internal/mailsec/mailsec.go` (new)
- `internal/mailsec/mailsec_test.go` (new)
- `internal/engine/engine.go` (extend)
- `internal/cli/cli.go` (new subcommand)

**Sub-tasks:**

**12.1 — `CheckSPF(ctx, domain string) SPFResult`**

```go
type SPFResult struct {
    Present    bool     `json:"present"`
    Record     string   `json:"record,omitempty"`
    Policy     string   `json:"policy"`    // pass, softfail, fail, neutral
    AllQual    string   `json:"all_qualifier"` // +all, ~all, -all, ?all
    Includes   []string `json:"includes,omitempty"`
    Issues     []string `json:"issues,omitempty"`
}
```

Query `TXT` on `domain`. Find the record starting with `v=spf1`. Parse `all` qualifier (the `+all`/`~all`/`-all`/`?all` mechanism at the end). Flag issues: `+all` (permissive) → critical issue, no SPF record → missing.

**12.2 — `CheckDMARC(ctx, domain string) DMARCResult`**

```go
type DMARCResult struct {
    Present       bool   `json:"present"`
    Record        string `json:"record,omitempty"`
    Policy        string `json:"policy"`          // none, quarantine, reject
    SubdomainPolicy string `json:"subdomain_policy,omitempty"`
    Coverage      int    `json:"coverage_pct"`    // pct= value, default 100
    ReportingURI  string `json:"reporting_uri,omitempty"`
    Issues        []string `json:"issues,omitempty"`
}
```

Query `TXT` on `_dmarc.{domain}`. Parse `p=`, `sp=`, `pct=`, `rua=`. Flag: `p=none` → no enforcement (warning), `pct<100` → partial coverage.

**12.3 — `CheckDKIM(ctx, domain string, selectors []string) []DKIMResult`**

```go
type DKIMResult struct {
    Selector string `json:"selector"`
    Present  bool   `json:"present"`
    KeyType  string `json:"key_type,omitempty"`  // rsa, ed25519
    KeyBits  int    `json:"key_bits,omitempty"`
    Issues   []string `json:"issues,omitempty"`
}
```

For each selector in the default list, query `TXT` on `{selector}._domainkey.{domain}`. Find records starting with `v=DKIM1`. Parse `k=` (key type) and `p=` (base64 public key — length implies bit size for RSA). Flag: RSA key < 1024 bits → critical issue.

Default selectors: `default`, `google`, `mail`, `selector1`, `selector2`, `dkim`, `k1`, `s1`, `s2`.

**12.4 — `Lookup(ctx, domain) MailSecResult` and `Format` / `ToJSON`**

```go
type MailSecResult struct {
    Domain string      `json:"domain"`
    SPF    SPFResult   `json:"spf"`
    DMARC  DMARCResult `json:"dmarc"`
    DKIM   []DKIMResult `json:"dkim"`
}
```

**12.5 — Add to engine and CLI**

Engine: `{Name: "mailsec", Group: "Network", Description: "SPF, DMARC and DKIM check", NeedsTarget: true, Hint: "example.com", Fields: []string{"target"}}`

CLI: `ct mailsec <domain>`

**12.6 — Tests**
- `TestCheckSPFPresent`: TXT record `v=spf1 include:_spf.google.com ~all` → softfail policy
- `TestCheckSPFPermissive`: `+all` → critical issue
- `TestCheckSPFMissing`: no TXT → present=false
- `TestCheckDMARCReject`: `p=reject` → policy=reject, no issues
- `TestCheckDMARCNone`: `p=none` → warning issue
- `TestCheckDKIMFound`: valid DKIM TXT for selector "default" → present=true
- `TestCheckDKIMNotFound`: NXDOMAIN → present=false

**Demo:** `ct mailsec google.com` shows SPF: ✓ (-all), DMARC: ✓ (reject, 100%), DKIM: ✓ (selector1, RSA 2048).

---

### Task 13: IP Geolocation

**Objective:** Resolve an IP address to ISP, ASN, country, and city.

**Files:**
- `internal/ipgeo/ipgeo.go` (new)
- `internal/ipgeo/ipgeo_test.go` (new)
- `internal/engine/engine.go` (extend)
- `internal/cli/cli.go` (new subcommand)

**Sub-tasks:**

**13.1 — `Lookup(ctx, ip string) (GeoResult, error)`**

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
    IsPrivate   bool    `json:"is_private"` // RFC 1918 / loopback range
}
```

If the IP is private (use `crawl.IsPrivateRange()`), return `IsPrivate=true` immediately without making an HTTP call.

Otherwise, `GET http://ip-api.com/json/{ip}?fields=status,isp,org,as,country,countryCode,regionName,city,lat,lon,timezone` using `internal/httpclient`.

Use `internal/ratelimit` with a 45-req/min limiter (ip-api.com free tier).

`LookupWith(ctx, ip, client)` variant for tests.

**13.2 — `--geoip` flag on `ct dns`**

After DNS lookup, if `--geoip` is set, resolve each A/AAAA record's IP and append `GeoResult` to the output.

**13.3 — Engine and CLI**

Engine: `{Name: "ipgeo", Group: "Network", Description: "IP geolocation and ASN info", NeedsTarget: true, Hint: "8.8.8.8", Fields: []string{"target"}}`

CLI: `ct ipgeo <ip>`

**13.4 — Tests**
- `TestLookupPrivateIP`: 192.168.1.1 → is_private=true, no HTTP call
- `TestLookupLoopback`: 127.0.0.1 → is_private=true
- `TestLookupPublic`: mock httptest.Server returns `{"status":"success","isp":"Cloudflare",...}` → verify fields
- `TestLookupWith429`: mock returns 429 → `ErrRateLimited` returned

**Demo:** `ct ipgeo 8.8.8.8` → "ISP: Google LLC, ASN: AS15169, Country: US, City: Mountain View".

---

### Task 14: Technology Fingerprinting

**Objective:** Identify web technologies from HTTP response signals.

**Files:**
- `internal/techfp/techfp.go` (new)
- `internal/techfp/signatures.json` (new)
- `internal/techfp/techfp_test.go` (new)
- `internal/web/web.go` (extend)

**Sub-tasks:**

**14.1 — `signatures.json` schema**

```json
[
  {
    "name": "WordPress",
    "category": "CMS",
    "signals": {
      "headers": {"X-Powered-By": ""},
      "body_contains": ["wp-content/", "wp-includes/"],
      "cookies": ["wordpress_"]
    }
  },
  {
    "name": "nginx",
    "category": "Web Server",
    "signals": {
      "headers": {"Server": "nginx"}
    }
  }
]
```

Include at minimum 50 entries covering: web servers (nginx, Apache, IIS, Caddy, Cloudflare), CMSes (WordPress, Drupal, Joomla, Ghost), frameworks (Laravel, Django, Rails, Next.js, Nuxt, React, Vue, Angular), CDNs (Cloudflare, Fastly, Akamai), analytics (Google Analytics, Plausible), e-commerce (Shopify, Magento, WooCommerce).

**14.2 — `Fingerprint(headers map[string]string, body, cookies string) []Technology`**

```go
type Technology struct {
    Name       string `json:"name"`
    Category   string `json:"category"`
    Confidence string `json:"confidence"` // high, medium, low
    Version    string `json:"version,omitempty"`
}
```

For each signature, check all configured signals. All signals must match for a full match (high confidence). Partial match (body_contains but not header) → medium confidence. Version extraction via regex group if the signal includes a capture group.

**14.3 — Integrate into `Probe`**

Call `techfp.Fingerprint(headers, bodyStr, cookieStr)` and attach result to `ProbeResult.Technologies`.

**14.4 — Tests**
- `TestFingerprintNginx`: Server header "nginx/1.18.0" → Technology{Name:"nginx", Version:"1.18.0"}
- `TestFingerprintWordPress`: body contains `wp-content/` → WordPress detected
- `TestFingerprintNoMatch`: empty headers and body → empty slice
- `TestFingerprintMultiple`: nginx + WordPress detected together → 2 results

**Demo:** `ct web https://wordpress.com --json` → `"technologies": [{"name":"WordPress","category":"CMS"},{"name":"nginx","category":"Web Server"}]`.

---

## Phase 3 — NetAlertX Integration

---

### Task 15: Suite Catalog — LAN Discovery Tools

**Objective:** Add `lan_discover` and `lan_monitor` suite categories with ARP-based and NetBIOS tools.

**Files:**
- `internal/suite/suite.go` (extend)

**Sub-tasks:**

**15.1 — Add `lan_discover` category entries**

```go
{source: Source{"arp-scan", "lan_discover", "cli"}, build: func(in Input) []string {
    // arp-scan requires root/sudo. Caller is responsible for privilege.
    target := first(in.Target, in.Domain)
    if target == "" {
        return []string{"arp-scan", "--localnet"}
    }
    return []string{"arp-scan", target}
}},
{source: Source{"nbtscan", "lan_discover", "cli"}, build: func(in Input) []string {
    target := first(in.Target, in.Domain)
    if target == "" { return nil }
    return []string{"nbtscan", "-r", target}
}},
{source: Source{"nmap-ping", "lan_discover", "cli"}, build: func(in Input) []string {
    target := first(in.Target, in.Domain)
    if target == "" { return nil }
    return []string{"nmap", "-sn", target}
}},
{source: Source{"avahi-browse", "lan_discover", "cli"}, build: func(in Input) []string {
    return []string{"avahi-browse", "--all", "--resolve", "--terminate"}
}},
```

**15.2 — Add `lan_monitor` category entries**

```go
{source: Source{"netalertx", "lan_monitor", "http"}, url: ""},  // set dynamically from config
```

For the NetAlertX HTTP source, the URL comes from `cfg.Integrations.NetAlertX.URL`. If empty, the tool is skipped with a helpful message. This requires adding a URL resolution step in `runOne` for entries with empty `url` — check a provided config map, not hardcoded.

Thread the config's integration URLs through `suite.Input` or via a new `Config map[string]string` field on `Input`.

**15.3 — Tests**

Extend `TestListAndAssign` to cover `lan_discover` category.
Add `TestAVahiBrowseBuildsNoTarget`: verify `avahi-browse` entry builds argv without requiring a target.
Add `TestNetAlertXSkippedWhenNoURL`: source with empty URL → status=skipped.

---

### Task 16: NetAlertX Device Import

**Objective:** Fetch device inventory from a running NetAlertX instance and merge into the Atlas-Recon graph store.

**Files:**
- `internal/engine/engine.go` (extend)
- `internal/cli/cli.go` (new subcommand)
- `internal/cli/native.go` (new run function)
- `internal/config/config.go` (extend)

**Sub-tasks:**

**16.1 — Config extension**

```go
type IntegrationsConfig struct {
    NetAlertX struct {
        URL          string `yaml:"url"`
        APIKey       string `yaml:"api_key"`
        SyncOnStart  bool   `yaml:"sync_on_start"`
    } `yaml:"netalertx"`
    OUIPath string `yaml:"oui_path"`
}
```

**16.2 — `fetchNetAlertXDevices(ctx, url, apiKey string) ([]DeviceRecord, error)`**

Fetches `GET {url}/api/devices`. If `apiKey` is set, add `Authorization: Bearer {apiKey}` header. Parses the JSON array.

NetAlertX device fields to map:
- `DeviceMac` → `MAC`
- `DeviceIP` → `IP`
- `Devicename` or `DeviceCustomName` → `CustomName`
- `DeviceVendor` → `Vendor`
- `Networkid` → note in CustomGroup
- `DateTimeFirstConnection` → `FirstSeen`
- `DateTimeLastConnection` → `LastSeen`
- `DeviceStatus` (Connected/Disconnected/Archived) → `Status` (online/offline/offline)

**16.3 — `ct lan import --source netalertx`**

CLI flags: `--url http://localhost:20211`, `--api-key`, `--source netalertx` (only source for now).

Calls `fetchNetAlertXDevices`, then calls `store.UpsertDevice` for each. Reports: "Imported N devices from NetAlertX".

Also callable with `--dry-run` flag: prints the devices that would be imported without writing.

**16.4 — `--source` flag on `ct lan devices`**

If `--source netalertx` and a URL is configured, `ct lan devices` can show a live view by fetching from NetAlertX instead of the local store.

**16.5 — Tests**
- `TestFetchNetAlertXDevices`: httptest.Server with mock NetAlertX response → verify DeviceRecord mapping
- `TestFetchNetAlertXDevicesAuth`: verify Authorization header sent when API key configured
- `TestFetchNetAlertXDevices404`: server returns 404 → error returned, not panic
- `TestImportMergesWithExisting`: existing device in store with custom_name set; import from NetAlertX; verify custom_name preserved (not overwritten)

**Demo:** `ct lan import --source netalertx --url http://localhost:20211` → "Imported 47 devices from NetAlertX". `ct lan devices` now shows those devices with custom names from NetAlertX.

---

### Task 17: Webhook Outbound Package

This is implemented as part of Task 7 (sub-task 7.2). No separate task needed — the package is fully specified there.

However, this task covers additional webhook features:

**Files:**
- `internal/webhook/webhook.go` (from Task 7)
- `internal/webhook/webhook_test.go` (extend)

**Sub-tasks:**

**17.1 — Payload templates**

Add a `Format` option that lets the webhook URL owner receive a different payload shape. Support:
- `format: "json"` (default) — full `EventRecord` JSON
- `format: "slack"` — Slack-compatible `{"text": "🚨 New device: aa:bb:cc (Apple, Inc.) at 192.168.1.42"}`
- `format: "ntfy"` — ntfy.sh compatible: POST body is the message text, `Title` and `Priority` headers set

```go
type Options struct {
    URL    string
    Format string // "json", "slack", "ntfy"
    Secret string // added as X-Hub-Signature-256 HMAC header when set
}
```

**17.2 — HMAC signature**

If `Secret` is set, compute `HMAC-SHA256(payload, secret)` and add `X-Hub-Signature-256: sha256={hex}` header. This matches GitHub's webhook signature format and is compatible with most webhook receivers.

**17.3 — Tests**
- `TestWebhookSlackFormat`: ntfy.sh format server receives plain text body
- `TestWebhookHMAC`: secret set → `X-Hub-Signature-256` header present and valid
- `TestWebhookRetryOn5xx`: first request returns 503, second returns 200 → success

---

### Task 18: GUI Wiring for New Commands

**Objective:** Add all new commands and data to the GUI: renderers, new tabs, settings sections.

**Files:**
- `internal/gui/static/index.html`
- `internal/gui/server.go`

**Sub-tasks:**

**18.1 — New API endpoints**

In `gui/server.go`:
- `GET /api/lan/devices?status=&limit=&offset=` → returns `[]graph.DeviceRecord`
- `GET /api/lan/events?limit=&since=&type=` → returns `[]graph.EventRecord`

Both endpoints use the shared `graphStore` opened in `newHandler`. Both are wrapped with `protect()`.

**18.2 — New command renderers in `index.html`**

`mailsec`:
```
SPF:   ✓ -all (strict)
DMARC: ✓ reject (100%)
DKIM:  ✓ selector1 (RSA 2048), ✗ default (not found)
```
Render as three rows with pass/warn/fail badge per row.

`ipgeo`:
Card with: IP, ISP, ASN, country (flag emoji via `countryCode.toLowerCase()` → Unicode flag), city, coordinates, link to OpenStreetMap.

`lan devices`:
Sortable table: MAC, IP, hostname, vendor, type badge, status dot (green/amber/red), last seen.

`lan events`:
Table: event_type badge (new_device=green, device_offline=amber, new_port=blue, duplicate_mac=red), IP, MAC, hostname, detail, timestamp.

**18.3 — Extend existing renderers**

`web` renderer — add three new sections after the existing output:
- "Security Headers" card: grade badge + per-header rows with ✓/✗/⚠
- "Cookies" section: table of cookies with issue badges
- "Technologies" section: pill badges for each detected technology (grouped by category)

`dns` renderer — add:
- DNSSEC badge: "DNSSEC: valid ✓" or "DNSSEC: unsigned" or "DNSSEC: broken ⚠"
- For each A/AAAA record row: ASN and country code if available

`osint` renderer — replace raw WHOIS pre block with structured fields table above the raw text.

**18.4 — LAN view: Events tab**

Add a fourth sub-tab "Events" in the LAN view alongside Graph / Text:
```html
<button id="tab-map-events" type="button">Events</button>
```

The events panel fetches `/api/lan/events?limit=50` and renders as a table. Auto-refreshes every 30 seconds when the tab is active.

**18.5 — LAN view: Devices section**

The stepper gains a "step 0" before Discover:
```html
<div class="step" data-step="devices">⓪ Devices</div>
```

Clicking it opens a drawer or navigates to `ct lan devices` command and runs it.

**18.6 — Settings panel: Integrations section**

Add to the settings modal:
```
Integrations
  NetAlertX URL:  [http://localhost:20211         ]
  NetAlertX key:  [                               ] (password input)
Monitor
  Webhook URL:    [                               ]
  Interval (s):   [60                             ]
  Alert on:       [x] New device  [x] Offline  [x] New port  [x] Duplicate MAC
```

Saving writes to `/api/settings` for non-key fields; NetAlertX API key saved to `localStorage`.

**18.7 — Tests**

Extend `TestCommandsAndPhoneRun` HTML marker check to include `id="tab-map-events"`.

Add `TestLanDevicesEndpoint`: insert a device via `graph.Store`, call `GET /api/lan/devices`, verify device in response.

Add `TestLanEventsEndpoint`: log an event via `graph.Store`, call `GET /api/lan/events`, verify event in response.

Add `TestGUINewRendererElements` (HTML marker check): `id="tab-map-events"`, security headers and technologies sections in page.

**Demo:** After running `ct mailsec google.com` from the GUI, the result shows colored badge cards for SPF, DMARC, and DKIM. After running `ct lan discover`, the Devices tab populates. After running `ct lan monitor`, the Events tab shows new device alerts in real time.

---

## Implementation Order

Tasks should be implemented in dependency order:

```
Task 1  (OUI)         → no dependencies
Task 2  (ARP/MAC)     → depends on Task 1 (oui.Lookup)
Task 3  (Hostname)    → no dependencies
Task 4  (IPv6)        → no dependencies
Task 5  (Device Type) → depends on Task 1 (OUI vendor signals)
Task 6  (Inventory)   → depends on Tasks 2, 3, 4, 5
Task 7  (Monitor)     → depends on Task 6
Task 8  (Headers)     → no dependencies
Task 9  (Cookies)     → no dependencies
Task 10 (SSL Chain)   → no dependencies
Task 11 (DNSSEC)      → no dependencies
Task 12 (Mail Sec)    → no dependencies
Task 13 (IP Geo)      → no dependencies
Task 14 (Tech FP)     → no dependencies
Task 15 (Suite LAN)   → depends on Task 6 (inventory schema for context)
Task 16 (NetAlertX)   → depends on Task 6 (DeviceRecord type)
Task 17 (Webhook)     → depends on Task 7 (EventRecord type)
Task 18 (GUI)         → depends on all above
```

Parallel work is possible within each phase:
- Phase 1: Tasks 1–5 can be done in parallel; Tasks 6–7 must be sequential
- Phase 2: Tasks 8–14 are fully independent of each other and of Phase 1
- Phase 3: Tasks 15–17 can run in parallel; Task 18 depends on all three

---

## Completion Criteria

All tasks complete when:

1. `go test ./...` passes across the full codebase with zero failures
2. `go build ./...` succeeds with no new warnings or errors
3. Each new command (`ct mailsec`, `ct ipgeo`, `ct lan devices`, `ct lan events`, `ct lan monitor`, `ct lan import`, `ct oui update`) is documented in `--help` output
4. `ct lan discover --local --json` output includes `mac`, `vendor`, `hostname`, `device_type`, `ipv6_addresses` fields
5. `ct web https://example.com --json` output includes `security_headers`, `cookies`, `cert_chain`, `technologies` fields
6. `ct mailsec google.com` returns non-error output with SPF, DMARC, and at least one DKIM result
7. `ct ipgeo 8.8.8.8` returns country "US" and ASN "AS15169"
8. `ct lan monitor --local --interval 60` runs without crashing for at least two full cycles
9. All new API endpoints (`/api/lan/devices`, `/api/lan/events`) return valid JSON and pass `protect()` cross-site checks
10. All new GUI renderers (mailsec, ipgeo, lan devices, lan events, security headers card, technologies list) have their HTML structure elements present in the served `index.html`
11. The OUI package compiles and `oui.Lookup("00:17:F2")` returns a non-empty vendor string without network access
12. `ct lan import --source netalertx --dry-run --url <mock>` completes without error given a valid mock NetAlertX API response
