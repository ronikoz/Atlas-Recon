# Integrations Phase 4 — Remaining Gaps

**Date:** 2026-12-05
**Status:** Approved for implementation
**Companion:** `2025-12-05-integrations-design.md` (reconciled; prefer this plan on conflict)
**Depends on:** Phases 1–3 on main (tip ~119fbe5)

---

## Overview

Nine atomic tasks covering design/recheck leftovers after Phases 1–3:

| # | Task | Primary packages |
|---|---|---|
| 0 | Docs: commit design sync + this plan | `docs/plans/` |
| 1 | SOA in default `ct dns` record set | `internal/dns` |
| 2 | ASN enrichment (`--asn`) | `internal/dns`, CLI, engine |
| 3 | BGP prefix (minimal Team Cymru slice) | `internal/dns` (with Task 2) |
| 4 | Domain blocklists (`--blocklist`) | `internal/dns/blocklist.go` |
| 5 | robots.txt + sitemap (`--site`) | `internal/web` |
| 6 | Social tags on web probe | `internal/web` |
| 7 | Wire `integrations.sync_on_start` | `internal/gui`, `internal/cli` |
| 8 | NetAlertX API key reaches server | `internal/gui` |
| 9 | LAN Devices stepper + `--ipv6` fields | `internal/engine`, GUI |

**BGP scope decision:** Full BGP path / looking-glass analysis is deferred. Phase 4 delivers a minimal useful slice: Team Cymru origin DNS lookup returns ASN + BGP prefix alongside `--asn`. Multi-hop BGP tooling is out of scope.

---

## Task 0: Docs milestone

**Objective:** Land the uncommitted design reconciliations and this Phase 4 plan.

**Files:**
- `docs/plans/2025-12-05-integrations-design.md` (existing uncommitted edits)
- `docs/plans/2026-12-05-integrations-phase4-plan.md` (this file)
- Design companion line: note Phase 4 plan as authoritative for remaining work

**Done when:** Both docs committed; design Status remains Approved; Phase 4 plan linked from design Overview.

---

## Task 1: SOA in default DNS record set

**Objective:** Support `SOA` lookups and include SOA in the default type set for `ct dns`.

**Files:**
- `internal/dns/dns.go` — add `lookupSOA` via `miekg/dns` (stdlib has no SOA)
- `internal/dns/dns_test.go` — replace unsupported-type test; add injectable SOA fixture
- `internal/cli/cli.go` — default `--types` includes `SOA`
- `internal/engine/engine.go` — `splitTypes` default includes `SOA`
- `internal/gui/static/index.html` — types placeholder includes `SOA`

**Steps:**
1. Add `lookupSOA(domain)` using `miekg/dns` TypeSOA exchange (reuse `dnsExchange` / resolver pattern from `dnssec.go`).
2. Format value as `mname rname serial refresh retry expire minttl`.
3. Change defaults from `A,AAAA,MX,NS,TXT,CNAME` → `A,AAAA,MX,NS,TXT,CNAME,SOA`.
4. Tests: inject `dnsExchange` (or dedicated `lookupSOAFn`) to return a synthetic SOA; assert record shape. Keep a test that a truly unknown type still errors.

**Demo:** `ct dns example.com` (no `--types`) prints an SOA row.

---

## Task 2 + 3: ASN enrichment + BGP prefix (minimal)

**Objective:** `ct dns <domain> --asn` enriches A/AAAA answers with ASN and BGP prefix via Team Cymru origin DNS (no API key). Covers design ASN requirement and a concrete BGP slice; full BGP path deferred.

**Files:**
- `internal/dns/asn.go` (new) — `LookupASN(ip) (ASNInfo, error)` / `LookupASNWith`
- `internal/dns/asn_test.go` (new)
- `internal/cli/cli.go` — `--asn` flag; wire into `runNativeDNS`
- `internal/engine/engine.go` — `Request.ASN`, ApplyArgs `--asn`, `runDNS` enrichment
- GUI: dns Fields / ArgsHint mention `--asn`; renderer shows ASN section when present

**API:**
```go
type ASNInfo struct {
    IP        string `json:"ip"`
    ASN       string `json:"asn"`        // e.g. "13335"
    BGPPrefix string `json:"bgp_prefix"` // e.g. "1.1.1.0/24"
    Country   string `json:"country,omitempty"`
    Registry  string `json:"registry,omitempty"`
    Allocated string `json:"allocated,omitempty"`
    Error     string `json:"error,omitempty"`
}
```

Query: reverse IPv4/IPv6 → `{rev}.origin.asn.cymru.com` / `{rev}.origin6.asn.cymru.com` TXT.
Parse `"ASN | PREFIX | CC | Registry | Allocated"`.
Degrade gracefully: empty/error per-IP does not fail the whole dns command.

**Note:** `--geoip` remains the fuller ip-api path (ISP/city/coords + ASN string). `--asn` is the lightweight DNS-based ASN/BGP enrichment.

**Tests:** Mock TXT exchange; private IPs return empty without network; malformed TXT does not panic.

**Demo:** `ct dns 1.1.1.1 --types A --asn` shows ASN 13335 and prefix.

---

## Task 4: Domain / IP blocklists

**Objective:** `ct dns <target> --blocklist` checks resolved IPs (and/or the target IP) against Spamhaus ZEN, SURBL, SORBS via DNSBL queries.

**Files:**
- `internal/dns/blocklist.go` (new)
- `internal/dns/blocklist_test.go` (new)
- CLI + engine: `--blocklist` flag; payload `blocklist`
- GUI dns renderer: "Reputation" section

**API:** Match design `BlocklistResult` / `BlocklistEntry`.
Listed = non-NXDOMAIN / answer present. NXDOMAIN or SERVFAIL → not listed (or `Detail` with error); never hard-fail the dns command.
Rate-limit via existing patterns if needed; tests inject lookup fn — no live DNSBL in unit tests.

**Ownership:** Flag lives on `ct dns` per reconciled design (not `ct web`).

**Demo:** `ct dns 127.0.0.2 --types A --blocklist` (or fixture) shows list statuses in JSON/text.

---

## Task 5: robots.txt + sitemap (`--site`)

**Objective:** Optional site-structure probe on `ct web`.

**Files:**
- `internal/web/site.go` (new) — parse robots + fetch sitemap
- `internal/web/web.go` — `ProbeOptions.Site`, `ProbeResult.Robots` / `Sitemap`, Format lines
- `internal/web/site_test.go` (new) — httptest fixtures
- CLI `--site`; engine `Request.Site` + ApplyArgs; GUI web field checkbox

**Structs:** Per design B8b (`RobotsTxt`, `Sitemap`).
Fetch `{origin}/robots.txt`; if Sitemap: URLs present, fetch first; count `<url>` / detect sitemapindex; note gzip via Content-Encoding.

**Demo:** `ct web example.com --site` shows crawlable + URL count.

---

## Task 6: Social tags on web probe

**Objective:** Always parse `og:*` and `twitter:*` meta tags during Probe.

**Files:**
- `internal/web/social.go` (new) or inline in web.go — `ParseSocialTags(html) SocialTags`
- Attach to `ProbeResult.Social`; Format + GUI renderer

**Tests:** Fixture HTML with og:title / twitter:card.

**Demo:** `ct web` JSON includes `social.og_title` when present.

---

## Task 7: Wire `integrations.sync_on_start`

**Objective:** When `integrations.netalertx.sync_on_start: true` and URL is set, import devices into `lan_devices` at GUI (and optionally CLI root) startup.

**Files:**
- `internal/gui/server.go` — after opening graph store in `newHandler`, if SyncOnStart+URL: best-effort `netalertx.FetchDevices` + `UpsertDevice` (log errors, never block serving)
- Optionally `internal/cli` PersistentPreRun for non-GUI — **prefer GUI + document**; CLI sync on every command is too heavy — wire only in GUI handler startup unless a dedicated `ct lan sync` already covers CLI
- Tests: httptest NetAlertX + temp graph DB; assert devices upserted when flag true; skipped when false

**Demo:** Config with sync_on_start true + mock URL; GUI start populates `/api/lan/devices`.

---

## Task 8: NetAlertX API key path (GUI → server)

**Objective:** Settings NetAlertX key in localStorage must reach live server config so `lan import` / suite / sync_on_start can authenticate.

**Files:**
- `internal/gui/static/index.html` — `saveSettings` sends `netalertx_api_key`; optionally prefill lan import `api_key` from settings
- `internal/gui/server.go` — `settingsPatch.NetAlertXAPIKey`; apply to `cfg.Integrations.NetAlertX.APIKey`; `settingsView` does **not** echo the secret back (or echoes masked); disk write preserves prior yaml `api_key` (in-memory-only like NASA keys)
- `internal/gui/gui_test.go` — POST settings with key; assert live config has it; disk file does not gain the GUI secret

**Demo:** Set key in Settings → Run `lan import` without typing api_key → Authorization header sent (covered by existing FetchDevices behavior once config has key).

---

## Task 9: LAN Devices stepper + ipv6 ApplyArgs fields

**Objective:** Confirm Devices stepper works; expose IPv6 toggle in engine Commands + GUI specs (ApplyArgs already has `--ipv6` / `--no-ipv6`).

**Files:**
- `internal/engine/engine.go` — add `"ipv6"` to `lan discover` Fields; ArgsHint mentions ipv6
- `internal/gui/static/index.html` — `specs.ipv6` checkbox; mark Devices step done when `lan devices` succeeds
- `internal/engine/engine_test.go` — ApplyArgs `--no-ipv6` already present? assert if missing
- Confirm stepper click for ⓪ Devices selects `lan devices` (already wired — verify + fix gaps only)

**Demo:** GUI lan discover shows IPv6 checkbox; Devices step runs inventory.

---

## Out of scope / deferred

- Full BGP path analysis, RIPE RIS, looking glasses
- `ct web --blocklist` (design owns flag on dns)
- WHOIS structured parsing already in Phase 2 if shipped; not re-tasked here
- Writing NetAlertX API keys from GUI into yaml on disk

---

## Implementation order

0 → 1 → 2/3 → 4 → 5 → 6 → 7 → 8 → 9

Prefer commits: docs; dns SOA; dns asn/bgp/blocklist; web site+social; gui sync+apikey+lan fields.

**Verification:** `go build ./...` and `go test` on touched packages after each milestone.
