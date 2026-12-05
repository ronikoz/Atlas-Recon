# AGENTS.md — Atlas-Recon

Navigation guide for AI agents working in this repository.

## Table of Contents
- [Directory Map](#directory-map)
- [Three UIs, One Engine](#three-uis-one-engine)
- [Package Quick-Reference](#package-quick-reference)
- [Where to Look for What](#where-to-look-for-what)
- [Repo-Specific Patterns](#repo-specific-patterns)
- [Config and Environment](#config-and-environment)
- [Testing](#testing)
- [Detailed Documentation](#detailed-documentation)
- [Custom Instructions](#custom-instructions)

---

## Directory Map

```
cmd/ct/main.go              Binary entry point → cli.Execute(os.Args)
build.sh                    go build -o ct ./cmd/ct
configs/default.yaml        Runtime config (YAML); loaded if present in cwd
internal/
  cli/        cli.go        Cobra command tree (all subcommands)
              native.go     Run functions called by CLI commands
  engine/     engine.go     Shared dispatcher (TUI + GUI use this; CLI does not)
              lan.go        LAN-specific engine handlers
  tui/        tui.go        Bubbletea terminal UI (~800 lines)
  gui/        server.go     Local HTTP server + JSON API
              open.go       Browser launch logic
  config/     config.go     YAML config loader with env override
  storage/    store.go      Flat SQLite result store (all non-LAN commands)
  graph/      store.go      Relational SQLite LAN graph store
              model.go      ScanNode / HostNode / ServiceNode / PageNode types
              export.go     ExportJSON / ExportMarkdown / ExportDOT
  crawl/      scope.go      CIDR parsing, host enumeration, private-range detection
              discover.go   Concurrent host discovery
              inspect.go    Per-service HTTP/TLS inspection
              frontier.go   BFS crawl frontier with depth + page limits
              crawler.go    Web crawler built on frontier
  runner/     python.go     Python subprocess execution
              deps.go       Dependency installer with user consent
              queue.go      Concurrent job queue
  plugins/    embed.go      Plugin path resolution (plugins/python/ or beside executable)
  suite/      suite.go      Optional external OSINT tool catalog + runner
  scanner/    scanner.go    Native concurrent TCP connect scanner
  dns/        dns.go        DNS lookup (stdlib) + ttl.go (miekg/dns for TTL)
  web/        web.go        HTTP/TLS probe
  recon/      recon.go      crt.sh subdomain enumeration
  osint/      osint.go      WHOIS + cert clustering
  phone/      phone.go      Phone number analysis (nyaruka/phonenumbers)
  geo/        geo.go        Nominatim geocoding + Haversine + NASA/ISW links
  social/     social.go     Bluesky AT Protocol feed
  flight/     flight.go     OpenSky aircraft state
  war/        war.go        ISW RSS feed
  conflict/   conflict.go   GDELT GKG article search
  markets/    markets.go    Polymarket event search
  report/     report.go     Markdown report from stored results
  tools/      nmap.go       Nmap wrapper with target sanitization
  ratelimit/  ratelimit.go  Token bucket rate limiter
  httpclient/ client.go     Shared HTTP client with User-Agent header
  htmlutil/   htmlutil.go   HTML title + ref extraction
  version/    version.go    Build metadata (set via -ldflags at release)
openspec/                   API and change specifications
scripts/                    Debug/utility scripts (not part of runtime)
```

---

## Three UIs, One Engine

**CLI** (`internal/cli`) calls domain packages directly. It does **not** go through `engine`. This keeps CLI output format stable and independent of engine changes.

**TUI** (`internal/tui`) and **GUI** (`internal/gui`) both call `engine.Execute(ctx, Request, progressFn)`. The engine dispatches to the same domain packages the CLI uses.

This matters when making changes: if you modify a domain package's output format, both paths are affected. If you change the engine's `Request` type, only the TUI and GUI are affected.

---

## Package Quick-Reference

### Domain packages — consistent pattern
Every intelligence/recon package exposes:
- `Search(ctx, target, ...)` — production use
- `SearchWith(ctx, target, client, ...)` — injectable HTTP client for tests
- `Format(result) string` — human-readable output

### Storage — two separate databases
| Store | Package | Purpose |
|---|---|---|
| `storage.Store` | `internal/storage` | Flat records, all non-LAN commands; auto-prunes to `max_records` |
| `graph.Store` | `internal/graph` | Relational LAN scan data; supports JSON/Markdown/DOT export |

### LAN pipeline — ordered stages
`lan discover` → writes hosts to `graph.Store`  
`lan crawl` → reads hosts from `graph.Store`, adds pages/links  
`lan map` → reads latest scan from `graph.Store`, exports it

### External tools — never via shell
Suite tools and Nmap are invoked as `[]string` slices passed to `exec.Command` directly. No shell interpolation. `internal/tools.Nmap()` sanitizes the target before invoking.

---

## Where to Look for What

| Task | File(s) |
|---|---|
| Add a new CLI subcommand | `internal/cli/cli.go` (command definition) + `internal/cli/native.go` (run function) |
| Add the same command to TUI/GUI | `internal/engine/engine.go` (add to `Commands()` and `Execute` switch) |
| Add a new intelligence/recon source | New package under `internal/`, follow `Search`/`SearchWith`/`Format` pattern |
| Modify LAN discovery | `internal/crawl/discover.go` and `internal/crawl/scope.go` |
| Modify LAN graph schema | `internal/graph/store.go` (schema const) + `internal/graph/model.go` |
| Add a new GUI API endpoint | `internal/gui/server.go` — add `mux.HandleFunc`, wrap with `protect()` |
| Add a new optional external tool | `internal/suite/suite.go` — add entry to `catalog` slice |
| Change config fields | `internal/config/config.go` — update `Config` struct and `Default()` |
| Change result storage | `internal/storage/store.go` — schema const and `Record` struct |

---

## Repo-Specific Patterns

**`--json` flag**: present on every CLI command. When set, commands emit JSON instead of text. Multi-target runs with `--json` buffer all results and emit a single JSON array.

**`emitPayload` in `cli/native.go`**: the shared helper that handles the text vs. JSON switch for CLI output. Use it in any new CLI run function.

**`protect()` middleware in `gui/server.go`**: wraps every GUI API handler. Rejects cross-origin requests via `Sec-Fetch-Site` header check and origin host matching. All new GUI endpoints must be wrapped with it.

**`PersistentPreRunE` on the CLI root command**: runs before every subcommand. Loads config and opens the result store. Package-level vars `cfg` and `resultStore` in `cli.go` are populated here.

**`engine.ApplyArgs`**: parses a `[]string` of shell-style flags onto a `Request` struct. Used by the TUI when the user types flags in a text field.

**`version` ldflags**: `internal/version` exports `Version`, `Commit`, `Date`. In `build.sh`, these are not injected (dev build shows defaults). Release builds use:
```
-ldflags "-X github.com/ronikoz/atlas-recon/internal/version.Version=X.Y.Z ..."
```

**TTL enrichment**: Go's `net` package doesn't expose DNS TTLs. `internal/dns/ttl.go` uses `github.com/miekg/dns` to issue a parallel raw query and merge TTL values into the results from the stdlib lookup.

**Pure-Go SQLite**: `modernc.org/sqlite` requires no CGo. Cross-compile works without a C toolchain.

---

## Config and Environment

| Source | Precedence |
|---|---|
| `--config <path>` flag | Highest |
| `CT_CONFIG` env var | Second |
| `configs/default.yaml` (if in cwd) | Third |
| Compiled defaults in `config.Default()` | Lowest |

Key env vars:
- `CT_CONFIG` — override config file path
- `CT_PYTHON` — override Python binary (only relevant for plugin execution)

API keys go in `configs/default.yaml` under `apikeys:` or are passed via `--nasa-key` flag for geo commands. No API key is hard-required; commands that use them degrade gracefully.

---

## Testing

Each package has a `_test.go` file. Run all tests:
```
go test ./...
```

Domain packages with HTTP dependencies use the `SearchWith` variant with a local `httptest.Server` — no network calls in tests.

`internal/cli/cli_test.go` runs integration-style tests against the full CLI using `captureOutput` and a temp config. It is the most comprehensive test for end-to-end behavior.

`internal/gui/gui_test.go` tests the HTTP API including cross-site rejection and SSE streaming.

---

## Detailed Documentation

For deeper reference, see `.agents/summary/`:

| File | Contents |
|---|---|
| `index.md` | Navigation guide with per-file summaries |
| `architecture.md` | System design, UI/engine split, storage design, Mermaid diagrams |
| `components.md` | Per-package function reference |
| `interfaces.md` | CLI flags, GUI API endpoints, Go interfaces |
| `data_models.md` | Struct definitions, SQLite schemas, JSON shapes |
| `workflows.md` | Sequence diagrams for all major flows |
| `dependencies.md` | Go deps, optional tools, external APIs |
| `review_notes.md` | Known gaps and documentation recommendations |

---

## Custom Instructions
<!-- This section is for human and agent-maintained operational knowledge.
     Add repo-specific conventions, gotchas, and workflow rules here.
     This section is preserved exactly as-is when re-running codebase-summary. -->
