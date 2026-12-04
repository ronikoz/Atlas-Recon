# Atlas-Recon

Atlas-Recon is an open-source command-line toolkit for authorized network scanning, LAN discovery, web crawling, DNS reconnaissance, OSINT, and geospatial intelligence.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.24+-blue)](https://go.dev/)
[![Version](https://img.shields.io/badge/version-0.9.0-blue)]()
[![Status](https://img.shields.io/badge/Status-In%20Development-orange)]()

## Legal Disclaimer

This tool is provided for educational use and authorized security testing only. The user is responsible for obtaining written authorization before testing any system they do not own.

| Permitted | Prohibited |
| --- | --- |
| Testing systems you own or are authorized to assess | Unauthorized scanning or access |
| Security research with explicit permission | Credential theft, data harvesting, or abuse |
| Network diagnostics and troubleshooting | Attacks against third-party systems |
| Training in lawful environments | Any criminal or harmful activity |

By using Atlas-Recon, you are responsible for complying with applicable laws, obtaining written authorization where required, and limiting activity to approved targets.

## Current version

**0.9.0.** `ct version` prints `Atlas-Recon 0.9.0`. Release builds replace that line with the git commit and build date.

This version:

- Opens `ct gui` in a desktop application window when Chrome, Chromium, Edge, or Brave is installed, and falls back to the system browser.
- Shows every command in a grouped interface: scan, DNS, web, recon, OSINT, the optional suite, phone, geo, conflict, markets, social, flight, war, report, and LAN discover, crawl, and map.
- Streams live progress, including LAN host and page counts, and can run one target per line.
- Stores results with filter, prune, and clear. The LAN map can be shown as Markdown, JSON, or DOT.
- Fills DNS TTLs from the system resolver, and fills phone line type and carrier from the numbering plan.
- Keeps the 0.8.0 fixes: cross-site GUI requests are rejected, a multi-target `--json` run is one array, and `ct osint --suite` accepts `--path` and `--repo`.

## Current Status

Atlas-Recon is under active development. The codebase includes:

- A Go CLI. Every command runs in Go.
- Native concurrent TCP port scanning, with an optional `nmap` engine when `nmap` is installed.
- DNS lookups, including PTR, with retries.
- HTTP(S) probing and a bounded LAN crawler with graph export.
- OSINT, geocoding, phone parsing, conflict, markets, social, flight, and war commands.
- Optional external OSINT tools (`ct osint --suite`) when those programs are installed.
- Optional SQLite result storage and a Markdown report built from it.
- A terminal dashboard and a local graphical interface (`ct gui`).

Python is not required.

## Quick Start

### Prerequisites

- Go 1.24+
- A Unix-like shell for `build.sh`

### Build

```bash
./build.sh
```

Or manually:

```bash
go build -o ct ./cmd/ct
```

### Basic Usage

```bash
# Help
./ct --help

# Native TCP port scanning (Go, no Python)
./ct scan example.com --ports 22,80,443
./ct scan [IP_ADDRESS] --ports 1-1000

# Native DNS lookup (Go, no Python)
./ct dns example.com
./ct dns example.com --types A,AAAA,MX --json

# Native web probe (Go, no Python)
./ct web example.com --json

# LAN discovery (Go, no Python)
./ct lan discover --local --ports 80,443,8080,8443
./ct lan discover --cidr [IP_ADDRESS]/24 --ports 80,443 --inspect --json
./ct lan crawl --cidr [IP_ADDRESS]/24 --ports 80,443 --depth 1 --max-pages 100 --json
./ct lan map --format markdown

# OSINT and reconnaissance
./ct osint example.com
./ct recon example.com

# Local graphical interface
./ct gui

# Geospatial and intelligence workflows
./ct geo "Paris, France"
./ct flight "London"
./ct conflict "regional security"
./ct markets "cybersecurity"
./ct social "security research"
./ct war "Ukraine"

# Interactive dashboard
./ct dashboard

# JSON output for automation
./ct scan example.com --ports 80,443 --json
./ct geo "Tokyo" --json

# Review stored results
./ct results --limit 10
./ct results --command dns --json
./ct results --clear
./ct results --older-than 30d
```

## Commands

| Command | Purpose | Backend |
| --- | --- | --- |
| `scan` | Concurrent TCP port scanning (`--engine nmap` if nmap is installed) | Go |
| `dns` | DNS lookup, including PTR | Go |
| `web` | HTTP/HTTPS probing with TLS extraction | Go |
| `lan discover` | LAN host and service discovery | Go |
| `lan crawl` | Bounded LAN web crawler | Go |
| `lan map` | Graph export (JSON, Markdown, DOT) | Go |
| `dashboard` | Terminal UI. Every action calls the Go engine | Go |
| `gui` | Local graphical interface at 127.0.0.1 | Go |
| `results` | List, prune, or clear stored results | Go |
| `report` | Markdown report from stored results | Go |
| `osint` | Certificates, WHOIS, and optional DNS enrichment | Go |
| `osint --suite` | Optional external tools when they are installed | Go |
| `recon` | Subdomain reconnaissance via crt.sh | Go |
| `phone` | Phone-number parsing and search links | Go |
| `geo` | Geocoding and precision assessment | Go |
| `conflict` | Conflict articles (GDELT) | Go |
| `markets` | Prediction market events (Polymarket) | Go |
| `social` | Bluesky posts | Go |
| `flight` | OpenSky aircraft near a place | Go |
| `war` | ISW report titles and map links | Go |
| `version` | Print the build version | Go |

## JSON Output

Commands support `--json` for structured output. The canonical schema reference is [docs/result-envelope.md](./docs/result-envelope.md).

| Command | JSON shape |
| --- | --- |
| `scan` | `scanner.ScanResult` — host, ports, timing |
| `dns` (native) | `{"records": [dns.Record, ...]}` |
| `web` (native) | `web.ProbeResult` — status, headers, title, TLS |
| `lan discover` | `crawl.DiscoveryResult` — CIDR, hosts, open ports, services |
| `lan crawl` | `{"scan_id": "...", "pages": [...], "links": [...]}` |
| `results` | Array of `storage.Record` |
| `recon`, `osint`, `phone`, `geo`, `conflict`, `markets`, `social`, `flight`, `war`, `report` | Typed JSON for that command |

`ct recon example.com --json` returns the command payload directly:

```json
{
  "domain": "example.com",
  "subdomains": ["api.example.com", "www.example.com"]
}
```

## Configuration

Atlas-Recon loads `configs/default.yaml` when present. Pass an explicit config file with `--config`:

```bash
./ct --config /path/to/config.yaml scan example.com
```

```yaml
concurrency: 4
timeouts:
  command_seconds: 120
output:
  json: false
storage:
  enabled: true
  results_db: /path/to/results.db  # defaults to OS cache directory
  max_records: 1000
paths:
  python: python3
  whois: whois
apikeys:
  nasa: ""
  shodan: ""
  opensky: ""
```

Environment overrides:

- `CT_CONFIG` — config path when `--config` is not set.
- `CT_API_*` — API keys set via environment take precedence over config file values.

`paths.python` and `CT_PYTHON` are ignored. Atlas-Recon does not run Python.

## Architecture

```text
cmd/ct/main.go              CLI entry point
internal/cli/               Cobra command routing
internal/config/            YAML/env/default configuration
internal/scanner/           Native concurrent TCP scanner
internal/dns/               Native DNS resolver (stdlib)
internal/web/               Native HTTP/HTTPS probe + TLS extraction
internal/crawl/             LAN discovery, service inspection, scope management
internal/graph/             LAN graph model, SQLite store, map exporters
internal/engine/            Command runner used by the dashboard and GUI
internal/gui/               Local graphical interface
internal/recon/             crt.sh subdomain lookup
internal/osint/             Domain OSINT
internal/suite/             Optional external OSINT tools
internal/report/            Markdown reports from stored results
internal/geo/               Nominatim geocoding
internal/phone/             Phone number parsing
internal/conflict/          GDELT client
internal/markets/           Polymarket client
internal/social/            Bluesky client
internal/flight/            OpenSky client
internal/war/               ISW feed and map links
internal/httpclient/        Shared HTTP client and public-API rate limit
internal/runner/            Job queue used by the dashboard
internal/storage/           SQLite result storage
internal/tui/               Bubble Tea terminal dashboard
```

## Optional external tools

`ct osint --suite --category domain_dns example.com` runs programs such as `subfinder` or `amass` only when they are already installed. A missing program is reported as skipped. `ct scan --engine nmap` does the same for `nmap`.

`ct gui` serves the graphical interface on `127.0.0.1` and opens it in an application window when a Chromium-based browser is installed. The page groups every command, shows only that command’s inputs, streams progress, and keeps stored results and the LAN map beside the run. It refuses any bind address that is not loopback, and it refuses a cross-site request.

## Development

```bash
go test ./...
go build ./...
```

Before submitting changes:

- Run `gofmt` on Go files.
- Run Go tests.
- Keep human-readable and `--json` output stable.

## Roadmap

| Phase | Status |
| --- | --- |
| CLI tests + result envelope docs | ✅ |
| Native DNS + Web modules | ✅ |
| LAN discovery + HTTP inspection | ✅ |
| Graph model + exporters (JSON/Markdown/DOT) | ✅ |
| Bounded LAN crawler | ✅ |
| Dashboard and GUI on the Go engine | ✅ |
| Native replacements for the former Python commands | ✅ |
| Rate limiter, HTTP client, version command | ✅ |
| LAN progress in the dashboard and GUI | ✅ |
| DNS TTL and phone carrier / line type | ✅ |
| Local GUI as a desktop window | ✅ |

See [docs/plans/](./docs/plans/) for detailed implementation plans and the [comprehensive tasks document](./docs/plans/2026-05-19-comprehensive-tasks.md).

## Troubleshooting

### Binary Not Found From Other Directories

```bash
go build -o ct ./cmd/ct
cd /tmp
/path/to/ct --help
```

### Plugin Extraction Or Dependency Issues

Remove the Atlas-Recon cache directory for your OS and rebuild:

```bash
# Linux
rm -rf "${XDG_CACHE_HOME:-$HOME/.cache}/atlas-recon"

# macOS
rm -rf "$HOME/Library/Caches/atlas-recon"

./build.sh
```

### Low Geolocation Precision

```bash
./ct geo "Germany"                   # broad
./ct geo "Berlin, Germany"           # better
./ct geo "Potsdamer Platz, Berlin"   # precise
```

### API Rate Limits

Plugins call public APIs (Nominatim, OpenSky, crt.sh, GDELT, etc.) which may throttle or change response formats. Use `--json` and retry conservatively.

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

MIT License. See [LICENSE](./LICENSE).

Use responsibly, legally, and only against authorized targets.
