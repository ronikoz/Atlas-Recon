# Atlas-Recon

Atlas-Recon is an open-source command-line toolkit for authorized network scanning, LAN discovery, web crawling, DNS reconnaissance, OSINT, and geospatial intelligence.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)
[![Go Version](https://img.shields.io/badge/Go-1.24+-blue)](https://go.dev/)
[![Version](https://img.shields.io/badge/version-0.9.0-blue)]()
[![Status](https://img.shields.io/badge/Status-In%20Development-orange)]()

## Legal Disclaimer

This tool is provided for educational use and authorized security testing only. The user is responsible for obtaining written authorization before testing any system they do not own.

| Permitted | Prohibited |
|---|---|
| Testing systems you own or are authorized to assess | Unauthorized scanning or access |
| Security research with explicit permission | Credential theft, data harvesting, or abuse |
| Network diagnostics and troubleshooting | Attacks against third-party systems |
| Training in lawful environments | Any criminal or harmful activity |

By using Atlas-Recon, you are responsible for complying with applicable laws, obtaining written authorization where required, and limiting activity to approved targets.

---

## Table of Contents

- [Current Version](#current-version)
- [Quick Start](#quick-start)
- [Commands](#commands)
- [JSON Output](#json-output)
- [Configuration](#configuration)
- [Local GUI](#local-gui)
- [LAN Workflow](#lan-workflow)
- [Optional External Tools](#optional-external-tools)
- [Architecture Overview](#architecture-overview)
- [Roadmap](#roadmap)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)

---

## Current Version

**0.9.0.** `ct version` prints `Atlas-Recon 0.9.0`. Release builds replace that line with the git commit and build date.

This version:
- Opens `ct gui` in a desktop application window when Chrome, Chromium, Edge, or Brave is installed, and falls back to the system browser.
- Shows every command in a grouped interface: scan, DNS, web, recon, OSINT, the optional suite, phone, geo, conflict, markets, social, flight, war, report, and LAN discover, crawl, and map.
- Streams live progress, including LAN host and page counts, and can run one target per line.
- Stores results with filter, prune, and clear. The LAN map can be shown as Markdown, JSON, or DOT.
- Fills DNS TTLs from the system resolver, and fills phone line type and carrier from the numbering plan.

---

## Quick Start

### Prerequisites

- Go 1.24+
- A Unix-like shell for `build.sh`

Python is not required.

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

# TCP port scan
./ct scan example.com --ports 22,80,443

# DNS lookup
./ct dns example.com --types A,AAAA,MX --json

# HTTP/TLS probe
./ct web example.com --json

# LAN discovery
./ct lan discover --local --ports 80,443,8080,8443
./ct lan map --format markdown

# OSINT
./ct osint example.com
./ct recon example.com

# Intelligence
./ct geo "Paris, France"
./ct flight "48.85,2.35" --radius 50
./ct conflict "regional security" --limit 10

# Local graphical interface
./ct gui

# Interactive terminal dashboard
./ct dashboard

# Stored results
./ct results --limit 10
./ct results --command dns --json
./ct results --clear
./ct results --older-than 30d

# Markdown report from stored results
./ct report --title "Weekly"
```

---

## Commands

| Command | Purpose | Key Flags |
|---|---|---|
| `scan <target>` | Concurrent TCP port scan | `--ports 22,80,443` or `1-1000`, `--engine nmap` |
| `dns <target>` | DNS records with TTL | `--types A,AAAA,MX,NS,TXT,CNAME,PTR` |
| `web <target>` | HTTP/HTTPS probe + TLS | `--insecure`, `--timeout` |
| `recon <target>` | Subdomains via crt.sh | `--limit` |
| `osint <target>` | Certs, WHOIS, DNS clustering | `--enrich-dns`, `--limit` |
| `osint --suite` | Optional external OSINT tools | `--category`, `--source`, `--path`, `--repo` |
| `phone <number>` | Country, type, carrier, search links | |
| `geo <place>` | Geocode + Haversine + NASA/ISW links | `--radius`, `--nasa-key` |
| `conflict <query>` | GDELT conflict articles | `--limit` |
| `markets <query>` | Polymarket prediction events | `--limit` |
| `social <handle>` | Bluesky author feed | `--limit` |
| `flight <lat,lon>` | OpenSky aircraft in bounding box | `--radius` |
| `war <lat,lon>` | ISW reports and map links | `--limit` |
| `lan discover` | Discover hosts on a CIDR | `--cidr`, `--local`, `--ports`, `--inspect`, `--max-hosts` |
| `lan crawl` | Crawl discovered HTTP services | `--depth`, `--max-pages`, `--allow-external-links` |
| `lan map` | Show stored LAN graph | `--format json\|markdown\|dot` |
| `report` | Markdown report from stored results | `--title` |
| `results` | List/prune/clear stored results | `--command`, `--older-than`, `--clear` |
| `gui` | Open local graphical interface | |
| `dashboard` | Open terminal UI | |
| `version` | Print build version | |

All commands accept `--json` for structured output and `--config <path>` for a custom config file.

**Multi-target**: pass `--targets <file>` with one target per line. With `--json`, the output is a single JSON array.

---

## JSON Output

Add `--json` to any command for structured output. The canonical schema reference is [docs/result-envelope.md](./docs/result-envelope.md).

| Command | JSON shape |
|---|---|
| `scan` | `scanner.ScanResult` — host, ports, state, banner, timing |
| `dns` | `{"records": [...]}` with type, value, TTL per record |
| `web` | `web.ProbeResult` — status, redirect chain, title, TLS details |
| `lan discover` | `crawl.DiscoveryResult` — CIDR, hosts, open ports, services |
| `lan crawl` | `{"scan_id": "...", "pages": [...], "links": [...]}` |
| `results` | Array of `storage.Record` with payload field containing command-specific JSON |
| All others | Typed JSON payload for that command |

---

## Configuration

Atlas-Recon loads `configs/default.yaml` when present in the working directory. Pass an explicit path with `--config`:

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
  results_db: ""       # defaults to OS cache directory
  max_records: 1000
paths:
  python: python3      # only used for plugin scripts
  whois: whois
apikeys:
  nasa: ""
  shodan: ""
  opensky: ""
```

Environment variables:
- `CT_CONFIG` — config file path when `--config` is not set
- `CT_PYTHON` — override Python binary for plugin execution

No API key is required for any command. Keys improve rate limits or unlock additional data for `geo` (NASA), `flight` (OpenSky).

---

## Local GUI

```bash
./ct gui
```

Opens `http://127.0.0.1:<port>/` in a browser window (Chrome/Chromium/Edge/Brave preferred; falls back to system browser). The GUI:
- Groups every command with labeled input fields
- Streams live progress via Server-Sent Events
- Shows stored results filtered by command
- Displays the LAN map in Markdown, JSON, or DOT format
- Binds to loopback only; rejects all cross-site requests

---

## LAN Workflow

LAN commands run in sequence and share a local SQLite graph database:

```bash
# 1. Discover hosts and inspect their HTTP/TLS services
./ct lan discover --local --ports 80,443,8080,8443 --inspect

# 2. Crawl discovered web services
./ct lan crawl --local --depth 1 --max-pages 50

# 3. View the stored graph
./ct lan map --format markdown
./ct lan map --format dot     # Graphviz DOT for visualization tools
./ct lan map --format json    # Full structured data
```

Use `--cidr 192.168.1.0/24` instead of `--local` to target a specific range.

---

## Optional External Tools

`ct scan --engine nmap` uses nmap when installed; falls back to the native Go scanner otherwise.

`ct osint --suite --category <category>` runs installed external tools:

| Category | Tools |
|---|---|
| `core` | sherlock, maigret |
| `domain_dns` | subfinder, amass |
| `ip_infra` | naabu, masscan |
| `email_infra` | theHarvester |
| `leaks` | trufflehog, gitleaks |
| `vuln` | nuclei, nikto |
| `web` | httpx |

Missing tools are reported as `skipped` — they do not cause errors. Use `ct osint --suite --category list` to see the full catalog.

---

## Architecture Overview

```
cmd/ct/main.go              Entry point
internal/cli/               Cobra command routing (calls packages directly)
internal/engine/            Dispatcher used by TUI and GUI
internal/tui/               Bubbletea terminal dashboard
internal/gui/               Local HTTP server + embedded frontend
internal/config/            YAML config loading
internal/storage/           SQLite result store (all non-LAN commands)
internal/graph/             Relational SQLite LAN graph + exporters
internal/crawl/             CIDR scope, host discovery, service inspection, web crawler
internal/scanner/           Native concurrent TCP scanner
internal/dns/               DNS resolver with TTL enrichment
internal/web/               HTTP/TLS probe
internal/recon/             crt.sh subdomain enumeration
internal/osint/             WHOIS + certificate clustering
internal/suite/             Optional external tool runner
internal/phone/             Phone number analysis
internal/geo/               Geocoding + geospatial calculations
internal/social/            Bluesky feed
internal/flight/            OpenSky aircraft
internal/war/               ISW RSS
internal/conflict/          GDELT articles
internal/markets/           Polymarket events
internal/report/            Markdown report generation
internal/runner/            Python subprocess, job queue, dependency installer
```

For detailed architecture documentation, see [.agents/summary/](./agents/summary/index.md).

---

## Roadmap

| Phase | Status |
|---|---|
| CLI tests + result envelope docs | ✅ |
| Native DNS + Web modules | ✅ |
| LAN discovery + HTTP inspection | ✅ |
| Graph model + exporters (JSON/Markdown/DOT) | ✅ |
| Bounded LAN crawler | ✅ |
| Dashboard and GUI on the Go engine | ✅ |
| Native replacements for former Python commands | ✅ |
| Rate limiter, HTTP client, version command | ✅ |
| LAN progress in dashboard and GUI | ✅ |
| DNS TTL and phone carrier / line type | ✅ |
| Local GUI as a desktop window | ✅ |

See [docs/plans/](./docs/plans/) for detailed implementation plans.

---

## Troubleshooting

### Binary not found from other directories

```bash
go build -o ct ./cmd/ct
/full/path/to/ct --help
```

### Cache or plugin issues

Remove the Atlas-Recon cache and rebuild:

```bash
# macOS
rm -rf "$HOME/Library/Caches/atlas-recon"

# Linux
rm -rf "${XDG_CACHE_HOME:-$HOME/.cache}/atlas-recon"

./build.sh
```

### Low geolocation precision

```bash
./ct geo "Germany"                     # broad
./ct geo "Berlin, Germany"             # better
./ct geo "Potsdamer Platz, Berlin"     # precise
```

### API rate limits

Public APIs (Nominatim, OpenSky, crt.sh, GDELT) may throttle requests. Use `--json` and retry with appropriate delays.

---

## Contributing

See [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

MIT License. See [LICENSE](./LICENSE).

Use responsibly, legally, and only against authorized targets.
