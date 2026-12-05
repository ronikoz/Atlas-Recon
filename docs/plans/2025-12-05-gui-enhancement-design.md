# GUI Enhancement Design — Atlas-Recon

**Date:** 2025-12-05
**Status:** Approved for implementation
**Companion:** `2025-12-05-gui-implementation-plan.md`

---

## Background

The existing GUI is a single self-contained `index.html` (~370 lines of inline CSS + JS). It is functional but minimal: a sidebar command list, a form panel, a text output panel, a results list, and a plain-text LAN map view. It has no graph visualization, no dark/light toggle, no keyboard shortcuts, no job history, no structured display of command results.

The goal of this plan is to make the GUI the primary way to use Atlas-Recon — a complete, polished, self-hosted OSINT and network intelligence workbench that works as well as a desktop tool.

---

## Current State Summary

**What exists today:**
- 7 API endpoints: `GET /api/commands`, `GET /api/version`, `GET /api/results`, `POST /api/results/clear`, `POST /api/results/prune`, `POST /api/run`, `GET /api/map`
- SSE streaming on `POST /api/run?stream=1` using fetch+ReadableStream (not EventSource)
- 17 commands across 5 groups: Network, Recon, Intelligence, Reports, LAN
- Multi-target runs by newline-splitting the target textarea
- Results panel: list of 50 most recent records, click to view raw payload
- LAN map: raw markdown/JSON/DOT text in a `<pre>` block
- Dark theme only, 272px fixed left nav, no keyboard shortcuts

**What's missing:**
- No graph visualization for LAN maps
- No structured rendering of command results (DNS records, scan ports, geo coords — all shown as raw JSON/text)
- No command history or favorites
- No settings panel (API keys, timeouts, etc.)
- No export of results
- No keyboard shortcuts
- No job cancellation from the GUI
- No notifications when a background job finishes
- No search within result payloads
- No light theme option
- LAN map has no interactive topology view
- Results panel has no pagination (hard-capped at 50)
- `/api/map` calls `ExportMarkdown` twice per request (wasteful)
- Storage DB opened per-request (new SQLite connection on every `/api/results` poll)

---

## Proposed Architecture

The frontend remains a single embedded HTML file — no build step, no bundler, no npm. All logic stays vanilla JS. This keeps the Go embedding simple (`//go:embed static/*`), the binary self-contained, and the security surface minimal.

The backend gains new API endpoints, persistent connection handling, and a job management layer.

```
┌─────────────────────────────────────────────────────────────┐
│  Browser (single-page, vanilla JS, SSE streaming)           │
│                                                             │
│  ┌─────────┐  ┌──────────────┐  ┌───────┐  ┌──────────┐   │
│  │ Sidebar │  │  Run / Jobs  │  │ Map   │  │ Results  │   │
│  │ + search│  │  panel       │  │ View  │  │ + detail │   │
│  └─────────┘  └──────────────┘  └───────┘  └──────────┘   │
└─────────────────────────────────────────────────────────────┘
            │ fetch + SSE              │ fetch
            ▼                          ▼
┌─────────────────────────────────────────────────────────────┐
│  gui/server.go  (HTTP handler, loopback-only)               │
│                                                             │
│  /api/run         /api/results      /api/map               │
│  /api/commands    /api/version      /api/results/{id}       │
│  /api/jobs        /api/settings     /api/results/export     │
└─────────────────────────────────────────────────────────────┘
            │
            ▼
┌─────────────────────────────────────────────────────────────┐
│  engine.Execute  →  domain packages                         │
│  storage.Store (shared handle)                              │
│  graph.Store (shared handle)                                │
└─────────────────────────────────────────────────────────────┘
```

---

## Feature Design

### F1 — Structured Result Renderers

**Problem:** Every command result is shown as raw text in a `<pre>` block. DNS records, scan results, geo coordinates, flight data — all just JSON dumps.

**Design:** Add a renderer registry in JS. After a result event arrives, check `payload.data` against a set of known command shapes and render accordingly:

| Command | Renderer |
|---|---|
| `scan` | Ports table: port / service / state / banner columns; summary row |
| `dns` | Records table: type / name / value / TTL columns |
| `web` | Card: status badge, redirect chain, TLS validity meter |
| `geo` | Card: coordinates, accuracy badge, links to OSM and Google Maps |
| `flight` | Table: callsign / ICAO / country / lat,lon / velocity |
| `phone` | Card: country, line type badge, links list |
| `recon` | Subdomain list with copy-all button and count indicator |
| `osint` | Tabbed: Certificates / WHOIS / Domains sections |
| `lan discover` | Expandable host list, port table per host |
| `lan crawl` | Pages table with status code badges |
| All others | Fallback to existing text `<pre>` |

The raw text `<pre>` block stays accessible via a "Raw" toggle button so users can still see the unstructured output.

---

### F2 — Interactive LAN Graph

**Problem:** The LAN map tab shows a wall of markdown text. For a /24 with many services, it is unreadable.

**Design:** Render the scan's `data.scan` JSON (already returned by `/api/map`) as a D3 force-directed graph. No server change required — the data is already in the response.

**Node types:**
- CIDR subnet (rectangle, labeled with CIDR)
- Host IP (circle, labeled with IP)
- Service (small circle, labeled `scheme:port`)

**Edge types:**
- CIDR → Host (solid)
- Host → Service (dashed)
- Page link between services (dotted)

**Interactions:**
- Drag nodes
- Click host node → expand to show service cards in a side panel
- Hover service → tooltip with TLS info, status code, title
- Zoom + pan via mouse wheel and drag on the SVG

The existing markdown/JSON/DOT text views stay as a "Text" tab alongside the new "Graph" tab.

D3 is served as a single embedded static file (`internal/gui/static/d3.min.js`) alongside `index.html`. No CDN.

---

### F3 — Job Management Panel

**Problem:** When a job is running, the UI locks (all inputs disabled). There is no history of what ran, no way to re-run a past command, and no way to cancel.

**Design:** Replace the single-output panel with a jobs panel:

```
┌────────────────────────────────────────────────────────────┐
│  Jobs                                             [+ New]  │
│  ──────────────────────────────────────────────────────    │
│  ● scan example.com          running    [Cancel]           │
│  ✓ dns google.com            12s ago    [Re-run]           │
│  ✗ scan 10.0.0.1             2m ago     [Re-run]           │
└────────────────────────────────────────────────────────────┘
```

Each row: status indicator (running/ok/failed/cancelled), command summary, elapsed or age, action buttons.

Clicking a row loads its output into the output panel. Multiple jobs can exist simultaneously — the UI does not lock. Each job submits independently.

**Cancel:** `POST /api/run/cancel/{jobID}` on the backend. The server maps job IDs to cancellation functions stored in a `sync.Map`. When cancelled, the context is cancelled and the SSE stream ends with `{"status":"cancelled"}`.

**Re-run:** Clicking Re-run populates the form with the original request fields (stored as a `formSnapshot` per job) and auto-submits.

**Backend `jobRegistry`:**
```go
type jobEntry struct {
    ID        string
    Command   string
    Target    string
    StartedAt time.Time
    cancel    context.CancelFunc
}
```

New endpoints: `GET /api/jobs` (list active jobs), `POST /api/run/cancel/{id}`.

---

### F4 — Settings Panel

**Problem:** API keys, concurrency, and timeout config require editing `configs/default.yaml` and restarting.

**Design:** Gear icon `⚙` in the header opens a modal overlay. Sections:

**API Keys**
- NASA imagery key (password input, show/hide toggle)
- OpenSky API credentials (username + password)

**Scan Defaults**
- Default scan timeout (seconds)
- Default concurrency
- Default scan ports

**Storage**
- Max stored records

API keys are stored in `localStorage` only and injected into each request body before submission. Non-key settings are written to config via `POST /api/settings` using a temp-file + rename pattern for atomicity. A note in the UI: *"API keys are stored in your browser and are not written to the config file."*

New endpoints: `GET /api/settings`, `POST /api/settings`.

In-memory config is wrapped in a `sync.RWMutex`-protected struct so handlers see updated settings without restart.

---

### F5 — Command History and Favorites

**Problem:** No memory of previously used commands or preferred settings.

**Design — History:**
- After each job completes, prepend `{command, target, fields, timestamp}` to a `history[]` array in `localStorage` (max 50 entries).
- A "Recent" dropdown below the form title shows the last 5 invocations for the current command. Clicking one populates the form.

**Design — Favorites:**
- A `★` icon beside each sidebar command button.
- Favorited command names stored in `localStorage` as a Set.
- Favorited commands rendered as a "Favorites" group at the top of the sidebar.

No backend changes required — entirely client-side.

---

### F6 — Result Export

**Problem:** Results can be viewed but not saved.

**Design:**
- **Copy button:** Already exists. Keep it.
- **Download JSON:** Button in the result detail panel. Creates a Blob from `payload.data` and triggers a download as `<command>-<timestamp>.json`.
- **Download CSV:** For tabular results (scan, dns, flight, recon), converts structured data to CSV rows.
- **Export all results:** "Export" button in the Results tab. Fetches all matching records and downloads as JSONL or CSV.

Backend addition: `GET /api/results/export?command=<name>&format=json|csv` — streams all matching records with no `LIMIT`.

---

### F7 — Result Pagination and Search

**Problem:** Results hard-capped at 50. No search within results.

**Design:**
- **Pagination:** `?offset=N` on `GET /api/results`. Frontend shows "Previous / Next" buttons and a "50 of 243 results" indicator.
- **Search:** Debounced (300ms) input re-fetches with `?search=<query>`. Backend filters on `stdout`, `command`, and `args` fields.
- **Sort:** Column header clicks sort by When, Command, or Status.
- **Single record:** `GET /api/results/{id}` for fetching a single full record by ID.

Backend: `ListOptions` gains `Offset int`, `Search string`, `SortBy string`, `SortDir string`. New `GetRecord(id)` method on `storage.Store`.

---

### F8 — Keyboard Shortcuts

**Problem:** No keyboard shortcuts — every action requires mouse clicks.

**Design:**

| Shortcut | Action |
|---|---|
| `/` | Focus command search |
| `↑` / `↓` | Navigate command list |
| `Enter` | Select focused command |
| `Ctrl+Enter` | Submit form from any input |
| `Escape` | Clear search / close modal |
| `Ctrl+K` | Open command palette overlay |
| `1` / `2` / `3` | Switch Run / Results / Map tabs |
| `Ctrl+Shift+C` | Copy output |
| `Ctrl+Shift+E` | Export current result |
| `?` | Show shortcut help overlay |

All shortcuts are guarded against firing while typing in an input or textarea.

---

### F9 — Theme Toggle and UI Polish

**Design:**
- Light/dark theme toggle (🌙/☀ icon in header). Preference in `localStorage`. Applied before first paint via inline `<script>` in `<head>`.
- Light theme CSS: `--bg: #f8f9fb`, `--rail: #f0f2f5`, `--card: #ffffff`, `--text: #1a2130`, accent kept at `#0f7a6a`.
- Loading spinner in sidebar while commands load.
- Smooth tab transitions (CSS `opacity` + `transform`, 150ms).
- Resizable output panel (draggable divider between form and output columns).
- Toast notifications: 3-second auto-dismiss overlay for job completed/failed, copied, exported, settings saved.
- Status bar at the bottom: storage record count, last run time, server version.

---

### F10 — LAN Workflow UX

**Problem:** The LAN workflow (discover → crawl → map) requires three separate command runs with no visual link between them.

**Design:**
- A "LAN Workflow" `<details>` section in the sidebar above the LAN group. When expanded, shows a 3-step stepper: Discover → Crawl → Map. Each step shows pending/running/done status.
- After `lan discover` completes, auto-refresh the LAN map tab badge: "LAN map (12 hosts)".
- After `lan crawl` completes, show a "View map" button in the job result.
- The map tab auto-detects a new scan by fetching `/api/map` once after any LAN command finishes and shows a "Refresh" badge if stale.
- Clicking a stepper step selects the corresponding command and pre-fills `--local` and default ports from the previous step's results.

---

## Backend API Changes Summary

### New Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/results/{id}` | GET | Fetch single result by ID |
| `/api/results/export` | GET | Stream all results as JSONL or CSV |
| `/api/results/count` | GET | Return `{total, filtered}` for pagination |
| `/api/jobs` | GET | List active jobs with elapsed time |
| `/api/run/cancel/{id}` | POST | Cancel a running job by ID |
| `/api/settings` | GET | Read safe subset of current config |
| `/api/settings` | POST | Write config fields to disk atomically |

### Extended Endpoints

| Endpoint | New Params |
|---|---|
| `GET /api/results` | `?offset=`, `?search=`, `?sort=`, `?dir=` |

### Backend Fixes (GUI-critical, from audit)

1. **Persistent storage connections** — Open `storage.Store` and `graph.Store` once in `Handler()`.
2. **Double `ExportMarkdown`** — Compute once per `/api/map` request, store in variable.
3. **HTTP status before decode** — `httpclient.GetJSON` checks status code; returns typed error for 429/5xx.
4. **`engine/lan.go` default divergence** — Align `maxHosts` (256), `maxPages` (500), remove 10s timeout cap.

---

## File Changes

| File | Change |
|---|---|
| `internal/gui/server.go` | Persistent storage; 7 new endpoints; job registry; settings API |
| `internal/gui/static/index.html` | Full rewrite: renderers, job panel, graph, shortcuts, settings, history, favorites, toasts, theme, status bar, LAN stepper |
| `internal/gui/static/d3.min.js` | New — D3 v7 minified bundle (~280KB) |
| `internal/engine/lan.go` | Fix default divergence (maxHosts, maxPages, timeout cap) |
| `internal/httpclient/client.go` | Status code check before JSON decode; `ErrRateLimited` sentinel |
| `internal/storage/store.go` | New `GetRecord(id)` method; `ListOptions` gains offset/search/sort |
| `internal/gui/gui_test.go` | Extended and new tests for all new endpoints |

---

## Constraints

- Frontend stays as a single embedded `index.html`. No npm, no bundler, no CDN dependencies.
- D3 is served as a static asset embedded via `//go:embed static/*` — no external requests.
- All existing API endpoints remain backward-compatible; existing tests must continue to pass.
- The `protect()` middleware covers all new endpoints.
- Settings writes are atomic (temp file + rename) and validate field values before writing.
- No authentication is added — the loopback-only constraint remains the security boundary.
- API keys are never written to the config file by the settings API — localStorage only.
