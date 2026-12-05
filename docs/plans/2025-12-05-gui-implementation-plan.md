# GUI Implementation Plan — Task Breakdown

**Date:** 2025-12-05
**Status:** Approved for implementation
**Companion:** `2025-12-05-gui-enhancement-design.md`

---

## Overview

Ten tasks, ordered by dependency and impact. Tasks 1–4 are backend foundation work that all frontend features depend on. Tasks 5–7 are the highest-impact frontend changes. Tasks 8–10 are polish and integration.

| # | Task | Backend | Frontend | Impact |
|---|---|---|---|---|
| 1 | Backend foundation: persistent connections, API fixes | ✓ | — | Correctness |
| 2 | New backend endpoints: single result, pagination, search, export | ✓ | — | Enables Task 7 |
| 3 | Backend job registry: active jobs and cancellation | ✓ | — | Enables Task 6 |
| 4 | Backend settings API | ✓ | — | Enables Task 9 |
| 5 | Frontend: structured result renderers | — | ✓ | Highest UX impact |
| 6 | Frontend: job management panel | — | ✓ | Enables concurrent runs |
| 7 | Frontend: interactive LAN graph | ✓ | ✓ | Most visual impact |
| 8 | Frontend: keyboard shortcuts | — | ✓ | Power user UX |
| 9 | Frontend: settings panel | — | ✓ | Quality of life |
| 10 | Frontend: history, favorites, notifications, theme, polish | — | ✓ | Completeness |

---

## Task 1: Backend Foundation — Persistent Connections and API Fixes

### Objective
Fix the per-request SQLite connection pattern, the double `ExportMarkdown` call, and align `engine/lan.go` defaults with CLI defaults. These are the foundation all GUI features build on.

### Files
- `internal/gui/server.go`
- `internal/engine/lan.go`
- `internal/httpclient/client.go`

### Guidance

**Persistent storage in `gui/server.go`:**

Change `Handler(cfg config.Config)` to open `storage.Store` and `graph.Store` at startup and pass them as captured closure values into each handler. Close them when the server shuts down via `http.Server.RegisterOnShutdown` or a cleanup function returned alongside the handler.

```go
func Handler(cfg config.Config) http.Handler {
    var resultStore *storage.Store
    if cfg.Storage.Enabled && cfg.Storage.ResultsDB != "" {
        s, err := storage.Open(cfg.Storage.ResultsDB, cfg.Storage.MaxRecords)
        if err == nil {
            resultStore = s
        }
    }
    graphStore, _ := graph.Open(graph.DefaultDBPath())

    mux := http.NewServeMux()
    // handlers close over resultStore and graphStore
    ...
}
```

Callers that currently do `mutateResults(cfg, fn)` should instead receive `resultStore` directly. If the store is nil, return an appropriate error or empty result.

**Fix double `ExportMarkdown` in `/api/map`:**

```go
// Before (calls ExportMarkdown twice):
text := graph.ExportMarkdown(scan)
// ...
writeJSON(w, map[string]any{
    "markdown": graph.ExportMarkdown(scan),  // second call
    "text":     text,
})

// After:
md := graph.ExportMarkdown(scan)
text := md
// ... switch on format ...
writeJSON(w, map[string]any{
    "markdown": md,
    "text":     text,
})
```

**Fix `engine/lan.go` defaults:**

In `runCrawl`:
- Change `maxHosts` default from `32` to `256`
- Change `maxPages` default from `50` to `500`
- Remove the `if timeout > 10*time.Second { timeout = 10 * time.Second }` cap entirely

In `runDiscover`:
- Change `maxHosts` default from `64` to `256` for consistency

**Fix HTTP status check in `httpclient/client.go`:**

After `resp, err := client.Do(req)` in `GetJSON`, add:
```go
if resp.StatusCode == 429 {
    resp.Body.Close()
    return ErrRateLimited
}
if resp.StatusCode >= 500 {
    resp.Body.Close()
    return fmt.Errorf("server error: HTTP %d", resp.StatusCode)
}
if resp.StatusCode < 200 || resp.StatusCode >= 300 {
    resp.Body.Close()
    return fmt.Errorf("unexpected status: HTTP %d", resp.StatusCode)
}
```

Define `ErrRateLimited = errors.New("rate limited by remote server")` as a package-level sentinel.

### Tests

**`TestHandlerUsesSharedStorage`** (`gui_test.go`): Create a handler, make three `/api/results` requests, verify the store was opened exactly once (use a counter-wrapping store or check that SQLite WAL file exists and is not re-created).

**`TestMapNoDuplicateExport`** (`gui_test.go`): Add a mock `ExportMarkdown` counter; verify it is called once per `/api/map` request regardless of format.

**`TestGetJSONRejects429`** (`httpclient/client_test.go`): `httptest.Server` returns 429; verify `GetJSON` returns `ErrRateLimited`.

**`TestGetJSONRejects5xx`** (`httpclient/client_test.go`): Server returns 503; verify descriptive error returned, not a JSON parse error.

**`TestEngineLanCrawlDefaults`** (`engine_test.go`): Call `runCrawl` with a zero-value `Request`; verify `maxHosts=256`, `maxPages=500`, and that a 60-second timeout is not capped.

### Demo
`/api/results` responds without opening a new DB connection each time. `ct lan crawl` via GUI explores up to 256 hosts and 500 pages, matching the CLI. `ct flight` on a rate-limited response prints "rate limited by remote server" instead of "invalid character '<'".

---

## Task 2: New Backend Endpoints — Single Result, Pagination, Search, Export

### Objective
Add the backend APIs that the improved results panel requires.

### Files
- `internal/gui/server.go`
- `internal/storage/store.go`

### Guidance

**`storage/store.go` changes:**

Extend `ListOptions`:
```go
type ListOptions struct {
    Limit   int
    Offset  int
    Command string
    Search  string    // matched against stdout, command, args (LIKE %search%)
    SortBy  string    // "started_at" (default) | "command" | "status"
    SortDir string    // "desc" (default) | "asc"
}
```

Update `ListRecords` to build the query dynamically, using parameterized placeholders for search and appending `OFFSET ?`. Use a context (replace the bare `s.db.Query` call with `s.db.QueryContext`).

Add `GetRecord(id string) (Record, error)`:
```go
func (s *Store) GetRecord(id string) (Record, error) {
    ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
    defer cancel()
    row := s.db.QueryRowContext(ctx,
        `SELECT id, kind, command, args, started_at, finished_at, duration_ms,
         exit_code, status, stdout, stderr, error, payload
         FROM results WHERE id = ?`, id)
    // scan into Record...
}
```

Add `CountRecords(opts ListOptions) (int, error)` for the pagination indicator. Uses the same WHERE clause as `ListRecords` but `SELECT COUNT(*)`.

**`gui/server.go` changes:**

**`GET /api/results/{id}`:**
```go
mux.HandleFunc("/api/results/", protect(func(w http.ResponseWriter, r *http.Request) {
    id := strings.TrimPrefix(r.URL.Path, "/api/results/")
    if id == "" || strings.ContainsAny(id, "/?") {
        http.NotFound(w, r)
        return
    }
    record, err := resultStore.GetRecord(id)
    if err != nil {
        http.Error(w, err.Error(), http.StatusNotFound)
        return
    }
    writeJSON(w, record)
}))
```

Note: register `/api/results/` (trailing slash) after all specific `/api/results/clear` and `/api/results/prune` routes. Go's `ServeMux` matches the most specific prefix first, so `/api/results/clear` wins over `/api/results/`.

**`GET /api/results`** — extend to read `offset`, `search`, `sort`, `dir` query params and pass to `ListOptions`. Also fetch `CountRecords` and include `{"records": [...], "total": N}` in the response body. This is a breaking change to the response shape — wrap in an object instead of a bare array. Update the frontend accordingly.

**`GET /api/results/count`:**
```go
mux.HandleFunc("/api/results/count", protect(func(w http.ResponseWriter, r *http.Request) {
    command := r.URL.Query().Get("command")
    search := r.URL.Query().Get("search")
    total, err := resultStore.CountRecords(storage.ListOptions{Command: command, Search: search})
    if err != nil {
        http.Error(w, err.Error(), http.StatusInternalServerError)
        return
    }
    writeJSON(w, map[string]int{"total": total})
}))
```

**`GET /api/results/export`:**
```go
mux.HandleFunc("/api/results/export", protect(func(w http.ResponseWriter, r *http.Request) {
    command := r.URL.Query().Get("command")
    format := r.URL.Query().Get("format") // "json" (default) | "csv"
    // Fetch ALL records (no limit) using ListRecords with Limit=-1 sentinel
    // Stream as JSONL or CSV
}))
```

Add `Limit: -1` as a sentinel in `ListRecords` to mean "no limit" (use a very large number or add an `All bool` field to `ListOptions`).

For CSV, write header: `id,command,target,status,started_at,duration_ms` then one row per record. The `target` is `record.Args[0]` if args is non-empty.

Set `Content-Disposition: attachment; filename="atlas-recon-results.jsonl"` (or `.csv`).

### Tests

**`TestGetSingleResult`** (`gui_test.go`): Run a phone command, list results to get the ID, fetch `/api/results/{id}`, verify the full payload is present.

**`TestResultsResponseShape`** (`gui_test.go`): Verify `/api/results` now returns `{"records":[...],"total":N}` object (not a bare array).

**`TestResultsPagination`** (`gui_test.go`): Insert 60 records via direct store writes, fetch `?offset=0&limit=20` → 20 records, `?offset=40&limit=20` → remaining 20.

**`TestResultsSearch`** (`gui_test.go`): Insert a dns record and a scan record. Search `?search=example.com` and verify only matching records returned.

**`TestResultsExportJSONL`** (`gui_test.go`): Verify exported body has one valid JSON object per line.

**`TestResultsExportCSV`** (`gui_test.go`): Verify exported CSV has correct header row and one data row per record.

**`TestGetRecordNotFound`** (`gui_test.go`): Fetch `/api/results/nonexistent-id` → 404.

### Demo
The results panel can page through all stored results. Typing "example.com" in the search field filters the list in real time. Clicking "Export" downloads a JSONL file of all stored results.

---

## Task 3: Backend Job Registry — Active Jobs and Cancellation

### Objective
Add server-side job tracking so the GUI can cancel running jobs and list what's in progress.

### Files
- `internal/gui/server.go`

### Guidance

Add a `jobRegistry` to `gui/server.go`:

```go
type jobEntry struct {
    ID        string        `json:"id"`
    Command   string        `json:"command"`
    Target    string        `json:"target"`
    StartedAt time.Time     `json:"started_at"`
    cancel    context.CancelFunc
}

type jobRegistry struct {
    mu   sync.Mutex
    jobs map[string]*jobEntry
}

func (jr *jobRegistry) add(entry *jobEntry) {
    jr.mu.Lock()
    jr.jobs[entry.ID] = entry
    jr.mu.Unlock()
}

func (jr *jobRegistry) remove(id string) {
    jr.mu.Lock()
    delete(jr.jobs, id)
    jr.mu.Unlock()
}

func (jr *jobRegistry) cancel(id string) bool {
    jr.mu.Lock()
    entry, ok := jr.jobs[id]
    jr.mu.Unlock()
    if !ok {
        return false
    }
    entry.cancel()
    return true
}

func (jr *jobRegistry) list() []*jobEntry {
    jr.mu.Lock()
    defer jr.mu.Unlock()
    out := make([]*jobEntry, 0, len(jr.jobs))
    for _, e := range jr.jobs {
        out = append(out, e)
    }
    return out
}
```

Instantiate one `jobRegistry` in `Handler()` and capture it in closures.

**Modify `/api/run` SSE handler:**

Before calling `engine.Execute`, generate a job ID (`uuid.NewString()`), create a cancellable context derived from the request context, register the job, and emit a `job` event as the first SSE frame:

```go
jobID := uuid.NewString()
jobCtx, jobCancel := context.WithCancel(ctx)
registry.add(&jobEntry{ID: jobID, Command: req.Command, Target: req.Target, StartedAt: time.Now(), cancel: jobCancel})
defer registry.remove(jobID)
send("job", map[string]string{"id": jobID})

out, err := engine.Execute(jobCtx, req, func(line string) {
    send("progress", map[string]string{"line": line})
})
send("result", runPayload(out, err))
```

**`GET /api/jobs`:**
```go
mux.HandleFunc("/api/jobs", protect(func(w http.ResponseWriter, r *http.Request) {
    entries := registry.list()
    type jobView struct {
        ID        string `json:"id"`
        Command   string `json:"command"`
        Target    string `json:"target"`
        StartedAt string `json:"started_at"`
        ElapsedMs int64  `json:"elapsed_ms"`
    }
    var out []jobView
    for _, e := range entries {
        out = append(out, jobView{
            ID: e.ID, Command: e.Command, Target: e.Target,
            StartedAt: e.StartedAt.Format(time.RFC3339),
            ElapsedMs: time.Since(e.StartedAt).Milliseconds(),
        })
    }
    if out == nil { out = []jobView{} }
    writeJSON(w, out)
}))
```

**`POST /api/run/cancel/{id}`:**
```go
mux.HandleFunc("/api/run/cancel/", protect(func(w http.ResponseWriter, r *http.Request) {
    if r.Method != http.MethodPost {
        http.Error(w, "POST required", http.StatusMethodNotAllowed)
        return
    }
    id := strings.TrimPrefix(r.URL.Path, "/api/run/cancel/")
    if id == "" {
        http.Error(w, "job id required", http.StatusBadRequest)
        return
    }
    if registry.cancel(id) {
        writeJSON(w, map[string]bool{"cancelled": true})
    } else {
        http.Error(w, "job not found", http.StatusNotFound)
    }
}))
```

### Tests

**`TestJobRegisteredOnRun`** (`gui_test.go`): POST a streaming scan to a mock server, before the stream ends verify `/api/jobs` contains one entry with the correct command.

**`TestJobDeregisteredOnComplete`** (`gui_test.go`): After a phone run finishes streaming, verify `/api/jobs` returns an empty array.

**`TestJobCancellationEndpoint`** (`gui_test.go`): Cancel a non-existent job ID → 404. Cancel a registered job ID → 200 `{"cancelled":true}`.

**`TestRunStreamEmitsJobFrame`** (`gui_test.go`): Verify the first SSE frame is `event: job` with a non-empty `id` field, before any `progress` frames.

### Demo
Starting `lan discover` shows an entry in `/api/jobs`. Clicking Cancel in the GUI sends a POST to `/api/run/cancel/{id}`, the scan stops mid-flight, and the job disappears from the list.

---

## Task 4: Backend Settings API

### Objective
Allow reading and writing non-sensitive config fields from the GUI without restarting the server.

### Files
- `internal/gui/server.go`
- `internal/config/config.go`

### Guidance

Add an `atomic.Pointer[config.Config]` or a `sync.RWMutex`-guarded struct to `Handler()` so handlers always read the latest config:

```go
type liveConfig struct {
    mu  sync.RWMutex
    cfg config.Config
}

func (lc *liveConfig) get() config.Config {
    lc.mu.RLock()
    defer lc.mu.RUnlock()
    return lc.cfg
}

func (lc *liveConfig) set(cfg config.Config) {
    lc.mu.Lock()
    lc.cfg = cfg
    lc.mu.Unlock()
}
```

**`GET /api/settings`** — returns a safe, flat JSON subset:
```json
{
  "concurrency": 4,
  "timeout_sec": 120,
  "storage_max_records": 1000,
  "apikeys": {
    "nasa": "",
    "opensky": ""
  }
}
```

Do **not** expose `paths.python`, `paths.whois`, or `storage.results_db` — these are internal paths.

**`POST /api/settings`** — accepts the same shape. Validate before applying:
- `concurrency`: 1–64
- `timeout_sec`: 5–600
- `storage_max_records`: 10–10000
- `apikeys.nasa`, `apikeys.opensky`: any string (or empty)

Apply validated values to the in-memory `liveConfig`. Write non-key fields to the config file atomically:

```go
path := cfgPath // the path the config was loaded from, or "configs/default.yaml"
tmpPath := path + ".tmp"
data, err := yaml.Marshal(newCfg)
if err != nil { ... }
if err := os.WriteFile(tmpPath, data, 0600); err != nil { ... }
if err := os.Rename(tmpPath, path); err != nil { ... }
```

API keys are accepted in the POST body and applied to the in-memory config only. They are not written to the YAML file. The response includes `{"saved": true, "api_keys_note": "API keys applied in-memory only; not written to config file"}`.

The config file path must be tracked from startup. Pass it through `Handler` via a new `guiOptions` struct or a second parameter alongside `cfg`.

### Tests

**`TestGetSettings`** (`gui_test.go`): Verify defaults are returned and no path fields (`python`, `whois`, `results_db`) are exposed.

**`TestPostSettingsUpdatesConcurrency`** (`gui_test.go`): POST `{"concurrency": 8}`, verify the in-memory config is updated (inspect via a subsequent `/api/settings` GET).

**`TestPostSettingsRejectsInvalidValues`** (`gui_test.go`): POST `{"concurrency": 0}` → 400. POST `{"timeout_sec": -1}` → 400.

**`TestPostSettingsWritesFile`** (`gui_test.go`): Use a temp config file path; POST a settings change; verify the temp file is replaced and contains the new value. Use `os.ReadFile` on the config path after the POST.

**`TestAPIKeysNotWrittenToDisk`** (`gui_test.go`): POST with `{"apikeys": {"nasa": "secret"}}`, verify the config file on disk does NOT contain "secret".

### Demo
Opening Settings in the GUI, changing the scan timeout to 60 seconds, and saving — subsequent scans run with a 60-second timeout without restarting `ct gui`.

---

## Task 5: Frontend — Structured Result Renderers

### Objective
Replace the raw `<pre>` output with rich HTML components for each command's typed result data.

### Files
- `internal/gui/static/index.html`

### Guidance

Add a `renderers` object to the JS, keyed by command name. Each value is a function `(data) → HTMLElement | null`. After each `result` SSE event, if `payload.data` is non-null and `renderers[current.name]` exists, call it and replace the output `<pre>` with the returned element. Add a `<button id="raw-toggle">Raw</button>` that swaps back to the text `<pre>`.

Add CSS for the new components:
```css
.table-card table { width: 100%; }
.badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11px; font-weight: 600; }
.badge-blue { background: #1e3a5f; color: #7ab8f5; }
.badge-green { background: #1a3a2a; color: #8ed0a8; }
.badge-red { background: #3a1a1a; color: #f0a3a3; }
.badge-grey { background: #2a2a2a; color: #93a0b2; }
.badge-yellow { background: #3a2e1a; color: #e7c27a; }
```

**Implement each renderer:**

`scan` — table of open ports:
```js
renderers.scan = (data) => {
    const open = (data.ports || []).filter(p => p.state === 'open');
    const el = document.createElement('div');
    el.innerHTML = `<p>${open.length} open of ${(data.ports||[]).length} scanned</p>`;
    const table = makeTable(['Port','Service','Banner'], open.map(p => [
        String(p.port),
        p.service || '',
        p.banner || ''
    ]));
    el.appendChild(table);
    return el;
};
```

`dns` — records table with colored type badges. DNS types: A/AAAA=blue, MX/NS=green, TXT=grey, CNAME=yellow, PTR=grey.

`web` — card with: status badge (2xx=green, 3xx=yellow, 4xx/5xx=red), redirect chain as `A → B → C`, TLS fields (subject, issuer, expiry), page title.

`recon` — subdomain list in a 2-col grid with a "Copy all" button above.

`phone` — card: formatted number, country, dial code, line type badge, carrier (if present), links as `<a>` elements.

`geo` — card: address (truncated to 2 lines), lat/lon formatted to 6dp, accuracy confidence badge, links row (OSM, Google Maps, NASA EONET if present).

`flight` — table: Callsign, ICAO, Country, Coordinates, Velocity (formatted as "N km/h").

`osint` — three sections stacked: Certificates (table with subject/issuer/expires/self-signed badge), WHOIS (pre block), Domains (list).

`lan discover` — host list. Each row: IP, open port count, expand arrow. Expanded: port table with service info and status badge.

`lan crawl` — pages table: URL (truncated), status badge, title, depth indicator.

Add a shared `makeTable(headers, rows)` helper that returns a `<table>` element to avoid repetition.

Fallback: if `renderers[cmd]` is not defined or returns null, display the existing `<pre>` text as before.

### Tests

No new backend tests required. Ensure `TestCommandsAndPhoneRun` still passes. The renderer tests are visual — verify by running `ct gui` and exercising each command.

For automated validation, add `TestRunResponseHasData` to `gui_test.go`: run `scan`, `dns`, and `phone` commands and verify the JSON response `data` field is non-null and has the expected top-level keys.

### Demo
Running `ct dns example.com` shows a color-coded DNS records table. Running `ct scan example.com` shows a ports table with open ports highlighted. Running `ct geo "Tokyo"` shows a card with coordinates and map links.

---

## Task 6: Frontend — Job Management Panel

### Objective
Replace the locked-during-run single output panel with a multi-job panel that supports concurrent runs and cancellation.

### Files
- `internal/gui/static/index.html`

### Guidance

Restructure the right column of `.work`:

```html
<div class="job-panel card">
  <div class="job-list-header">
    <strong>Jobs</strong>
    <button id="new-job" class="ghost" type="button">+ New</button>
  </div>
  <div id="job-list"></div>
</div>
<div class="card" id="job-output-panel">
  <!-- existing progress, output, data pres move here -->
</div>
```

Add CSS:
```css
.job-panel { display: flex; flex-direction: column; }
.job-list-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
#job-list { overflow-y: auto; max-height: 220px; }
.job-row { display: flex; align-items: center; gap: 8px; padding: 6px 8px; border-radius: 6px; cursor: pointer; border: 1px solid transparent; }
.job-row:hover, .job-row.selected { background: var(--card-2); border-color: var(--line); }
.job-dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }
.dot-running { background: var(--warn); }
.dot-ok { background: var(--ok); }
.dot-bad { background: var(--bad); }
.dot-cancelled { background: var(--muted); }
```

**Job data model in JS:**
```js
let jobs = [];           // array of job objects
let selectedJobId = null;

// each job:
{
    id: null,            // filled from "job" SSE frame
    clientId: uuid(),    // client-side ID before server assigns one
    command: "...",
    target: "...",
    status: "running",   // running | ok | failed | cancelled
    startedAt: Date.now(),
    progressLines: [],
    text: "",
    data: null,
    formSnapshot: { ... } // copy of form field values at submit time
}
```

**Submission changes:**

Remove the `running` boolean mutex. Each form submit creates a new job entry, appends a row to `#job-list`, selects it, and calls `runOne(body, job)` without blocking other submissions.

The form is never disabled. `setBusy(false)` is removed.

Each `runOne(body, job)` takes the job object and updates its state as SSE frames arrive. When a `job` frame arrives, set `job.id` and store the mapping.

**Row rendering:**
```js
function renderJobRow(job) {
    const row = document.createElement('div');
    row.className = 'job-row' + (job.clientId === selectedJobId ? ' selected' : '');
    row.dataset.cid = job.clientId;
    // dot + label + age + buttons
    const label = `${job.command}${job.target ? ' ' + job.target.split('\n')[0] : ''}`;
    row.innerHTML = `
        <div class="job-dot dot-${dotClass(job.status)}"></div>
        <span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${label}">${label}</span>
        <span class="muted" style="font-size:11px">${age(job)}</span>
        ${job.status === 'running'
            ? `<button class="ghost" onclick="cancelJob('${job.id}')">Cancel</button>`
            : `<button class="ghost" onclick="rerunJob('${job.clientId}')">Re-run</button>`}
    `;
    row.onclick = (e) => { if (!e.target.closest('button')) selectJob(job.clientId); };
    return row;
}
```

**`cancelJob(id)`**: POSTs to `/api/run/cancel/${id}`. On success, marks the job as `cancelled` in the array, re-renders its row.

**`rerunJob(clientId)`**: Finds the job, calls `select(currentCommandForName(job.command))`, populates form fields from `job.formSnapshot`, calls `form.requestSubmit()`.

**`selectJob(clientId)`**: Sets `selectedJobId`, re-renders `#job-output-panel` from the selected job's stored output (progressLines, text, data).

**Job list auto-trims** to 20 entries. When a 21st job is added, remove the oldest completed job.

**`+ New` button**: Clears selection (selectJob(null)), clears the output panel, focuses the target input.

### Tests

**`TestRunStreamEmitsJobFrame`** (from Task 3): verified here as well — the JS receives the job ID.

Manual: start two runs simultaneously, verify both appear in the jobs panel.

**`TestJobManagementPanelElements`** (`gui_test.go`): extend the HTML marker check in `TestCommandsAndPhoneRun` to verify `id="job-list"` and `id="new-job"` exist in the served HTML.

### Demo
Starting `lan discover` on a large network: immediately switch commands and run `dns example.com`. Both appear in the job list, each streaming independently. Clicking each row shows its own output.

---

## Task 7: Frontend — Interactive LAN Graph

### Objective
Render the LAN scan as an interactive force-directed graph using D3 v7.

### Files
- `internal/gui/static/index.html`
- `internal/gui/static/d3.min.js` (new)
- `internal/gui/server.go` (verify `scan` field in `/api/map` response)

### Guidance

**Add D3:**

Download D3 v7 minified from the official release (https://github.com/d3/d3/releases) and place at `internal/gui/static/d3.min.js`. It is embedded automatically by the existing `//go:embed static/*` directive. Add `<script src="/d3.min.js"></script>` in `index.html` before the main script block.

**LAN map tab restructure:**

Replace the existing map tab with two sub-tabs:
```html
<div id="view-map" class="hidden">
  <div class="tabs">
    <button id="tab-map-graph" class="active" type="button">Graph</button>
    <button id="tab-map-text" type="button">Text</button>
  </div>
  <div id="map-toolbar" class="toolbar">
    <!-- existing format selector, only shown in Text sub-tab -->
    <label for="map-format">Format</label>
    <select id="map-format">...</select>
  </div>
  <svg id="lan-graph" style="width:100%;height:520px;border:1px solid var(--line);border-radius:10px;background:var(--card)"></svg>
  <pre id="map" class="hidden">Loading map…</pre>
</div>
```

**`renderLanGraph(scan)`:**

```js
function renderLanGraph(scan) {
    if (!scan || !scan.hosts || !scan.hosts.length) {
        d3.select("#lan-graph").append("text")
            .attr("x", "50%").attr("y", "50%")
            .attr("text-anchor", "middle").attr("fill", "var(--muted)")
            .text("No LAN scan data.");
        return;
    }

    const svg = d3.select("#lan-graph");
    svg.selectAll("*").remove();

    const width = svg.node().clientWidth || 800;
    const height = 520;
    const g = svg.append("g");

    // Build nodes and links
    const nodes = [];
    const links = [];

    // Subnet nodes
    for (const cidr of scan.cidrs || []) {
        nodes.push({ id: cidr, type: "subnet", label: cidr });
    }

    // Host nodes
    for (const host of scan.hosts || []) {
        nodes.push({ id: host.ip, type: "host", label: host.ip, host });
        if (host.cidr) links.push({ source: host.cidr, target: host.ip });

        // Service nodes
        for (const svc of host.services || []) {
            const sid = `${host.ip}:${svc.port}/${svc.scheme}`;
            nodes.push({ id: sid, type: "service", label: `${svc.scheme}:${svc.port}`, service: svc });
            links.push({ source: host.ip, target: sid });
        }
    }

    // Page links
    for (const link of scan.links || []) {
        links.push({ source: link.from_url, target: link.to_url, type: "page" });
    }

    // Force simulation
    const simulation = d3.forceSimulation(nodes)
        .force("link", d3.forceLink(links).id(d => d.id).distance(80))
        .force("charge", d3.forceManyBody().strength(-200))
        .force("center", d3.forceCenter(width / 2, height / 2))
        .force("collision", d3.forceCollide(20));

    // Draw links
    const link = g.append("g")
        .selectAll("line")
        .data(links)
        .join("line")
        .attr("stroke", d => d.type === "page" ? "var(--muted)" : "var(--line)")
        .attr("stroke-dasharray", d => d.type === "page" ? "4,4" : null)
        .attr("stroke-width", 1);

    // Draw nodes
    const node = g.append("g")
        .selectAll("g")
        .data(nodes)
        .join("g")
        .call(d3.drag()
            .on("start", (event, d) => { if (!event.active) simulation.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; })
            .on("drag", (event, d) => { d.fx = event.x; d.fy = event.y; })
            .on("end", (event, d) => { if (!event.active) simulation.alphaTarget(0); d.fx = null; d.fy = null; }))
        .on("click", (event, d) => { if (d.type === "host") showHostDetail(d.host); });

    node.each(function(d) {
        const sel = d3.select(this);
        if (d.type === "subnet") {
            sel.append("rect").attr("width", 80).attr("height", 24).attr("x", -40).attr("y", -12)
                .attr("fill", "var(--accent-ink)").attr("stroke", "var(--accent)").attr("rx", 4);
        } else if (d.type === "host") {
            sel.append("circle").attr("r", 14).attr("fill", "var(--card-2)").attr("stroke", "var(--ok)").attr("stroke-width", 1.5);
        } else {
            sel.append("circle").attr("r", 7)
                .attr("fill", d.service && d.service.scheme === "https" ? "#1a3a2a" : "#1e3a5f")
                .attr("stroke", d.service && d.service.scheme === "https" ? "var(--ok)" : "#7ab8f5");
        }
        sel.append("text")
            .attr("text-anchor", "middle").attr("dy", d.type === "subnet" ? 4 : (d.type === "host" ? 24 : 18))
            .attr("font-size", "11px").attr("fill", "var(--text)")
            .text(d.label);
    });

    // Add tooltips on service hover
    node.filter(d => d.type === "service").append("title")
        .text(d => [d.service.scheme + "://" + d.service.host_ip + ":" + d.service.port,
            d.service.title || "", d.service.error || ""].filter(Boolean).join("\n"));

    simulation.on("tick", () => {
        link.attr("x1", d => d.source.x).attr("y1", d => d.source.y)
            .attr("x2", d => d.target.x).attr("y2", d => d.target.y);
        node.attr("transform", d => `translate(${d.x},${d.y})`);
    });

    // Zoom + pan
    svg.call(d3.zoom().scaleExtent([0.2, 4]).on("zoom", (event) => g.attr("transform", event.transform)));
}
```

**`showHostDetail(host)`**: Renders a side panel (or updates the right column) with the host's services listed as cards, each showing scheme, port, status code, title, and TLS details.

**Integration:**
- Call `renderLanGraph` when switching to the Graph sub-tab and when `loadMap` is called.
- After any `lan discover` or `lan crawl` job completes in the job panel, call `loadMap()` to auto-refresh.
- Guard with `typeof d3 === "undefined"` check; if D3 didn't load, show a friendly message and fall through to text view.

### Tests

**`TestMapEndpointReturnsScanField`** (`gui_test.go`): After a discover run (or via a mock scan insert), verify `/api/map` JSON response includes `"scan"` key with a `"hosts"` array.

**`TestD3FileServed`** (`gui_test.go`): `GET /d3.min.js` returns 200 and `Content-Type: application/javascript`.

### Demo
After `lan discover`, switching to the LAN map tab shows a live force-directed graph. CIDR boxes link to host circles, which link to service dots. Clicking a host shows its HTTP service details in a side panel. Scroll to zoom, drag to pan.

---

## Task 8: Frontend — Keyboard Shortcuts

### Objective
Make the GUI fully usable without leaving the keyboard.

### Files
- `internal/gui/static/index.html`

### Guidance

Add a single `document.addEventListener("keydown", onKey)` handler at the end of the script. Guard all shortcuts against firing while the user is typing in an input, select, or textarea:

```js
function isTyping() {
    const tag = (document.activeElement || {}).tagName || "";
    return ["INPUT","TEXTAREA","SELECT"].includes(tag);
}
```

Track `focusedCmdIndex` (initially -1) for arrow-key navigation in the sidebar.

```js
function onKey(e) {
    const ctrl = e.ctrlKey || e.metaKey;
    const shift = e.shiftKey;

    // Always-active: Escape closes modals
    if (e.key === "Escape") { closeAllModals(); return; }

    // Command palette: Ctrl+K
    if (ctrl && e.key === "k") { e.preventDefault(); openCommandPalette(); return; }

    if (isTyping()) {
        // Ctrl+Enter submits from any input
        if (ctrl && e.key === "Enter") { e.preventDefault(); form.requestSubmit(); }
        return;
    }

    switch (e.key) {
        case "/":
            e.preventDefault();
            document.querySelector("#command-search").focus();
            break;
        case "ArrowUp":
            e.preventDefault();
            moveFocusedCmd(-1);
            break;
        case "ArrowDown":
            e.preventDefault();
            moveFocusedCmd(1);
            break;
        case "Enter":
            if (focusedCmdIndex >= 0 && focusedCmdIndex < commands.length) {
                select(commands[focusedCmdIndex]);
            }
            break;
        case "1": show("run"); break;
        case "2": show("results"); break;
        case "3": show("map"); break;
        case "?": showShortcutHelp(); break;
    }
    if (ctrl && shift && e.key === "C") { e.preventDefault(); document.querySelector("#copy").click(); }
    if (ctrl && shift && e.key === "E") { e.preventDefault(); exportCurrentResult(); }
}
```

**`moveFocusedCmd(delta)`**: Increments `focusedCmdIndex` by `delta`, clamps to `[0, commands.length-1]`, scrolls the focused command into view, and highlights it with an `aria-focused` class (not the same as `.active` which marks selected).

**`openCommandPalette()`**: Shows a modal overlay with a search input that filters all commands. Keyboard-navigable with `↑`/`↓`, `Enter` to select, `Escape` to close.

```html
<div id="palette" class="hidden" style="position:fixed;inset:0;background:rgba(0,0,0,.6);display:flex;align-items:flex-start;justify-content:center;padding-top:80px;z-index:100">
  <div style="width:480px;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden">
    <input id="palette-search" style="width:100%;padding:14px 16px;background:var(--card-2);border:0;border-bottom:1px solid var(--line);font:inherit;color:var(--text)" placeholder="Type a command…">
    <div id="palette-list" style="max-height:360px;overflow-y:auto;padding:8px"></div>
  </div>
</div>
```

**`showShortcutHelp()`**: Shows a simple modal listing all shortcuts in a two-column table. Closes on Escape or clicking the backdrop.

### Tests

No backend tests required. Manual keyboard navigation testing.

Add `TestKeyboardShortcutElements` to `gui_test.go`: verify `id="palette"` and `id="palette-search"` exist in the served HTML.

### Demo
Pressing `/` jumps to command search. `↓↓↓Enter` selects the third command. `Ctrl+Enter` submits the form. `Ctrl+K` opens the command palette overlay. `?` shows the shortcut cheat sheet.

---

## Task 9: Frontend — Settings Panel

### Objective
Add a settings modal backed by the `/api/settings` endpoints from Task 4.

### Files
- `internal/gui/static/index.html`

### Guidance

Add a gear icon button to the header:
```html
<button id="open-settings" class="ghost" type="button" title="Settings" style="padding:6px 10px">⚙</button>
```

Add the settings modal HTML (initially `.hidden`):
```html
<div id="settings-modal" class="hidden" style="position:fixed;inset:0;background:rgba(0,0,0,.6);z-index:100;display:flex;align-items:center;justify-content:center">
  <div style="width:480px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:20px">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px">
      <strong style="font-size:16px">Settings</strong>
      <button id="close-settings" class="ghost" type="button">✕</button>
    </div>
    <div id="settings-body"></div>
    <div style="margin-top:16px;display:flex;gap:8px;justify-content:flex-end">
      <button id="save-settings" class="run" type="button">Save</button>
    </div>
    <p id="settings-status" class="muted" style="margin-top:8px;font-size:12px"></p>
  </div>
</div>
```

**`openSettings()`**: Fetches `GET /api/settings`, populates `#settings-body` with labeled inputs for each field. API key inputs use `type="password"` with a `👁` toggle button.

**`saveSettings()`**: Reads all settings inputs, POSTs to `/api/settings`. On success, shows "Saved." in `#settings-status`. On error, shows the error message. API key values are additionally saved to `localStorage` and injected into request bodies.

**Injecting settings into requests** (`bodyFromForm(target)`): Before returning the body object, merge in defaults from `localStorage`:
```js
const lsTimeout = localStorage.getItem("setting_timeout_sec");
if (lsTimeout && !body.timeout_sec) body.timeout_sec = Number(lsTimeout);
const nasaKey = localStorage.getItem("setting_nasa_key");
if (nasaKey && body.command === "geo") body.nasa_key = nasaKey;
```

**Closing**: Escape key (via the global `onKey` handler calling `closeAllModals()`), or clicking `#close-settings` or the backdrop.

### Tests

**`TestGetSettings`** and **`TestPostSettings`** from Task 4 cover the backend.

**`TestSettingsModalElements`** (`gui_test.go`): verify `id="settings-modal"`, `id="open-settings"`, `id="settings-body"` exist in the served HTML.

### Demo
Clicking ⚙, entering a NASA API key, clicking Save. Running `ct geo "Tokyo"` now returns NASA EONET imagery links.

---

## Task 10: Frontend — History, Favorites, Notifications, Theme Toggle, Status Bar, LAN Stepper

### Objective
Add the remaining polish features to complete the GUI experience.

### Files
- `internal/gui/static/index.html`

### Guidance

**Command History:**

After each job completes (in `runOne` after the `result` frame), prepend to `localStorage.history`:
```js
function saveHistory(job) {
    const history = JSON.parse(localStorage.getItem("history") || "[]");
    history.unshift({ command: job.command, target: job.target, snapshot: job.formSnapshot, timestamp: Date.now() });
    if (history.length > 50) history.pop();
    localStorage.setItem("history", JSON.stringify(history));
}
```

In the form card, add a `<details id="recent">` just below `#desc`:
```html
<details id="recent" style="margin-bottom:8px">
  <summary style="color:var(--muted);font-size:12px;cursor:pointer">Recent</summary>
  <div id="recent-list"></div>
</details>
```

When `select(cmd)` is called, populate `#recent-list` with the last 5 history entries matching `cmd.name`. Each entry is a button showing the target and timestamp. Clicking populates the form from the snapshot.

**Favorites:**

Add a `★` button inside each `<button class="cmd">` element:
```js
const star = document.createElement("span");
star.className = "fav-star";
star.style = "float:right;opacity:.4;";
star.textContent = "★";
star.title = "Favorite";
star.onclick = (e) => { e.stopPropagation(); toggleFavorite(cmd.name); };
button.appendChild(star);
```

`toggleFavorite(name)`: reads `localStorage.favorites` (JSON array), toggles the name, saves, calls `renderMenu()`.

In `renderMenu()`, before the main group loop, add a `Favorites` group if `favorites.length > 0` containing the favorited commands.

Highlight the star with `opacity: 1; color: var(--warn)` for favorited commands.

**Toast notifications:**

```js
const toastContainer = document.createElement("div");
toastContainer.style = "position:fixed;bottom:16px;right:16px;display:flex;flex-direction:column;gap:8px;z-index:200";
document.body.appendChild(toastContainer);

function showToast(message, type = "ok") {
    const toast = document.createElement("div");
    toast.style = `background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 14px;
        color:${type==="bad"?"var(--bad)":type==="warn"?"var(--warn)":"var(--ok)"};
        font-size:13px;box-shadow:0 2px 8px rgba(0,0,0,.3);opacity:1;transition:opacity .3s`;
    toast.textContent = message;
    toastContainer.appendChild(toast);
    setTimeout(() => { toast.style.opacity = "0"; setTimeout(() => toast.remove(), 300); }, 3000);
}
```

Call `showToast` for: job finished ("scan finished"), job failed ("scan failed"), copied ("Copied to clipboard"), settings saved ("Settings saved"), results pruned ("Pruned N records"), results cleared ("Cleared N records").

**Theme Toggle:**

In `<head>`:
```html
<script>if(localStorage.theme==="light")document.documentElement.dataset.theme="light"</script>
```

Add to the header:
```html
<button id="theme-toggle" class="ghost" type="button" title="Toggle theme">🌙</button>
```

Add CSS for light theme:
```css
[data-theme="light"] {
    --bg: #f8f9fb; --rail: #f0f2f5; --card: #ffffff; --card-2: #f0f2f5;
    --line: #d8dde6; --text: #1a2130; --muted: #616e82;
    --accent: #0f7a6a; --accent-ink: #e8f5f3;
    --ok: #1a6b3a; --bad: #8b1a1a; --warn: #7a5a00;
}
```

Toggle handler:
```js
document.querySelector("#theme-toggle").onclick = () => {
    const isLight = document.documentElement.dataset.theme === "light";
    document.documentElement.dataset.theme = isLight ? "" : "light";
    localStorage.theme = isLight ? "" : "light";
    document.querySelector("#theme-toggle").textContent = isLight ? "🌙" : "☀";
};
```

**Status bar:**

```html
<footer id="status-bar" style="position:sticky;bottom:0;background:var(--rail);border-top:1px solid var(--line);padding:4px 18px;font-size:11px;color:var(--muted);display:flex;gap:16px">
  <span id="sb-records">0 results stored</span>
  <span id="sb-last-run"></span>
  <span id="sb-version"></span>
</footer>
```

Update `sb-records` after each run and after prune/clear. Set `sb-version` on `loadCommands()`. Set `sb-last-run` after each job completes.

**LAN Workflow Stepper:**

In the sidebar, above the LAN group heading:
```html
<details id="lan-workflow">
  <summary style="color:var(--accent);font-size:12px;cursor:pointer;padding:6px 8px">LAN Workflow</summary>
  <div id="stepper" style="padding:4px 8px 8px">
    <div class="step" data-step="discover">① Discover</div>
    <div class="step" data-step="crawl">② Crawl</div>
    <div class="step" data-step="map">③ Map</div>
  </div>
</details>
```

```css
.step { padding:6px 10px; border-radius:6px; cursor:pointer; font-size:13px; color:var(--muted); }
.step:hover { background:var(--card); color:var(--text); }
.step.done { color:var(--ok); }
.step.running { color:var(--warn); }
```

Clicking a step: selects the corresponding LAN command, pre-fills `local: true` and default ports.

After any `lan discover` or `lan crawl` job completes, call `loadMap()` and update the stepper state. Mark "discover" as done when `loadMap()` returns a non-empty scan. Mark "crawl" as done when the scan has pages.

After `lan discover` or `lan crawl` completes, update the LAN map tab badge:
```js
document.querySelector("#tab-map").textContent = `LAN map (${scan.hosts.length} hosts)`;
```

### Tests

**`TestPolishElements`** (`gui_test.go`): extend HTML marker check to include `id="status-bar"`, `id="theme-toggle"`, `id="settings-modal"`, `id="palette"`, `id="lan-workflow"`.

Manual: verify favorites persist across page reloads. Verify toast appears and auto-dismisses after 3 seconds. Verify light theme applies correctly with no missing color variables.

### Demo
The GUI is now a complete workbench. Favoriting "scan" and "dns" pins them to the top of the sidebar. Running any command shows a toast notification. Switching to light theme is smooth. The LAN stepper guides through discover → crawl → map with step indicators. The status bar shows record counts at a glance.

---

## Completion Criteria

The GUI improvement is complete when:

1. All 7 existing `gui_test.go` tests continue to pass.
2. All new tests from Tasks 1–10 pass.
3. `go build ./...` succeeds with no new errors.
4. `go test ./...` passes across the full codebase.
5. Each of the 10 task demos can be reproduced by running `ct gui` and exercising the feature manually.
6. The `index.html` file remains a single embedded file — no additional JS or CSS files except `d3.min.js`.
7. No external network requests are made by the browser (D3 and all assets served from the Go binary).
8. All new API endpoints are wrapped with `protect()`.
9. The settings API does not write API keys to the config file on disk.
