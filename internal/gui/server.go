package gui

import (
	"context"
	"embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/ronikoz/atlas-recon/internal/config"
	"github.com/ronikoz/atlas-recon/internal/engine"
	"github.com/ronikoz/atlas-recon/internal/graph"
	"github.com/ronikoz/atlas-recon/internal/netalertx"
	"github.com/ronikoz/atlas-recon/internal/storage"
	"github.com/ronikoz/atlas-recon/internal/version"
	"gopkg.in/yaml.v3"
)

//go:embed static/*
var staticFS embed.FS

// Options configures optional GUI handler behavior.
type Options struct {
	ConfigPath string
}

type liveConfig struct {
	mu                  sync.RWMutex
	cfg                 config.Config
	diskAPIKeys         map[string]string
	diskNetAlertXAPIKey string
	path                string
}

func (lc *liveConfig) get() config.Config {
	lc.mu.RLock()
	defer lc.mu.RUnlock()
	out := lc.cfg
	out.APIKeys = maps.Clone(lc.cfg.APIKeys)
	if out.APIKeys == nil {
		out.APIKeys = map[string]string{}
	}
	return out
}

func (lc *liveConfig) set(cfg config.Config) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	cfg.APIKeys = maps.Clone(cfg.APIKeys)
	if cfg.APIKeys == nil {
		cfg.APIKeys = map[string]string{}
	}
	lc.cfg = cfg
}

type jobEntry struct {
	ID        string `json:"id"`
	Command   string `json:"command"`
	Target    string `json:"target"`
	StartedAt time.Time
	cancel    context.CancelFunc
}

type jobRegistry struct {
	mu   sync.Mutex
	jobs map[string]*jobEntry
}

func newJobRegistry() *jobRegistry {
	return &jobRegistry{jobs: make(map[string]*jobEntry)}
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
	defer jr.mu.Unlock()
	entry, ok := jr.jobs[id]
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

// Handler serves the local GUI and its JSON API.
func Handler(cfg config.Config) http.Handler {
	h, _ := newHandler(cfg, Options{})
	return h
}

// HandlerWithOptions serves the GUI with an optional config file path for settings writes.
func HandlerWithOptions(cfg config.Config, opts Options) http.Handler {
	h, _ := newHandler(cfg, opts)
	return h
}

func newHandler(cfg config.Config, opts Options) (http.Handler, func()) {
	var resultStore *storage.Store
	if cfg.Storage.Enabled && cfg.Storage.ResultsDB != "" {
		if s, err := storage.Open(cfg.Storage.ResultsDB, cfg.Storage.MaxRecords); err == nil {
			resultStore = s
		}
	}
	graphStore, _ := graph.Open(graph.DefaultDBPath())

	live := &liveConfig{
		cfg:                 cfg,
		diskAPIKeys:         maps.Clone(cfg.APIKeys),
		diskNetAlertXAPIKey: cfg.Integrations.NetAlertX.APIKey,
		path:                resolveConfigWritePath(opts.ConfigPath),
	}
	if live.diskAPIKeys == nil {
		live.diskAPIKeys = map[string]string{}
	}
	if live.cfg.APIKeys == nil {
		live.cfg.APIKeys = map[string]string{}
	} else {
		live.cfg.APIKeys = maps.Clone(cfg.APIKeys)
	}
	if graphStore != nil {
		maybeSyncNetAlertXOnStart(graphStore, live.get())
	}
	registry := newJobRegistry()

	mux := http.NewServeMux()
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		sub = staticFS
	}
	mux.Handle("/", http.FileServer(http.FS(sub)))

	mux.HandleFunc("/api/commands", protect(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, engine.Commands())
	}))
	mux.HandleFunc("/api/version", protect(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{
			"version": version.Version,
			"commit":  version.Commit,
			"date":    version.Date,
			"line":    version.String(),
		})
	}))

	mux.HandleFunc("/api/results/clear", protect(func(w http.ResponseWriter, r *http.Request) {
		if !requirePOST(w, r) || !requireResultStore(w, resultStore, http.StatusInternalServerError) {
			return
		}
		n, err := resultStore.DeleteAllRecords()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"deleted": n})
	}))
	mux.HandleFunc("/api/results/prune", protect(func(w http.ResponseWriter, r *http.Request) {
		if !requirePOST(w, r) || !requireResultStore(w, resultStore, http.StatusInternalServerError) {
			return
		}
		var body struct {
			OlderThan string `json:"older_than"`
		}
		if err := decodeJSONBody(r, &body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		window, err := parseWindow(body.OlderThan)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		n, err := resultStore.PruneOldRecords(window)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"deleted": n})
	}))
	mux.HandleFunc("/api/results/count", protect(func(w http.ResponseWriter, r *http.Request) {
		if resultStore == nil {
			writeJSON(w, map[string]int{"total": 0})
			return
		}
		total, err := resultStore.CountRecords(listOptsFromQuery(r.URL.Query()))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]int{"total": total})
	}))
	mux.HandleFunc("/api/results/export", protect(func(w http.ResponseWriter, r *http.Request) {
		if !requireResultStore(w, resultStore, http.StatusInternalServerError) {
			return
		}
		q := r.URL.Query()
		records, err := resultStore.ListRecords(storage.ListOptions{
			Limit:   -1,
			Command: strings.TrimSpace(q.Get("command")),
			Search:  strings.TrimSpace(q.Get("search")),
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		records = recordsOrEmpty(records)
		if strings.EqualFold(strings.TrimSpace(q.Get("format")), "csv") {
			writeCSVExport(w, records)
			return
		}
		writeJSONLExport(w, records)
	}))
	mux.HandleFunc("/api/results/", protect(func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/results/")
		if id == "" || strings.ContainsAny(id, "/?") {
			http.NotFound(w, r)
			return
		}
		if !requireResultStore(w, resultStore, http.StatusNotFound) {
			return
		}
		record, err := resultStore.GetRecord(id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeJSON(w, record)
	}))
	mux.HandleFunc("/api/results", protect(func(w http.ResponseWriter, r *http.Request) {
		if resultStore == nil {
			writeJSON(w, map[string]any{"records": []any{}, "total": 0})
			return
		}
		opts := listOptsFromQuery(r.URL.Query())
		records, err := resultStore.ListRecords(opts)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		total, err := resultStore.CountRecords(opts)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"records": recordsOrEmpty(records), "total": total})
	}))

	mux.HandleFunc("/api/lan/devices", protect(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET required", http.StatusMethodNotAllowed)
			return
		}
		if graphStore == nil {
			http.Error(w, "graph store unavailable", http.StatusInternalServerError)
			return
		}
		devices, err := graphStore.ListDevices()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		q := r.URL.Query()
		status := strings.ToLower(strings.TrimSpace(q.Get("status")))
		limit := atoiDefault(q.Get("limit"), 0)
		offset := atoiDefault(q.Get("offset"), 0)
		var filtered []graph.DeviceRecord
		for _, d := range devices {
			if status != "" && status != "all" && !strings.EqualFold(d.Status, status) {
				continue
			}
			filtered = append(filtered, d)
		}
		if offset > 0 {
			if offset >= len(filtered) {
				filtered = nil
			} else {
				filtered = filtered[offset:]
			}
		}
		if limit > 0 && len(filtered) > limit {
			filtered = filtered[:limit]
		}
		if filtered == nil {
			filtered = []graph.DeviceRecord{}
		}
		writeJSON(w, filtered)
	}))

	mux.HandleFunc("/api/lan/events", protect(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET required", http.StatusMethodNotAllowed)
			return
		}
		if graphStore == nil {
			http.Error(w, "graph store unavailable", http.StatusInternalServerError)
			return
		}
		q := r.URL.Query()
		limit := atoiDefault(q.Get("limit"), 50)
		eventType := strings.TrimSpace(q.Get("type"))
		var since time.Time
		if sinceSpec := strings.TrimSpace(q.Get("since")); sinceSpec != "" {
			if dur, err := time.ParseDuration(sinceSpec); err == nil {
				since = time.Now().UTC().Add(-dur)
			}
		}
		events, err := graphStore.ListEventsFiltered(limit, since, eventType)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if events == nil {
			events = []graph.EventRecord{}
		}
		writeJSON(w, events)
	}))

	mux.HandleFunc("/api/map", protect(func(w http.ResponseWriter, r *http.Request) {
		store := graphStore
		if store == nil {
			var err error
			store, err = graph.Open(graph.DefaultDBPath())
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			defer store.Close()
		}
		scan, err := store.LoadScan("")
		if err != nil {
			writeJSON(w, map[string]any{"markdown": "No LAN map stored yet.\n", "text": "No LAN map stored yet.\n"})
			return
		}
		format := r.URL.Query().Get("format")
		md := graph.ExportMarkdown(scan)
		text := md
		switch strings.ToLower(format) {
		case "json":
			if data, err := graph.ExportJSON(scan); err == nil {
				text = string(data)
			}
		case "dot":
			text = graph.ExportDOT(scan)
		}
		writeJSON(w, map[string]any{"markdown": md, "text": text, "format": format, "scan": scan})
	}))

	mux.HandleFunc("/api/jobs", protect(func(w http.ResponseWriter, r *http.Request) {
		entries := registry.list()
		out := make([]map[string]any, 0, len(entries))
		for _, e := range entries {
			out = append(out, map[string]any{
				"id":         e.ID,
				"command":    e.Command,
				"target":     e.Target,
				"started_at": e.StartedAt.Format(time.RFC3339),
				"elapsed_ms": time.Since(e.StartedAt).Milliseconds(),
			})
		}
		writeJSON(w, out)
	}))
	mux.HandleFunc("/api/run/cancel/", protect(func(w http.ResponseWriter, r *http.Request) {
		if !requirePOST(w, r) {
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/run/cancel/")
		if id == "" {
			http.Error(w, "job id required", http.StatusBadRequest)
			return
		}
		if !registry.cancel(id) {
			http.Error(w, "job not found", http.StatusNotFound)
			return
		}
		writeJSON(w, map[string]bool{"cancelled": true})
	}))

	mux.HandleFunc("/api/settings", protect(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, settingsView(live.get()))
		case http.MethodPost:
			var body settingsPatch
			if err := decodeJSONBody(r, &body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			cfg, err := applySettingsPatch(live.get(), body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			live.set(cfg)
			if err := writeSettingsFile(live, cfg); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, map[string]any{
				"saved":         true,
				"api_keys_note": "API keys applied in-memory only; not written to config file",
			})
		default:
			http.Error(w, "GET or POST required", http.StatusMethodNotAllowed)
		}
	}))

	mux.HandleFunc("/api/run", protect(func(w http.ResponseWriter, r *http.Request) {
		if !requirePOST(w, r) {
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			http.Error(w, "content type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var req engine.Request
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req.Config = live.get()
		req.Command = strings.TrimSpace(req.Command)
		var (
			ctx    context.Context
			cancel context.CancelFunc
		)
		// lan monitor is long-running: cancel-only (ignore timeout_sec / command_seconds).
		if req.Command == "lan monitor" {
			ctx, cancel = context.WithCancel(r.Context())
		} else {
			timeout := 2 * time.Minute
			if req.Config.Timeouts.CommandSeconds > 0 {
				timeout = time.Duration(req.Config.Timeouts.CommandSeconds) * time.Second
			}
			ctx, cancel = context.WithTimeout(r.Context(), timeout)
		}
		defer cancel()
		if r.URL.Query().Get("stream") != "1" {
			out, err := engine.Execute(ctx, req, nil)
			writeJSON(w, runPayload(out, err))
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming is not available", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		send := func(event string, value any) {
			raw, _ := json.Marshal(value)
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, raw)
			flusher.Flush()
		}
		jobID := uuid.NewString()
		jobCtx, jobCancel := context.WithCancel(ctx)
		registry.add(&jobEntry{
			ID:        jobID,
			Command:   req.Command,
			Target:    req.Target,
			StartedAt: time.Now(),
			cancel:    jobCancel,
		})
		defer registry.remove(jobID)
		send("job", map[string]string{"id": jobID})
		out, err := engine.Execute(jobCtx, req, func(line string) {
			send("progress", map[string]string{"line": line})
		})
		if errors.Is(jobCtx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
			send("result", map[string]any{"status": "cancelled", "text": "cancelled", "data": nil, "error": "cancelled"})
			return
		}
		send("result", runPayload(out, err))
	}))
	cleanup := func() {
		if resultStore != nil {
			_ = resultStore.Close()
		}
		if graphStore != nil {
			_ = graphStore.Close()
		}
	}
	return mux, cleanup
}

type settingsPatch struct {
	Concurrency       *int `json:"concurrency"`
	TimeoutSec        *int `json:"timeout_sec"`
	StorageMaxRecords *int `json:"storage_max_records"`
	APIKeys           *struct {
		NASA    *string `json:"nasa"`
		OpenSky *string `json:"opensky"`
	} `json:"apikeys"`
	NetAlertXURL         *string `json:"netalertx_url"`
	NetAlertXAPIKey      *string `json:"netalertx_api_key"`
	ClearNetAlertXAPIKey *bool   `json:"clear_netalertx_api_key"`
	WebhookURL           *string `json:"webhook_url"`
	MonitorInterval      *int    `json:"monitor_interval_sec"`
	AlertNewDevice       *bool   `json:"alert_new_device"`
	AlertOffline         *bool   `json:"alert_device_offline"`
	AlertNewPort         *bool   `json:"alert_new_port"`
	AlertDuplicateMAC    *bool   `json:"alert_duplicate_mac"`
}

func settingsView(cfg config.Config) map[string]any {
	nasa, opensky := "", ""
	if cfg.APIKeys != nil {
		nasa = cfg.APIKeys["nasa"]
		opensky = cfg.APIKeys["opensky"]
	}
	return map[string]any{
		"concurrency":           cfg.Concurrency,
		"timeout_sec":           cfg.Timeouts.CommandSeconds,
		"storage_max_records":   cfg.Storage.MaxRecords,
		"apikeys":               map[string]string{"nasa": nasa, "opensky": opensky},
		"netalertx_url":         cfg.Integrations.NetAlertX.URL,
		"netalertx_api_key_set": cfg.Integrations.NetAlertX.APIKey != "",
		"webhook_url":           cfg.Monitor.WebhookURL,
		"monitor_interval_sec":  cfg.Monitor.IntervalSeconds,
		"alert_new_device":      cfg.Monitor.AlertOn.NewDevice,
		"alert_device_offline":  cfg.Monitor.AlertOn.DeviceOffline,
		"alert_new_port":        cfg.Monitor.AlertOn.NewPort,
		"alert_duplicate_mac":   cfg.Monitor.AlertOn.DuplicateMAC,
	}
}

func applySettingsPatch(cfg config.Config, body settingsPatch) (config.Config, error) {
	if body.Concurrency != nil {
		if *body.Concurrency < 1 || *body.Concurrency > 64 {
			return cfg, fmt.Errorf("concurrency must be 1-64")
		}
		cfg.Concurrency = *body.Concurrency
	}
	if body.TimeoutSec != nil {
		if *body.TimeoutSec < 5 || *body.TimeoutSec > 600 {
			return cfg, fmt.Errorf("timeout_sec must be 5-600")
		}
		cfg.Timeouts.CommandSeconds = *body.TimeoutSec
	}
	if body.StorageMaxRecords != nil {
		if *body.StorageMaxRecords < 10 || *body.StorageMaxRecords > 10000 {
			return cfg, fmt.Errorf("storage_max_records must be 10-10000")
		}
		cfg.Storage.MaxRecords = *body.StorageMaxRecords
	}
	if body.APIKeys != nil {
		cfg.APIKeys = maps.Clone(cfg.APIKeys)
		if cfg.APIKeys == nil {
			cfg.APIKeys = map[string]string{}
		}
		if body.APIKeys.NASA != nil {
			cfg.APIKeys["nasa"] = *body.APIKeys.NASA
		}
		if body.APIKeys.OpenSky != nil {
			cfg.APIKeys["opensky"] = *body.APIKeys.OpenSky
		}
	}
	if body.NetAlertXURL != nil {
		cfg.Integrations.NetAlertX.URL = strings.TrimSpace(*body.NetAlertXURL)
	}
	// Empty netalertx_api_key means leave unchanged (form often POSTs blank when
	// the secret is not echoed). Clear only via explicit clear_netalertx_api_key.
	if body.ClearNetAlertXAPIKey != nil && *body.ClearNetAlertXAPIKey {
		cfg.Integrations.NetAlertX.APIKey = ""
	} else if body.NetAlertXAPIKey != nil {
		if key := strings.TrimSpace(*body.NetAlertXAPIKey); key != "" {
			cfg.Integrations.NetAlertX.APIKey = key
		}
	}
	if body.WebhookURL != nil {
		cfg.Monitor.WebhookURL = strings.TrimSpace(*body.WebhookURL)
	}
	if body.MonitorInterval != nil {
		if *body.MonitorInterval < 5 || *body.MonitorInterval > 3600 {
			return cfg, fmt.Errorf("monitor_interval_sec must be 5-3600")
		}
		cfg.Monitor.IntervalSeconds = *body.MonitorInterval
	}
	if body.AlertNewDevice != nil {
		cfg.Monitor.AlertOn.NewDevice = *body.AlertNewDevice
	}
	if body.AlertOffline != nil {
		cfg.Monitor.AlertOn.DeviceOffline = *body.AlertOffline
	}
	if body.AlertNewPort != nil {
		cfg.Monitor.AlertOn.NewPort = *body.AlertNewPort
	}
	if body.AlertDuplicateMAC != nil {
		cfg.Monitor.AlertOn.DuplicateMAC = *body.AlertDuplicateMAC
	}
	return cfg, nil
}

func atoiDefault(raw string, fallback int) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return n
}

func writeSettingsFile(live *liveConfig, cfg config.Config) error {
	path := live.path
	if path == "" {
		return nil
	}
	diskCfg := cfg
	live.mu.RLock()
	diskCfg.APIKeys = maps.Clone(live.diskAPIKeys)
	diskCfg.Integrations.NetAlertX.APIKey = live.diskNetAlertXAPIKey
	live.mu.RUnlock()
	if diskCfg.APIKeys == nil {
		diskCfg.APIKeys = map[string]string{}
	}
	data, err := yaml.Marshal(diskCfg)
	if err != nil {
		return err
	}
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

func resolveConfigWritePath(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if env := os.Getenv("CT_CONFIG"); env != "" {
		return env
	}
	local := "configs/default.yaml"
	if _, err := os.Stat(local); err == nil {
		return local
	}
	return ""
}

func requirePOST(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

func requireResultStore(w http.ResponseWriter, store *storage.Store, status int) bool {
	if store == nil {
		http.Error(w, "result storage is disabled", status)
		return false
	}
	return true
}

func decodeJSONBody(r *http.Request, dest any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(dest)
}

func queryIntAtLeast(q url.Values, key string, fallback, min int) int {
	raw := strings.TrimSpace(q.Get(key))
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < min {
		return fallback
	}
	return n
}

func listOptsFromQuery(q url.Values) storage.ListOptions {
	return storage.ListOptions{
		Limit:   queryIntAtLeast(q, "limit", 50, 1),
		Offset:  queryIntAtLeast(q, "offset", 0, 0),
		Command: strings.TrimSpace(q.Get("command")),
		Search:  strings.TrimSpace(q.Get("search")),
		SortBy:  strings.TrimSpace(q.Get("sort")),
		SortDir: strings.TrimSpace(q.Get("dir")),
	}
}

func recordsOrEmpty(records []storage.Record) []storage.Record {
	if records == nil {
		return []storage.Record{}
	}
	return records
}

func writeCSVExport(w http.ResponseWriter, records []storage.Record) {
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", `attachment; filename="atlas-recon-results.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "command", "target", "status", "started_at", "duration_ms"})
	for _, rec := range records {
		target := ""
		if len(rec.Args) > 0 {
			target = rec.Args[0]
		}
		_ = cw.Write([]string{
			rec.ID,
			rec.Command,
			target,
			rec.Status,
			rec.StartedAt.UTC().Format(time.RFC3339),
			strconv.FormatInt(rec.DurationMs, 10),
		})
	}
	cw.Flush()
}

func writeJSONLExport(w http.ResponseWriter, records []storage.Record) {
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", `attachment; filename="atlas-recon-results.jsonl"`)
	enc := json.NewEncoder(w)
	for _, rec := range records {
		_ = enc.Encode(rec)
	}
}

// protect refuses browser requests that did not come from this GUI page.
// Loopback binding does not stop another website from posting to it.
func protect(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := sameOrigin(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func sameOrigin(r *http.Request) error {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
	default:
		return fmt.Errorf("cross-site request refused")
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return nil
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("cross-origin request refused")
	}
	if !strings.EqualFold(parsed.Host, r.Host) {
		return fmt.Errorf("cross-origin request refused")
	}
	return nil
}

// Serve listens on a loopback address and optionally opens a browser.
// opts.ConfigPath should be the same path config.Load/ResolvePath used at startup
// so POST /api/settings writes back to the loaded file.
func Serve(cfg config.Config, addr string, openBrowser bool, opts Options) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q", addr)
	}
	if !isLoopback(host) {
		return fmt.Errorf("gui only listens on loopback, not %s", host)
	}
	handler, cleanup := newHandler(cfg, opts)
	defer cleanup()
	server := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	url := "http://" + addr + "/"
	fmt.Printf("Atlas-Recon GUI at %s\n", url)
	if openBrowser {
		go func() {
			time.Sleep(200 * time.Millisecond)
			open(url)
		}()
	}
	return server.ListenAndServe()
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func runPayload(out engine.Result, err error) map[string]any {
	status := "success"
	errText := ""
	if err != nil {
		status = "failed"
		errText = err.Error()
		if out.Text == "" {
			out.Text = err.Error()
		}
	}
	return map[string]any{"status": status, "text": out.Text, "data": out.Data, "error": errText}
}

func parseWindow(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasSuffix(raw, "d") {
		n := 0
		if _, err := fmt.Sscanf(strings.TrimSuffix(raw, "d"), "%d", &n); err != nil || n <= 0 {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	window, err := time.ParseDuration(raw)
	if err != nil || window <= 0 {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	return window, nil
}

// maybeSyncNetAlertXOnStart imports NetAlertX devices when sync_on_start is enabled.
// Best-effort: failures are ignored so GUI startup is never blocked.
func maybeSyncNetAlertXOnStart(store *graph.Store, cfg config.Config) {
	if store == nil || !cfg.Integrations.NetAlertX.SyncOnStart {
		return
	}
	url := strings.TrimSpace(cfg.Integrations.NetAlertX.URL)
	if url == "" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		devices, err := netalertx.FetchDevices(ctx, url, cfg.Integrations.NetAlertX.APIKey)
		if err != nil {
			return
		}
		for _, d := range devices {
			_ = store.UpsertDevice(d)
		}
	}()
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(value)
}
