package gui

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/config"
	"github.com/ronikoz/atlas-recon/internal/engine"
	"github.com/ronikoz/atlas-recon/internal/graph"
	"github.com/ronikoz/atlas-recon/internal/storage"
	"github.com/ronikoz/atlas-recon/internal/version"
)

//go:embed static/*
var staticFS embed.FS

// Handler serves the local GUI and its JSON API.
func Handler(cfg config.Config) http.Handler {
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
	mux.HandleFunc("/api/results", protect(func(w http.ResponseWriter, r *http.Request) {
		if !cfg.Storage.Enabled || cfg.Storage.ResultsDB == "" {
			writeJSON(w, []any{})
			return
		}
		store, err := storage.Open(cfg.Storage.ResultsDB, cfg.Storage.MaxRecords)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer store.Close()
		command := strings.TrimSpace(r.URL.Query().Get("command"))
		records, err := store.ListRecords(storage.ListOptions{Limit: 50, Command: command})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if records == nil {
			records = []storage.Record{}
		}
		writeJSON(w, records)
	}))
	mux.HandleFunc("/api/map", protect(func(w http.ResponseWriter, r *http.Request) {
		store, err := graph.Open(graph.DefaultDBPath())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer store.Close()
		scan, err := store.LoadScan("")
		if err != nil {
			writeJSON(w, map[string]string{"markdown": "No LAN map stored yet.\n", "text": "No LAN map stored yet.\n"})
			return
		}
		text := graph.ExportMarkdown(scan)
		switch strings.ToLower(r.URL.Query().Get("format")) {
		case "json":
			if data, err := graph.ExportJSON(scan); err == nil {
				text = string(data)
			}
		case "dot":
			text = graph.ExportDOT(scan)
		}
		writeJSON(w, map[string]any{
			"markdown": graph.ExportMarkdown(scan),
			"text":     text,
			"format":   r.URL.Query().Get("format"),
			"scan":     scan,
		})
	}))
	mux.HandleFunc("/api/results/clear", protect(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		n, err := mutateResults(cfg, func(store *storage.Store) (int, error) {
			return store.DeleteAllRecords()
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"deleted": n})
	}))
	mux.HandleFunc("/api/results/prune", protect(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			OlderThan string `json:"older_than"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		window, err := parseWindow(body.OlderThan)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		n, err := mutateResults(cfg, func(store *storage.Store) (int, error) {
			return store.PruneOldRecords(window)
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"deleted": n})
	}))
	mux.HandleFunc("/api/run", protect(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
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
		req.Config = cfg
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		defer cancel()
		if r.URL.Query().Get("stream") == "1" {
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
			out, err := engine.Execute(ctx, req, func(line string) {
				send("progress", map[string]string{"line": line})
			})
			send("result", runPayload(out, err))
			return
		}
		out, err := engine.Execute(ctx, req, nil)
		writeJSON(w, runPayload(out, err))
	}))
	return mux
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
func Serve(cfg config.Config, addr string, openBrowser bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q", addr)
	}
	if !isLoopback(host) {
		return fmt.Errorf("gui only listens on loopback, not %s", host)
	}
	server := &http.Server{
		Addr:              addr,
		Handler:           Handler(cfg),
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

func mutateResults(cfg config.Config, fn func(*storage.Store) (int, error)) (int, error) {
	if !cfg.Storage.Enabled || cfg.Storage.ResultsDB == "" {
		return 0, fmt.Errorf("result storage is disabled")
	}
	store, err := storage.Open(cfg.Storage.ResultsDB, cfg.Storage.MaxRecords)
	if err != nil {
		return 0, err
	}
	defer store.Close()
	return fn(store)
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

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(value)
}
