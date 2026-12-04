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
	"runtime"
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
			writeJSON(w, map[string]string{"markdown": "No LAN map stored yet.\n"})
			return
		}
		writeJSON(w, map[string]any{
			"markdown": graph.ExportMarkdown(scan),
			"scan":     scan,
		})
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
		out, err := engine.Execute(ctx, req, nil)
		status := "success"
		errText := ""
		if err != nil {
			status = "failed"
			errText = err.Error()
			if out.Text == "" {
				out.Text = err.Error()
			}
		}
		writeJSON(w, map[string]any{"status": status, "text": out.Text, "data": out.Data, "error": errText})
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

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(value)
}

func open(url string) {
	var cmd string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		cmd, args = "open", []string{url}
	case "windows":
		cmd, args = "rundll32", []string{"url.dll,FileProtocolHandler", url}
	default:
		cmd, args = "xdg-open", []string{url}
	}
	_ = execCommand(cmd, args...)
}
