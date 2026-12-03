package gui

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"runtime"
	"time"

	"github.com/ronikoz/atlas-recon/internal/config"
	"github.com/ronikoz/atlas-recon/internal/engine"
	"github.com/ronikoz/atlas-recon/internal/graph"
	"github.com/ronikoz/atlas-recon/internal/storage"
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
	mux.HandleFunc("/api/commands", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, engine.Commands())
	})
	mux.HandleFunc("/api/results", func(w http.ResponseWriter, r *http.Request) {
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
		records, err := store.ListRecords(storage.ListOptions{Limit: 30})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, records)
	})
	mux.HandleFunc("/api/map", func(w http.ResponseWriter, r *http.Request) {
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
	})
	mux.HandleFunc("/api/run", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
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
	})
	return mux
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
