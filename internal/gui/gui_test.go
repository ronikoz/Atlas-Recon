package gui

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ronikoz/atlas-recon/internal/config"
)

func TestCommandsAndPhoneRun(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.Enabled = false
	srv := httptest.NewServer(Handler(cfg))
	defer srv.Close()

	res, err := http.Get(srv.URL + "/api/commands")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(body), "lan discover") {
		t.Fatalf("commands %s", body)
	}

	page, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	html, _ := io.ReadAll(page.Body)
	page.Body.Close()
	pageText := string(html)
	for _, marker := range []string{"Atlas-Recon", `id="fields"`, `id="result-filter"`, `id="version"`} {
		if !strings.Contains(pageText, marker) {
			t.Fatalf("page missing %s", marker)
		}
	}

	ver, err := http.Get(srv.URL + "/api/version")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(ver.Body)
	ver.Body.Close()
	var info struct {
		Version string `json:"version"`
		Line    string `json:"line"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatal(err)
	}
	if info.Version != "0.9.0" || !strings.Contains(info.Line, "Atlas-Recon 0.9.0") {
		t.Fatalf("%s", raw)
	}

	resp, err := http.Post(srv.URL+"/api/run", "application/json", strings.NewReader(`{"command":"phone","target":"+14155552671"}`))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(out), "+14155552671") {
		t.Fatalf("run %s", out)
	}
}

func TestRejectsCrossSiteRun(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.Enabled = false
	srv := httptest.NewServer(Handler(cfg))
	defer srv.Close()

	body := strings.NewReader(`{"command":"phone","target":"+14155552671"}`)
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/run", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Origin", "https://evil.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", resp.StatusCode)
	}

	req, err = http.NewRequest(http.MethodPost, srv.URL+"/api/run", strings.NewReader(`{"command":"phone","target":"+14155552671"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("sec-fetch status %d", resp.StatusCode)
	}

	req, err = http.NewRequest(http.MethodPost, srv.URL+"/api/run", strings.NewReader(`{"command":"phone","target":"+14155552671"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", srv.URL)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("same-origin status %d", resp.StatusCode)
	}
}

func TestSuiteCategoryAndPath(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.Enabled = false
	srv := httptest.NewServer(Handler(cfg))
	defer srv.Close()

	body := strings.NewReader(`{"command":"osint suite","category":"metadata","path":"/tmp/photo.jpg"}`)
	resp, err := http.Post(srv.URL+"/api/run", "application/json", body)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d %s", resp.StatusCode, raw)
	}
	text := string(raw)
	if strings.Contains(text, "provide a category") || strings.Contains(text, "missing required input") {
		t.Fatal(text)
	}
	if !strings.Contains(text, "exiftool") {
		t.Fatal(text)
	}
}

func TestResultsFilter(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.Enabled = true
	cfg.Storage.ResultsDB = filepath.Join(t.TempDir(), "results.db")
	srv := httptest.NewServer(Handler(cfg))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/api/run", "application/json", strings.NewReader(`{"command":"phone","target":"+14155552671"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	phone, err := http.Get(srv.URL + "/api/results?command=phone")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(phone.Body)
	phone.Body.Close()
	if !strings.Contains(string(body), "+14155552671") || !strings.Contains(string(body), `"command": "phone"`) {
		t.Fatal(string(body))
	}

	other, err := http.Get(srv.URL + "/api/results?command=dns")
	if err != nil {
		t.Fatal(err)
	}
	filtered, _ := io.ReadAll(other.Body)
	other.Body.Close()
	if strings.TrimSpace(string(filtered)) != "[]" {
		t.Fatal(string(filtered))
	}
}

func TestStreamRejectsBadJSONBeforeEvents(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.Enabled = false
	srv := httptest.NewServer(Handler(cfg))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/api/run?stream=1", "application/json", strings.NewReader(`{"command":"phone","target":"+14155552671","timeout_sec":1.5}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d %s", resp.StatusCode, raw)
	}
	if strings.Contains(string(raw), "event:") {
		t.Fatalf("error body looked like a stream: %s", raw)
	}
}

func TestRunStreamEmitsProgress(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.Enabled = false
	srv := httptest.NewServer(Handler(cfg))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/api/run?stream=1", "application/json", strings.NewReader(`{"command":"phone","target":"+14155552671"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	text := string(raw)
	if !strings.Contains(text, "event: progress") || !strings.Contains(text, "event: result") || !strings.Contains(text, "+14155552671") {
		t.Fatal(text)
	}
}

func TestRejectsPublicBind(t *testing.T) {
	if err := Serve(config.Default(), "0.0.0.0:1", false); err == nil {
		t.Fatal("expected loopback refusal")
	}
}
