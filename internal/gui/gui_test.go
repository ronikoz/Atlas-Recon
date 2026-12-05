package gui

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ronikoz/atlas-recon/internal/config"
	"github.com/ronikoz/atlas-recon/internal/graph"
	"github.com/ronikoz/atlas-recon/internal/storage"
	"gopkg.in/yaml.v3"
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
	for _, marker := range []string{
		"Atlas-Recon", `id="fields"`, `id="result-filter"`, `id="version"`,
		`id="job-list"`, `id="new-job"`, `id="palette"`, `id="palette-search"`,
		`id="settings-modal"`, `id="open-settings"`, `id="settings-body"`,
		`id="status-bar"`, `id="theme-toggle"`, `id="lan-workflow"`,
		`id="tab-map-events"`,
		"function escapeHtml", "function safeHref",
	} {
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
	var shaped struct {
		Records []storage.Record `json:"records"`
		Total   int              `json:"total"`
	}
	if err := json.Unmarshal(body, &shaped); err != nil {
		t.Fatal(err)
	}
	if shaped.Total < 1 || len(shaped.Records) < 1 {
		t.Fatalf("expected records object, got %s", body)
	}

	other, err := http.Get(srv.URL + "/api/results?command=dns")
	if err != nil {
		t.Fatal(err)
	}
	filtered, _ := io.ReadAll(other.Body)
	other.Body.Close()
	var empty struct {
		Records []storage.Record `json:"records"`
		Total   int              `json:"total"`
	}
	if err := json.Unmarshal(filtered, &empty); err != nil {
		t.Fatal(string(filtered))
	}
	if empty.Total != 0 || len(empty.Records) != 0 {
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
	if err := Serve(config.Default(), "0.0.0.0:1", false, Options{}); err == nil {
		t.Fatal("expected loopback refusal")
	}
}

func TestHandlerUsesSharedStorage(t *testing.T) {
	srv, cfg := newStorageServer(t)
	defer srv.Close()

	for i := 0; i < 3; i++ {
		resp, err := http.Get(srv.URL + "/api/results")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d %s", resp.StatusCode, body)
		}
		if !strings.Contains(string(body), `"records"`) {
			t.Fatalf("unexpected body %s", body)
		}
	}
	if _, err := os.Stat(cfg.Storage.ResultsDB); err != nil {
		t.Fatal(err)
	}
}

func TestResultsResponseShape(t *testing.T) {
	srv, _ := newStorageServer(t)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/results")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if _, ok := payload["records"]; !ok {
		t.Fatalf("missing records: %#v", payload)
	}
	if _, ok := payload["total"]; !ok {
		t.Fatalf("missing total: %#v", payload)
	}
}

func TestGetSingleResult(t *testing.T) {
	srv, _ := newStorageServer(t)
	defer srv.Close()
	postPhone(t, srv)

	shaped := fetchResults(t, srv.URL+"/api/results?command=phone")
	if len(shaped.Records) == 0 {
		t.Fatal("no records")
	}
	id := shaped.Records[0].ID
	one, err := http.Get(srv.URL + "/api/results/" + id)
	if err != nil {
		t.Fatal(err)
	}
	defer one.Body.Close()
	if one.StatusCode != http.StatusOK {
		t.Fatalf("status %d", one.StatusCode)
	}
	var rec storage.Record
	if err := json.NewDecoder(one.Body).Decode(&rec); err != nil {
		t.Fatal(err)
	}
	if rec.ID != id || rec.Command != "phone" {
		t.Fatalf("%+v", rec)
	}
}

func TestGetRecordNotFound(t *testing.T) {
	srv, _ := newStorageServer(t)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/results/nonexistent-id")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestResultsPagination(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "results.db")
	store, err := storage.Open(dbPath, 1000)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for i := 0; i < 60; i++ {
		id := fmt.Sprintf("rec-%02d", i)
		if err := store.SaveRecord(storage.Record{
			ID:         id,
			Kind:       "native",
			Command:    "phone",
			Args:       []string{"+14155552671"},
			StartedAt:  now.Add(-time.Duration(i) * time.Minute),
			FinishedAt: now,
			Status:     "ok",
			Stdout:     fmt.Sprintf("n=%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	store.Close()

	srv := httptest.NewServer(Handler(storageConfig(dbPath)))
	defer srv.Close()

	first := fetchResults(t, srv.URL+"/api/results?offset=0&limit=20")
	if len(first.Records) != 20 || first.Total != 60 {
		t.Fatalf("first page %#v", first)
	}
	second := fetchResults(t, srv.URL+"/api/results?offset=40&limit=20")
	if len(second.Records) != 20 || second.Total != 60 {
		t.Fatalf("second page %#v", second)
	}
}

func TestResultsSearch(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "results.db")
	store, err := storage.Open(dbPath, 1000)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	_ = store.SaveRecord(storage.Record{
		ID: "dns1", Kind: "native", Command: "dns", Args: []string{"example.com"},
		StartedAt: now, FinishedAt: now, Status: "ok", Stdout: "A example.com 1.2.3.4",
	})
	_ = store.SaveRecord(storage.Record{
		ID: "scan1", Kind: "native", Command: "scan", Args: []string{"10.0.0.1"},
		StartedAt: now, FinishedAt: now, Status: "ok", Stdout: "open 80",
	})
	store.Close()

	srv := httptest.NewServer(Handler(storageConfig(dbPath)))
	defer srv.Close()

	got := fetchResults(t, srv.URL+"/api/results?search=example.com")
	if got.Total != 1 || len(got.Records) != 1 || got.Records[0].Command != "dns" {
		t.Fatalf("%#v", got)
	}
}

func TestResultsExportJSONL(t *testing.T) {
	srv, _ := newStorageServer(t)
	defer srv.Close()
	postPhone(t, srv)

	exp, err := http.Get(srv.URL + "/api/results/export?format=json")
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Body.Close()
	scanner := bufio.NewScanner(exp.Body)
	lines := 0
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec storage.Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		lines++
	}
	if lines < 1 {
		t.Fatal("expected jsonl lines")
	}
}

func TestResultsExportCSV(t *testing.T) {
	srv, _ := newStorageServer(t)
	defer srv.Close()
	postPhone(t, srv)

	exp, err := http.Get(srv.URL + "/api/results/export?format=csv")
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Body.Close()
	raw, _ := io.ReadAll(exp.Body)
	text := string(raw)
	if !strings.HasPrefix(text, "id,command,target,status,started_at,duration_ms") {
		t.Fatalf("header: %s", text)
	}
	if strings.Count(text, "\n") < 2 {
		t.Fatalf("expected data rows: %s", text)
	}
}

func TestRunStreamEmitsJobFrame(t *testing.T) {
	srv := newPlainServer(t)
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/api/run?stream=1", "application/json", strings.NewReader(`{"command":"phone","target":"+14155552671"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	text := string(raw)
	jobIdx := strings.Index(text, "event: job")
	progressIdx := strings.Index(text, "event: progress")
	if jobIdx < 0 {
		t.Fatal(text)
	}
	if progressIdx >= 0 && jobIdx > progressIdx {
		t.Fatalf("job frame should come first: %s", text)
	}
	if !strings.Contains(text, `"id"`) {
		t.Fatal(text)
	}
}

func TestJobDeregisteredOnComplete(t *testing.T) {
	srv := newPlainServer(t)
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/api/run?stream=1", "application/json", strings.NewReader(`{"command":"phone","target":"+14155552671"}`))
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	jobs, err := http.Get(srv.URL + "/api/jobs")
	if err != nil {
		t.Fatal(err)
	}
	defer jobs.Body.Close()
	raw, _ := io.ReadAll(jobs.Body)
	if strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("expected empty jobs, got %s", raw)
	}
}

func TestJobCancellationEndpoint(t *testing.T) {
	srv := newPlainServer(t)
	defer srv.Close()

	miss, err := http.Post(srv.URL+"/api/run/cancel/does-not-exist", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	miss.Body.Close()
	if miss.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d", miss.StatusCode)
	}
}

func TestGetSettings(t *testing.T) {
	srv := newPlainServer(t)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/settings")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(payload)
	for _, banned := range []string{"python", "whois", "results_db"} {
		if strings.Contains(string(raw), banned) {
			t.Fatalf("settings leaked %s: %s", banned, raw)
		}
	}
	if payload["concurrency"] == nil || payload["timeout_sec"] == nil {
		t.Fatalf("%#v", payload)
	}
}

func TestPostSettingsUpdatesConcurrency(t *testing.T) {
	path := writeTempConfig(t, "concurrency: 4\ntimeouts:\n  command_seconds: 120\n")
	srv := httptest.NewServer(HandlerWithOptions(config.Default(), Options{ConfigPath: path}))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/api/settings", "application/json", strings.NewReader(`{"concurrency":8}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	got, err := http.Get(srv.URL + "/api/settings")
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	var payload map[string]any
	if err := json.NewDecoder(got.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if int(payload["concurrency"].(float64)) != 8 {
		t.Fatalf("%#v", payload)
	}
}

func TestPostSettingsRejectsInvalidValues(t *testing.T) {
	srv := newPlainServer(t)
	defer srv.Close()
	for _, body := range []string{`{"concurrency":0}`, `{"timeout_sec":-1}`} {
		resp, err := http.Post(srv.URL+"/api/settings", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("body %s status %d", body, resp.StatusCode)
		}
	}
}

func TestPostSettingsWritesFile(t *testing.T) {
	path := writeTempConfig(t, "concurrency: 4\ntimeouts:\n  command_seconds: 120\nstorage:\n  max_records: 1000\n")
	srv := httptest.NewServer(HandlerWithOptions(config.Default(), Options{ConfigPath: path}))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/settings", "application/json", strings.NewReader(`{"concurrency":12,"timeout_sec":90}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var written config.Config
	if err := yaml.Unmarshal(raw, &written); err != nil {
		t.Fatal(err)
	}
	if written.Concurrency != 12 || written.Timeouts.CommandSeconds != 90 {
		t.Fatalf("%+v / %s", written, raw)
	}
}

func TestAPIKeysNotWrittenToDisk(t *testing.T) {
	path := writeTempConfig(t, "concurrency: 4\ntimeouts:\n  command_seconds: 120\n")
	srv := httptest.NewServer(HandlerWithOptions(config.Default(), Options{ConfigPath: path}))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/settings", "application/json", strings.NewReader(`{"apikeys":{"nasa":"secret"}}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var written config.Config
	if err := yaml.Unmarshal(raw, &written); err != nil {
		t.Fatal(err)
	}
	if written.APIKeys != nil && written.APIKeys["nasa"] == "secret" {
		t.Fatalf("api key written to disk: %s", raw)
	}
	if strings.Contains(string(raw), "nasa: secret") || strings.Contains(string(raw), "nasa: \"secret\"") {
		t.Fatalf("api key written to disk: %s", raw)
	}
}

func TestNetAlertXAPIKeyReachesLiveConfig(t *testing.T) {
	path := writeTempConfig(t, "concurrency: 4\ntimeouts:\n  command_seconds: 120\n")
	cfg := config.Default()
	srv := httptest.NewServer(HandlerWithOptions(cfg, Options{ConfigPath: path}))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/settings", "application/json",
		strings.NewReader(`{"netalertx_url":"http://127.0.0.1:20211","netalertx_api_key":"gui-secret"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	got, err := http.Get(srv.URL + "/api/settings")
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	var payload map[string]any
	if err := json.NewDecoder(got.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload["netalertx_url"] != "http://127.0.0.1:20211" {
		t.Fatalf("%#v", payload)
	}
	if payload["netalertx_api_key_set"] != true {
		t.Fatalf("expected key set flag: %#v", payload)
	}
	if _, ok := payload["netalertx_api_key"]; ok {
		t.Fatal("api key must not be echoed in settings view")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "gui-secret") {
		t.Fatalf("NetAlertX API key written to disk: %s", raw)
	}
}

func TestEmptyNetAlertXKeyDoesNotWipeLive(t *testing.T) {
	path := writeTempConfig(t, "concurrency: 4\ntimeouts:\n  command_seconds: 120\nintegrations:\n  netalertx:\n    url: http://127.0.0.1:20211\n    api_key: yaml-secret\n")
	cfg := config.Default()
	cfg.Integrations.NetAlertX.URL = "http://127.0.0.1:20211"
	cfg.Integrations.NetAlertX.APIKey = "yaml-secret"
	srv := httptest.NewServer(HandlerWithOptions(cfg, Options{ConfigPath: path}))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/api/settings", "application/json",
		strings.NewReader(`{"concurrency":5,"netalertx_api_key":""}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}

	got, err := http.Get(srv.URL + "/api/settings")
	if err != nil {
		t.Fatal(err)
	}
	defer got.Body.Close()
	var payload map[string]any
	if err := json.NewDecoder(got.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload["netalertx_api_key_set"] != true {
		t.Fatalf("empty POST wiped live key: %#v", payload)
	}
	if payload["concurrency"] != float64(5) {
		t.Fatalf("other settings not applied: %#v", payload)
	}

	// Explicit clear should wipe the live key.
	clearResp, err := http.Post(srv.URL+"/api/settings", "application/json",
		strings.NewReader(`{"clear_netalertx_api_key":true}`))
	if err != nil {
		t.Fatal(err)
	}
	clearResp.Body.Close()
	if clearResp.StatusCode != http.StatusOK {
		t.Fatalf("clear status %d", clearResp.StatusCode)
	}
	got2, err := http.Get(srv.URL + "/api/settings")
	if err != nil {
		t.Fatal(err)
	}
	defer got2.Body.Close()
	var payload2 map[string]any
	if err := json.NewDecoder(got2.Body).Decode(&payload2); err != nil {
		t.Fatal(err)
	}
	if payload2["netalertx_api_key_set"] != false {
		t.Fatalf("explicit clear should unset key: %#v", payload2)
	}
}

func TestSyncOnStartImportsDevices(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "lan-graph.db")
	t.Setenv("CT_GRAPH_DB", dbPath)

	nax := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sync-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]string{{
			"DeviceMac": "11:22:33:44:55:66", "DeviceIP": "192.168.1.9", "Devicename": "cam",
			"DeviceStatus": "online",
		}})
	}))
	defer nax.Close()

	cfg := config.Default()
	cfg.Integrations.NetAlertX.URL = nax.URL
	cfg.Integrations.NetAlertX.APIKey = "sync-key"
	cfg.Integrations.NetAlertX.SyncOnStart = true
	srv := httptest.NewServer(Handler(cfg))
	defer srv.Close()

	deadline := time.Now().Add(2 * time.Second)
	var devices []graph.DeviceRecord
	for time.Now().Before(deadline) {
		resp, err := http.Get(srv.URL + "/api/lan/devices")
		if err != nil {
			t.Fatal(err)
		}
		devices = nil
		_ = json.NewDecoder(resp.Body).Decode(&devices)
		resp.Body.Close()
		if len(devices) == 1 && devices[0].MAC == "11:22:33:44:55:66" {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("devices not synced: %+v", devices)
}

func TestSettingsHonorsExplicitConfigPathOverEnv(t *testing.T) {
	explicit := writeTempConfig(t, "concurrency: 4\ntimeouts:\n  command_seconds: 120\nstorage:\n  max_records: 1000\n")
	decoy := writeTempConfig(t, "concurrency: 4\ntimeouts:\n  command_seconds: 120\nstorage:\n  max_records: 1000\n")
	t.Setenv("CT_CONFIG", decoy)

	srv := httptest.NewServer(HandlerWithOptions(config.Default(), Options{ConfigPath: explicit}))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/api/settings", "application/json", strings.NewReader(`{"concurrency":15}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}

	explicitRaw, err := os.ReadFile(explicit)
	if err != nil {
		t.Fatal(err)
	}
	var written config.Config
	if err := yaml.Unmarshal(explicitRaw, &written); err != nil {
		t.Fatal(err)
	}
	if written.Concurrency != 15 {
		t.Fatalf("explicit path not updated: %+v / %s", written, explicitRaw)
	}

	decoyRaw, err := os.ReadFile(decoy)
	if err != nil {
		t.Fatal(err)
	}
	var decoyCfg config.Config
	if err := yaml.Unmarshal(decoyRaw, &decoyCfg); err != nil {
		t.Fatal(err)
	}
	if decoyCfg.Concurrency != 4 {
		t.Fatalf("decoy CT_CONFIG path was written: %+v / %s", decoyCfg, decoyRaw)
	}
}

func TestLiveConfigGetClonesAPIKeys(t *testing.T) {
	lc := &liveConfig{
		cfg: config.Config{
			APIKeys: map[string]string{"nasa": "original"},
		},
	}
	got := lc.get()
	got.APIKeys["nasa"] = "mutated"
	if lc.cfg.APIKeys["nasa"] != "original" {
		t.Fatalf("get() shared APIKeys map: %v", lc.cfg.APIKeys)
	}

	patched, err := applySettingsPatch(lc.get(), settingsPatch{
		APIKeys: &struct {
			NASA    *string `json:"nasa"`
			OpenSky *string `json:"opensky"`
		}{NASA: strPtr("patched")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if lc.cfg.APIKeys["nasa"] != "original" {
		t.Fatalf("applySettingsPatch mutated live map before set: %v", lc.cfg.APIKeys)
	}
	if patched.APIKeys["nasa"] != "patched" {
		t.Fatalf("patch not applied: %v", patched.APIKeys)
	}
}

func strPtr(s string) *string { return &s }

func TestLanDevicesEndpoint(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "lan-graph.db")
	t.Setenv("CT_GRAPH_DB", dbPath)
	store, err := graph.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpsertDevice(graph.DeviceRecord{
		MAC: "aa:bb:cc:dd:ee:ff", IP: "192.168.1.50", Hostname: "laptop", Status: "online",
	}); err != nil {
		t.Fatal(err)
	}
	store.Close()

	srv := newPlainServer(t)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/lan/devices")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var devices []graph.DeviceRecord
	if err := json.NewDecoder(resp.Body).Decode(&devices); err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 || devices[0].MAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("%+v", devices)
	}
}

func TestLanEventsEndpoint(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "lan-graph.db")
	t.Setenv("CT_GRAPH_DB", dbPath)
	store, err := graph.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LogEvent(graph.EventRecord{
		EventType: "new_device", DeviceMAC: "aa:bb:cc:dd:ee:ff", DeviceIP: "192.168.1.50",
	}); err != nil {
		t.Fatal(err)
	}
	store.Close()

	srv := newPlainServer(t)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/lan/events?limit=10")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	var events []graph.EventRecord
	if err := json.NewDecoder(resp.Body).Decode(&events); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventType != "new_device" {
		t.Fatalf("%+v", events)
	}
}

func TestGUINewRendererElements(t *testing.T) {
	srv := newPlainServer(t)
	defer srv.Close()
	page, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	html, _ := io.ReadAll(page.Body)
	page.Body.Close()
	pageText := string(html)
	for _, marker := range []string{
		`id="tab-map-events"`,
		`security-headers-section`,
		`technologies-section`,
		`data-step="devices"`,
		`key: "ipv6"`,
		`netalertx_api_key`,
		"ASN / BGP",
		"mailsec(data)",
		"ipgeo(data)",
	} {
		if !strings.Contains(pageText, marker) {
			t.Fatalf("page missing %s", marker)
		}
	}
}

func TestMapEndpointReturnsScanField(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "lan-graph.db")
	t.Setenv("CT_GRAPH_DB", dbPath)
	store, err := graph.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	scan := &graph.ScanNode{
		ID:        "test-scan",
		CIDRs:     []string{"127.0.0.1/32"},
		StartedAt: time.Now(),
		EndedAt:   time.Now(),
		Hosts: []graph.HostNode{
			{IP: "127.0.0.1", CIDR: "127.0.0.1/32", OpenPorts: []graph.PortNode{{Port: 80, State: "open"}}},
		},
	}
	if err := store.SaveScan(scan); err != nil {
		t.Fatal(err)
	}
	store.Close()

	srv := newPlainServer(t)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/map")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	scanObj, ok := payload["scan"].(map[string]any)
	if !ok {
		t.Fatalf("missing scan: %#v", payload)
	}
	hosts, ok := scanObj["hosts"].([]any)
	if !ok || len(hosts) == 0 {
		t.Fatalf("missing hosts: %#v", scanObj)
	}
}

func TestD3FileServed(t *testing.T) {
	srv := newPlainServer(t)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/d3.min.js")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	ct := resp.Header.Get("Content-Type")
	if strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript") || strings.Contains(ct, "text/plain") {
		return
	}
	// FileServer may omit type; ensure body looks like D3.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
	if !strings.Contains(string(body), "d3") && !strings.Contains(string(body), "Copyright") {
		t.Fatalf("content-type %q body %q", ct, body)
	}
}

func TestRunResponseHasData(t *testing.T) {
	srv := newPlainServer(t)
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/api/run", "application/json", strings.NewReader(`{"command":"phone","target":"+14155552671"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var payload map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	data, ok := payload["data"].(map[string]any)
	if !ok || data["e164"] == nil {
		t.Fatalf("%#v", payload)
	}
}

func TestGUIEnhancementElements(t *testing.T) {
	srv := newPlainServer(t)
	defer srv.Close()
	assertPageContains(t, srv.URL+"/",
		`id="job-list"`, `id="new-job"`, `id="job-output-panel"`,
		`id="palette"`, `id="palette-search"`,
		`id="settings-modal"`, `id="open-settings"`, `id="settings-body"`,
		`id="status-bar"`, `id="theme-toggle"`, `id="lan-workflow"`,
	)
}

type resultsPayload struct {
	Records []storage.Record `json:"records"`
	Total   int              `json:"total"`
}

func newPlainServer(t *testing.T) *httptest.Server {
	t.Helper()
	cfg := config.Default()
	cfg.Storage.Enabled = false
	return httptest.NewServer(Handler(cfg))
}

func storageConfig(dbPath string) config.Config {
	cfg := config.Default()
	cfg.Storage.Enabled = true
	cfg.Storage.ResultsDB = dbPath
	return cfg
}

func newStorageServer(t *testing.T) (*httptest.Server, config.Config) {
	t.Helper()
	cfg := storageConfig(filepath.Join(t.TempDir(), "results.db"))
	return httptest.NewServer(Handler(cfg)), cfg
}

func postPhone(t *testing.T, srv *httptest.Server) {
	t.Helper()
	resp, err := http.Post(srv.URL+"/api/run", "application/json", strings.NewReader(`{"command":"phone","target":"+14155552671"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func writeTempConfig(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cfg.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertPageContains(t *testing.T, url string, markers ...string) {
	t.Helper()
	page, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	html, _ := io.ReadAll(page.Body)
	page.Body.Close()
	text := string(html)
	for _, marker := range markers {
		if !strings.Contains(text, marker) {
			t.Fatalf("missing %s", marker)
		}
	}
}

func fetchResults(t *testing.T, url string) resultsPayload {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var payload resultsPayload
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatal(err)
	}
	return payload
}
