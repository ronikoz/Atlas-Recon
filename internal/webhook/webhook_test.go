package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ronikoz/atlas-recon/internal/graph"
)

func sampleEvent() graph.EventRecord {
	return graph.EventRecord{
		ID:        "evt-1",
		EventType: "new_device",
		DeviceMAC: "aa:bb:cc:dd:ee:ff",
		DeviceIP:  "192.168.1.42",
		Hostname:  "laptop.local",
		Detail:    "Apple, Inc.",
		CreatedAt: time.Date(2025, 12, 5, 12, 0, 0, 0, time.UTC),
	}
}

func TestWebhookSend(t *testing.T) {
	var got graph.EventRecord
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if err := Send(context.Background(), srv.URL, sampleEvent()); err != nil {
		t.Fatal(err)
	}
	if got.EventType != "new_device" || got.DeviceMAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected payload: %+v", got)
	}
}

func TestWebhookSendEmpty(t *testing.T) {
	if err := Send(context.Background(), "", sampleEvent()); err != nil {
		t.Fatal(err)
	}
}

func TestWebhookSlackFormat(t *testing.T) {
	var body string
	var title string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		title = r.Header.Get("Title")
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	// Plan names this Slack but covers ntfy plain-text body delivery.
	if err := SendWith(context.Background(), Options{URL: srv.URL, Format: "ntfy"}, sampleEvent()); err != nil {
		t.Fatal(err)
	}
	if body == "" || body[0] == '{' {
		t.Fatalf("expected plain text body, got %q", body)
	}
	if title != "new_device" {
		t.Fatalf("title=%q", title)
	}

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv2.Close()
	if err := SendWith(context.Background(), Options{URL: srv2.URL, Format: "slack"}, sampleEvent()); err != nil {
		t.Fatal(err)
	}
	var payload map[string]string
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["text"] == "" || !strings.Contains(payload["text"], "New device") {
		t.Fatalf("slack payload=%v", payload)
	}
}

func TestWebhookHMAC(t *testing.T) {
	var sig string
	var raw []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sig = r.Header.Get("X-Hub-Signature-256")
		raw, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	secret := "test-secret"
	if err := SendWith(context.Background(), Options{URL: srv.URL, Secret: secret}, sampleEvent()); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(raw)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if sig != want {
		t.Fatalf("sig=%q want %q", sig, want)
	}
}

func TestWebhookRetryOn5xx(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if err := Send(context.Background(), srv.URL, sampleEvent()); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 attempts, got %d", calls.Load())
	}
}
