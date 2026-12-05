package httpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ronikoz/atlas-recon/internal/version"
)

func TestUserAgentAndGetJSON(t *testing.T) {
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	// Bypass the public limiter by calling the client directly for the header
	// check, then GetJSON against the same server.
	client := New(2*time.Second, false)
	var dest struct {
		OK bool `json:"ok"`
	}
	if err := GetJSON(context.Background(), client, srv.URL, &dest); err != nil {
		t.Fatal(err)
	}
	if !dest.OK {
		t.Fatal("expected ok")
	}
	if gotUA != version.UserAgent() {
		t.Fatalf("user agent %q", gotUA)
	}
}

func TestGetJSONRejects429(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("rate limited"))
	}))
	defer srv.Close()
	client := New(2*time.Second, false)
	err := GetJSON(context.Background(), client, srv.URL, &map[string]any{})
	if err != ErrRateLimited {
		t.Fatalf("got %v", err)
	}
}

func TestGetJSONRejects5xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("<html>down</html>"))
	}))
	defer srv.Close()
	client := New(2*time.Second, false)
	err := GetJSON(context.Background(), client, srv.URL, &map[string]any{})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "server error: HTTP 503") {
		t.Fatalf("got %v", err)
	}
}
