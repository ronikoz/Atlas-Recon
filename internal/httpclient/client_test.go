package httpclient

import (
	"context"
	"net/http"
	"net/http/httptest"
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
