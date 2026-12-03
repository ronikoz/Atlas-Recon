package gui

import (
	"io"
	"net/http"
	"net/http/httptest"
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
	if !strings.Contains(string(html), "Atlas-Recon") {
		t.Fatal("missing page")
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

func TestRejectsPublicBind(t *testing.T) {
	if err := Serve(config.Default(), "0.0.0.0:1", false); err == nil {
		t.Fatal("expected loopback refusal")
	}
}
