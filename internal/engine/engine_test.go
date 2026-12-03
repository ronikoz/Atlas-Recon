package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ronikoz/atlas-recon/internal/config"
)

func TestApplyArgsAndPhone(t *testing.T) {
	req := Request{Command: "phone", Target: "+14155552671"}
	ApplyArgs(&req, []string{"--limit", "3", "--local", "--ports", "80,443"})
	if req.Limit != 3 || !req.Local || req.Ports != "80,443" {
		t.Fatalf("%+v", req)
	}
	out, err := Execute(context.Background(), req, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Text, "+14155552671") {
		t.Fatal(out.Text)
	}
}

func TestScanLocal(t *testing.T) {
	cfg := config.Default()
	cfg.Storage.Enabled = false
	out, err := Execute(context.Background(), Request{
		Command: "scan",
		Target:  "127.0.0.1",
		Ports:   "1",
		Timeout: 2 * time.Second,
		Config:  cfg,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.Text, "Scan Results") {
		t.Fatal(out.Text)
	}
}

func TestSuitePathArgs(t *testing.T) {
	req := Request{Command: "osint suite", Target: "/tmp/photo.jpg"}
	ApplyArgs(&req, []string{"--category", "metadata", "--path", "/tmp/photo.jpg", "--repo", "/tmp/repo"})
	if req.Category != "metadata" || req.Path != "/tmp/photo.jpg" || req.Repo != "/tmp/repo" {
		t.Fatalf("%+v", req)
	}
	cfg := config.Default()
	cfg.Storage.Enabled = false
	req.Config = cfg
	req.Timeout = 2 * time.Second
	out, err := Execute(context.Background(), req, nil)
	if err != nil && !strings.Contains(err.Error(), "exiftool") {
		t.Fatal(err)
	}
	if strings.Contains(out.Text, "provide a category") || strings.Contains(out.Text, "missing required input") {
		t.Fatal(out.Text)
	}
}

func TestUnknownCommand(t *testing.T) {
	_, err := Execute(context.Background(), Request{Command: "nope"}, nil)
	if err == nil {
		t.Fatal("expected error")
	}
}
