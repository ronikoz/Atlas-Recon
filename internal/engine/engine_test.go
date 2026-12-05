package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ronikoz/atlas-recon/internal/config"
)

func TestApplyArgsFlags(t *testing.T) {
	req := Request{}
	ApplyArgs(&req, []string{"--asn", "--blocklist", "--site", "--no-ipv6", "--dnssec", "--geoip"})
	if !req.ASN || !req.Blocklist || !req.Site || !req.DNSSEC || !req.GeoIP {
		t.Fatalf("%+v", req)
	}
	if req.IPv6 == nil || *req.IPv6 {
		t.Fatalf("expected --no-ipv6, got %+v", req.IPv6)
	}
	req2 := Request{}
	ApplyArgs(&req2, []string{"--ipv6"})
	if req2.IPv6 == nil || !*req2.IPv6 {
		t.Fatalf("expected --ipv6 true")
	}
}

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

func TestCommandFieldsMatchTheForm(t *testing.T) {
	known := map[string]bool{
		"target": true, "ports": true, "types": true, "limit": true, "timeout": true,
		"engine": true, "insecure": true, "cidr": true, "local": true, "depth": true,
		"max_pages": true, "max_hosts": true, "inspect": true, "format": true,
		"radius": true, "title": true, "enrich_dns": true, "category": true,
		"source": true, "path": true, "repo": true, "nasa_key": true, "allow_external": true,
		"status": true, "since": true, "event_type": true, "interval_sec": true, "webhook_url": true,
		"url": true, "api_key": true, "dry_run": true,
		"dnssec": true, "geoip": true, "asn": true, "blocklist": true, "site": true, "ipv6": true,
	}
	seen := map[string]bool{}
	for _, cmd := range Commands() {
		if cmd.Name == "" || cmd.Group == "" || len(cmd.Fields) == 0 {
			t.Fatalf("incomplete command %+v", cmd)
		}
		if seen[cmd.Name] {
			t.Fatalf("duplicate %s", cmd.Name)
		}
		seen[cmd.Name] = true
		for _, field := range cmd.Fields {
			if !known[field] {
				t.Fatalf("%s has unknown field %s", cmd.Name, field)
			}
		}
	}
	for _, name := range []string{"scan", "phone", "osint suite", "lan map", "report"} {
		if !seen[name] {
			t.Fatalf("missing %s", name)
		}
	}
	scan := Commands()[0]
	if scan.Name != "scan" || !contains(scan.Fields, "ports") || contains(scan.Fields, "category") {
		t.Fatalf("%+v", scan)
	}
	var suite Info
	for _, cmd := range Commands() {
		if cmd.Name == "osint suite" {
			suite = cmd
		}
	}
	if !contains(suite.Fields, "category") || !contains(suite.Fields, "path") || len(suite.Categories) == 0 {
		t.Fatalf("%+v", suite)
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestUnknownCommand(t *testing.T) {
	_, err := Execute(context.Background(), Request{Command: "nope"}, nil)
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestEngineLanDefaults(t *testing.T) {
	// Zero Request fields fall back via intOr/durationOr in runDiscover/runCrawl.
	if got := intOr(0, 256); got != 256 {
		t.Fatalf("maxHosts default %d", got)
	}
	if got := intOr(0, 500); got != 500 {
		t.Fatalf("maxPages default %d", got)
	}
	if got := durationOr(0, 30*time.Second); got != 30*time.Second {
		t.Fatalf("crawl timeout default %s", got)
	}
	// Caller-provided timeouts must not be capped (historical 10s crawl cap removed).
	if got := durationOr(60*time.Second, 30*time.Second); got != 60*time.Second {
		t.Fatalf("kept timeout %s", got)
	}
}
