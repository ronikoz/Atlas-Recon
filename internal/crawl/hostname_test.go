package crawl

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestResolveHostnamePTR(t *testing.T) {
	orig := lookupAddr
	defer func() { lookupAddr = orig }()
	lookupAddr = func(ip string) ([]string, error) {
		if ip != "192.168.1.1" {
			t.Fatalf("unexpected ip %s", ip)
		}
		return []string{"router.local."}, nil
	}
	origLook := hostnameLookPath
	defer func() { hostnameLookPath = origLook }()
	hostnameLookPath = func(string) (string, error) { return "", errors.New("skip") }

	got := ResolveHostname(context.Background(), "192.168.1.1")
	if got != "router.local" {
		t.Fatalf("got %q", got)
	}
}

func TestResolveHostnameFallback(t *testing.T) {
	orig := lookupAddr
	defer func() { lookupAddr = orig }()
	lookupAddr = func(string) ([]string, error) { return nil, nil }
	origLook := hostnameLookPath
	defer func() { hostnameLookPath = origLook }()
	hostnameLookPath = func(string) (string, error) { return "", errors.New("missing") }

	got := ResolveHostname(context.Background(), "10.0.0.5")
	if got != "" {
		t.Fatalf("expected empty, got %q", got)
	}
}

func TestResolveHostnameTimeout(t *testing.T) {
	orig := lookupAddr
	defer func() { lookupAddr = orig }()
	lookupAddr = func(string) ([]string, error) {
		time.Sleep(3 * time.Second)
		return []string{"too-late.local."}, nil
	}
	origLook := hostnameLookPath
	defer func() { hostnameLookPath = origLook }()
	hostnameLookPath = func(string) (string, error) { return "", errors.New("missing") }

	start := time.Now()
	got := ResolveHostname(context.Background(), "10.0.0.8")
	elapsed := time.Since(start)
	if got != "" {
		t.Fatalf("expected empty on timeout, got %q", got)
	}
	if elapsed > 2500*time.Millisecond {
		t.Fatalf("expected timeout near 2s, took %s", elapsed)
	}
}
