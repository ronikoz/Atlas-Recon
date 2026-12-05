package oui

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestLookupApple(t *testing.T) {
	name := Lookup("00:17:F2:AA:BB:CC")
	if !strings.Contains(strings.ToLower(name), "apple") {
		t.Fatalf("expected Apple vendor, got %q", name)
	}
}

func TestLookupCisco(t *testing.T) {
	name := Lookup("00:00:0C:AA:BB:CC")
	if !strings.Contains(strings.ToLower(name), "cisco") {
		t.Fatalf("expected Cisco vendor, got %q", name)
	}
}

func TestLookupUnknown(t *testing.T) {
	if got := Lookup("FF:EE:DD:AA:BB:CC"); got != "" {
		t.Fatalf("expected empty for unknown prefix, got %q", got)
	}
}

func TestNormalize(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"00:17:F2:AA:BB:CC", "0017F2"},
		{"00-17-F2-AA-BB-CC", "0017F2"},
		{"0017.f2aa.bbcc", "0017F2"},
		{"0017f2aabbcc", "0017F2"},
		{"aa:bb:cc", "AABBCC"},
		{"short", ""},
		{"GG:HH:II:00:00:00", ""},
	}
	for _, tc := range cases {
		if got := normalize(tc.in); got != tc.want {
			t.Errorf("normalize(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
}

func TestLoadIdempotent(t *testing.T) {
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- Load()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if Count() == 0 {
		t.Fatal("expected non-zero OUI entries after Load")
	}
}

func TestLoadFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.csv")
	content := "AA-BB-CC,Test Vendor LLC\n11-22-33,Other Corp\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := LoadFromFile(path); err != nil {
		t.Fatal(err)
	}
	if got := Lookup("AA:BB:CC:00:11:22"); got != "Test Vendor LLC" {
		t.Fatalf("custom lookup got %q", got)
	}
	if got := Lookup("11-22-33-44-55-66"); got != "Other Corp" {
		t.Fatalf("custom lookup got %q", got)
	}
}
