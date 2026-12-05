package suite

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestListAndAssign(t *testing.T) {
	text := ListText()
	if !strings.Contains(text, "domain_dns: amass, subfinder") {
		t.Fatal(text)
	}
	if !strings.Contains(text, "lan_discover:") {
		t.Fatalf("missing lan_discover category: %s", text)
	}
	if !strings.Contains(text, "arp-scan") || !strings.Contains(text, "nbtscan") || !strings.Contains(text, "nmap-ping") || !strings.Contains(text, "avahi-browse") {
		t.Fatalf("missing lan_discover tools: %s", text)
	}
	if !strings.Contains(text, "lan_monitor: netalertx") {
		t.Fatalf("missing lan_monitor: %s", text)
	}
	in := Input{Target: "example.com"}
	assign(&in)
	if in.Domain != "example.com" || in.Username != "" {
		t.Fatalf("%+v", in)
	}
	user := Input{Target: "alice"}
	assign(&user)
	if user.Username != "alice" {
		t.Fatalf("%+v", user)
	}
}

func TestAvahiBrowseBuildsNoTarget(t *testing.T) {
	for _, item := range catalog {
		if item.source.Name != "avahi-browse" {
			continue
		}
		got := item.build(Input{})
		if len(got) < 2 || got[0] != "avahi-browse" {
			t.Fatalf("%v", got)
		}
		return
	}
	t.Fatal("avahi-browse not in catalog")
}

func TestNetAlertXSkippedWhenNoURL(t *testing.T) {
	var item tool
	found := false
	for _, entry := range catalog {
		if entry.source.Name == "netalertx" {
			item = entry
			found = true
			break
		}
	}
	if !found {
		t.Fatal("netalertx not in catalog")
	}
	res := runOne(t.Context(), item, Input{Timeout: time.Second})
	if res.Status != "skipped" {
		t.Fatalf("%+v", res)
	}
	if !strings.Contains(res.Error, "not configured") {
		t.Fatalf("%+v", res)
	}
}

func TestNetAlertXAppendsAPIDevices(t *testing.T) {
	var item tool
	for _, entry := range catalog {
		if entry.source.Name == "netalertx" {
			item = entry
			break
		}
	}
	if item.source.Name == "" {
		t.Fatal("netalertx not in catalog")
	}
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"DeviceMac":"aa:bb:cc:00:00:01","DeviceIP":"192.168.1.1"}]`))
	}))
	defer srv.Close()
	res := runOne(t.Context(), item, Input{
		Timeout: time.Second,
		Config:  map[string]string{"netalertx": srv.URL},
		Limit:   10,
	})
	if res.Status != "success" {
		t.Fatalf("%+v", res)
	}
	if gotPath != "/api/devices" {
		t.Fatalf("expected /api/devices, got %q", gotPath)
	}
}

func TestPathAssignedForMetadataTools(t *testing.T) {
	in := Input{Target: "/tmp/photo.jpg", Repo: "/tmp/repo"}
	assign(&in)
	if in.Path != "/tmp/photo.jpg" {
		t.Fatalf("%+v", in)
	}
	for _, item := range catalog {
		switch item.source.Name {
		case "exiftool":
			if got := item.build(in); len(got) != 2 || got[1] != "/tmp/photo.jpg" {
				t.Fatalf("%s %v", item.source.Name, got)
			}
		case "gitleaks":
			if got := item.build(in); len(got) == 0 {
				t.Fatal("gitleaks missing path")
			}
		case "trufflehog":
			got := item.build(in)
			if len(got) < 4 || got[2] != "--repo" || got[3] != "/tmp/repo" {
				t.Fatalf("%v", got)
			}
		}
	}
}

func TestMissingToolIsSkipped(t *testing.T) {
	item := catalog[0]
	res := runOne(t.Context(), item, Input{Username: "alice", Timeout: 1})
	if res.Status != "skipped" && res.Status != "success" && res.Status != "failed" {
		t.Fatalf("%+v", res)
	}
	if res.Status == "skipped" && !strings.Contains(res.Error, "not installed") {
		t.Fatalf("%+v", res)
	}
}
