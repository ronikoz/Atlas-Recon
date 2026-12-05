package netalertx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/ronikoz/atlas-recon/internal/graph"
)

func mockPayload() []map[string]any {
	return []map[string]any{
		{
			"DeviceMac":               "aa:bb:cc:dd:ee:01",
			"DeviceIP":                "192.168.1.10",
			"Devicename":              "laptop",
			"DeviceCustomName":        "Work Laptop",
			"DeviceVendor":            "Apple, Inc.",
			"Networkid":               "home",
			"DateTimeFirstConnection": "2025-01-01T10:00:00Z",
			"DateTimeLastConnection":  "2025-12-05T12:00:00Z",
			"DeviceStatus":            "Connected",
		},
		{
			"DeviceMac":    "aa:bb:cc:dd:ee:02",
			"DeviceIP":     "192.168.1.20",
			"Devicename":   "printer",
			"DeviceVendor": "HP",
			"DeviceStatus": "Disconnected",
		},
	}
}

func TestFetchNetAlertXDevices(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/devices" {
			t.Errorf("path=%s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(mockPayload())
	}))
	defer srv.Close()

	devices, err := FetchDevices(context.Background(), srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 2 {
		t.Fatalf("got %d devices", len(devices))
	}
	d := devices[0]
	if d.MAC != "aa:bb:cc:dd:ee:01" || d.IP != "192.168.1.10" || d.CustomName != "Work Laptop" {
		t.Fatalf("%+v", d)
	}
	if d.Vendor != "Apple, Inc." || d.CustomGroup != "home" || d.Status != "online" {
		t.Fatalf("%+v", d)
	}
	if devices[1].Status != "offline" {
		t.Fatalf("%+v", devices[1])
	}
}

func TestFetchNetAlertXDevicesAuth(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode([]map[string]any{})
	}))
	defer srv.Close()
	if _, err := FetchDevices(context.Background(), srv.URL, "secret-key"); err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer secret-key" {
		t.Fatalf("auth=%q", gotAuth)
	}
}

func TestFetchNetAlertXDevices404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	_, err := FetchDevices(context.Background(), srv.URL, "")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestImportMergesWithExisting(t *testing.T) {
	f, err := os.CreateTemp("", "atlas-netalertx-*.db")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	_ = f.Close()
	t.Cleanup(func() { _ = os.Remove(path) })
	store, err := graph.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.UpsertDevice(graph.DeviceRecord{
		MAC:        "aa:bb:cc:dd:ee:01",
		IP:         "192.168.1.10",
		CustomName: "Local Nickname",
		Status:     "online",
	}); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(mockPayload())
	}))
	defer srv.Close()

	devices, err := FetchDevices(context.Background(), srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range devices {
		if err := store.UpsertDevice(d); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.GetDevice("aa:bb:cc:dd:ee:01")
	if err != nil {
		t.Fatal(err)
	}
	if got.CustomName != "Local Nickname" {
		t.Fatalf("custom_name overwritten: %+v", got)
	}
	if got.Vendor != "Apple, Inc." {
		t.Fatalf("vendor not updated: %+v", got)
	}
}
