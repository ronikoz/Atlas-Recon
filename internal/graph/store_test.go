package graph

import (
	"database/sql"
	"errors"
	"os"
	"testing"
	"time"
)

func tmpGraphStore(t *testing.T) *Store {
	t.Helper()
	f, err := os.CreateTemp("", "atlas-recon-graph-*.db")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	_ = f.Close()
	t.Cleanup(func() { _ = os.Remove(path) })
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func sampleScan() *ScanNode {
	return &ScanNode{
		ID:        "scan-1",
		CIDRs:     []string{"127.0.0.1/32"},
		StartedAt: time.Date(2026, 5, 30, 10, 0, 0, 0, time.UTC),
		EndedAt:   time.Date(2026, 5, 30, 10, 0, 1, 0, time.UTC),
		Hosts: []HostNode{
			{
				IP:   "127.0.0.1",
				CIDR: "127.0.0.1/32",
				OpenPorts: []PortNode{
					{Port: 8080, State: "open", Service: "HTTP-ALT"},
				},
				Services: []ServiceNode{
					{HostIP: "127.0.0.1", Port: 8080, Scheme: "http", Protocol: "http", StatusCode: 200, Title: "Local"},
				},
			},
		},
		Pages: []PageNode{
			{URL: "http://127.0.0.1:8080/", ServiceKey: "127.0.0.1:8080/http", StatusCode: 200, Title: "Local", ContentType: "text/html", Depth: 0},
		},
		Links: []LinkEdge{
			{FromURL: "http://127.0.0.1:8080/", ToURL: "http://127.0.0.1:8080/about"},
		},
	}
}

func TestSaveAndRetrieveScan(t *testing.T) {
	store := tmpGraphStore(t)
	if err := store.SaveScan(sampleScan()); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadScan("scan-1")
	if err != nil {
		t.Fatal(err)
	}
	if loaded.ID != "scan-1" {
		t.Fatalf("expected scan-1, got %s", loaded.ID)
	}
	if len(loaded.Hosts) != 1 || loaded.Hosts[0].IP != "127.0.0.1" {
		t.Fatalf("unexpected hosts: %+v", loaded.Hosts)
	}
}

func TestSaveHostDedup(t *testing.T) {
	store := tmpGraphStore(t)
	scan := sampleScan()
	if err := store.SaveScan(scan); err != nil {
		t.Fatal(err)
	}
	scan.Hosts[0].OpenPorts = append(scan.Hosts[0].OpenPorts, PortNode{Port: 9090, State: "open", Service: "Unknown"})
	if err := store.SaveScan(scan); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadScan("scan-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Hosts) != 1 {
		t.Fatalf("expected deduped host, got %d", len(loaded.Hosts))
	}
	if len(loaded.Hosts[0].OpenPorts) != 2 {
		t.Fatalf("expected updated open ports, got %+v", loaded.Hosts[0].OpenPorts)
	}
}

func TestHostServiceRelation(t *testing.T) {
	store := tmpGraphStore(t)
	if err := store.SaveScan(sampleScan()); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadLatestScan()
	if err != nil {
		t.Fatal(err)
	}
	services := loaded.Hosts[0].Services
	if len(services) != 1 {
		t.Fatalf("expected 1 service, got %d", len(services))
	}
	if services[0].HostIP != loaded.Hosts[0].IP || services[0].Port != 8080 {
		t.Fatalf("service relation mismatch: %+v", services[0])
	}
}

func TestPageLinkGraph(t *testing.T) {
	store := tmpGraphStore(t)
	if err := store.SaveScan(sampleScan()); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadScan("scan-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Pages) != 1 {
		t.Fatalf("expected 1 page, got %d", len(loaded.Pages))
	}
	if len(loaded.Links) != 1 || loaded.Links[0].ToURL == "" {
		t.Fatalf("expected link edge, got %+v", loaded.Links)
	}
}

func TestHostNodeMACRoundtrip(t *testing.T) {
	store := tmpGraphStore(t)
	scan := sampleScan()
	scan.Hosts[0].MAC = "aa:bb:cc:dd:ee:ff"
	scan.Hosts[0].Vendor = "Apple, Inc."
	scan.Hosts[0].Hostname = "macbook.local"
	scan.Hosts[0].IPv6Addresses = []string{"fe80::1"}
	scan.Hosts[0].DeviceType = "computer"
	if err := store.SaveScan(scan); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LoadScan("scan-1")
	if err != nil {
		t.Fatal(err)
	}
	h := loaded.Hosts[0]
	if h.MAC != "aa:bb:cc:dd:ee:ff" || h.Vendor != "Apple, Inc." || h.Hostname != "macbook.local" {
		t.Fatalf("mac/vendor/hostname mismatch: %+v", h)
	}
	if len(h.IPv6Addresses) != 1 || h.IPv6Addresses[0] != "fe80::1" {
		t.Fatalf("ipv6 mismatch: %+v", h.IPv6Addresses)
	}
	if h.DeviceType != "computer" {
		t.Fatalf("device_type=%q", h.DeviceType)
	}
}

func TestUpsertDeviceNew(t *testing.T) {
	store := tmpGraphStore(t)
	if err := store.UpsertDevice(DeviceRecord{
		MAC: "aa:bb:cc:dd:ee:ff", IP: "192.168.1.10", DeviceType: "computer", Status: "online",
	}); err != nil {
		t.Fatal(err)
	}
	d, err := store.GetDevice("aa:bb:cc:dd:ee:ff")
	if err != nil {
		t.Fatal(err)
	}
	if d.FirstSeen.IsZero() || d.Status != "online" {
		t.Fatalf("unexpected device: %+v", d)
	}
}

func TestUpsertDeviceUpdate(t *testing.T) {
	store := tmpGraphStore(t)
	if err := store.UpsertDevice(DeviceRecord{MAC: "11:22:33:44:55:66", IP: "10.0.0.1", Status: "online"}); err != nil {
		t.Fatal(err)
	}
	first, err := store.GetDevice("11:22:33:44:55:66")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	if err := store.UpsertDevice(DeviceRecord{MAC: "11:22:33:44:55:66", IP: "10.0.0.2", Status: "online"}); err != nil {
		t.Fatal(err)
	}
	second, err := store.GetDevice("11:22:33:44:55:66")
	if err != nil {
		t.Fatal(err)
	}
	if !second.FirstSeen.Equal(first.FirstSeen) {
		t.Fatalf("first_seen changed: %v -> %v", first.FirstSeen, second.FirstSeen)
	}
	if !second.LastSeen.After(first.LastSeen) && !second.LastSeen.Equal(first.LastSeen) {
		t.Fatalf("last_seen should update")
	}
	if second.IP != "10.0.0.2" {
		t.Fatalf("ip=%q", second.IP)
	}
}

func TestListDevices(t *testing.T) {
	store := tmpGraphStore(t)
	ips := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	for i, mac := range []string{"aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02", "aa:aa:aa:aa:aa:03"} {
		if err := store.UpsertDevice(DeviceRecord{MAC: mac, IP: ips[i], Status: "online"}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := store.ListDevices()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Fatalf("expected 3 devices, got %d", len(list))
	}
}

func TestMarkDevicesOffline(t *testing.T) {
	store := tmpGraphStore(t)
	for _, mac := range []string{"bb:bb:bb:bb:bb:01", "bb:bb:bb:bb:bb:02", "bb:bb:bb:bb:bb:03"} {
		if err := store.UpsertDevice(DeviceRecord{
			MAC: mac, IP: "10.0.0.1", Status: "online", LastSeen: time.Now().UTC().Add(-10 * time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{"bb:bb:bb:bb:bb:01": true, "bb:bb:bb:bb:bb:02": true}
	offline, err := store.MarkDevicesOffline(seen, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(offline) != 1 || offline[0] != "bb:bb:bb:bb:bb:03" {
		t.Fatalf("unexpected offline: %+v", offline)
	}
	d, err := store.GetDevice("bb:bb:bb:bb:bb:03")
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != "offline" {
		t.Fatalf("status=%q", d.Status)
	}
}

func TestGetDeviceNotFound(t *testing.T) {
	store := tmpGraphStore(t)
	_, err := store.GetDevice("ff:ff:ff:ff:ff:ff")
	if !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected sql.ErrNoRows, got %v", err)
	}
}

func TestLogEvent(t *testing.T) {
	store := tmpGraphStore(t)
	if err := store.LogEvent(EventRecord{EventType: "new_device", DeviceMAC: "aa:bb:cc:dd:ee:ff", DeviceIP: "1.2.3.4"}); err != nil {
		t.Fatal(err)
	}
	events, err := store.ListEvents(10, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventType != "new_device" {
		t.Fatalf("unexpected events: %+v", events)
	}
}

func TestListEventsFilter(t *testing.T) {
	store := tmpGraphStore(t)
	for _, typ := range []string{"new_device", "device_offline", "new_port"} {
		if err := store.LogEvent(EventRecord{EventType: typ, DeviceMAC: "aa:bb:cc:dd:ee:ff"}); err != nil {
			t.Fatal(err)
		}
	}
	events, err := store.ListEventsFiltered(10, time.Time{}, "new_port")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventType != "new_port" {
		t.Fatalf("unexpected filter result: %+v", events)
	}
}
