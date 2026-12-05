package monitor

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/ronikoz/atlas-recon/internal/crawl"
	"github.com/ronikoz/atlas-recon/internal/graph"
	"github.com/ronikoz/atlas-recon/internal/scanner"
)

func tmpStore(t *testing.T) *graph.Store {
	t.Helper()
	f, err := os.CreateTemp("", "atlas-monitor-*.db")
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
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func testCIDR(t *testing.T) *net.IPNet {
	t.Helper()
	_, cidr, err := net.ParseCIDR("192.168.1.0/24")
	if err != nil {
		t.Fatal(err)
	}
	return cidr
}

func stubHosts(hosts []crawl.HostResult) func(context.Context, *net.IPNet) ([]crawl.HostResult, error) {
	return func(context.Context, *net.IPNet) ([]crawl.HostResult, error) {
		out := make([]crawl.HostResult, len(hosts))
		copy(out, hosts)
		return out, nil
	}
}

func countEvents(t *testing.T, store *graph.Store, typ string) int {
	t.Helper()
	events, err := store.ListEventsFiltered(100, time.Time{}, typ)
	if err != nil {
		t.Fatal(err)
	}
	return len(events)
}

func TestTickNewDevice(t *testing.T) {
	store := tmpStore(t)
	opts := Options{
		CIDRs:    []*net.IPNet{testCIDR(t)},
		Ports:    []int{80},
		Interval: time.Minute,
		AlertOn:  AlertConfig{NewDevice: true},
		DiscoverFunc: stubHosts([]crawl.HostResult{{
			IP: "192.168.1.10", MAC: "aa:bb:cc:00:00:01", Hostname: "alpha",
			OpenPorts: []scanner.PortResult{{Port: 80, State: "open"}},
		}}),
	}
	prevPorts := map[string]map[int]struct{}{}
	prevDupes := map[string]string{}
	summary, err := tick(context.Background(), store, opts, prevPorts, prevDupes)
	if err != nil {
		t.Fatal(err)
	}
	if countEvents(t, store, "new_device") != 1 {
		t.Fatalf("expected 1 new_device, summary=%q", summary)
	}
	// Second tick with same host: not new.
	if _, err := tick(context.Background(), store, opts, prevPorts, prevDupes); err != nil {
		t.Fatal(err)
	}
	if countEvents(t, store, "new_device") != 1 {
		t.Fatal("new_device should not re-fire for known device")
	}
}

func TestTickOfflineDevice(t *testing.T) {
	store := tmpStore(t)
	if err := store.UpsertDevice(graph.DeviceRecord{
		MAC: "aa:bb:cc:00:00:03", IP: "192.168.1.3", Status: "online",
		LastSeen: time.Now().UTC().Add(-10 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	opts := Options{
		CIDRs:    []*net.IPNet{testCIDR(t)},
		Ports:    []int{80},
		Interval: time.Minute, // MarkDevicesOffline uses 3*interval
		AlertOn:  AlertConfig{DeviceOffline: true},
		DiscoverFunc: stubHosts(nil),
	}
	summary, err := tick(context.Background(), store, opts, map[string]map[int]struct{}{}, map[string]string{})
	if err != nil {
		t.Fatal(err)
	}
	if countEvents(t, store, "device_offline") != 1 {
		t.Fatalf("expected 1 device_offline, summary=%q", summary)
	}
}

func TestTickNewPort(t *testing.T) {
	store := tmpStore(t)
	mac := "aa:bb:cc:00:00:04"
	opts := Options{
		CIDRs:   []*net.IPNet{testCIDR(t)},
		Ports:   []int{80, 443},
		AlertOn: AlertConfig{NewPort: true},
	}
	prevPorts := map[string]map[int]struct{}{}
	prevDupes := map[string]string{}

	opts.DiscoverFunc = stubHosts([]crawl.HostResult{{
		IP: "192.168.1.4", MAC: mac,
		OpenPorts: []scanner.PortResult{{Port: 80, State: "open"}},
	}})
	if _, err := tick(context.Background(), store, opts, prevPorts, prevDupes); err != nil {
		t.Fatal(err)
	}
	if countEvents(t, store, "new_port") != 0 {
		t.Fatal("first sighting should seed ports without new_port events")
	}

	opts.DiscoverFunc = stubHosts([]crawl.HostResult{{
		IP: "192.168.1.4", MAC: mac,
		OpenPorts: []scanner.PortResult{
			{Port: 80, State: "open"},
			{Port: 443, State: "open"},
		},
	}})
	summary, err := tick(context.Background(), store, opts, prevPorts, prevDupes)
	if err != nil {
		t.Fatal(err)
	}
	if countEvents(t, store, "new_port") != 1 {
		t.Fatalf("expected 1 new_port, summary=%q", summary)
	}
}

func TestTickDuplicateMACNoSpam(t *testing.T) {
	store := tmpStore(t)
	mac := "aa:bb:cc:dd:ee:ff"
	opts := Options{
		CIDRs:   []*net.IPNet{testCIDR(t)},
		Ports:   []int{80},
		AlertOn: AlertConfig{DuplicateMAC: true},
		DiscoverFunc: stubHosts([]crawl.HostResult{
			{IP: "192.168.1.10", MAC: mac, OpenPorts: []scanner.PortResult{{Port: 80, State: "open"}}},
			{IP: "192.168.1.11", MAC: mac, OpenPorts: []scanner.PortResult{{Port: 80, State: "open"}}},
		}),
	}
	prevPorts := map[string]map[int]struct{}{}
	prevDupes := map[string]string{}

	if _, err := tick(context.Background(), store, opts, prevPorts, prevDupes); err != nil {
		t.Fatal(err)
	}
	if countEvents(t, store, "duplicate_mac") != 1 {
		t.Fatal("expected first duplicate_mac event")
	}
	// Same membership on next tick: suppressed.
	if _, err := tick(context.Background(), store, opts, prevPorts, prevDupes); err != nil {
		t.Fatal(err)
	}
	if countEvents(t, store, "duplicate_mac") != 1 {
		t.Fatal("duplicate_mac should not re-fire every tick")
	}
	// Membership change: re-fire.
	opts.DiscoverFunc = stubHosts([]crawl.HostResult{
		{IP: "192.168.1.10", MAC: mac, OpenPorts: []scanner.PortResult{{Port: 80, State: "open"}}},
		{IP: "192.168.1.11", MAC: mac, OpenPorts: []scanner.PortResult{{Port: 80, State: "open"}}},
		{IP: "192.168.1.12", MAC: mac, OpenPorts: []scanner.PortResult{{Port: 80, State: "open"}}},
	})
	if _, err := tick(context.Background(), store, opts, prevPorts, prevDupes); err != nil {
		t.Fatal(err)
	}
	if countEvents(t, store, "duplicate_mac") != 2 {
		t.Fatal("expected re-fire after membership change")
	}
}

func TestMonitorDetectsNewDevice(t *testing.T) {
	store := tmpStore(t)
	if err := store.UpsertDevice(graph.DeviceRecord{MAC: "aa:bb:cc:00:00:01", IP: "192.168.1.1", Status: "online"}); err != nil {
		t.Fatal(err)
	}
	_, err := store.GetDevice("aa:bb:cc:00:00:01")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LogEvent(graph.EventRecord{EventType: "new_device", DeviceMAC: "aa:bb:cc:00:00:02", DeviceIP: "192.168.1.2"}); err != nil {
		t.Fatal(err)
	}
	events, err := store.ListEventsFiltered(10, time.Time{}, "new_device")
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 new_device event, got %d", len(events))
	}
}

func TestMonitorDetectsOfflineDevice(t *testing.T) {
	store := tmpStore(t)
	if err := store.UpsertDevice(graph.DeviceRecord{
		MAC: "aa:bb:cc:00:00:03", IP: "192.168.1.3", Status: "online",
		LastSeen: time.Now().UTC().Add(-10 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	offline, err := store.MarkDevicesOffline(map[string]bool{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if len(offline) != 1 {
		t.Fatalf("expected 1 offline, got %v", offline)
	}
	if err := store.LogEvent(graph.EventRecord{EventType: "device_offline", DeviceMAC: offline[0]}); err != nil {
		t.Fatal(err)
	}
	events, err := store.ListEventsFiltered(5, time.Time{}, "device_offline")
	if err != nil || len(events) != 1 {
		t.Fatalf("events=%v err=%v", events, err)
	}
}

func TestMonitorDetectsNewPort(t *testing.T) {
	store := tmpStore(t)
	if err := store.LogEvent(graph.EventRecord{
		EventType: "new_port", DeviceMAC: "aa:bb:cc:00:00:04", Detail: "port 443",
	}); err != nil {
		t.Fatal(err)
	}
	events, err := store.ListEventsFiltered(5, time.Time{}, "new_port")
	if err != nil || len(events) != 1 || events[0].Detail != "port 443" {
		t.Fatalf("unexpected: %+v err=%v", events, err)
	}
}

func TestRunRequiresCIDRs(t *testing.T) {
	store := tmpStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := Run(ctx, store, Options{Ports: []int{80}})
	if err == nil {
		t.Fatal("expected error for missing CIDRs")
	}
}

func TestRunCancel(t *testing.T) {
	store := tmpStore(t)
	_, cidr, err := net.ParseCIDR("127.0.0.1/32")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	err = Run(ctx, store, Options{
		CIDRs:    []*net.IPNet{cidr},
		Ports:    []int{1},
		Interval: 50 * time.Millisecond,
		Timeout:  50 * time.Millisecond,
		IPv6:     false,
		AlertOn:  AlertConfig{NewDevice: true},
		Progress: func(string) {},
		DiscoverFunc: stubHosts(nil),
	})
	if err == nil {
		t.Fatal("expected context cancellation")
	}
}
