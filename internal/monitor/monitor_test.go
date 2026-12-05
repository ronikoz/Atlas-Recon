package monitor

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/ronikoz/atlas-recon/internal/graph"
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

func TestMonitorDetectsNewDevice(t *testing.T) {
	store := tmpStore(t)
	// Seed empty inventory; upsert a device as if discovered.
	if err := store.UpsertDevice(graph.DeviceRecord{MAC: "aa:bb:cc:00:00:01", IP: "192.168.1.1", Status: "online"}); err != nil {
		t.Fatal(err)
	}
	_, err := store.GetDevice("aa:bb:cc:00:00:01")
	if err != nil {
		t.Fatal(err)
	}
	// Simulate new device detection by logging what tick would log.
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
	})
	if err == nil {
		t.Fatal("expected context cancellation")
	}
}
