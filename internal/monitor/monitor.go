// Package monitor runs continuous LAN discovery with inventory diffing and alerts.
package monitor

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/crawl"
	"github.com/ronikoz/atlas-recon/internal/graph"
	"github.com/ronikoz/atlas-recon/internal/webhook"
)

// Options configures the monitor loop.
type Options struct {
	CIDRs         []*net.IPNet
	Ports         []int
	Interval      time.Duration
	Concurrency   int
	Timeout       time.Duration
	WebhookURL    string
	WebhookFormat string
	WebhookSecret string
	IPv6          bool
	AlertOn       AlertConfig
	Progress      func(string)
	// DiscoverFunc overrides crawl discovery (tests). When nil, uses crawl.RunDiscoveryWithOptions.
	DiscoverFunc func(ctx context.Context, cidr *net.IPNet) ([]crawl.HostResult, error)
}

// AlertConfig selects which event types to emit.
type AlertConfig struct {
	NewDevice     bool
	DeviceOffline bool
	NewPort       bool
	DuplicateMAC  bool
}

// Run starts the monitor loop. Blocks until ctx is cancelled.
func Run(ctx context.Context, store *graph.Store, opts Options) error {
	if store == nil {
		return errors.New("store is nil")
	}
	if len(opts.CIDRs) == 0 {
		return errors.New("no CIDRs configured")
	}
	if len(opts.Ports) == 0 {
		return errors.New("no ports configured")
	}
	if opts.Interval <= 0 {
		opts.Interval = 60 * time.Second
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 50
	}
	prevPorts := map[string]map[int]struct{}{}
	// prevDupes maps MAC → sorted unique IP membership string; suppress until change.
	prevDupes := map[string]string{}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		summary, err := tick(ctx, store, opts, prevPorts, prevDupes)
		if err != nil && opts.Progress != nil {
			opts.Progress("monitor error: " + err.Error())
		} else if opts.Progress != nil {
			opts.Progress(summary)
		}
		timer := time.NewTimer(opts.Interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func tick(ctx context.Context, store *graph.Store, opts Options, prevPorts map[string]map[int]struct{}, prevDupes map[string]string) (string, error) {
	var allHosts []crawl.HostResult
	scanID := fmt.Sprintf("mon-%d", time.Now().UnixNano())
	for _, cidr := range opts.CIDRs {
		hosts, err := discoverHosts(ctx, opts, cidr)
		if err != nil {
			return "", err
		}
		allHosts = append(allHosts, hosts...)
	}

	seenMACs := map[string]bool{}
	newDevices := 0
	newPorts := 0
	dupes := 0
	events := 0
	macToIPs := map[string][]string{}

	for _, host := range allHosts {
		if host.MAC == "" {
			continue
		}
		seenMACs[host.MAC] = true
		macToIPs[host.MAC] = append(macToIPs[host.MAC], host.IP)

		_, err := store.GetDevice(host.MAC)
		isNew := errors.Is(err, sql.ErrNoRows)
		ipv6 := ""
		if len(host.IPv6Addresses) > 0 {
			ipv6 = host.IPv6Addresses[0]
		}
		if err := store.UpsertDevice(graph.DeviceRecord{
			MAC:        host.MAC,
			IP:         host.IP,
			IPv6:       ipv6,
			Hostname:   host.Hostname,
			Vendor:     host.Vendor,
			DeviceType: host.DeviceType,
			Status:     "online",
			LastSeen:   time.Now().UTC(),
		}); err != nil {
			return "", err
		}
		if isNew && opts.AlertOn.NewDevice {
			ev := graph.EventRecord{
				EventType: "new_device",
				DeviceMAC: host.MAC,
				DeviceIP:  host.IP,
				Hostname:  host.Hostname,
				Detail:    host.Vendor,
				ScanID:    scanID,
			}
			if err := store.LogEvent(ev); err != nil {
				return "", err
			}
			_ = sendWebhook(ctx, opts, ev)
			newDevices++
			events++
		}

		portSet := map[int]struct{}{}
		for _, p := range host.OpenPorts {
			portSet[p.Port] = struct{}{}
		}
		if opts.AlertOn.NewPort {
			if prev, ok := prevPorts[host.MAC]; ok {
				for port := range portSet {
					if _, existed := prev[port]; !existed {
						ev := graph.EventRecord{
							EventType: "new_port",
							DeviceMAC: host.MAC,
							DeviceIP:  host.IP,
							Hostname:  host.Hostname,
							Detail:    fmt.Sprintf("port %d", port),
							ScanID:    scanID,
						}
						if err := store.LogEvent(ev); err != nil {
							return "", err
						}
						_ = sendWebhook(ctx, opts, ev)
						newPorts++
						events++
					}
				}
			}
		}
		prevPorts[host.MAC] = portSet
	}

	offlineCount := 0
	if opts.AlertOn.DeviceOffline {
		offline, err := store.MarkDevicesOffline(seenMACs, 3*opts.Interval)
		if err != nil {
			return "", err
		}
		for _, mac := range offline {
			d, _ := store.GetDevice(mac)
			ev := graph.EventRecord{
				EventType: "device_offline",
				DeviceMAC: mac,
				DeviceIP:  d.IP,
				Hostname:  d.Hostname,
				Detail:    "not seen in recent scans",
				ScanID:    scanID,
			}
			if err := store.LogEvent(ev); err != nil {
				return "", err
			}
			_ = sendWebhook(ctx, opts, ev)
			offlineCount++
			events++
		}
	}

	if opts.AlertOn.DuplicateMAC {
		seenDupes := map[string]bool{}
		for mac, ips := range macToIPs {
			uniq := uniqueStrings(ips)
			sort.Strings(uniq)
			if len(uniq) < 2 {
				delete(prevDupes, mac)
				continue
			}
			seenDupes[mac] = true
			membership := strings.Join(uniq, ",")
			if prev, ok := prevDupes[mac]; ok && prev == membership {
				continue // same membership; suppress re-fire
			}
			prevDupes[mac] = membership
			ev := graph.EventRecord{
				EventType: "duplicate_mac",
				DeviceMAC: mac,
				DeviceIP:  uniq[0],
				Detail:    "IPs: " + membership,
				ScanID:    scanID,
			}
			if err := store.LogEvent(ev); err != nil {
				return "", err
			}
			_ = sendWebhook(ctx, opts, ev)
			dupes++
			events++
		}
		for mac := range prevDupes {
			if !seenDupes[mac] {
				delete(prevDupes, mac)
			}
		}
	}

	return fmt.Sprintf("Scan complete: %d hosts, %d new devices, %d offline, %d new ports, %d duplicate MACs, %d events",
		len(allHosts), newDevices, offlineCount, newPorts, dupes, events), nil
}

func discoverHosts(ctx context.Context, opts Options, cidr *net.IPNet) ([]crawl.HostResult, error) {
	if opts.DiscoverFunc != nil {
		return opts.DiscoverFunc(ctx, cidr)
	}
	found, err := crawl.RunDiscoveryWithOptions(ctx, cidr, opts.Ports, 0, opts.Concurrency, opts.Timeout, nil, crawl.DiscoveryOptions{IPv6: opts.IPv6})
	if err != nil {
		return nil, err
	}
	return found.Hosts, nil
}

func sendWebhook(ctx context.Context, opts Options, ev graph.EventRecord) error {
	return webhook.SendWith(ctx, webhook.Options{
		URL:    opts.WebhookURL,
		Format: opts.WebhookFormat,
		Secret: opts.WebhookSecret,
	}, ev)
}

func uniqueStrings(in []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
