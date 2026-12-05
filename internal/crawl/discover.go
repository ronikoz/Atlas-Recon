package crawl

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/ronikoz/atlas-recon/internal/oui"
	"github.com/ronikoz/atlas-recon/internal/scanner"
)

// DiscoveryResult is the output of a LAN discovery run.
type DiscoveryResult struct {
	CIDR      string       `json:"cidr"`
	Ports     []int        `json:"ports"`
	StartTime time.Time    `json:"start_time"`
	EndTime   time.Time    `json:"end_time"`
	Hosts     []HostResult `json:"hosts"`
	Error     string       `json:"error,omitempty"`
}

// HostResult holds discovery data for a single host.
type HostResult struct {
	IP            string               `json:"ip"`
	OpenPorts     []scanner.PortResult `json:"open_ports"`
	ClosedCount   int                  `json:"closed_count"`
	FilteredCount int                  `json:"filtered_count"`
	MAC           string               `json:"mac,omitempty"`
	Vendor        string               `json:"vendor,omitempty"`
	Hostname      string               `json:"hostname,omitempty"`
	IPv6Addresses []string             `json:"ipv6_addresses,omitempty"`
	DeviceType    string               `json:"device_type,omitempty"`
}

// HostProgress is one host finished inside a discovery run.
type HostProgress struct {
	CIDR      string
	Host      string
	Done      int
	Total     int
	OpenPorts int
}

// DiscoveryOptions controls enrichment steps during discovery.
type DiscoveryOptions struct {
	IPv6 bool // default true when zero-value is not used; see WithDefaults
}

// RunDiscovery scans all hosts in a CIDR range on the specified ports.
// Uses the project's scanner.Scanner for port probing.
// maxHosts caps enumeration (0 = let EnumerateHosts use its internal estimate).
func RunDiscovery(cidr *net.IPNet, ports []int, maxHosts int, concurrency int, timeout time.Duration) (*DiscoveryResult, error) {
	return RunDiscoveryProgress(cidr, ports, maxHosts, concurrency, timeout, nil)
}

// RunDiscoveryProgress is RunDiscovery with a callback after each host.
// IPv6 neighbor enrichment is off here; callers that want it should use
// RunDiscoveryWithOptions with DiscoveryOptions{IPv6: true} (CLI --ipv6 default).
func RunDiscoveryProgress(cidr *net.IPNet, ports []int, maxHosts int, concurrency int, timeout time.Duration, progress func(HostProgress)) (*DiscoveryResult, error) {
	return RunDiscoveryWithOptions(context.Background(), cidr, ports, maxHosts, concurrency, timeout, progress, DiscoveryOptions{IPv6: false})
}

// RunDiscoveryWithOptions is RunDiscoveryProgress with enrichment controls.
func RunDiscoveryWithOptions(ctx context.Context, cidr *net.IPNet, ports []int, maxHosts int, concurrency int, timeout time.Duration, progress func(HostProgress), opts DiscoveryOptions) (*DiscoveryResult, error) {
	if cidr == nil {
		return nil, fmt.Errorf("cidr is nil")
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no ports specified")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	result := &DiscoveryResult{
		CIDR:      cidr.String(),
		Ports:     ports,
		StartTime: time.Now(),
	}

	hostIPs, err := EnumerateHosts(cidr, maxHosts)
	if err != nil {
		result.Error = err.Error()
		result.EndTime = time.Now()
		return result, err
	}

	if concurrency <= 0 {
		concurrency = 50 // conservative for host-level parallelism.
	}

	macTable, _ := ReadARPTable()
	_ = oui.Load()

	s := scanner.NewScanner(timeout, concurrency)
	openPorts := 0
	for i, ip := range hostIPs {
		scanResult := s.ScanHost(ip, ports)
		hr := HostResult{IP: ip}

		if scanResult.Error != "" && scanResult.Error != "no ports specified" {
			// Host unreachable or resolution failed — count all as filtered.
			hr.FilteredCount = len(ports)
			enrichHost(ctx, &hr, macTable)
			result.Hosts = append(result.Hosts, hr)
			continue
		}

		for _, pr := range scanResult.Ports {
			switch pr.State {
			case "open":
				hr.OpenPorts = append(hr.OpenPorts, pr)
			case "closed":
				hr.ClosedCount++
			case "filtered":
				hr.FilteredCount++
			}
		}
		enrichHost(ctx, &hr, macTable)
		result.Hosts = append(result.Hosts, hr)
		openPorts += len(hr.OpenPorts)
		if progress != nil {
			progress(HostProgress{
				CIDR:      cidr.String(),
				Host:      ip,
				Done:      i + 1,
				Total:     len(hostIPs),
				OpenPorts: openPorts,
			})
		}
	}

	if opts.IPv6 {
		neighbors, _ := ReadIPv6Neighbors()
		result.Hosts = MergeIPv6Neighbors(result.Hosts, neighbors)
		for i := range result.Hosts {
			h := &result.Hosts[i]
			if h.MAC != "" && h.Vendor == "" {
				h.Vendor = oui.Lookup(h.MAC)
			}
			if h.DeviceType == "" {
				h.DeviceType = Classify(openPortNumbers(h.OpenPorts), h.Vendor)
			}
		}
	}

	result.EndTime = time.Now()
	return result, nil
}

func enrichHost(ctx context.Context, hr *HostResult, macTable map[string]string) {
	if macTable != nil {
		if mac, ok := macTable[hr.IP]; ok {
			hr.MAC = mac
			hr.Vendor = oui.Lookup(mac)
		}
	}
	if len(hr.OpenPorts) > 0 {
		if hostname := ResolveHostname(ctx, hr.IP); hostname != "" {
			hr.Hostname = hostname
		}
	}
	hr.DeviceType = Classify(openPortNumbers(hr.OpenPorts), hr.Vendor)
}

func openPortNumbers(ports []scanner.PortResult) []int {
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		out = append(out, p.Port)
	}
	return out
}
