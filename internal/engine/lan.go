package engine

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/ronikoz/atlas-recon/internal/crawl"
	"github.com/ronikoz/atlas-recon/internal/graph"
	"github.com/ronikoz/atlas-recon/internal/httpclient"
	"github.com/ronikoz/atlas-recon/internal/monitor"
	"github.com/ronikoz/atlas-recon/internal/netalertx"
	"github.com/ronikoz/atlas-recon/internal/oui"
	"github.com/ronikoz/atlas-recon/internal/scanner"
)

func runDiscover(ctx context.Context, req Request, progress func(string)) (Result, error) {
	cidrs, err := resolveCIDRs(req)
	if err != nil {
		return Result{}, err
	}
	ports, err := scanner.ParsePorts(defaultPorts(req.Ports))
	if err != nil {
		return Result{}, err
	}
	maxHosts := intOr(req.MaxHosts, 256)
	timeout := durationOr(req.Timeout, 5*time.Second)
	ipv6 := true
	if req.IPv6 != nil {
		ipv6 = *req.IPv6
	}
	var lines []string
	var outputs []any
	scan := &graph.ScanNode{ID: "lan-" + uuid.NewString(), StartedAt: time.Now()}
	store, storeErr := graph.Open(graph.DefaultDBPath())
	if storeErr == nil {
		defer store.Close()
	}
	for _, cidr := range cidrs {
		progress("discovering " + cidr.String())
		services := 0
		found, err := crawl.RunDiscoveryWithOptions(ctx, cidr, ports, maxHosts, req.Concurrency, timeout, func(p crawl.HostProgress) {
			progress(fmt.Sprintf("Scanning %s... %d/%d hosts, %d open ports", p.CIDR, p.Done, p.Total, p.OpenPorts))
		}, crawl.DiscoveryOptions{IPv6: ipv6})
		if err != nil {
			lines = append(lines, fmt.Sprintf("%s: %v", cidr, err))
			continue
		}
		scan.CIDRs = append(scan.CIDRs, found.CIDR)
		open := 0
		for _, host := range found.Hosts {
			open += len(host.OpenPorts)
			var hostServices []crawl.ServiceInfo
			if req.Inspect {
				hostServices = crawl.InspectHostServices(host, crawl.InspectOptions{Timeout: timeout, Insecure: req.Insecure})
				services += len(hostServices)
				progress(fmt.Sprintf("Scanning %s... %d/%d hosts, %d open ports, %d services", found.CIDR, len(found.Hosts), len(found.Hosts), open, services))
			}
			lines = append(lines, formatHostLine(host))
			outputs = append(outputs, hostPayload(host, hostServices))
			scan.Hosts = append(scan.Hosts, hostNodeFromResult(found.CIDR, host, hostServices))
			if store != nil && host.MAC != "" {
				_ = store.UpsertDevice(deviceFromHost(host))
			}
		}
		lines = append(lines, fmt.Sprintf("%s: %d hosts, %d open ports", found.CIDR, len(found.Hosts), open))
	}
	scan.EndedAt = time.Now()
	if len(scan.Hosts) > 0 || len(scan.CIDRs) > 0 {
		if err := persist(scan); err != nil {
			lines = append(lines, "graph store: "+err.Error())
		} else {
			lines = append(lines, "Stored LAN graph scan: "+scan.ID)
		}
	}
	if len(lines) == 0 {
		return Result{}, fmt.Errorf("no discovery results")
	}
	return Result{Text: strings.Join(lines, "\n") + "\n", Data: map[string]any{"scan_id": scan.ID, "hosts": outputs}}, nil
}

func runCrawl(req Request, progress func(string)) (Result, error) {
	cidrs, err := resolveCIDRs(req)
	if err != nil {
		return Result{}, err
	}
	ports, err := scanner.ParsePorts(defaultPorts(req.Ports))
	if err != nil {
		return Result{}, err
	}
	maxHosts := intOr(req.MaxHosts, 256)
	depth := intOr(req.Depth, 1)
	maxPages := intOr(req.MaxPages, 500)
	timeout := durationOr(req.Timeout, 30*time.Second)
	var seeds []string
	for _, cidr := range cidrs {
		found, err := crawl.RunDiscoveryProgress(cidr, ports, maxHosts, req.Concurrency, timeout, func(p crawl.HostProgress) {
			progress(fmt.Sprintf("Scanning %s... %d/%d hosts, %d open ports", p.CIDR, p.Done, p.Total, p.OpenPorts))
		})
		if err != nil {
			continue
		}
		for _, host := range found.Hosts {
			services := crawl.InspectHostServices(host, crawl.InspectOptions{Timeout: timeout, Insecure: req.Insecure})
			for _, service := range services {
				if service.Error == "" && service.Scheme != "" {
					seeds = append(seeds, fmt.Sprintf("%s://%s:%d/", service.Scheme, service.Host, service.Port))
				}
			}
		}
	}
	crawled := crawl.RunCrawl(seeds, crawl.CrawlOptions{
		MaxDepth:      depth,
		MaxPages:      maxPages,
		Timeout:       timeout,
		AllowExternal: req.AllowExternal,
		AllowedCIDRs:  cidrs,
		Progress: func(ev crawl.ProgressEvent) {
			progress(fmt.Sprintf("Crawling... page %d/%d, depth %d/%d", ev.Visited, maxPages, ev.Depth, depth))
		},
	})
	text := fmt.Sprintf("Crawled %d pages from %d seeds.\n", len(crawled.Pages), len(seeds))
	return Result{Text: text, Data: map[string]any{"pages": crawled.Pages, "links": crawled.Links}}, nil
}

func runMap(req Request) (Result, error) {
	store, err := graph.Open(graph.DefaultDBPath())
	if err != nil {
		return Result{}, err
	}
	defer store.Close()
	scan, err := store.LoadScan("")
	if err != nil {
		return Result{}, err
	}
	format := req.MapFormat
	if format == "" {
		format = "markdown"
	}
	switch strings.ToLower(format) {
	case "json":
		data, err := graph.ExportJSON(scan)
		if err != nil {
			return Result{}, err
		}
		return Result{Text: string(data) + "\n", Data: scan}, nil
	case "dot":
		return Result{Text: graph.ExportDOT(scan), Data: scan}, nil
	default:
		return Result{Text: graph.ExportMarkdown(scan), Data: scan}, nil
	}
}

func runDevices(req Request) (Result, error) {
	var devices []graph.DeviceRecord
	var err error
	if strings.EqualFold(strings.TrimSpace(req.Source), "netalertx") {
		url := firstNonEmpty(req.URL, req.Config.Integrations.NetAlertX.URL)
		key := firstNonEmpty(req.APIKey, req.Config.Integrations.NetAlertX.APIKey)
		if url == "" {
			return Result{}, fmt.Errorf("netalertx URL required (--url or integrations.netalertx.url)")
		}
		devices, err = netalertx.FetchDevices(context.Background(), url, key)
		if err != nil {
			return Result{}, err
		}
	} else {
		store, openErr := graph.Open(graph.DefaultDBPath())
		if openErr != nil {
			return Result{}, openErr
		}
		defer store.Close()
		devices, err = store.ListDevices()
		if err != nil {
			return Result{}, err
		}
	}
	status := strings.ToLower(strings.TrimSpace(req.StatusFilter))
	if status == "" {
		status = "all"
	}
	var filtered []graph.DeviceRecord
	for _, d := range devices {
		if status != "all" && !strings.EqualFold(d.Status, status) {
			continue
		}
		filtered = append(filtered, d)
	}
	if req.Limit > 0 && len(filtered) > req.Limit {
		filtered = filtered[:req.Limit]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "MAC                 IP              Hostname            Vendor                 Type      Status   Last seen\n")
	for _, d := range filtered {
		fmt.Fprintf(&b, "%-18s %-15s %-19s %-22s %-9s %-8s %s\n",
			trunc(d.MAC, 18), trunc(d.IP, 15), trunc(d.Hostname, 19), trunc(d.Vendor, 22),
			trunc(d.DeviceType, 9), d.Status, d.LastSeen.Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "%d devices\n", len(filtered))
	return Result{Text: b.String(), Data: filtered}, nil
}

func runImport(ctx context.Context, req Request, progress func(string)) (Result, error) {
	source := strings.ToLower(strings.TrimSpace(req.Source))
	if source == "" {
		source = "netalertx"
	}
	if source != "netalertx" {
		return Result{}, fmt.Errorf("unsupported import source %q (supported: netalertx)", req.Source)
	}
	url := firstNonEmpty(req.URL, req.Config.Integrations.NetAlertX.URL)
	key := firstNonEmpty(req.APIKey, req.Config.Integrations.NetAlertX.APIKey)
	if url == "" {
		return Result{}, fmt.Errorf("netalertx URL required (--url or integrations.netalertx.url)")
	}
	progress("Fetching devices from NetAlertX...")
	devices, err := netalertx.FetchDevices(ctx, url, key)
	if err != nil {
		return Result{}, err
	}
	if req.DryRun {
		var b strings.Builder
		fmt.Fprintf(&b, "Dry-run: would import %d devices from NetAlertX\n", len(devices))
		for _, d := range devices {
			fmt.Fprintf(&b, "  %s %s %s %s\n", d.MAC, d.IP, d.CustomName, d.Vendor)
		}
		return Result{Text: b.String(), Data: devices}, nil
	}
	store, err := graph.Open(graph.DefaultDBPath())
	if err != nil {
		return Result{}, err
	}
	defer store.Close()
	imported := 0
	for _, d := range devices {
		if err := store.UpsertDevice(d); err != nil {
			return Result{}, err
		}
		imported++
	}
	msg := fmt.Sprintf("Imported %d devices from NetAlertX\n", imported)
	progress(strings.TrimSpace(msg))
	return Result{Text: msg, Data: map[string]any{"imported": imported, "devices": devices}}, nil
}

func runEvents(req Request) (Result, error) {
	store, err := graph.Open(graph.DefaultDBPath())
	if err != nil {
		return Result{}, err
	}
	defer store.Close()
	limit := req.Limit
	if limit <= 0 {
		limit = 50
	}
	var since time.Time
	if req.Since != "" {
		if dur, err := time.ParseDuration(req.Since); err == nil {
			since = time.Now().UTC().Add(-dur)
		}
	}
	events, err := store.ListEventsFiltered(limit, since, req.EventType)
	if err != nil {
		return Result{}, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Type             IP              MAC                 Hostname            Detail                         When\n")
	for _, e := range events {
		fmt.Fprintf(&b, "%-16s %-15s %-19s %-19s %-28s %s\n",
			trunc(e.EventType, 16), trunc(e.DeviceIP, 15), trunc(e.DeviceMAC, 19),
			trunc(e.Hostname, 19), trunc(e.Detail, 28), e.CreatedAt.Format(time.RFC3339))
	}
	fmt.Fprintf(&b, "%d events\n", len(events))
	return Result{Text: b.String(), Data: events}, nil
}

func runMonitor(ctx context.Context, req Request, progress func(string)) (Result, error) {
	cidrs, err := resolveCIDRs(req)
	if err != nil {
		return Result{}, err
	}
	ports, err := scanner.ParsePorts(defaultPorts(firstNonEmpty(req.Ports, req.Config.Monitor.Ports)))
	if err != nil {
		return Result{}, err
	}
	interval := time.Duration(req.IntervalSec) * time.Second
	if interval <= 0 && req.Config.Monitor.IntervalSeconds > 0 {
		interval = time.Duration(req.Config.Monitor.IntervalSeconds) * time.Second
	}
	if interval <= 0 {
		interval = 60 * time.Second
	}
	webhookURL := firstNonEmpty(req.WebhookURL, req.Config.Monitor.WebhookURL)
	ipv6 := true
	if req.IPv6 != nil {
		ipv6 = *req.IPv6
	}
	store, err := graph.Open(graph.DefaultDBPath())
	if err != nil {
		return Result{}, err
	}
	defer store.Close()
	alert := monitor.AlertConfig{
		NewDevice:     req.Config.Monitor.AlertOn.NewDevice,
		DeviceOffline: req.Config.Monitor.AlertOn.DeviceOffline,
		NewPort:       req.Config.Monitor.AlertOn.NewPort,
		DuplicateMAC:  req.Config.Monitor.AlertOn.DuplicateMAC,
	}
	if !alert.NewDevice && !alert.DeviceOffline && !alert.NewPort && !alert.DuplicateMAC {
		alert = monitor.AlertConfig{NewDevice: true, DeviceOffline: true, NewPort: true, DuplicateMAC: true}
	}
	err = monitor.Run(ctx, store, monitor.Options{
		CIDRs:         cidrs,
		Ports:         ports,
		Interval:      interval,
		Concurrency:   req.Concurrency,
		Timeout:       5 * time.Second, // per-probe timeout; command ctx is cancel-only
		WebhookURL:    webhookURL,
		WebhookFormat: req.Config.Monitor.WebhookFormat,
		WebhookSecret: req.Config.Monitor.WebhookSecret,
		IPv6:          ipv6,
		AlertOn:       alert,
		Progress:      progress,
	})
	if err != nil && err != context.Canceled && err != context.DeadlineExceeded {
		return Result{}, err
	}
	return Result{Text: "monitor stopped\n"}, nil
}

func runOUIUpdate(ctx context.Context, req Request, progress func(string)) (Result, error) {
	progress("Downloading IEEE OUI database...")
	client := httpclient.New(60*time.Second, false)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://standards-oui.ieee.org/oui/oui.csv", nil)
	if err != nil {
		return Result{}, err
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return Result{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return Result{}, fmt.Errorf("OUI download HTTP %d", resp.StatusCode)
	}
	cacheDir, err := os.UserCacheDir()
	if err != nil || cacheDir == "" {
		cacheDir = "."
	}
	dir := filepath.Join(cacheDir, "atlas-recon")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Result{}, err
	}
	path := filepath.Join(dir, "oui.csv")
	if req.Config.Integrations.OUIPath != "" {
		path = req.Config.Integrations.OUIPath
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
	}
	f, err := os.Create(path)
	if err != nil {
		return Result{}, err
	}
	defer f.Close()
	if _, err := io.Copy(f, io.LimitReader(resp.Body, 20<<20)); err != nil {
		return Result{}, err
	}
	if err := oui.LoadFromFile(path); err != nil {
		return Result{}, err
	}
	msg := fmt.Sprintf("Updated OUI database: %d entries loaded\n", oui.Count())
	return Result{Text: msg, Data: map[string]any{"path": path, "entries": oui.Count()}}, nil
}

func resolveCIDRs(req Request) ([]*net.IPNet, error) {
	if req.Local || req.Target == "local" || req.Target == "--local" {
		cidrs, err := crawl.DiscoverLocalCIDRs()
		if err != nil {
			return nil, err
		}
		if len(cidrs) == 0 {
			return nil, fmt.Errorf("no private network interfaces found")
		}
		return cidrs, nil
	}
	raw := req.CIDR
	if raw == "" {
		raw = req.Target
	}
	if raw == "" && req.Config.Monitor.CIDR != "" {
		raw = req.Config.Monitor.CIDR
	}
	cidr, err := crawl.ParseCIDR(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR: %w", err)
	}
	if err := crawl.ValidateScope(cidr); err != nil {
		return nil, err
	}
	return []*net.IPNet{cidr}, nil
}

func defaultPorts(ports string) string {
	if strings.TrimSpace(ports) == "" {
		return "80,443,8080,8443"
	}
	return ports
}

func intOr(v, fallback int) int {
	if v <= 0 {
		return fallback
	}
	return v
}

func durationOr(v, fallback time.Duration) time.Duration {
	if v <= 0 {
		return fallback
	}
	return v
}

func portNumbers(ports []scanner.PortResult) []int {
	var nums []int
	for _, port := range ports {
		if port.State == "open" {
			nums = append(nums, port.Port)
		}
	}
	return nums
}

func formatHostLine(host crawl.HostResult) string {
	parts := []string{fmt.Sprintf("%s open %v", host.IP, portNumbers(host.OpenPorts))}
	if host.Hostname != "" {
		parts = append(parts, "hostname="+host.Hostname)
	}
	if host.MAC != "" {
		parts = append(parts, "mac="+host.MAC)
	}
	if host.Vendor != "" {
		parts = append(parts, "vendor="+host.Vendor)
	}
	if host.DeviceType != "" {
		parts = append(parts, "type="+host.DeviceType)
	}
	return strings.Join(parts, " ")
}

func hostPayload(host crawl.HostResult, services []crawl.ServiceInfo) map[string]any {
	return map[string]any{
		"ip":             host.IP,
		"ports":          host.OpenPorts,
		"services":       services,
		"mac":            host.MAC,
		"vendor":         host.Vendor,
		"hostname":       host.Hostname,
		"ipv6_addresses": host.IPv6Addresses,
		"device_type":    host.DeviceType,
	}
}

func hostNodeFromResult(cidr string, host crawl.HostResult, services []crawl.ServiceInfo) graph.HostNode {
	node := graph.HostNode{
		IP:            host.IP,
		CIDR:          cidr,
		MAC:           host.MAC,
		Vendor:        host.Vendor,
		Hostname:      host.Hostname,
		IPv6Addresses: host.IPv6Addresses,
		DeviceType:    host.DeviceType,
	}
	for _, port := range host.OpenPorts {
		node.OpenPorts = append(node.OpenPorts, graph.PortNode{Port: port.Port, State: port.State, Service: port.Service})
	}
	for _, service := range services {
		node.Services = append(node.Services, graph.ServiceNode{
			HostIP: service.Host, Port: service.Port, Scheme: service.Scheme,
			StatusCode: service.StatusCode, Title: service.Title, Error: service.Error,
		})
	}
	return node
}

func deviceFromHost(host crawl.HostResult) graph.DeviceRecord {
	ipv6 := ""
	if len(host.IPv6Addresses) > 0 {
		ipv6 = host.IPv6Addresses[0]
	}
	return graph.DeviceRecord{
		MAC:        host.MAC,
		IP:         host.IP,
		IPv6:       ipv6,
		Hostname:   host.Hostname,
		Vendor:     host.Vendor,
		DeviceType: host.DeviceType,
		Status:     "online",
		LastSeen:   time.Now().UTC(),
	}
}

func persist(scan *graph.ScanNode) error {
	store, err := graph.Open(graph.DefaultDBPath())
	if err != nil {
		return err
	}
	defer store.Close()
	return store.SaveScan(scan)
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
