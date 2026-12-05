package engine

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/ronikoz/atlas-recon/internal/crawl"
	"github.com/ronikoz/atlas-recon/internal/graph"
	"github.com/ronikoz/atlas-recon/internal/scanner"
)

func runDiscover(req Request, progress func(string)) (Result, error) {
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
	var lines []string
	var outputs []any
	scan := &graph.ScanNode{ID: "lan-" + uuid.NewString(), StartedAt: time.Now()}
	for _, cidr := range cidrs {
		progress("discovering " + cidr.String())
		services := 0
		found, err := crawl.RunDiscoveryProgress(cidr, ports, maxHosts, req.Concurrency, timeout, func(p crawl.HostProgress) {
			progress(fmt.Sprintf("Scanning %s... %d/%d hosts, %d open ports", p.CIDR, p.Done, p.Total, p.OpenPorts))
		})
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
			lines = append(lines, fmt.Sprintf("%s open %v", host.IP, portNumbers(host.OpenPorts)))
			outputs = append(outputs, map[string]any{"ip": host.IP, "ports": host.OpenPorts, "services": hostServices})
			scan.Hosts = append(scan.Hosts, hostNode(found.CIDR, host.IP, host.OpenPorts, hostServices))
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

func hostNode(cidr, ip string, ports []scanner.PortResult, services []crawl.ServiceInfo) graph.HostNode {
	host := graph.HostNode{IP: ip, CIDR: cidr}
	for _, port := range ports {
		host.OpenPorts = append(host.OpenPorts, graph.PortNode{Port: port.Port, State: port.State, Service: port.Service})
	}
	for _, service := range services {
		host.Services = append(host.Services, graph.ServiceNode{
			HostIP: service.Host, Port: service.Port, Scheme: service.Scheme,
			StatusCode: service.StatusCode, Title: service.Title, Error: service.Error,
		})
	}
	return host
}

func persist(scan *graph.ScanNode) error {
	store, err := graph.Open(graph.DefaultDBPath())
	if err != nil {
		return err
	}
	defer store.Close()
	return store.SaveScan(scan)
}
