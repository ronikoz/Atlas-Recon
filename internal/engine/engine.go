// Package engine runs native commands for the dashboard and the local GUI.
// The CLI calls the same packages directly so its output stays stable.
package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/config"
	"github.com/ronikoz/atlas-recon/internal/conflict"
	"github.com/ronikoz/atlas-recon/internal/dns"
	"github.com/ronikoz/atlas-recon/internal/flight"
	"github.com/ronikoz/atlas-recon/internal/geo"
	"github.com/ronikoz/atlas-recon/internal/ipgeo"
	"github.com/ronikoz/atlas-recon/internal/mailsec"
	"github.com/ronikoz/atlas-recon/internal/markets"
	"github.com/ronikoz/atlas-recon/internal/osint"
	"github.com/ronikoz/atlas-recon/internal/phone"
	"github.com/ronikoz/atlas-recon/internal/recon"
	"github.com/ronikoz/atlas-recon/internal/report"
	"github.com/ronikoz/atlas-recon/internal/scanner"
	"github.com/ronikoz/atlas-recon/internal/social"
	"github.com/ronikoz/atlas-recon/internal/storage"
	"github.com/ronikoz/atlas-recon/internal/suite"
	"github.com/ronikoz/atlas-recon/internal/tools"
	"github.com/ronikoz/atlas-recon/internal/war"
	"github.com/ronikoz/atlas-recon/internal/web"
)

// Info describes a command the dashboard and GUI can show.
type Info struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	NeedsTarget bool     `json:"needs_target"`
	Hint        string   `json:"hint"`
	ArgsHint    string   `json:"args_hint"`
	Group       string   `json:"group"`
	Fields      []string `json:"fields"`
	Categories  []string `json:"categories,omitempty"`
}

// Request is one command invocation.
type Request struct {
	Command       string        `json:"command"`
	Target        string        `json:"target"`
	Ports         string        `json:"ports"`
	Types         string        `json:"types"`
	Limit         int           `json:"limit"`
	Timeout       time.Duration `json:"-"`
	TimeoutSec    int           `json:"timeout_sec"`
	Insecure      bool          `json:"insecure"`
	CIDR          string        `json:"cidr"`
	Local         bool          `json:"local"`
	Depth         int           `json:"depth"`
	MaxPages      int           `json:"max_pages"`
	MaxHosts      int           `json:"max_hosts"`
	Inspect       bool          `json:"inspect"`
	MapFormat     string        `json:"format"`
	Radius        int           `json:"radius"`
	Title         string        `json:"title"`
	EnrichDNS     bool          `json:"enrich_dns"`
	Suite         bool          `json:"suite"`
	Category      string        `json:"category"`
	Source        string        `json:"source"`
	Path          string        `json:"path"`
	Repo          string        `json:"repo"`
	Engine        string        `json:"engine"`
	NASAKey       string        `json:"nasa_key"`
	AllowExternal bool          `json:"allow_external"`
	IPv6          *bool         `json:"ipv6,omitempty"`
	IntervalSec   int           `json:"interval_sec"`
	WebhookURL    string        `json:"webhook_url"`
	StatusFilter  string        `json:"status"`
	Since         string        `json:"since"`
	EventType     string        `json:"event_type"`
	DNSSEC        bool          `json:"dnssec"`
	GeoIP         bool          `json:"geoip"`
	ASN           bool          `json:"asn"`
	Blocklist     bool          `json:"blocklist"`
	Site          bool          `json:"site"`
	URL           string        `json:"url"`
	APIKey        string        `json:"api_key"`
	DryRun        bool          `json:"dry_run"`
	Concurrency   int           `json:"-"`
	Config        config.Config `json:"-"`
}

// Result is text for a terminal and a typed payload for the GUI.
type Result struct {
	Text string `json:"text"`
	Data any    `json:"data,omitempty"`
}

// Commands is the menu shared by the dashboard and the GUI.
func Commands() []Info {
	return []Info{
		{Name: "scan", Group: "Network", Description: "TCP connect scan", NeedsTarget: true, Hint: "example.com", ArgsHint: "--ports 22,80,443", Fields: []string{"target", "ports", "engine", "timeout"}},
		{Name: "dns", Group: "Network", Description: "DNS records", NeedsTarget: true, Hint: "example.com", ArgsHint: "--types A,AAAA,MX,SOA --dnssec --asn --blocklist", Fields: []string{"target", "types", "dnssec", "geoip", "asn", "blocklist"}},
		{Name: "web", Group: "Network", Description: "HTTP and TLS probe", NeedsTarget: true, Hint: "example.com", ArgsHint: "--timeout 10 --site", Fields: []string{"target", "timeout", "insecure", "site"}},
		{Name: "mailsec", Group: "Network", Description: "SPF, DMARC and DKIM check", NeedsTarget: true, Hint: "example.com", Fields: []string{"target"}},
		{Name: "ipgeo", Group: "Network", Description: "IP geolocation and ASN info", NeedsTarget: true, Hint: "8.8.8.8", Fields: []string{"target"}},
		{Name: "recon", Group: "Recon", Description: "Subdomains from crt.sh", NeedsTarget: true, Hint: "example.com", Fields: []string{"target", "limit"}},
		{Name: "osint", Group: "Recon", Description: "Certificates, WHOIS, and DNS", NeedsTarget: true, Hint: "example.com", ArgsHint: "--enrich-dns", Fields: []string{"target", "limit", "enrich_dns"}},
		{Name: "osint suite", Group: "Recon", Description: "Optional external OSINT tools", NeedsTarget: false, Hint: "example.com or a file path", ArgsHint: "--category leaks --path /tmp/repo", Fields: []string{"target", "category", "source", "path", "repo", "limit"}, Categories: suite.Categories()},
		{Name: "phone", Group: "Recon", Description: "Phone number links", NeedsTarget: true, Hint: "+14155552671", Fields: []string{"target"}},
		{Name: "geo", Group: "Intelligence", Description: "Geocode a place", NeedsTarget: true, Hint: "Paris, France", ArgsHint: "--radius 25 --nasa-key", Fields: []string{"target", "radius", "nasa_key"}},
		{Name: "conflict", Group: "Intelligence", Description: "GDELT articles", NeedsTarget: true, Hint: "regional security", ArgsHint: "--limit 10", Fields: []string{"target", "limit"}},
		{Name: "markets", Group: "Intelligence", Description: "Polymarket events", NeedsTarget: true, Hint: "election", ArgsHint: "--limit 5", Fields: []string{"target", "limit"}},
		{Name: "social", Group: "Intelligence", Description: "Bluesky posts", NeedsTarget: true, Hint: "jay.bsky.team", ArgsHint: "--limit 10", Fields: []string{"target", "limit"}},
		{Name: "flight", Group: "Intelligence", Description: "OpenSky aircraft", NeedsTarget: true, Hint: "48.85,2.35", ArgsHint: "--radius 50", Fields: []string{"target", "radius"}},
		{Name: "war", Group: "Intelligence", Description: "ISW reports and map links", NeedsTarget: true, Hint: "48.4,31.1", Fields: []string{"target", "limit"}},
		{Name: "report", Group: "Reports", Description: "Markdown report from stored results", ArgsHint: "--title Weekly", Fields: []string{"title"}},
		{Name: "lan discover", Group: "LAN", Description: "Discover hosts on a LAN", NeedsTarget: true, Hint: "192.168.1.0/24", ArgsHint: "--ports 80,443 --ipv6", Fields: []string{"target", "cidr", "ports", "local", "inspect", "max_hosts", "timeout", "ipv6"}},
		{Name: "lan crawl", Group: "LAN", Description: "Crawl discovered HTTP services", NeedsTarget: true, Hint: "192.168.1.0/24", ArgsHint: "--depth 1 --max-pages 20", Fields: []string{"target", "cidr", "ports", "depth", "max_pages", "max_hosts", "timeout", "allow_external"}},
		{Name: "lan map", Group: "LAN", Description: "Show the stored LAN map", ArgsHint: "--format markdown", Fields: []string{"format"}},
		{Name: "lan devices", Group: "LAN", Description: "Persistent device inventory", ArgsHint: "--status online", Fields: []string{"status", "limit"}},
		{Name: "lan events", Group: "LAN", Description: "LAN event log", ArgsHint: "--limit 50 --since 24h", Fields: []string{"limit", "since", "event_type"}},
		{Name: "lan monitor", Group: "LAN", Description: "Continuous LAN monitor with alerts", NeedsTarget: false, Hint: "192.168.1.0/24", ArgsHint: "--local --interval 60", Fields: []string{"target", "cidr", "ports", "local", "interval_sec", "webhook_url"}},
		{Name: "lan import", Group: "LAN", Description: "Import devices from NetAlertX", ArgsHint: "--source netalertx --url http://localhost:20211", Fields: []string{"source", "url", "api_key", "dry_run"}},
		{Name: "oui update", Group: "Utility", Description: "Update OUI vendor database", Fields: []string{"path"}},
	}
}

// ApplyArgs copies a shell-style flag list onto req.
func ApplyArgs(req *Request, args []string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		value := ""
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "--") {
			value = args[i+1]
		}
		switch {
		case arg == "--ports" || strings.HasPrefix(arg, "--ports="):
			req.Ports = flagValue(arg, value, &i)
		case arg == "--types" || strings.HasPrefix(arg, "--types="):
			req.Types = flagValue(arg, value, &i)
		case arg == "--limit" || strings.HasPrefix(arg, "--limit="):
			req.Limit = atoi(flagValue(arg, value, &i))
		case arg == "--timeout" || strings.HasPrefix(arg, "--timeout="):
			req.TimeoutSec = atoi(flagValue(arg, value, &i))
		case arg == "--cidr" || strings.HasPrefix(arg, "--cidr="):
			req.CIDR = flagValue(arg, value, &i)
		case arg == "--depth" || strings.HasPrefix(arg, "--depth="):
			req.Depth = atoi(flagValue(arg, value, &i))
		case arg == "--max-pages" || strings.HasPrefix(arg, "--max-pages="):
			req.MaxPages = atoi(flagValue(arg, value, &i))
		case arg == "--max-hosts" || strings.HasPrefix(arg, "--max-hosts="):
			req.MaxHosts = atoi(flagValue(arg, value, &i))
		case arg == "--format" || strings.HasPrefix(arg, "--format="):
			req.MapFormat = flagValue(arg, value, &i)
		case arg == "--radius" || strings.HasPrefix(arg, "--radius="):
			req.Radius = atoi(flagValue(arg, value, &i))
		case arg == "--title" || strings.HasPrefix(arg, "--title="):
			req.Title = flagValue(arg, value, &i)
		case arg == "--category" || strings.HasPrefix(arg, "--category="):
			req.Category = flagValue(arg, value, &i)
		case arg == "--source" || strings.HasPrefix(arg, "--source="):
			req.Source = flagValue(arg, value, &i)
		case arg == "--path" || strings.HasPrefix(arg, "--path="):
			req.Path = flagValue(arg, value, &i)
		case arg == "--repo" || strings.HasPrefix(arg, "--repo="):
			req.Repo = flagValue(arg, value, &i)
		case arg == "--engine" || strings.HasPrefix(arg, "--engine="):
			req.Engine = flagValue(arg, value, &i)
		case arg == "--nasa-key" || strings.HasPrefix(arg, "--nasa-key="):
			req.NASAKey = flagValue(arg, value, &i)
		case arg == "--allow-external-links":
			req.AllowExternal = true
		case arg == "--local":
			req.Local = true
		case arg == "--insecure":
			req.Insecure = true
		case arg == "--enrich-dns":
			req.EnrichDNS = true
		case arg == "--suite":
			req.Suite = true
		case arg == "--inspect":
			req.Inspect = true
		case arg == "--ipv6":
			v := true
			req.IPv6 = &v
		case arg == "--no-ipv6":
			v := false
			req.IPv6 = &v
		case arg == "--interval" || strings.HasPrefix(arg, "--interval="):
			req.IntervalSec = atoi(flagValue(arg, value, &i))
		case arg == "--webhook" || strings.HasPrefix(arg, "--webhook="):
			req.WebhookURL = flagValue(arg, value, &i)
		case arg == "--status" || strings.HasPrefix(arg, "--status="):
			req.StatusFilter = flagValue(arg, value, &i)
		case arg == "--since" || strings.HasPrefix(arg, "--since="):
			req.Since = flagValue(arg, value, &i)
		case arg == "--type" || strings.HasPrefix(arg, "--type="):
			req.EventType = flagValue(arg, value, &i)
		case arg == "--url" || strings.HasPrefix(arg, "--url="):
			req.URL = flagValue(arg, value, &i)
		case arg == "--api-key" || strings.HasPrefix(arg, "--api-key="):
			req.APIKey = flagValue(arg, value, &i)
		case arg == "--dry-run":
			req.DryRun = true
		case arg == "--dnssec":
			req.DNSSEC = true
		case arg == "--geoip":
			req.GeoIP = true
		case arg == "--asn":
			req.ASN = true
		case arg == "--blocklist":
			req.Blocklist = true
		case arg == "--site":
			req.Site = true
		}
	}
}

func flagValue(arg, next string, i *int) string {
	if value, ok := strings.CutPrefix(arg, strings.Split(arg, "=")[0]+"="); ok && strings.Contains(arg, "=") {
		return value
	}
	if next != "" {
		*i++
	}
	return next
}

func atoi(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// Execute runs one native command.
func Execute(ctx context.Context, req Request, progress func(string)) (Result, error) {
	if progress == nil {
		progress = func(string) {}
	}
	req.Command = strings.TrimSpace(req.Command)
	if req.Timeout <= 0 && req.TimeoutSec > 0 {
		req.Timeout = time.Duration(req.TimeoutSec) * time.Second
	}
	if req.Timeout <= 0 && req.Config.Timeouts.CommandSeconds > 0 {
		req.Timeout = time.Duration(req.Config.Timeouts.CommandSeconds) * time.Second
	}
	if req.Timeout <= 0 {
		req.Timeout = 30 * time.Second
	}
	if req.Concurrency <= 0 {
		req.Concurrency = req.Config.Concurrency
	}
	if req.Concurrency <= 0 {
		req.Concurrency = 8
	}
	// lan monitor is long-running: cancel-only (no artificial command deadline).
	var (
		cctx   context.Context
		cancel context.CancelFunc
	)
	if req.Command == "lan monitor" {
		cctx, cancel = context.WithCancel(ctx)
	} else {
		cctx, cancel = context.WithTimeout(ctx, req.Timeout)
	}
	defer cancel()
	progress("running " + req.Command)
	var (
		result Result
		err    error
	)
	switch req.Command {
	case "scan":
		result, err = runScan(cctx, req)
	case "dns":
		result, err = runDNS(cctx, req)
	case "web":
		result, err = runWeb(req)
	case "mailsec":
		result, err = runMailsec(cctx, req)
	case "ipgeo":
		result, err = runIPGeo(cctx, req)
	case "recon":
		result, err = runRecon(cctx, req)
	case "osint":
		result, err = runOsint(cctx, req)
	case "osint suite":
		result, err = runSuite(cctx, req)
	case "phone":
		result, err = runPhone(req)
	case "geo":
		result, err = runGeo(cctx, req)
	case "conflict":
		result, err = runConflict(cctx, req)
	case "markets":
		result, err = runMarkets(cctx, req)
	case "social":
		result, err = runSocial(cctx, req)
	case "flight":
		result, err = runFlight(cctx, req)
	case "war":
		result, err = runWar(cctx, req)
	case "report":
		result, err = runReport(req)
	case "lan discover":
		result, err = runDiscover(cctx, req, progress)
	case "lan crawl":
		result, err = runCrawl(req, progress)
	case "lan map":
		result, err = runMap(req)
	case "lan devices":
		result, err = runDevices(req)
	case "lan events":
		result, err = runEvents(req)
	case "lan monitor":
		result, err = runMonitor(cctx, req, progress)
	case "lan import":
		result, err = runImport(cctx, req, progress)
	case "oui update":
		result, err = runOUIUpdate(cctx, req, progress)
	default:
		return Result{}, fmt.Errorf("unknown command %q", req.Command)
	}
	if err != nil {
		return result, err
	}
	for _, line := range strings.Split(strings.TrimRight(result.Text, "\n"), "\n") {
		if line != "" {
			progress(line)
		}
	}
	save(req, result)
	return result, nil
}

func runScan(ctx context.Context, req Request) (Result, error) {
	if strings.EqualFold(req.Engine, "nmap") {
		text, err := tools.Nmap(ctx, req.Target, req.Ports, req.Timeout)
		return Result{Text: text + "\n", Data: map[string]string{"output": text}}, err
	}
	ports, err := scanner.ParsePorts(req.Ports)
	if err != nil {
		return Result{}, err
	}
	sc := scanner.NewScanner(req.Timeout, req.Concurrency)
	scan := sc.ScanHost(req.Target, ports)
	var b strings.Builder
	fmt.Fprintf(&b, "Scan Results for %s\n", scan.Host)
	if scan.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", scan.Error)
	}
	open := 0
	for _, port := range scan.Ports {
		if port.State == "open" {
			open++
			fmt.Fprintf(&b, "Port %d: %s (%s)", port.Port, port.State, port.Service)
			if port.Banner != "" {
				fmt.Fprintf(&b, " banner=%q", port.Banner)
			}
			b.WriteString("\n")
		}
	}
	fmt.Fprintf(&b, "Summary: %d open, %d closed/filtered\n", open, len(scan.Ports)-open)
	return Result{Text: b.String(), Data: scan}, nil
}

func runDNS(ctx context.Context, req Request) (Result, error) {
	types := splitTypes(req.Types)
	records, err := dns.LookupWithRetry(req.Target, types, 3)
	if err != nil {
		return Result{}, err
	}
	payload := map[string]any{"records": records}
	text := dns.FormatRecords(records)
	if req.DNSSEC {
		sec, secErr := dns.ValidateDNSSEC(ctx, req.Target)
		if secErr == nil {
			payload["dnssec"] = sec
			text += fmt.Sprintf("\nDNSSEC: %s", sec.Chain)
			if sec.Validated {
				text += " ✓"
			}
			text += "\n"
		}
	}
	ips := dnsAnswerIPs(records)
	if req.GeoIP {
		var geos []ipgeo.GeoResult
		for _, ip := range ips {
			g, gErr := ipgeo.Lookup(ctx, ip)
			if gErr == nil {
				geos = append(geos, g)
			}
		}
		if len(geos) > 0 {
			payload["geoip"] = geos
			for _, g := range geos {
				text += ipgeo.Format(g)
			}
		}
	}
	if req.ASN {
		asns := dns.LookupASNMany(ctx, ips)
		if len(asns) > 0 {
			payload["asn"] = asns
			text += dns.FormatASN(asns)
		}
	}
	if req.Blocklist {
		bls := dns.CheckBlocklistMany(ctx, ips)
		if len(bls) == 0 {
			if net.ParseIP(strings.TrimSpace(req.Target)) != nil {
				bls = []dns.BlocklistResult{dns.CheckBlocklist(ctx, req.Target)}
			}
		}
		if len(bls) > 0 {
			payload["blocklist"] = bls
			text += dns.FormatBlocklists(bls)
		}
	}
	return Result{Text: text, Data: payload}, nil
}

func dnsAnswerIPs(records []dns.Record) []string {
	var ips []string
	seen := map[string]bool{}
	for _, rec := range records {
		if rec.Type != "A" && rec.Type != "AAAA" {
			continue
		}
		if seen[rec.Value] {
			continue
		}
		seen[rec.Value] = true
		ips = append(ips, rec.Value)
	}
	return ips
}

func runMailsec(ctx context.Context, req Request) (Result, error) {
	out, err := mailsec.Lookup(ctx, req.Target)
	return Result{Text: mailsec.Format(out), Data: out}, err
}

func runIPGeo(ctx context.Context, req Request) (Result, error) {
	out, err := ipgeo.Lookup(ctx, req.Target)
	return Result{Text: ipgeo.Format(out), Data: out}, err
}

func runWeb(req Request) (Result, error) {
	probe, err := web.Probe(req.Target, web.ProbeOptions{Timeout: req.Timeout, Insecure: req.Insecure, Site: req.Site})
	if err != nil {
		return Result{}, err
	}
	if probe.Error != "" {
		return Result{Text: web.FormatProbe(probe), Data: probe}, fmt.Errorf("%s", probe.Error)
	}
	return Result{Text: web.FormatProbe(probe), Data: probe}, nil
}

func runRecon(ctx context.Context, req Request) (Result, error) {
	out, err := recon.Enumerate(ctx, req.Target)
	return Result{Text: recon.Format(out), Data: out}, err
}

func runOsint(ctx context.Context, req Request) (Result, error) {
	out, err := osint.Lookup(ctx, req.Target, osint.Options{
		EnrichDNS: req.EnrichDNS,
		Limit:     req.Limit,
		WhoisBin:  req.Config.Paths.Whois,
		Timeout:   req.Timeout,
	})
	return Result{Text: osint.Format(out), Data: out}, err
}

func runSuite(ctx context.Context, req Request) (Result, error) {
	if req.Category == "list" || req.Target == "list" {
		return Result{Text: suite.ListText(), Data: suite.Sources()}, nil
	}
	cfgMap := map[string]string{}
	if req.Config.Integrations.NetAlertX.URL != "" {
		cfgMap["netalertx"] = req.Config.Integrations.NetAlertX.URL
	}
	out, err := suite.Run(ctx, req.Category, req.Source, suite.Input{
		Target:  req.Target,
		Path:    req.Path,
		Repo:    req.Repo,
		Timeout: req.Timeout,
		Limit:   req.Limit,
		Config:  cfgMap,
	})
	return Result{Text: suite.Format(out), Data: out}, err
}

func runPhone(req Request) (Result, error) {
	out := phone.Analyze(req.Target)
	if !out.Valid {
		return Result{Text: phone.Format(out), Data: out}, fmt.Errorf("%s", out.Error)
	}
	return Result{Text: phone.Format(out), Data: out}, nil
}

func runGeo(ctx context.Context, req Request) (Result, error) {
	key := req.NASAKey
	if key == "" {
		key = req.Config.APIKeys["nasa"]
	}
	out, err := geo.Search(ctx, req.Target, key)
	return Result{Text: geo.Format(out), Data: out}, err
}

func runConflict(ctx context.Context, req Request) (Result, error) {
	out, err := conflict.Search(ctx, req.Target, req.Limit)
	return Result{Text: conflict.Format(out), Data: out}, err
}

func runMarkets(ctx context.Context, req Request) (Result, error) {
	out, err := markets.Search(ctx, req.Target, req.Limit)
	return Result{Text: markets.Format(out), Data: out}, err
}

func runSocial(ctx context.Context, req Request) (Result, error) {
	out, err := social.Search(ctx, req.Target, req.Limit)
	return Result{Text: social.Format(out), Data: out}, err
}

func runFlight(ctx context.Context, req Request) (Result, error) {
	out, err := flight.Search(ctx, req.Target, req.Radius)
	return Result{Text: flight.Format(out), Data: out}, err
}

func runWar(ctx context.Context, req Request) (Result, error) {
	out, err := war.Search(ctx, req.Target, req.Limit)
	return Result{Text: war.Format(out), Data: out}, err
}

func runReport(req Request) (Result, error) {
	if !req.Config.Storage.Enabled || req.Config.Storage.ResultsDB == "" {
		return Result{}, fmt.Errorf("results storage is disabled")
	}
	store, err := storage.Open(req.Config.Storage.ResultsDB, req.Config.Storage.MaxRecords)
	if err != nil {
		return Result{}, err
	}
	defer store.Close()
	limit := req.Limit
	if limit <= 0 {
		limit = 20
	}
	records, err := store.ListRecords(storage.ListOptions{Limit: limit})
	if err != nil {
		return Result{}, err
	}
	doc := report.Generate(req.Title, records, time.Now())
	return Result{Text: doc.Body, Data: doc}, nil
}

func splitTypes(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		raw = "A,AAAA,MX,NS,TXT,CNAME,SOA"
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, strings.ToUpper(part))
		}
	}
	return out
}

func save(req Request, result Result) {
	if !req.Config.Storage.Enabled || req.Config.Storage.ResultsDB == "" || result.Data == nil {
		return
	}
	payload, err := json.Marshal(result.Data)
	if err != nil {
		return
	}
	store, err := storage.Open(req.Config.Storage.ResultsDB, req.Config.Storage.MaxRecords)
	if err != nil {
		return
	}
	defer store.Close()
	now := time.Now()
	_ = store.SaveRecord(storage.Record{
		ID:         fmt.Sprintf("%s-%d", strings.ReplaceAll(req.Command, " ", "-"), now.UnixNano()),
		Kind:       req.Command,
		Command:    req.Command,
		Args:       []string{req.Target},
		StartedAt:  now,
		FinishedAt: now,
		Status:     "success",
		Stdout:     result.Text,
		Payload:    string(payload),
	})
}
