package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/ronikoz/atlas-recon/internal/config"
	"github.com/ronikoz/atlas-recon/internal/crawl"
	"github.com/ronikoz/atlas-recon/internal/dns"
	"github.com/ronikoz/atlas-recon/internal/graph"
	"github.com/ronikoz/atlas-recon/internal/httpclient"
	"github.com/ronikoz/atlas-recon/internal/ipgeo"
	"github.com/ronikoz/atlas-recon/internal/mailsec"
	"github.com/ronikoz/atlas-recon/internal/monitor"
	"github.com/ronikoz/atlas-recon/internal/netalertx"
	"github.com/ronikoz/atlas-recon/internal/oui"
	"github.com/ronikoz/atlas-recon/internal/runner"
	"github.com/ronikoz/atlas-recon/internal/scanner"
	"github.com/ronikoz/atlas-recon/internal/storage"
	"github.com/ronikoz/atlas-recon/internal/tui"
	"github.com/ronikoz/atlas-recon/internal/web"
	"github.com/spf13/cobra"
)

var (
	cfg             config.Config
	resultStore     *storage.Store
	cfgPath         string
	resolvedCfgPath string
	jsonOut         bool
)

func Execute(argv []string) int {
	root := buildRoot()
	root.SetArgs(argv[1:])
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func buildRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "ct",
		Short:         "Atlas-Recon: multi-command security toolkit",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			var err error
			cfg, err = config.Load(cfgPath)
			if err != nil {
				displayCfg := cfgPath
				if displayCfg == "" {
					displayCfg = "(default)"
				}
				return fmt.Errorf("config load failed (%s): %w", displayCfg, err)
			}
			resolvedCfgPath, err = config.ResolvePath(cfgPath)
			if err != nil {
				return fmt.Errorf("config path resolve failed: %w", err)
			}
			if jsonOut {
				cfg.Output.JSON = true
			}
			initResultStore()
			return nil
		},
	}

	root.PersistentFlags().StringVarP(&cfgPath, "config", "c", "", "path to config file")
	root.PersistentFlags().BoolVar(&jsonOut, "json", false, "output results as JSON")

	root.AddCommand(
		scanCmd(), dnsCmd(), osintCmd(), reconCmd(), webCmd(), mailsecCmd(), ipgeoCmd(),
		reportCmd(), dashboardCmd(), resultsCmd(), phoneCmd(),
		geoCmd(), conflictCmd(), marketsCmd(), socialCmd(), flightCmd(), warCmd(),
		lanCmd(), ouiCmd(), guiCmd(), versionCmd(),
	)

	cobra.OnFinalize(func() {
		if resultStore != nil {
			_ = resultStore.Close()
		}
	})

	return root
}

func scanCmd() *cobra.Command {
	var portSpec string
	var engine string
	cmd := &cobra.Command{
		Use:   "scan <target>",
		Short: "Run native TCP port scans",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.EqualFold(engine, "nmap") {
				return runNmap(args[0], portSpec)
			}
			return runScan(args[0], portSpec)
		},
	}
	cmd.Flags().StringVar(&portSpec, "ports", "", "ports to scan: 80,443 or 1-1000")
	cmd.Flags().StringVar(&engine, "engine", "connect", "scan engine: connect or nmap")
	return cmd
}

func dnsCmd() *cobra.Command {
	var targetsFile string
	var typesStr string
	var dnssec bool
	var geoip bool
	var asn bool
	var blocklist bool
	cmd := &cobra.Command{
		Use:   "dns <domain>",
		Short: "Run DNS lookups and record gathering",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEachTarget(args, targetsFile, "usage: ct dns <domain>", func(domain string) error {
				return runNativeDNS(domain, typesStr, dnssec, geoip, asn, blocklist)
			})
		},
	}
	cmd.Flags().StringVar(&targetsFile, "targets-file", "", "file with one target per line")
	cmd.Flags().StringVar(&typesStr, "types", "A,AAAA,MX,NS,TXT,CNAME,SOA", "record types to query, including PTR for an IP")
	cmd.Flags().BoolVar(&dnssec, "dnssec", false, "validate DNSSEC (DNSKEY + AD bit)")
	cmd.Flags().BoolVar(&geoip, "geoip", false, "geolocate A/AAAA answers via ip-api.com")
	cmd.Flags().BoolVar(&asn, "asn", false, "ASN and BGP prefix via Team Cymru DNS")
	cmd.Flags().BoolVar(&blocklist, "blocklist", false, "check A answers against Spamhaus/SURBL/SORBS")
	return cmd
}

func mailsecCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "mailsec <domain>",
		Short: "Check SPF, DMARC, and DKIM mail authentication",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runMailsec(args[0])
		},
	}
	return cmd
}

func ipgeoCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "ipgeo <ip>",
		Short: "IP geolocation and ASN info",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runIPGeo(args[0])
		},
	}
	return cmd
}

func osintCmd() *cobra.Command {
	var targetsFile string
	var useSuite bool
	var enrich bool
	var limit int
	var category string
	var source string
	var suitePath string
	var suiteRepo string
	var list bool
	cmd := &cobra.Command{
		Use:   "osint <domain>",
		Short: "Run OSINT tasks and data enrichment",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if useSuite || list {
				target := ""
				if len(args) > 0 {
					target = args[0]
				}
				return runSuite(target, category, source, suitePath, suiteRepo, list)
			}
			return runEachTarget(args, targetsFile, "usage: ct osint <domain>", func(domain string) error {
				return runOsint(domain, enrich, limit)
			})
		},
	}
	cmd.Flags().StringVar(&targetsFile, "targets-file", "", "file with one target per line")
	cmd.Flags().BoolVar(&useSuite, "suite", false, "run optional external OSINT tools")
	cmd.Flags().BoolVar(&enrich, "enrich-dns", false, "resolve A and AAAA for discovered names")
	cmd.Flags().IntVar(&limit, "limit", 200, "maximum names to keep")
	cmd.Flags().StringVar(&category, "category", "", "suite category, with --suite")
	cmd.Flags().StringVar(&source, "source", "", "one suite source, with --suite")
	cmd.Flags().StringVar(&suitePath, "path", "", "filesystem path for exiftool, gitleaks, or trufflehog")
	cmd.Flags().StringVar(&suiteRepo, "repo", "", "git repository for trufflehog")
	cmd.Flags().BoolVar(&list, "list", false, "list suite sources")
	return cmd
}

func reconCmd() *cobra.Command {
	var targetsFile string
	cmd := &cobra.Command{
		Use:   "recon <domain>",
		Short: "Run recon tasks (subdomain discovery, crawl)",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEachTarget(args, targetsFile, "usage: ct recon <domain>", runRecon)
		},
	}
	cmd.Flags().StringVar(&targetsFile, "targets-file", "", "file with one target per line")
	return cmd
}

func webCmd() *cobra.Command {
	var targetsFile string
	var webInsecure bool
	var webTimeout int
	var webSite bool
	cmd := &cobra.Command{
		Use:   "web <url>",
		Short: "Run web-specific checks",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEachTarget(args, targetsFile, "usage: ct web <url>", func(target string) error {
				return runNativeWeb(target, webTimeout, webInsecure, webSite)
			})
		},
	}
	cmd.Flags().StringVar(&targetsFile, "targets-file", "", "file with one target per line")
	cmd.Flags().BoolVar(&webInsecure, "insecure", false, "skip TLS certificate verification")
	cmd.Flags().IntVar(&webTimeout, "timeout", 0, "request timeout in seconds (default from config)")
	cmd.Flags().BoolVar(&webSite, "site", false, "fetch robots.txt and sitemap")
	return cmd
}

func reportCmd() *cobra.Command {
	var title string
	var output string
	var limit int
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Generate a Markdown report from stored results",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runReport(title, output, limit)
		},
	}
	cmd.Flags().StringVar(&title, "title", "Security Scan Report", "report title")
	cmd.Flags().StringVar(&output, "output", "", "write the report to this file")
	cmd.Flags().IntVar(&limit, "limit", 20, "maximum stored results to include")
	return cmd
}

func dashboardCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "dashboard",
		Short: "Launch TUI dashboard",
		RunE: func(cmd *cobra.Command, args []string) error {
			return tui.Run(cfg)
		},
	}
}

func resultsCmd() *cobra.Command {
	var limit int
	var commandFilter string
	var clear bool
	var olderThan string
	cmd := &cobra.Command{
		Use:   "results",
		Short: "List stored command results",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runResults(limit, commandFilter, clear, olderThan)
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 20, "max results to show")
	cmd.Flags().StringVar(&commandFilter, "command", "", "filter by command name")
	cmd.Flags().BoolVar(&clear, "clear", false, "delete all stored results")
	cmd.Flags().StringVar(&olderThan, "older-than", "", "prune results older than duration (e.g. 30d, 7d)")
	return cmd
}

func phoneCmd() *cobra.Command {
	var targetsFile string
	cmd := &cobra.Command{
		Use:   "phone <number>",
		Short: "Phone number OSINT",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEachTarget(args, targetsFile, "usage: ct phone <number>", runPhone)
		},
	}
	cmd.Flags().StringVar(&targetsFile, "targets-file", "", "file with one target per line")
	return cmd
}

func geoCmd() *cobra.Command {
	var targetsFile string
	var nasaKey string
	cmd := &cobra.Command{
		Use:   "geo <query>",
		Short: "Geospatial reconnaissance",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEachTarget(args, targetsFile, "usage: ct geo <query>", func(query string) error {
				return runGeo(query, nasaKey)
			})
		},
	}
	cmd.Flags().StringVar(&targetsFile, "targets-file", "", "file with one target per line")
	cmd.Flags().StringVar(&nasaKey, "nasa-key", "", "NASA API key for the imagery link")
	return cmd
}

func conflictCmd() *cobra.Command {
	var targetsFile string
	var limit int
	cmd := &cobra.Command{
		Use:   "conflict <query>",
		Short: "Geopolitical conflict data (GDELT)",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEachTarget(args, targetsFile, "usage: ct conflict <query>", func(query string) error {
				return runConflict(query, limit)
			})
		},
	}
	cmd.Flags().StringVar(&targetsFile, "targets-file", "", "file with one target per line")
	cmd.Flags().IntVar(&limit, "limit", 10, "maximum articles")
	return cmd
}

func marketsCmd() *cobra.Command {
	var targetsFile string
	var limit int
	cmd := &cobra.Command{
		Use:   "markets <query>",
		Short: "Prediction markets (Polymarket)",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEachTarget(args, targetsFile, "usage: ct markets <query>", func(query string) error {
				return runMarkets(query, limit)
			})
		},
	}
	cmd.Flags().StringVar(&targetsFile, "targets-file", "", "file with one target per line")
	cmd.Flags().IntVar(&limit, "limit", 5, "maximum events")
	return cmd
}

func socialCmd() *cobra.Command {
	var targetsFile string
	var limit int
	cmd := &cobra.Command{
		Use:   "social <query>",
		Short: "Social media pulse (Bluesky)",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEachTarget(args, targetsFile, "usage: ct social <query>", func(query string) error {
				return runSocial(query, limit)
			})
		},
	}
	cmd.Flags().StringVar(&targetsFile, "targets-file", "", "file with one target per line")
	cmd.Flags().IntVar(&limit, "limit", 10, "maximum posts")
	return cmd
}

func flightCmd() *cobra.Command {
	var targetsFile string
	var radius int
	cmd := &cobra.Command{
		Use:   "flight <target>",
		Short: "Live flight radar (OpenSky)",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEachTarget(args, targetsFile, "usage: ct flight <target>", func(target string) error {
				return runFlight(target, radius)
			})
		},
	}
	cmd.Flags().StringVar(&targetsFile, "targets-file", "", "file with one target per line")
	cmd.Flags().IntVar(&radius, "radius", 100, "search radius in kilometers")
	return cmd
}

func warCmd() *cobra.Command {
	var targetsFile string
	var limit int
	cmd := &cobra.Command{
		Use:   "war <target>",
		Short: "War Intel Edge (ISW + Maps)",
		Args:  cobra.RangeArgs(0, 1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runEachTarget(args, targetsFile, "usage: ct war <target>", func(target string) error {
				return runWar(target, limit)
			})
		},
	}
	cmd.Flags().StringVar(&targetsFile, "targets-file", "", "file with one target per line")
	cmd.Flags().IntVar(&limit, "limit", 5, "maximum RSS items")
	return cmd
}

// --- lan commands ---

func lanCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "lan",
		Short: "Authorized LAN discovery, crawl, and mapping",
	}
	cmd.AddCommand(lanDiscoverCmd(), lanCrawlCmd(), lanMapCmd(), lanDevicesCmd(), lanEventsCmd(), lanMonitorCmd(), lanImportCmd())
	return cmd
}

func ouiCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "oui",
		Short: "OUI vendor database utilities",
	}
	cmd.AddCommand(ouiUpdateCmd())
	return cmd
}

func lanDiscoverCmd() *cobra.Command {
	var cidrStr string
	var useLocal bool
	var portSpec string
	var maxHosts int
	var timeoutSec int
	var inspect bool
	var insecure bool
	var noStore bool
	var ipv6 bool

	cmd := &cobra.Command{
		Use:   "discover",
		Short: "Discover live hosts and services in a LAN range",
		Long: `Scan an explicit CIDR range or auto-detect local private interfaces to find
live hosts and open TCP ports. Requires --cidr or --local.

Use --inspect to probe discovered HTTP(S) services for status, title, and TLS metadata.

Examples:
  ct lan discover --cidr [IP_ADDRESS]/24 --ports 80,443,8080,8443
  ct lan discover --local --ports 80,443 --inspect --json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLanDiscover(cidrStr, useLocal, portSpec, maxHosts, timeoutSec, inspect, insecure, noStore, ipv6)
		},
	}
	cmd.Flags().StringVar(&cidrStr, "cidr", "", "CIDR range to scan (e.g. [IP_ADDRESS]/24)")
	cmd.Flags().BoolVar(&useLocal, "local", false, "auto-detect local private interface CIDRs")
	cmd.Flags().StringVar(&portSpec, "ports", "80,443,8080,8443", "ports to scan")
	cmd.Flags().IntVar(&maxHosts, "max-hosts", 256, "maximum hosts to scan")
	cmd.Flags().IntVar(&timeoutSec, "timeout", 0, "per-host scan timeout in seconds (default from config)")
	cmd.Flags().BoolVar(&inspect, "inspect", true, "probe HTTP(S) services for metadata")
	cmd.Flags().BoolVar(&insecure, "insecure", false, "skip TLS certificate verification")
	cmd.Flags().BoolVar(&noStore, "no-store", false, "skip storing LAN graph data")
	cmd.Flags().BoolVar(&ipv6, "ipv6", true, "include passive IPv6 neighbor cache entries")
	cmd.MarkFlagsOneRequired("cidr", "local")
	return cmd
}

func lanCrawlCmd() *cobra.Command {
	var cidrStr string
	var useLocal bool
	var portSpec string
	var maxHosts int
	var timeoutSec int
	var depth int
	var maxPages int
	var insecure bool
	var allowExternal bool
	var noStore bool

	cmd := &cobra.Command{
		Use:   "crawl",
		Short: "Crawl HTTP(S) services discovered on a LAN",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLanCrawl(cidrStr, useLocal, portSpec, maxHosts, timeoutSec, depth, maxPages, insecure, allowExternal, noStore)
		},
	}
	cmd.Flags().StringVar(&cidrStr, "cidr", "", "CIDR range to scan and crawl")
	cmd.Flags().BoolVar(&useLocal, "local", false, "auto-detect local private interface CIDRs")
	cmd.Flags().StringVar(&portSpec, "ports", "80,443,8080,8443", "ports to scan before crawling")
	cmd.Flags().IntVar(&maxHosts, "max-hosts", 256, "maximum hosts to scan")
	cmd.Flags().IntVar(&timeoutSec, "timeout", 0, "per-request timeout in seconds (default from config)")
	cmd.Flags().IntVar(&depth, "depth", 1, "maximum crawl depth")
	cmd.Flags().IntVar(&maxPages, "max-pages", 500, "maximum pages to crawl")
	cmd.Flags().BoolVar(&insecure, "insecure", false, "skip TLS certificate verification during service inspection")
	cmd.Flags().BoolVar(&allowExternal, "allow-external-links", false, "allow crawling outside discovered LAN service hosts")
	cmd.Flags().BoolVar(&noStore, "no-store", false, "skip storing LAN graph data")
	cmd.MarkFlagsOneRequired("cidr", "local")
	return cmd
}

func lanMapCmd() *cobra.Command {
	var scanID string
	var format string
	cmd := &cobra.Command{
		Use:   "map",
		Short: "Export a stored LAN scan map",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLanMap(scanID, format)
		},
	}
	cmd.Flags().StringVar(&scanID, "scan-id", "", "scan id to export (default: most recent)")
	cmd.Flags().StringVar(&format, "format", "markdown", "export format: json, markdown, or dot")
	return cmd
}

func lanDevicesCmd() *cobra.Command {
	var status string
	var limit int
	var source string
	var url string
	var apiKey string
	cmd := &cobra.Command{
		Use:   "devices",
		Short: "List persistent LAN device inventory",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLanDevices(status, limit, source, url, apiKey)
		},
	}
	cmd.Flags().StringVar(&status, "status", "all", "filter by status: online, offline, idle, or all")
	cmd.Flags().IntVar(&limit, "limit", 0, "maximum devices to list (0 = all)")
	cmd.Flags().StringVar(&source, "source", "", "live source: netalertx (default: local store)")
	cmd.Flags().StringVar(&url, "url", "", "NetAlertX base URL (when --source netalertx)")
	cmd.Flags().StringVar(&apiKey, "api-key", "", "NetAlertX API key")
	return cmd
}

func lanImportCmd() *cobra.Command {
	var source string
	var url string
	var apiKey string
	var dryRun bool
	cmd := &cobra.Command{
		Use:   "import",
		Short: "Import device inventory from an external source",
		Long:  `Fetch devices from a user-hosted NetAlertX instance and merge into the local inventory.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLanImport(source, url, apiKey, dryRun)
		},
	}
	cmd.Flags().StringVar(&source, "source", "netalertx", "import source (currently: netalertx)")
	cmd.Flags().StringVar(&url, "url", "", "NetAlertX base URL (default from config)")
	cmd.Flags().StringVar(&apiKey, "api-key", "", "NetAlertX API key (default from config)")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "print devices that would be imported without writing")
	return cmd
}

func lanEventsCmd() *cobra.Command {
	var limit int
	var since string
	var eventType string
	cmd := &cobra.Command{
		Use:   "events",
		Short: "Show LAN monitor event log",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLanEvents(limit, since, eventType)
		},
	}
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum events to list")
	cmd.Flags().StringVar(&since, "since", "", "only events newer than duration (e.g. 24h)")
	cmd.Flags().StringVar(&eventType, "type", "", "filter by event type")
	return cmd
}

func lanMonitorCmd() *cobra.Command {
	var cidrStr string
	var useLocal bool
	var portSpec string
	var intervalSec int
	var webhook string
	var ipv6 bool
	cmd := &cobra.Command{
		Use:   "monitor",
		Short: "Continuously scan LAN and emit inventory alerts",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLanMonitor(cidrStr, useLocal, portSpec, intervalSec, webhook, ipv6)
		},
	}
	cmd.Flags().StringVar(&cidrStr, "cidr", "", "CIDR range to monitor")
	cmd.Flags().BoolVar(&useLocal, "local", false, "auto-detect local private interface CIDRs")
	cmd.Flags().StringVar(&portSpec, "ports", "", "ports to scan (default from config)")
	cmd.Flags().IntVar(&intervalSec, "interval", 0, "scan interval in seconds (default from config)")
	cmd.Flags().StringVar(&webhook, "webhook", "", "webhook URL for alerts")
	cmd.Flags().BoolVar(&ipv6, "ipv6", true, "include passive IPv6 neighbor cache entries")
	cmd.MarkFlagsOneRequired("cidr", "local")
	return cmd
}

func ouiUpdateCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "update",
		Short: "Download and hot-reload the IEEE OUI vendor database",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runOUIUpdate()
		},
	}
}

func runLanDiscover(cidrStr string, useLocal bool, portSpec string, maxHosts int, timeoutSec int, inspect bool, insecure bool, noStore bool, ipv6 bool) error {
	started := time.Now()
	// Resolve CIDR ranges
	var cidrs []*net.IPNet // shadowed; use net package below
	if useLocal {
		localCIDRs, err := crawl.DiscoverLocalCIDRs()
		if err != nil {
			return fmt.Errorf("detecting local interfaces: %w", err)
		}
		if len(localCIDRs) == 0 {
			return fmt.Errorf("no private network interfaces found")
		}
		cidrs = localCIDRs
		if !cfg.Output.JSON {
			for _, cidr := range cidrs {
				fmt.Printf("Auto-detected interface: %s\n", cidr)
			}
		}
	} else {
		cidr, err := crawl.ParseCIDR(cidrStr)
		if err != nil {
			return fmt.Errorf("invalid CIDR: %w", err)
		}
		if err := crawl.ValidateScope(cidr); err != nil {
			return err
		}
		cidrs = []*net.IPNet{cidr}
	}

	ports, err := scanner.ParsePorts(portSpec)
	if err != nil {
		return fmt.Errorf("parsing ports: %w", err)
	}

	timeout := time.Duration(cfg.Timeouts.CommandSeconds) * time.Second
	if timeoutSec > 0 {
		timeout = time.Duration(timeoutSec) * time.Second
	}

	// Scan each CIDR
	if !cfg.Output.JSON {
		fmt.Fprintf(os.Stderr, "Starting LAN discovery...\n")
	}

	var allResults []*crawl.DiscoveryResult
	for _, cidr := range cidrs {
		result, err := crawl.RunDiscoveryWithOptions(context.Background(), cidr, ports, maxHosts, cfg.Concurrency, timeout, func(p crawl.HostProgress) {
			if !cfg.Output.JSON {
				fmt.Fprintf(os.Stderr, "Scanning %s... %d/%d hosts, %d open ports\n", p.CIDR, p.Done, p.Total, p.OpenPorts)
			}
		}, crawl.DiscoveryOptions{IPv6: ipv6})
		if err != nil {
			if !cfg.Output.JSON {
				fmt.Fprintf(os.Stderr, "discovery error for %s: %v\n", cidr, err)
			}
			continue
		}
		allResults = append(allResults, result)

		if !cfg.Output.JSON {
			totalOpen := 0
			for _, h := range result.Hosts {
				totalOpen += len(h.OpenPorts)
			}
			fmt.Printf("CIDR %s: %d hosts, %d open ports\n", cidr, len(result.Hosts), totalOpen)
		}
	}

	if len(allResults) == 0 {
		return fmt.Errorf("no results from any scanned CIDR")
	}

	// Run HTTP(S) inspection if requested
	type enrichedHost struct {
		IP            string               `json:"ip"`
		Ports         []scanner.PortResult `json:"open_ports"`
		Services      []crawl.ServiceInfo  `json:"services,omitempty"`
		MAC           string               `json:"mac,omitempty"`
		Vendor        string               `json:"vendor,omitempty"`
		Hostname      string               `json:"hostname,omitempty"`
		IPv6Addresses []string             `json:"ipv6_addresses,omitempty"`
		DeviceType    string               `json:"device_type,omitempty"`
	}
	type discoverOutput struct {
		CIDR  string         `json:"cidr"`
		Hosts []enrichedHost `json:"hosts"`
	}

	var outputs []discoverOutput
	graphScan := &graph.ScanNode{
		ID:        resultID("lan"),
		StartedAt: started,
	}
	graphStore, graphStoreErr := graph.Open(graph.DefaultDBPath())
	if graphStoreErr == nil {
		defer graphStore.Close()
	}
	for _, result := range allResults {
		graphScan.CIDRs = append(graphScan.CIDRs, result.CIDR)
		out := discoverOutput{CIDR: result.CIDR}
		for _, host := range result.Hosts {
			eh := enrichedHost{
				IP: host.IP, Ports: host.OpenPorts,
				MAC: host.MAC, Vendor: host.Vendor, Hostname: host.Hostname,
				IPv6Addresses: host.IPv6Addresses, DeviceType: host.DeviceType,
			}
			if inspect && len(host.OpenPorts) > 0 {
				eh.Services = crawl.InspectHostServices(host, crawl.InspectOptions{
					Timeout:  timeout,
					Insecure: insecure,
				})
				if !cfg.Output.JSON {
					for _, svc := range eh.Services {
						fmt.Print(crawl.FormatServiceInfo(&svc))
					}
				}
			}
			out.Hosts = append(out.Hosts, eh)
			graphScan.Hosts = append(graphScan.Hosts, graphHostFromResult(result.CIDR, host, eh.Services))
			if graphStore != nil && host.MAC != "" {
				ipv6addr := ""
				if len(host.IPv6Addresses) > 0 {
					ipv6addr = host.IPv6Addresses[0]
				}
				_ = graphStore.UpsertDevice(graph.DeviceRecord{
					MAC: host.MAC, IP: host.IP, IPv6: ipv6addr, Hostname: host.Hostname,
					Vendor: host.Vendor, DeviceType: host.DeviceType, Status: "online", LastSeen: time.Now().UTC(),
				})
			}
		}
		outputs = append(outputs, out)
	}
	finished := time.Now()
	graphScan.EndedAt = finished
	storeNativePayload("lan discover", "lan_discover", []string{cidrArg(cidrStr, useLocal), "--ports", portSpec}, outputs, started, finished, "")
	if !noStore {
		if err := saveGraphScan(graphScan); err != nil {
			return err
		}
		if !cfg.Output.JSON {
			fmt.Fprintf(os.Stdout, "Stored LAN graph scan: %s\n", graphScan.ID)
		}
	}

	if cfg.Output.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(outputs)
	}

	return nil
}

func runLanMap(scanID string, format string) error {
	store, err := graph.Open(graph.DefaultDBPath())
	if err != nil {
		return fmt.Errorf("opening graph store: %w", err)
	}
	defer store.Close()
	scan, err := store.LoadScan(scanID)
	if err != nil {
		if scanID == "" {
			return fmt.Errorf("loading latest LAN graph: %w", err)
		}
		return fmt.Errorf("loading LAN graph %s: %w", scanID, err)
	}
	switch strings.ToLower(format) {
	case "json":
		data, err := graph.ExportJSON(scan)
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stdout, string(data))
	case "markdown", "md":
		fmt.Print(graph.ExportMarkdown(scan))
	case "dot":
		fmt.Print(graph.ExportDOT(scan))
	default:
		return fmt.Errorf("unsupported map format %q", format)
	}
	return nil
}

func runLanCrawl(cidrStr string, useLocal bool, portSpec string, maxHosts int, timeoutSec int, depth int, maxPages int, insecure bool, allowExternal bool, noStore bool) error {
	started := time.Now()
	cidrs, err := resolveLanCIDRs(cidrStr, useLocal)
	if err != nil {
		return err
	}
	ports, err := scanner.ParsePorts(portSpec)
	if err != nil {
		return fmt.Errorf("parsing ports: %w", err)
	}
	timeout := time.Duration(cfg.Timeouts.CommandSeconds) * time.Second
	if timeoutSec > 0 {
		timeout = time.Duration(timeoutSec) * time.Second
	}
	graphScan := &graph.ScanNode{ID: resultID("lan-crawl"), StartedAt: started}
	var seedURLs []string
	for _, cidr := range cidrs {
		graphScan.CIDRs = append(graphScan.CIDRs, cidr.String())
		result, err := crawl.RunDiscoveryProgress(cidr, ports, maxHosts, cfg.Concurrency, timeout, func(p crawl.HostProgress) {
			if !cfg.Output.JSON {
				fmt.Fprintf(os.Stderr, "Scanning %s... %d/%d hosts, %d open ports\n", p.CIDR, p.Done, p.Total, p.OpenPorts)
			}
		})
		if err != nil {
			if !cfg.Output.JSON {
				fmt.Fprintf(os.Stderr, "discovery error for %s: %v\n", cidr, err)
			}
			continue
		}
		for _, host := range result.Hosts {
			services := crawl.InspectHostServices(host, crawl.InspectOptions{Timeout: timeout, Insecure: insecure})
			graphScan.Hosts = append(graphScan.Hosts, graphHost(result.CIDR, host.IP, host.OpenPorts, services))
			for _, service := range services {
				if service.Error == "" && service.Scheme != "" {
					seedURLs = append(seedURLs, fmt.Sprintf("%s://%s:%d/", service.Scheme, service.Host, service.Port))
				}
			}
		}
	}
	crawlResult := crawl.RunCrawl(seedURLs, crawl.CrawlOptions{
		MaxDepth:      depth,
		MaxPages:      maxPages,
		Timeout:       timeout,
		AllowExternal: allowExternal,
		AllowedCIDRs:  cidrs,
		Progress: func(ev crawl.ProgressEvent) {
			if !cfg.Output.JSON {
				fmt.Fprintf(os.Stderr, "Crawling... page %d/%d, depth %d/%d\n", ev.Visited, maxPages, ev.Depth, depth)
			}
		},
	})
	for _, page := range crawlResult.Pages {
		graphScan.Pages = append(graphScan.Pages, graph.PageNode{
			URL:         page.URL,
			StatusCode:  page.StatusCode,
			Title:       page.Title,
			ContentType: page.ContentType,
			Depth:       page.Depth,
		})
	}
	for _, link := range crawlResult.Links {
		graphScan.Links = append(graphScan.Links, graph.LinkEdge{FromURL: link.FromURL, ToURL: link.ToURL})
	}
	finished := time.Now()
	graphScan.EndedAt = finished
	output := struct {
		ScanID string             `json:"scan_id"`
		Pages  []crawl.PageResult `json:"pages"`
		Links  []crawl.LinkResult `json:"links"`
	}{
		ScanID: graphScan.ID,
		Pages:  crawlResult.Pages,
		Links:  crawlResult.Links,
	}
	storeNativePayload("lan crawl", "lan_crawl", []string{cidrArg(cidrStr, useLocal), "--ports", portSpec}, output, started, finished, "")
	if !noStore {
		if err := saveGraphScan(graphScan); err != nil {
			return err
		}
	}
	if cfg.Output.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(output)
	}
	fmt.Fprintf(os.Stdout, "Crawled %d pages from %d seed services.\n", len(crawlResult.Pages), len(seedURLs))
	if !noStore {
		fmt.Fprintf(os.Stdout, "Stored LAN graph scan: %s\n", graphScan.ID)
	}
	return nil
}

// --- implementation functions ---

func runScan(target, portSpec string) error {
	ports, err := scanner.ParsePorts(portSpec)
	if err != nil {
		return fmt.Errorf("error parsing ports: %w", err)
	}
	timeout := time.Duration(cfg.Timeouts.CommandSeconds) * time.Second
	s := scanner.NewScanner(timeout, cfg.Concurrency)
	result := s.ScanHost(target, ports)
	storeScanResult([]string{target, "--ports", portSpec}, result)

	if cfg.Output.JSON {
		jsonOutput, _ := json.MarshalIndent(result, "", "  ")
		fmt.Println(string(jsonOutput))
		return nil
	}
	fmt.Printf("Scan Results for %s\n", result.Host)
	fmt.Printf("Duration: %dms\n\n", result.EndTime.Sub(result.StartTime).Milliseconds())
	if result.Error != "" {
		fmt.Printf("Error: %s\n", result.Error)
		return nil
	}
	openPorts := 0
	for _, port := range result.Ports {
		if port.State == "open" {
			openPorts++
			fmt.Printf("Port %d: %s (%s)", port.Port, port.State, port.Service)
			if port.Banner != "" {
				fmt.Printf(" banner=%q", port.Banner)
			}
			fmt.Println()
		}
	}
	fmt.Printf("\nSummary: %d open, %d closed/filtered\n", openPorts, len(result.Ports)-openPorts)
	return nil
}

func runNativeDNS(domain, typesStr string, doDNSSEC, doGeoIP, doASN, doBlocklist bool) error {
	started := time.Now()
	rtypes := strings.Split(typesStr, ",")
	for i := range rtypes {
		rtypes[i] = strings.TrimSpace(rtypes[i])
	}
	records, err := dns.LookupWithRetry(domain, rtypes, 3)
	if err != nil {
		return err
	}
	payload := map[string]any{"records": records}
	text := dns.FormatRecords(records)
	if doDNSSEC {
		sec, secErr := dns.ValidateDNSSEC(context.Background(), domain)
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
	if doGeoIP {
		var geos []ipgeo.GeoResult
		for _, ip := range ips {
			g, gErr := ipgeo.Lookup(context.Background(), ip)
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
	if doASN {
		asns := dns.LookupASNMany(context.Background(), ips)
		if len(asns) > 0 {
			payload["asn"] = asns
			text += dns.FormatASN(asns)
		}
	}
	if doBlocklist {
		bls := dns.CheckBlocklistMany(context.Background(), ips)
		if len(bls) == 0 {
			if ip := net.ParseIP(strings.TrimSpace(domain)); ip != nil {
				bls = []dns.BlocklistResult{dns.CheckBlocklist(context.Background(), domain)}
			}
		}
		if len(bls) > 0 {
			payload["blocklist"] = bls
			text += dns.FormatBlocklists(bls)
		}
	}
	storeNativePayload("dns", "dns", []string{domain, "--types", typesStr}, payload, started, time.Now(), "")
	if cfg.Output.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}
	fmt.Print(text)
	return nil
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

func runMailsec(domain string) error {
	started := time.Now()
	out, err := mailsec.Lookup(context.Background(), domain)
	if err != nil {
		return err
	}
	storeNativePayload("mailsec", "mailsec", []string{domain}, out, started, time.Now(), "")
	if cfg.Output.JSON {
		data, err := mailsec.ToJSON(out)
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}
	fmt.Print(mailsec.Format(out))
	return nil
}

func runIPGeo(ip string) error {
	started := time.Now()
	out, err := ipgeo.Lookup(context.Background(), ip)
	if err != nil {
		return err
	}
	storeNativePayload("ipgeo", "ipgeo", []string{ip}, out, started, time.Now(), "")
	if cfg.Output.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	fmt.Print(ipgeo.Format(out))
	return nil
}

func runNativeWeb(target string, timeoutSec int, insecure, site bool) error {
	started := time.Now()
	timeout := time.Duration(cfg.Timeouts.CommandSeconds)
	if timeoutSec > 0 {
		timeout = time.Duration(timeoutSec)
	}
	timeout *= time.Second

	result, err := web.Probe(target, web.ProbeOptions{
		Timeout:  timeout,
		Insecure: insecure,
		Site:     site,
	})
	if err != nil {
		return err
	}
	status := ""
	if result.Error != "" {
		status = string(runner.StatusFailed)
	}
	storeNativePayload("web", "web", []string{target}, result, started, time.Now(), status)

	if cfg.Output.JSON {
		data, err := web.ProbeToJSON(result)
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		if result.Error != "" {
			return fmt.Errorf("%s", result.Error)
		}
		return nil
	}

	fmt.Print(web.FormatProbe(result))
	if result.Error != "" {
		fmt.Println()
		return fmt.Errorf("%s", result.Error)
	}
	return nil
}

func resolveTargets(args []string, targetsFile string) ([][]string, error) {
	if targetsFile == "" {
		return [][]string{args}, nil
	}
	data, err := os.ReadFile(targetsFile)
	if err != nil {
		return nil, fmt.Errorf("reading targets file: %w", err)
	}
	var targets [][]string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		entry := []string{line}
		if len(args) > 1 {
			entry = append(entry, args[1:]...)
		}
		targets = append(targets, entry)
	}
	if len(targets) == 0 {
		return nil, errors.New("targets file is empty")
	}
	return targets, nil
}

func runResults(limit int, commandFilter string, clear bool, olderThan string) error {
	if resultStore == nil {
		return errors.New("results storage disabled")
	}
	if clear {
		n, err := resultStore.DeleteAllRecords()
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "Deleted %d records.\n", n)
		return nil
	}
	if olderThan != "" {
		d, err := parseDuration(olderThan)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", olderThan, err)
		}
		n, err := resultStore.PruneOldRecords(d)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "Pruned %d records older than %s.\n", n, olderThan)
		return nil
	}
	records, err := resultStore.ListRecords(storage.ListOptions{Limit: limit, Command: commandFilter})
	if err != nil {
		return err
	}
	if cfg.Output.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(records)
	}
	if len(records) == 0 {
		fmt.Fprintln(os.Stdout, "No stored results found.")
		return nil
	}
	for _, record := range records {
		fmt.Fprintf(os.Stdout, "%s  %-8s %-7s %6dms  %s\n",
			record.StartedAt.Format(time.RFC3339),
			record.Command,
			record.Status,
			record.DurationMs,
			record.ID,
		)
	}
	return nil
}

func parseDuration(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		n := strings.TrimSuffix(s, "d")
		days := 0
		if _, err := fmt.Sscanf(n, "%d", &days); err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid days: %s", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

func initResultStore() {
	if !cfg.Storage.Enabled || cfg.Storage.ResultsDB == "" {
		return
	}
	store, err := storage.Open(cfg.Storage.ResultsDB, cfg.Storage.MaxRecords)
	if err != nil {
		fmt.Fprintf(os.Stderr, "results store unavailable: %v\n", err)
		return
	}
	resultStore = store
}

func storeScanResult(args []string, result *scanner.ScanResult) {
	if resultStore == nil || result == nil {
		return
	}
	payload, err := json.Marshal(result)
	if err != nil {
		return
	}
	status := string(runner.StatusSuccess)
	exitCode := 0
	if result.Error != "" {
		status = string(runner.StatusFailed)
		exitCode = 1
	}
	record := storage.Record{
		ID:         resultID("scan"),
		Kind:       "scan",
		Command:    "scan",
		Args:       args,
		StartedAt:  result.StartTime,
		FinishedAt: result.EndTime,
		DurationMs: result.EndTime.Sub(result.StartTime).Milliseconds(),
		ExitCode:   exitCode,
		Status:     status,
		Payload:    string(payload),
	}
	if err := resultStore.SaveRecord(record); err != nil {
		fmt.Fprintf(os.Stderr, "results store failed: %v\n", err)
	}
}

func saveGraphScan(scan *graph.ScanNode) error {
	store, err := graph.Open(graph.DefaultDBPath())
	if err != nil {
		return fmt.Errorf("opening graph store: %w", err)
	}
	defer store.Close()
	if err := store.SaveScan(scan); err != nil {
		return fmt.Errorf("saving graph scan: %w", err)
	}
	return nil
}

func graphHost(cidr string, ip string, ports []scanner.PortResult, services []crawl.ServiceInfo) graph.HostNode {
	return graphHostFromResult(cidr, crawl.HostResult{IP: ip, OpenPorts: ports}, services)
}

func graphHostFromResult(cidr string, host crawl.HostResult, services []crawl.ServiceInfo) graph.HostNode {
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
		node.OpenPorts = append(node.OpenPorts, graph.PortNode{
			Port:    port.Port,
			State:   port.State,
			Service: port.Service,
		})
	}
	for _, service := range services {
		svc := graph.ServiceNode{
			HostIP:     service.Host,
			Port:       service.Port,
			Scheme:     service.Scheme,
			Protocol:   service.Scheme,
			StatusCode: service.StatusCode,
			Title:      service.Title,
			Error:      service.Error,
		}
		if service.TLS != nil {
			svc.TLSSubject = service.TLS.Subject
			svc.TLSIssuer = service.TLS.Issuer
			svc.TLSNotBefore = service.TLS.NotBefore
			svc.TLSNotAfter = service.TLS.NotAfter
			svc.TLSFingerprint = service.TLS.FingerprintSHA256
		}
		node.Services = append(node.Services, svc)
	}
	return node
}

func runLanDevices(status string, limit int, source, url, apiKey string) error {
	var devices []graph.DeviceRecord
	var err error
	if strings.EqualFold(strings.TrimSpace(source), "netalertx") {
		if url == "" {
			url = cfg.Integrations.NetAlertX.URL
		}
		if apiKey == "" {
			apiKey = cfg.Integrations.NetAlertX.APIKey
		}
		if url == "" {
			return fmt.Errorf("netalertx URL required (--url or integrations.netalertx.url)")
		}
		devices, err = netalertx.FetchDevices(context.Background(), url, apiKey)
		if err != nil {
			return err
		}
	} else {
		store, openErr := graph.Open(graph.DefaultDBPath())
		if openErr != nil {
			return openErr
		}
		defer store.Close()
		devices, err = store.ListDevices()
		if err != nil {
			return err
		}
	}
	status = strings.ToLower(strings.TrimSpace(status))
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
	if limit > 0 && len(filtered) > limit {
		filtered = filtered[:limit]
	}
	if cfg.Output.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(filtered)
	}
	fmt.Printf("MAC                 IP              Hostname            Vendor                 Type      Status   Last seen\n")
	for _, d := range filtered {
		fmt.Printf("%-18s %-15s %-19s %-22s %-9s %-8s %s\n",
			d.MAC, d.IP, d.Hostname, d.Vendor, d.DeviceType, d.Status, d.LastSeen.Format(time.RFC3339))
	}
	fmt.Printf("%d devices\n", len(filtered))
	return nil
}

func runLanImport(source, url, apiKey string, dryRun bool) error {
	source = strings.ToLower(strings.TrimSpace(source))
	if source == "" {
		source = "netalertx"
	}
	if source != "netalertx" {
		return fmt.Errorf("unsupported import source %q (supported: netalertx)", source)
	}
	if url == "" {
		url = cfg.Integrations.NetAlertX.URL
	}
	if apiKey == "" {
		apiKey = cfg.Integrations.NetAlertX.APIKey
	}
	if url == "" {
		return fmt.Errorf("netalertx URL required (--url or integrations.netalertx.url)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	devices, err := netalertx.FetchDevices(ctx, url, apiKey)
	if err != nil {
		return err
	}
	if dryRun {
		if cfg.Output.JSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{"dry_run": true, "devices": devices})
		}
		fmt.Printf("Dry-run: would import %d devices from NetAlertX\n", len(devices))
		for _, d := range devices {
			fmt.Printf("  %s %s %s %s\n", d.MAC, d.IP, d.CustomName, d.Vendor)
		}
		return nil
	}
	store, err := graph.Open(graph.DefaultDBPath())
	if err != nil {
		return err
	}
	defer store.Close()
	for _, d := range devices {
		if err := store.UpsertDevice(d); err != nil {
			return err
		}
	}
	if cfg.Output.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"imported": len(devices), "devices": devices})
	}
	fmt.Printf("Imported %d devices from NetAlertX\n", len(devices))
	return nil
}

func runLanEvents(limit int, sinceSpec string, eventType string) error {
	store, err := graph.Open(graph.DefaultDBPath())
	if err != nil {
		return err
	}
	defer store.Close()
	var since time.Time
	if sinceSpec != "" {
		dur, err := time.ParseDuration(sinceSpec)
		if err != nil {
			return fmt.Errorf("invalid --since: %w", err)
		}
		since = time.Now().UTC().Add(-dur)
	}
	events, err := store.ListEventsFiltered(limit, since, eventType)
	if err != nil {
		return err
	}
	if cfg.Output.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(events)
	}
	fmt.Printf("Type             IP              MAC                 Hostname            Detail                         When\n")
	for _, e := range events {
		fmt.Printf("%-16s %-15s %-19s %-19s %-28s %s\n",
			e.EventType, e.DeviceIP, e.DeviceMAC, e.Hostname, e.Detail, e.CreatedAt.Format(time.RFC3339))
	}
	fmt.Printf("%d events\n", len(events))
	return nil
}

func runLanMonitor(cidrStr string, useLocal bool, portSpec string, intervalSec int, webhook string, ipv6 bool) error {
	cidrs, err := resolveLanCIDRs(cidrStr, useLocal)
	if err != nil {
		return err
	}
	if portSpec == "" {
		portSpec = cfg.Monitor.Ports
	}
	if portSpec == "" {
		portSpec = "22,80,443,8080,8443"
	}
	ports, err := scanner.ParsePorts(portSpec)
	if err != nil {
		return err
	}
	interval := time.Duration(intervalSec) * time.Second
	if interval <= 0 && cfg.Monitor.IntervalSeconds > 0 {
		interval = time.Duration(cfg.Monitor.IntervalSeconds) * time.Second
	}
	if interval <= 0 {
		interval = 60 * time.Second
	}
	if webhook == "" {
		webhook = cfg.Monitor.WebhookURL
	}
	store, err := graph.Open(graph.DefaultDBPath())
	if err != nil {
		return err
	}
	defer store.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "LAN monitor started (interval=%s). Ctrl+C to stop.\n", interval)
	return monitor.Run(ctx, store, monitor.Options{
		CIDRs:         cidrs,
		Ports:         ports,
		Interval:      interval,
		Concurrency:   cfg.Concurrency,
		Timeout:       5 * time.Second,
		WebhookURL:    webhook,
		WebhookFormat: cfg.Monitor.WebhookFormat,
		WebhookSecret: cfg.Monitor.WebhookSecret,
		IPv6:          ipv6,
		AlertOn: monitor.AlertConfig{
			NewDevice:     cfg.Monitor.AlertOn.NewDevice,
			DeviceOffline: cfg.Monitor.AlertOn.DeviceOffline,
			NewPort:       cfg.Monitor.AlertOn.NewPort,
			DuplicateMAC:  cfg.Monitor.AlertOn.DuplicateMAC,
		},
		Progress: func(msg string) {
			fmt.Fprintln(os.Stderr, msg)
		},
	})
}

func runOUIUpdate() error {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	client := httpclient.New(60*time.Second, false)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://standards-oui.ieee.org/oui/oui.csv", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("OUI download HTTP %d", resp.StatusCode)
	}
	cacheDir, err := os.UserCacheDir()
	if err != nil || cacheDir == "" {
		cacheDir = "."
	}
	path := filepath.Join(cacheDir, "atlas-recon", "oui.csv")
	if cfg.Integrations.OUIPath != "" {
		path = cfg.Integrations.OUIPath
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, io.LimitReader(resp.Body, 20<<20)); err != nil {
		return err
	}
	if err := oui.LoadFromFile(path); err != nil {
		return err
	}
	fmt.Printf("Updated OUI database: %d entries loaded\n", oui.Count())
	return nil
}

func resolveLanCIDRs(cidrStr string, useLocal bool) ([]*net.IPNet, error) {
	if useLocal {
		localCIDRs, err := crawl.DiscoverLocalCIDRs()
		if err != nil {
			return nil, fmt.Errorf("detecting local interfaces: %w", err)
		}
		if len(localCIDRs) == 0 {
			return nil, fmt.Errorf("no private network interfaces found")
		}
		return localCIDRs, nil
	}
	cidr, err := crawl.ParseCIDR(cidrStr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR: %w", err)
	}
	if err := crawl.ValidateScope(cidr); err != nil {
		return nil, err
	}
	return []*net.IPNet{cidr}, nil
}

func storeNativePayload(command string, kind string, args []string, payload any, started time.Time, finished time.Time, status string) {
	if resultStore == nil {
		return
	}
	data, err := json.Marshal(payload)
	if err != nil {
		fmt.Fprintf(os.Stderr, "results store failed: %v\n", err)
		return
	}
	if status == "" {
		status = string(runner.StatusSuccess)
	}
	exitCode := 0
	if status == string(runner.StatusFailed) {
		exitCode = 1
	}
	record := storage.Record{
		ID:         resultID(strings.ReplaceAll(command, " ", "-")),
		Kind:       kind,
		Command:    command,
		Args:       args,
		StartedAt:  started,
		FinishedAt: finished,
		DurationMs: finished.Sub(started).Milliseconds(),
		ExitCode:   exitCode,
		Status:     status,
		Payload:    string(data),
	}
	if err := resultStore.SaveRecord(record); err != nil {
		fmt.Fprintf(os.Stderr, "results store failed: %v\n", err)
	}
}

func cidrArg(cidrStr string, useLocal bool) string {
	if useLocal {
		return "--local"
	}
	return "--cidr=" + cidrStr
}

func resultID(prefix string) string {
	return prefix + "-" + uuid.New().String()
}
