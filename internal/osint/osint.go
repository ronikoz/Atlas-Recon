// Package osint collects certificate names, WHOIS text, and DNS addresses for a domain.
package osint

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/dns"
	"github.com/ronikoz/atlas-recon/internal/recon"
)

// Options controls a domain lookup.
type Options struct {
	EnrichDNS bool
	Limit     int
	WhoisBin  string
	Timeout   time.Duration
}

// ParsedWhois holds commonly parsed WHOIS fields.
type ParsedWhois struct {
	Registrar    string   `json:"registrar,omitempty"`
	Registered   string   `json:"registered,omitempty"`
	Expires      string   `json:"expires,omitempty"`
	Updated      string   `json:"updated,omitempty"`
	NameServers  []string `json:"name_servers,omitempty"`
	StatusCodes  []string `json:"status_codes,omitempty"`
	DaysToExpiry int      `json:"days_to_expiry,omitempty"`
}

// Result is the native domain OSINT payload.
type Result struct {
	Domain      string              `json:"domain"`
	Subdomains  []string            `json:"subdomains"`
	WHOIS       string              `json:"whois,omitempty"`
	WHOISError  string              `json:"whois_error,omitempty"`
	ParsedWhois *ParsedWhois        `json:"whois_parsed,omitempty"`
	DNS         map[string][]string `json:"dns,omitempty"`
	Clusters    map[string][]string `json:"clusters,omitempty"`
	CRTError    string              `json:"crt_error,omitempty"`
}

// Lookup gathers crt.sh names, optional WHOIS, and optional address records.
func Lookup(ctx context.Context, domain string, opts Options) (Result, error) {
	domain = strings.TrimSpace(domain)
	out := Result{Domain: domain, Subdomains: []string{}, DNS: map[string][]string{}, Clusters: map[string][]string{}}
	if opts.Limit <= 0 {
		opts.Limit = 200
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 20 * time.Second
	}
	if opts.WhoisBin == "" {
		opts.WhoisBin = "whois"
	}
	rec, err := recon.Enumerate(ctx, domain)
	if err != nil {
		out.CRTError = err.Error()
	} else {
		out.Subdomains = rec.Subdomains
		if len(out.Subdomains) > opts.Limit {
			out.Subdomains = out.Subdomains[:opts.Limit]
		}
	}
	whoisText, whoisErr := runWhois(ctx, opts.WhoisBin, domain, opts.Timeout)
	out.WHOIS = whoisText
	if whoisErr != nil {
		out.WHOISError = whoisErr.Error()
	} else if whoisText != "" {
		parsed := ParseWhois(whoisText)
		out.ParsedWhois = &parsed
	}
	if opts.EnrichDNS {
		names := out.Subdomains
		if len(names) == 0 {
			names = []string{domain}
		}
		for _, name := range names {
			recs, err := dns.Lookup(name, []string{"A", "AAAA"})
			if err != nil {
				out.DNS[name] = []string{}
				continue
			}
			var ips []string
			for _, record := range recs {
				ips = append(ips, record.Value)
			}
			out.DNS[name] = ips
		}
		out.Clusters = cluster(out.DNS)
	}
	if out.CRTError != "" && out.WHOIS == "" && len(out.Subdomains) == 0 {
		return out, fmt.Errorf("osint lookup failed: %s", out.CRTError)
	}
	return out, nil
}

func runWhois(ctx context.Context, bin, domain string, timeout time.Duration) (string, error) {
	if strings.ContainsAny(domain, " \t;&|`$") {
		return "", fmt.Errorf("invalid domain")
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, domain)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s", msg)
	}
	text := stdout.String()
	if len(text) > 8000 {
		text = text[:8000] + "\n... truncated\n"
	}
	return text, nil
}

func cluster(dnsMap map[string][]string) map[string][]string {
	out := map[string][]string{}
	for name, ips := range dnsMap {
		for _, ip := range ips {
			out[ip] = append(out[ip], name)
		}
	}
	for ip := range out {
		sort.Strings(out[ip])
	}
	return out
}

// Format renders a domain lookup.
func Format(result Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Domain: %s\n", result.Domain)
	fmt.Fprintf(&b, "Subdomains: %d\n", len(result.Subdomains))
	for _, name := range result.Subdomains {
		fmt.Fprintf(&b, "  %s\n", name)
	}
	if result.CRTError != "" {
		fmt.Fprintf(&b, "crt.sh: %s\n", result.CRTError)
	}
	if result.WHOISError != "" {
		fmt.Fprintf(&b, "WHOIS: %s\n", result.WHOISError)
	} else if result.WHOIS != "" {
		b.WriteString("WHOIS:\n")
		b.WriteString(result.WHOIS)
		if !strings.HasSuffix(result.WHOIS, "\n") {
			b.WriteString("\n")
		}
	}
	if len(result.DNS) > 0 {
		b.WriteString("DNS:\n")
		names := make([]string, 0, len(result.DNS))
		for name := range result.DNS {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Fprintf(&b, "  %s  %s\n", name, strings.Join(result.DNS[name], ", "))
		}
	}
	return b.String()
}
