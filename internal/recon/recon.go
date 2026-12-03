// Package recon discovers subdomains from certificate transparency logs.
package recon

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/httpclient"
)

// Result is a subdomain set for one domain.
type Result struct {
	Domain     string   `json:"domain"`
	Subdomains []string `json:"subdomains"`
	Error      string   `json:"error,omitempty"`
}

var endpointFor = func(domain string) string {
	return "https://crt.sh/?q=" + url.QueryEscape("%."+domain) + "&output=json"
}

type crtEntry struct {
	NameValue  string `json:"name_value"`
	CommonName string `json:"common_name"`
}

// Enumerate queries crt.sh and returns sorted hostnames for domain.
func Enumerate(ctx context.Context, domain string) (Result, error) {
	return EnumerateWith(ctx, domain, nil)
}

// EnumerateWith uses client. A nil client uses the shared native client.
func EnumerateWith(ctx context.Context, domain string, client *http.Client) (Result, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	out := Result{Domain: domain, Subdomains: []string{}}
	if domain == "" || strings.ContainsAny(domain, " /\\") {
		return out, fmt.Errorf("invalid domain")
	}
	if client == nil {
		client = httpclient.New(20*time.Second, false)
	}
	endpoint := endpointFor(domain)
	var entries []crtEntry
	if err := httpclient.GetJSON(ctx, client, endpoint, &entries); err != nil {
		out.Error = err.Error()
		return out, err
	}
	out.Subdomains = Extract(entries, domain)
	return out, nil
}

// Extract keeps names that are domain or a subdomain, dropping wildcards.
func Extract(entries []crtEntry, domain string) []string {
	domain = strings.ToLower(strings.TrimSpace(domain))
	suffix := "." + domain
	seen := map[string]bool{}
	for _, entry := range entries {
		raw := entry.NameValue
		if raw == "" {
			raw = entry.CommonName
		}
		for _, name := range strings.Split(raw, "\n") {
			name = strings.ToLower(strings.TrimSpace(name))
			name = strings.TrimPrefix(name, "*.")
			if name == "" {
				continue
			}
			if name == domain || strings.HasSuffix(name, suffix) {
				seen[name] = true
			}
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Format renders one hostname per line.
func Format(result Result) string {
	if len(result.Subdomains) == 0 {
		if result.Error != "" {
			return "crt.sh query failed: " + result.Error + "\n"
		}
		return "No subdomains found.\n"
	}
	return strings.Join(result.Subdomains, "\n") + "\n"
}
