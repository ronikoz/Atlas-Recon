package dns

import (
	"context"
	"fmt"
	"net"
	"strings"

	mdns "github.com/miekg/dns"
)

// BlocklistResult is the aggregate reputation check for one IP.
type BlocklistResult struct {
	IP     string           `json:"ip"`
	Listed bool             `json:"listed"`
	Lists  []BlocklistEntry `json:"lists"`
}

// BlocklistEntry is a single DNSBL provider result.
type BlocklistEntry struct {
	Name   string `json:"name"`
	Listed bool   `json:"listed"`
	Detail string `json:"detail,omitempty"`
}

type blocklistProvider struct {
	Name   string
	Suffix string // e.g. zen.spamhaus.org
}

var defaultBlocklists = []blocklistProvider{
	{Name: "Spamhaus ZEN", Suffix: "zen.spamhaus.org"},
	{Name: "SURBL", Suffix: "multi.surbl.org"},
	{Name: "SORBS", Suffix: "dnsbl.sorbs.net"},
}

// blocklistLookup is injectable for offline tests.
// Returns (listed, detail, error). NXDOMAIN → listed=false, err=nil.
var blocklistLookup = queryDNSBL

// CheckBlocklist queries DNSBLs for the given IP. Degrades gracefully on errors.
func CheckBlocklist(ctx context.Context, ip string) BlocklistResult {
	_ = ctx
	ip = strings.TrimSpace(ip)
	res := BlocklistResult{IP: ip, Lists: make([]BlocklistEntry, 0, len(defaultBlocklists))}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		for _, p := range defaultBlocklists {
			res.Lists = append(res.Lists, BlocklistEntry{Name: p.Name, Detail: "invalid IP"})
		}
		return res
	}
	v4 := parsed.To4()
	if v4 == nil {
		for _, p := range defaultBlocklists {
			res.Lists = append(res.Lists, BlocklistEntry{Name: p.Name, Detail: "IPv6 DNSBL not supported"})
		}
		return res
	}
	rev := fmt.Sprintf("%d.%d.%d.%d", v4[3], v4[2], v4[1], v4[0])
	for _, p := range defaultBlocklists {
		qname := rev + "." + p.Suffix + "."
		listed, detail, err := blocklistLookup(qname)
		entry := BlocklistEntry{Name: p.Name, Listed: listed, Detail: detail}
		if err != nil {
			entry.Detail = err.Error()
			entry.Listed = false
		}
		if entry.Listed {
			res.Listed = true
		}
		res.Lists = append(res.Lists, entry)
	}
	return res
}

// CheckBlocklistMany checks each unique IP; never fails the caller.
func CheckBlocklistMany(ctx context.Context, ips []string) []BlocklistResult {
	seen := map[string]bool{}
	var out []BlocklistResult
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		out = append(out, CheckBlocklist(ctx, ip))
	}
	return out
}

func FormatBlocklists(results []BlocklistResult) string {
	if len(results) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("Reputation / blocklists:\n")
	for _, r := range results {
		status := "clean"
		if r.Listed {
			status = "LISTED"
		}
		b.WriteString(fmt.Sprintf("  %s: %s\n", r.IP, status))
		for _, e := range r.Lists {
			mark := "—"
			if e.Listed {
				mark = "YES"
			}
			line := fmt.Sprintf("    %-14s %s", e.Name, mark)
			if e.Detail != "" {
				line += " (" + e.Detail + ")"
			}
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

func queryDNSBL(qname string) (listed bool, detail string, err error) {
	msg := new(mdns.Msg)
	msg.SetQuestion(mdns.Fqdn(qname), mdns.TypeA)
	for _, server := range resolverServers() {
		resp, errEx := dnsExchange(msg, server)
		if errEx != nil || resp == nil {
			continue
		}
		if resp.Rcode == mdns.RcodeNameError {
			return false, "", nil
		}
		if resp.Rcode != mdns.RcodeSuccess {
			return false, "", fmt.Errorf("rcode %d", resp.Rcode)
		}
		var answers []string
		for _, rr := range resp.Answer {
			if a, ok := rr.(*mdns.A); ok {
				answers = append(answers, a.A.String())
			}
		}
		if len(answers) > 0 {
			return true, strings.Join(answers, ","), nil
		}
		return false, "", nil
	}
	return false, "", fmt.Errorf("DNSBL query failed")
}
