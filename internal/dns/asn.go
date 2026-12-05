package dns

import (
	"context"
	"fmt"
	"net"
	"strings"

	mdns "github.com/miekg/dns"
)

// ASNInfo is ASN + BGP origin prefix from Team Cymru DNS.
type ASNInfo struct {
	IP        string `json:"ip"`
	ASN       string `json:"asn,omitempty"`
	BGPPrefix string `json:"bgp_prefix,omitempty"`
	Country   string `json:"country,omitempty"`
	Registry  string `json:"registry,omitempty"`
	Allocated string `json:"allocated,omitempty"`
	Error     string `json:"error,omitempty"`
}

// asnTXTLookup is injectable for offline tests.
var asnTXTLookup = queryCymruTXT

// LookupASN resolves ASN and BGP prefix for an IP via Team Cymru origin DNS.
func LookupASN(ctx context.Context, ip string) ASNInfo {
	_ = ctx
	ip = strings.TrimSpace(ip)
	info := ASNInfo{IP: ip}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		info.Error = "invalid IP"
		return info
	}
	if parsed.IsLoopback() || parsed.IsPrivate() || parsed.IsLinkLocalUnicast() {
		info.Error = "private or local IP"
		return info
	}
	qname, err := cymruQueryName(parsed)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	txt, err := asnTXTLookup(qname)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	return parseCymruTXT(ip, txt)
}

// LookupASNMany enriches a list of IPs; failures are per-IP and non-fatal.
func LookupASNMany(ctx context.Context, ips []string) []ASNInfo {
	seen := map[string]bool{}
	var out []ASNInfo
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		out = append(out, LookupASN(ctx, ip))
	}
	return out
}

func FormatASN(infos []ASNInfo) string {
	if len(infos) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("ASN / BGP:\n")
	for _, info := range infos {
		if info.Error != "" && info.ASN == "" {
			b.WriteString(fmt.Sprintf("  %s: %s\n", info.IP, info.Error))
			continue
		}
		b.WriteString(fmt.Sprintf("  %s → AS%s %s", info.IP, info.ASN, info.BGPPrefix))
		if info.Country != "" {
			b.WriteString(" (" + info.Country + ")")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func cymruQueryName(ip net.IP) (string, error) {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com.", v4[3], v4[2], v4[1], v4[0]), nil
	}
	rev, err := mdns.ReverseAddr(ip.String())
	if err != nil {
		return "", err
	}
	// ReverseAddr returns x.ip6.arpa.; Team Cymru wants x.origin6.asn.cymru.com.
	rev = strings.TrimSuffix(strings.ToLower(rev), ".ip6.arpa.")
	return rev + ".origin6.asn.cymru.com.", nil
}

func queryCymruTXT(qname string) (string, error) {
	msg := new(mdns.Msg)
	msg.SetQuestion(mdns.Fqdn(qname), mdns.TypeTXT)
	for _, server := range resolverServers() {
		resp, err := dnsExchange(msg, server)
		if err != nil || resp == nil {
			continue
		}
		for _, rr := range resp.Answer {
			if txt, ok := rr.(*mdns.TXT); ok && len(txt.Txt) > 0 {
				return strings.Join(txt.Txt, ""), nil
			}
		}
		if resp.Rcode == mdns.RcodeNameError {
			return "", fmt.Errorf("NXDOMAIN")
		}
	}
	return "", fmt.Errorf("ASN query failed")
}

// parseCymruTXT parses "ASN | PREFIX | CC | Registry | Allocated".
func parseCymruTXT(ip, raw string) ASNInfo {
	info := ASNInfo{IP: ip}
	raw = strings.TrimSpace(strings.Trim(raw, `"`))
	parts := strings.Split(raw, "|")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	if len(parts) < 2 {
		info.Error = "unrecognized Cymru response"
		return info
	}
	info.ASN = parts[0]
	info.BGPPrefix = parts[1]
	if len(parts) > 2 {
		info.Country = parts[2]
	}
	if len(parts) > 3 {
		info.Registry = parts[3]
	}
	if len(parts) > 4 {
		info.Allocated = parts[4]
	}
	return info
}
