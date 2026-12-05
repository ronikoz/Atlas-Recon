// Package dns provides native DNS lookups using the Go standard library resolver.
package dns

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

var (
	lookupIP       = net.LookupIP
	lookupMXNet    = net.LookupMX
	lookupNSNet    = net.LookupNS
	lookupTXTNet   = net.LookupTXT
	lookupCNAMENet = net.LookupCNAME
	lookupAddr     = net.LookupAddr
)

// Record represents a single DNS resource record.
type Record struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
}

// LookupWithRetry calls Lookup up to attempts times. A successful call returns immediately.
func LookupWithRetry(domain string, types []string, attempts int) ([]Record, error) {
	if attempts < 1 {
		attempts = 1
	}
	var last error
	var recs []Record
	for i := 0; i < attempts; i++ {
		var err error
		recs, err = Lookup(domain, types)
		if err == nil {
			return recs, nil
		}
		last = err
		if i+1 < attempts {
			time.Sleep(time.Duration(i+1) * 100 * time.Millisecond)
		}
	}
	return recs, last
}

// Lookup resolves a domain for the requested record types.
// Supported types: A, AAAA, MX, NS, TXT, CNAME, PTR, SOA.
func Lookup(domain string, types []string) ([]Record, error) {
	var all []Record
	var errs []string

	for _, t := range types {
		recs, err := lookupType(domain, t)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", t, err))
			continue
		}
		all = append(all, withTTL(domain, t, recs)...)
	}

	if len(all) == 0 && len(errs) > 0 {
		return nil, fmt.Errorf("lookup failed: %s", strings.Join(errs, "; "))
	}
	return all, nil
}

func lookupType(domain, t string) ([]Record, error) {
	t = strings.ToUpper(strings.TrimSpace(t))
	switch t {
	case "A":
		return lookupA(domain)
	case "AAAA":
		return lookupAAAA(domain)
	case "MX":
		return lookupMX(domain)
	case "NS":
		return lookupNS(domain)
	case "TXT":
		return lookupTXT(domain)
	case "CNAME":
		return lookupCNAME(domain)
	case "PTR":
		return lookupPTR(domain)
	case "SOA":
		return lookupSOA(domain)
	default:
		return nil, fmt.Errorf("unsupported record type: %s", t)
	}
}

func lookupA(domain string) ([]Record, error) {
	ips, err := lookupIP(domain)
	if err != nil {
		return nil, err
	}
	var recs []Record
	for _, ip := range ips {
		if ip.To4() != nil {
			recs = append(recs, Record{Name: domain, Type: "A", Value: ip.String()})
		}
	}
	return recs, nil
}

func lookupAAAA(domain string) ([]Record, error) {
	ips, err := lookupIP(domain)
	if err != nil {
		return nil, err
	}
	var recs []Record
	for _, ip := range ips {
		if ip.To4() == nil {
			recs = append(recs, Record{Name: domain, Type: "AAAA", Value: ip.String()})
		}
	}
	return recs, nil
}

func lookupMX(domain string) ([]Record, error) {
	mxs, err := lookupMXNet(domain)
	if err != nil {
		return nil, err
	}
	var recs []Record
	for _, mx := range mxs {
		recs = append(recs, Record{
			Name:  domain,
			Type:  "MX",
			Value: fmt.Sprintf("%d %s", mx.Pref, mx.Host),
		})
	}
	return recs, nil
}

func lookupNS(domain string) ([]Record, error) {
	nss, err := lookupNSNet(domain)
	if err != nil {
		return nil, err
	}
	var recs []Record
	for _, ns := range nss {
		recs = append(recs, Record{Name: domain, Type: "NS", Value: ns.Host})
	}
	return recs, nil
}

func lookupTXT(domain string) ([]Record, error) {
	txts, err := lookupTXTNet(domain)
	if err != nil {
		return nil, err
	}
	var recs []Record
	for _, txt := range txts {
		recs = append(recs, Record{Name: domain, Type: "TXT", Value: txt})
	}
	return recs, nil
}

func lookupPTR(host string) ([]Record, error) {
	if net.ParseIP(host) == nil {
		return nil, fmt.Errorf("PTR requires an IP address")
	}
	names, err := lookupAddr(host)
	if err != nil {
		return nil, err
	}
	var recs []Record
	for _, name := range names {
		recs = append(recs, Record{Name: host, Type: "PTR", Value: name})
	}
	return recs, nil
}

func lookupCNAME(domain string) ([]Record, error) {
	cname, err := lookupCNAMENet(domain)
	if err != nil {
		return nil, err
	}
	// LookupCNAME returns the input if no CNAME exists. Treat that as empty.
	if cname == domain || strings.TrimSuffix(cname, ".") == strings.TrimSuffix(domain, ".") {
		return nil, nil
	}
	return []Record{{Name: domain, Type: "CNAME", Value: cname}}, nil
}

func lookupSOA(domain string) ([]Record, error) {
	domain = strings.TrimSpace(domain)
	if domain == "" {
		return nil, fmt.Errorf("empty domain")
	}
	msg := new(mdns.Msg)
	msg.SetQuestion(mdns.Fqdn(domain), mdns.TypeSOA)
	var resp *mdns.Msg
	for _, server := range resolverServers() {
		r, err := dnsExchange(msg, server)
		if err != nil || r == nil {
			continue
		}
		resp = r
		break
	}
	if resp == nil {
		return nil, fmt.Errorf("SOA query failed")
	}
	var recs []Record
	for _, rr := range resp.Answer {
		soa, ok := rr.(*mdns.SOA)
		if !ok {
			continue
		}
		value := fmt.Sprintf("%s %s %d %d %d %d %d",
			strings.TrimSuffix(soa.Ns, "."),
			strings.TrimSuffix(soa.Mbox, "."),
			soa.Serial, soa.Refresh, soa.Retry, soa.Expire, soa.Minttl)
		recs = append(recs, Record{Name: domain, Type: "SOA", Value: value, TTL: soa.Hdr.Ttl})
	}
	return recs, nil
}

// FormatRecords returns a human-readable table of DNS records.
func FormatRecords(records []Record) string {
	if len(records) == 0 {
		return "No records found."
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("%-8s %-40s %-50s %s\n", "TYPE", "NAME", "VALUE", "TTL"))
	b.WriteString(strings.Repeat("-", 110) + "\n")
	for _, r := range records {
		ttl := ""
		if r.TTL > 0 {
			ttl = fmt.Sprintf("%d", r.TTL)
		}
		b.WriteString(fmt.Sprintf("%-8s %-40s %-50s %s\n", r.Type, r.Name, r.Value, ttl))
	}
	return b.String()
}

// RecordsToJSON marshals records to indented JSON.
func RecordsToJSON(records []Record) ([]byte, error) {
	out := struct {
		Records []Record `json:"records"`
	}{Records: records}
	if records == nil {
		out.Records = []Record{}
	}
	return json.MarshalIndent(out, "", "  ")
}
