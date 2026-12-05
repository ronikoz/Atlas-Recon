package dns

import (
	"fmt"
	"net"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

// fetchTTL looks up answer TTLs. Tests replace it so lookups stay offline.
var fetchTTL = queryTTL

func withTTL(name, qtype string, recs []Record) []Record {
	if fetchTTL == nil || len(recs) == 0 {
		return recs
	}
	ttls, err := fetchTTL(name, strings.ToUpper(qtype))
	if err != nil || len(ttls) == 0 {
		return recs
	}
	for i := range recs {
		if ttl, ok := ttls[recs[i].Value]; ok {
			recs[i].TTL = ttl
		}
	}
	return recs
}

func queryTTL(name, qtype string) (map[string]uint32, error) {
	qtype = strings.ToUpper(qtype)
	typ, ok := mdns.StringToType[qtype]
	if !ok {
		return nil, nil
	}
	fqdn := mdns.Fqdn(name)
	if qtype == "PTR" {
		ip := net.ParseIP(name)
		if ip == nil {
			return nil, nil
		}
		reverse, err := mdns.ReverseAddr(ip.String())
		if err != nil {
			return nil, err
		}
		fqdn = reverse
	}
	msg := new(mdns.Msg)
	msg.SetQuestion(fqdn, typ)
	client := &mdns.Client{Timeout: 2 * time.Second}
	for _, server := range resolverServers() {
		resp, _, err := client.Exchange(msg, server)
		if err != nil || resp == nil {
			continue
		}
		if ttls := ttlsFromMessage(resp); len(ttls) > 0 {
			return ttls, nil
		}
	}
	return nil, nil
}

func resolverServers() []string {
	conf, err := mdns.ClientConfigFromFile("/etc/resolv.conf")
	if err == nil {
		var servers []string
		for _, server := range conf.Servers {
			servers = append(servers, net.JoinHostPort(server, conf.Port))
		}
		if len(servers) > 0 {
			return servers
		}
	}
	return []string{"1.1.1.1:53", "8.8.8.8:53"}
}

func ttlsFromMessage(msg *mdns.Msg) map[string]uint32 {
	out := map[string]uint32{}
	if msg == nil {
		return out
	}
	for _, rr := range msg.Answer {
		switch r := rr.(type) {
		case *mdns.A:
			out[r.A.String()] = r.Hdr.Ttl
		case *mdns.AAAA:
			out[r.AAAA.String()] = r.Hdr.Ttl
		case *mdns.MX:
			out[fmt.Sprintf("%d %s", r.Preference, r.Mx)] = r.Hdr.Ttl
		case *mdns.NS:
			out[r.Ns] = r.Hdr.Ttl
		case *mdns.TXT:
			out[strings.Join(r.Txt, "")] = r.Hdr.Ttl
		case *mdns.CNAME:
			out[r.Target] = r.Hdr.Ttl
		case *mdns.PTR:
			out[r.Ptr] = r.Hdr.Ttl
		case *mdns.SOA:
			out[fmt.Sprintf("%s %s %d %d %d %d %d",
				strings.TrimSuffix(r.Ns, "."),
				strings.TrimSuffix(r.Mbox, "."),
				r.Serial, r.Refresh, r.Retry, r.Expire, r.Minttl)] = r.Hdr.Ttl
		}
	}
	return out
}
