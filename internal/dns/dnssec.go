package dns

import (
	"context"
	"fmt"
	"strings"
	"time"

	mdns "github.com/miekg/dns"
)

// DNSSECResult summarizes DNSSEC presence and validation.
type DNSSECResult struct {
	Domain    string `json:"domain"`
	HasDNSKEY bool   `json:"has_dnskey"`
	Validated bool   `json:"validated"`
	Chain     string `json:"chain"` // valid, broken, unsigned
	Error     string `json:"error,omitempty"`
}

// dnsExchange is injectable for tests.
var dnsExchange = func(msg *mdns.Msg, server string) (*mdns.Msg, error) {
	client := &mdns.Client{Timeout: 3 * time.Second}
	resp, _, err := client.Exchange(msg, server)
	return resp, err
}

// ValidateDNSSEC checks DNSKEY presence and AD bit on an A query.
func ValidateDNSSEC(ctx context.Context, domain string) (DNSSECResult, error) {
	_ = ctx
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	res := DNSSECResult{Domain: domain, Chain: "unsigned"}
	if domain == "" {
		return res, fmt.Errorf("empty domain")
	}

	dnskeyMsg := new(mdns.Msg)
	dnskeyMsg.SetQuestion(mdns.Fqdn(domain), mdns.TypeDNSKEY)
	dnskeyMsg.SetEdns0(4096, true)

	var dnskeyResp *mdns.Msg
	for _, server := range resolverServers() {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		resp, err := dnsExchange(dnskeyMsg, server)
		if err != nil || resp == nil {
			continue
		}
		dnskeyResp = resp
		break
	}
	if dnskeyResp == nil {
		res.Error = "DNSKEY query failed"
		return res, nil
	}
	for _, rr := range dnskeyResp.Answer {
		if _, ok := rr.(*mdns.DNSKEY); ok {
			res.HasDNSKEY = true
			break
		}
	}
	if !res.HasDNSKEY {
		res.Chain = "unsigned"
		return res, nil
	}

	aMsg := new(mdns.Msg)
	aMsg.SetQuestion(mdns.Fqdn(domain), mdns.TypeA)
	aMsg.SetEdns0(4096, true)
	var aResp *mdns.Msg
	for _, server := range resolverServers() {
		resp, err := dnsExchange(aMsg, server)
		if err != nil || resp == nil {
			continue
		}
		aResp = resp
		break
	}
	if aResp == nil {
		res.Chain = "broken"
		res.Error = "A query with DO failed"
		return res, nil
	}
	if aResp.AuthenticatedData {
		res.Validated = true
		res.Chain = "valid"
	} else {
		res.Chain = "broken"
	}
	return res, nil
}
