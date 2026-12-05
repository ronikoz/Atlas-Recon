package dns

import (
	"context"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestValidateDNSSECUnsigned(t *testing.T) {
	orig := dnsExchange
	defer func() { dnsExchange = orig }()
	dnsExchange = func(msg *mdns.Msg, server string) (*mdns.Msg, error) {
		resp := new(mdns.Msg)
		resp.SetReply(msg)
		resp.Rcode = mdns.RcodeSuccess
		return resp, nil
	}
	res, err := ValidateDNSSEC(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if res.HasDNSKEY || res.Chain != "unsigned" {
		t.Fatalf("%+v", res)
	}
}

func TestValidateDNSSECValid(t *testing.T) {
	orig := dnsExchange
	defer func() { dnsExchange = orig }()
	dnsExchange = func(msg *mdns.Msg, server string) (*mdns.Msg, error) {
		resp := new(mdns.Msg)
		resp.SetReply(msg)
		if msg.Question[0].Qtype == mdns.TypeDNSKEY {
			resp.Answer = []mdns.RR{&mdns.DNSKEY{Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET, Ttl: 60}}}
		} else {
			resp.AuthenticatedData = true
			resp.Answer = []mdns.RR{&mdns.A{Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 60}, A: []byte{1, 2, 3, 4}}}
		}
		return resp, nil
	}
	res, err := ValidateDNSSEC(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !res.HasDNSKEY || !res.Validated || res.Chain != "valid" {
		t.Fatalf("%+v", res)
	}
}

func TestValidateDNSSECBroken(t *testing.T) {
	orig := dnsExchange
	defer func() { dnsExchange = orig }()
	dnsExchange = func(msg *mdns.Msg, server string) (*mdns.Msg, error) {
		resp := new(mdns.Msg)
		resp.SetReply(msg)
		if msg.Question[0].Qtype == mdns.TypeDNSKEY {
			resp.Answer = []mdns.RR{&mdns.DNSKEY{Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeDNSKEY, Class: mdns.ClassINET, Ttl: 60}}}
		} else {
			resp.AuthenticatedData = false
		}
		return resp, nil
	}
	res, err := ValidateDNSSEC(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !res.HasDNSKEY || res.Validated || res.Chain != "broken" {
		t.Fatalf("%+v", res)
	}
}
