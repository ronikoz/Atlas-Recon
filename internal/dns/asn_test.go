package dns

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestParseCymruTXT(t *testing.T) {
	info := parseCymruTXT("1.1.1.1", `"13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11"`)
	if info.ASN != "13335" || info.BGPPrefix != "1.1.1.0/24" || info.Country != "AU" {
		t.Fatalf("%+v", info)
	}
}

func TestLookupASNPrivate(t *testing.T) {
	info := LookupASN(context.Background(), "192.168.1.1")
	if info.Error == "" {
		t.Fatal("expected private IP error")
	}
}

func TestLookupASNInjected(t *testing.T) {
	orig := asnTXTLookup
	asnTXTLookup = func(qname string) (string, error) {
		if !strings.Contains(qname, "origin.asn.cymru.com") {
			t.Fatalf("qname %s", qname)
		}
		return "13335 | 1.1.1.0/24 | AU | apnic | 2011-08-11", nil
	}
	t.Cleanup(func() { asnTXTLookup = orig })

	info := LookupASN(context.Background(), "1.1.1.1")
	if info.ASN != "13335" || info.BGPPrefix != "1.1.1.0/24" {
		t.Fatalf("%+v", info)
	}
	text := FormatASN([]ASNInfo{info})
	if !strings.Contains(text, "AS13335") || !strings.Contains(text, "1.1.1.0/24") {
		t.Fatal(text)
	}
}

func TestCymruQueryNameIPv4(t *testing.T) {
	name, err := cymruQueryName(net.ParseIP("1.2.3.4"))
	if err != nil {
		t.Fatal(err)
	}
	if name != "4.3.2.1.origin.asn.cymru.com." {
		t.Fatal(name)
	}
}
