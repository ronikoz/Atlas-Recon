package dns

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestMain(m *testing.M) {
	fetchTTL = func(string, string) (map[string]uint32, error) { return nil, nil }
	os.Exit(m.Run())
}

func TestLookupA(t *testing.T) {
	stubLookupIP(t, []net.IP{net.ParseIP("192.0.2.10"), net.ParseIP("2001:db8::10")}, nil)
	recs, err := Lookup("example.com", []string{"A"})
	if err != nil {
		t.Fatalf("Lookup A failed: %v", err)
	}
	if len(recs) == 0 {
		t.Fatal("expected at least one A record")
	}
	for _, r := range recs {
		if r.Type != "A" {
			t.Errorf("expected type A, got %s", r.Type)
		}
		if r.Value == "" {
			t.Error("expected non-empty A value")
		}
	}
}

func TestLookupMX(t *testing.T) {
	original := lookupMXNet
	lookupMXNet = func(domain string) ([]*net.MX, error) {
		return []*net.MX{{Host: "mail.example.com.", Pref: 10}}, nil
	}
	t.Cleanup(func() { lookupMXNet = original })
	recs, err := Lookup("example.com", []string{"MX"})
	if err != nil {
		t.Fatalf("Lookup MX failed: %v", err)
	}
	if len(recs) == 0 {
		t.Fatal("expected at least one MX record")
	}
	for _, r := range recs {
		if r.Type != "MX" {
			t.Errorf("expected type MX, got %s", r.Type)
		}
		if !strings.Contains(r.Value, " ") {
			t.Errorf("expected 'pref host' format, got %q", r.Value)
		}
	}
}

func TestLookupInvalidDomain(t *testing.T) {
	stubLookupIP(t, nil, fmt.Errorf("no such host"))
	_, err := Lookup("this-domain-definitely-does-not-exist-12345.com", []string{"A"})
	if err == nil {
		t.Fatal("expected error for nonexistent domain")
	}
}

func TestFormatRecords(t *testing.T) {
	recs := []Record{
		{Name: "example.com.", Type: "A", Value: "93.184.216.34"},
	}
	out := FormatRecords(recs)
	if out == "" {
		t.Error("expected non-empty formatted output")
	}
	if !strings.Contains(out, "A") || !strings.Contains(out, "example.com") {
		t.Errorf("expected output to contain record info, got: %s", out)
	}
}

func TestFormatRecordsEmpty(t *testing.T) {
	out := FormatRecords(nil)
	if out != "No records found." {
		t.Errorf("expected 'No records found.', got %q", out)
	}
}

func TestRecordsToJSON(t *testing.T) {
	recs := []Record{
		{Name: "example.com.", Type: "A", Value: "93.184.216.34"},
	}
	data, err := RecordsToJSON(recs)
	if err != nil {
		t.Fatalf("RecordsToJSON failed: %v", err)
	}
	var out struct {
		Records []Record `json:"records"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("JSON unmarshal failed: %v", err)
	}
	if len(out.Records) != 1 {
		t.Errorf("expected 1 record, got %d", len(out.Records))
	}
}

func TestRecordsToJSONEmpty(t *testing.T) {
	data, err := RecordsToJSON(nil)
	if err != nil {
		t.Fatalf("RecordsToJSON nil failed: %v", err)
	}
	if !strings.Contains(string(data), `"records"`) {
		t.Errorf("expected records key, got %s", string(data))
	}
}

func TestLookupPTRAndRetry(t *testing.T) {
	original := lookupAddr
	lookupAddr = func(addr string) ([]string, error) {
		return []string{"example.com."}, nil
	}
	t.Cleanup(func() { lookupAddr = original })
	recs, err := Lookup("192.0.2.1", []string{"ptr"})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Type != "PTR" || recs[0].Value != "example.com." {
		t.Fatalf("%+v", recs)
	}
	if _, err := Lookup("example.com", []string{"PTR"}); err == nil {
		t.Fatal("expected PTR to reject a hostname")
	}

	calls := 0
	originalIP := lookupIP
	lookupIP = func(domain string) ([]net.IP, error) {
		calls++
		if calls == 1 {
			return nil, fmt.Errorf("temporary")
		}
		return []net.IP{net.ParseIP("192.0.2.10")}, nil
	}
	t.Cleanup(func() { lookupIP = originalIP })
	retried, err := LookupWithRetry("example.com", []string{"A"}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(retried) == 0 || retried[0].Type != "A" {
		t.Fatalf("calls %d recs %+v", calls, retried)
	}
}

func TestLookupUnsupportedType(t *testing.T) {
	_, err := Lookup("cloudflare.com", []string{"FOOBAR"})
	if err == nil {
		t.Fatal("expected error for unsupported type FOOBAR")
	}
	if !strings.Contains(err.Error(), "unsupported record type") {
		t.Errorf("expected 'unsupported record type', got: %v", err)
	}
}

func TestLookupSOA(t *testing.T) {
	orig := dnsExchange
	dnsExchange = func(msg *mdns.Msg, server string) (*mdns.Msg, error) {
		if msg.Question[0].Qtype != mdns.TypeSOA {
			t.Fatalf("qtype %d", msg.Question[0].Qtype)
		}
		resp := new(mdns.Msg)
		resp.Answer = []mdns.RR{
			&mdns.SOA{
				Hdr:     mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 3600},
				Ns:      "ns1.example.com.",
				Mbox:    "hostmaster.example.com.",
				Serial:  2026010101,
				Refresh: 7200,
				Retry:   900,
				Expire:  1209600,
				Minttl:  3600,
			},
		}
		return resp, nil
	}
	t.Cleanup(func() { dnsExchange = orig })

	recs, err := Lookup("example.com", []string{"SOA"})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Type != "SOA" {
		t.Fatalf("%+v", recs)
	}
	if !strings.Contains(recs[0].Value, "ns1.example.com") || !strings.Contains(recs[0].Value, "2026010101") {
		t.Fatalf("value %q", recs[0].Value)
	}
}

func TestTTLAppliedFromAnswer(t *testing.T) {
	msg := new(mdns.Msg)
	msg.Answer = []mdns.RR{
		&mdns.A{Hdr: mdns.RR_Header{Name: "example.com.", Rrtype: mdns.TypeA, Class: mdns.ClassINET, Ttl: 300}, A: net.ParseIP("192.0.2.10")},
	}
	got := ttlsFromMessage(msg)
	if got["192.0.2.10"] != 300 {
		t.Fatal(got)
	}
	fetchTTL = func(name, qtype string) (map[string]uint32, error) {
		if name != "example.com" || qtype != "A" {
			t.Fatalf("lookup %s %s", name, qtype)
		}
		return map[string]uint32{"192.0.2.10": 300}, nil
	}
	t.Cleanup(func() {
		fetchTTL = func(string, string) (map[string]uint32, error) { return nil, nil }
	})
	stubLookupIP(t, []net.IP{net.ParseIP("192.0.2.10")}, nil)
	recs, err := Lookup("example.com", []string{"A"})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].TTL != 300 {
		t.Fatalf("%+v", recs)
	}
}

func stubLookupIP(t *testing.T, ips []net.IP, err error) {
	t.Helper()
	original := lookupIP
	lookupIP = func(domain string) ([]net.IP, error) {
		return ips, err
	}
	t.Cleanup(func() { lookupIP = original })
}
