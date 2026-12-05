package dns

import (
	"context"
	"strings"
	"testing"
)

func TestCheckBlocklistListed(t *testing.T) {
	orig := blocklistLookup
	blocklistLookup = func(qname string) (bool, string, error) {
		if strings.Contains(qname, "zen.spamhaus.org") {
			return true, "127.0.0.2", nil
		}
		return false, "", nil
	}
	t.Cleanup(func() { blocklistLookup = orig })

	res := CheckBlocklist(context.Background(), "203.0.113.10")
	if !res.Listed {
		t.Fatalf("%+v", res)
	}
	found := false
	for _, e := range res.Lists {
		if e.Name == "Spamhaus ZEN" && e.Listed {
			found = true
		}
	}
	if !found {
		t.Fatalf("spamhaus not listed: %+v", res.Lists)
	}
	text := FormatBlocklists([]BlocklistResult{res})
	if !strings.Contains(text, "LISTED") {
		t.Fatal(text)
	}
}

func TestCheckBlocklistClean(t *testing.T) {
	orig := blocklistLookup
	blocklistLookup = func(qname string) (bool, string, error) {
		return false, "", nil
	}
	t.Cleanup(func() { blocklistLookup = orig })

	res := CheckBlocklist(context.Background(), "203.0.113.20")
	if res.Listed {
		t.Fatalf("%+v", res)
	}
}

func TestCheckBlocklistInvalidIP(t *testing.T) {
	res := CheckBlocklist(context.Background(), "not-an-ip")
	if res.Listed {
		t.Fatal("should not be listed")
	}
	if len(res.Lists) != 3 {
		t.Fatalf("lists=%d", len(res.Lists))
	}
}

func TestCheckBlocklistQueryErrorDegrades(t *testing.T) {
	orig := blocklistLookup
	blocklistLookup = func(qname string) (bool, string, error) {
		return false, "", context.DeadlineExceeded
	}
	t.Cleanup(func() { blocklistLookup = orig })

	res := CheckBlocklist(context.Background(), "203.0.113.30")
	if res.Listed {
		t.Fatal("errors must not mark listed")
	}
}
