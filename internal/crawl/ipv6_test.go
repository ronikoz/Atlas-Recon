package crawl

import (
	"errors"
	"testing"
)

func TestReadIPv6NeighborsLinux(t *testing.T) {
	out := []byte(`fe80::1%eth0 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
2001:db8::2 dev eth0 lladdr 11:22:33:44:55:66 STALE
fe80::3 dev eth0 FAILED
`)
	got := parseIPv6Linux(out)
	if len(got) < 2 {
		t.Fatalf("expected >=2 neighbors, got %+v", got)
	}
	if got[0].IP != "fe80::1" || got[0].MAC != "aa:bb:cc:dd:ee:ff" || got[0].State != "REACHABLE" {
		t.Fatalf("unexpected first neighbor: %+v", got[0])
	}
}

func TestReadIPv6NeighborsMacOS(t *testing.T) {
	out := []byte(`Neighbor                        Linklayer Address  Netif Expire    St Flgs Prbs
fe80::1%en0                    aa:bb:cc:dd:ee:ff  en0  permanent
2001:db8::9                    11:22:33:44:55:66  en0  1h2m3s
`)
	got := parseIPv6MacOS(out)
	if len(got) != 2 {
		t.Fatalf("expected 2 neighbors, got %+v", got)
	}
	if got[0].IP != "fe80::1" || got[0].MAC != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected first: %+v", got[0])
	}
}

func TestReadIPv6NeighborsMissing(t *testing.T) {
	orig := ipv6LookPath
	defer func() { ipv6LookPath = orig }()
	ipv6LookPath = func(string) (string, error) { return "", errors.New("missing") }
	got, err := ReadIPv6Neighbors()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty, got %+v", got)
	}
}

func TestIPv6MergeWithExisting(t *testing.T) {
	hosts := []HostResult{
		{IP: "192.168.1.10", MAC: "aa:bb:cc:dd:ee:ff", OpenPorts: nil},
	}
	neighbors := []IPv6Neighbor{
		{IP: "fe80::10", MAC: "aa:bb:cc:dd:ee:ff", State: "REACHABLE"},
		{IP: "fe80::99", MAC: "11:22:33:44:55:66", State: "STALE"},
	}
	merged := MergeIPv6Neighbors(hosts, neighbors)
	if len(merged) != 2 {
		t.Fatalf("expected 2 hosts, got %d", len(merged))
	}
	if len(merged[0].IPv6Addresses) != 1 || merged[0].IPv6Addresses[0] != "fe80::10" {
		t.Fatalf("expected IPv6 appended to first host: %+v", merged[0])
	}
	if merged[1].IP != "fe80::99" || merged[1].MAC != "11:22:33:44:55:66" {
		t.Fatalf("expected new IPv6-only host: %+v", merged[1])
	}
}
