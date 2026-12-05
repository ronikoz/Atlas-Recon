package crawl

import (
	"errors"
	"runtime"
	"testing"
)

func TestReadARPTableLinux(t *testing.T) {
	out := []byte(`Address          HWtype  HWaddress           Flags Mask  Iface
192.168.1.1      ether   aa:bb:cc:dd:ee:ff   C           eth0
192.168.1.10     ether   11:22:33:44:55:66   C           eth0
192.168.1.20     (incomplete)                              eth0
`)
	got := parseARPLinux(out)
	if got["192.168.1.1"] != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected mapping: %+v", got)
	}
	if got["192.168.1.10"] != "11:22:33:44:55:66" {
		t.Fatalf("unexpected mapping: %+v", got)
	}
	if _, ok := got["192.168.1.20"]; ok {
		t.Fatal("incomplete entry should be skipped")
	}
}

func TestReadARPTableMacOS(t *testing.T) {
	out := []byte(`router.local (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
? (192.168.1.42) at 11:22:33:44:55:66 on en0 ifscope [ethernet]
? (192.168.1.99) at (incomplete) on en0 ifscope [ethernet]
`)
	got := parseARPMacOS(out)
	if got["192.168.1.1"] != "aa:bb:cc:dd:ee:ff" {
		t.Fatalf("unexpected mapping: %+v", got)
	}
	if got["192.168.1.42"] != "11:22:33:44:55:66" {
		t.Fatalf("unexpected mapping: %+v", got)
	}
	if _, ok := got["192.168.1.99"]; ok {
		t.Fatal("incomplete entry should be skipped")
	}
}

func TestReadARPTableMissing(t *testing.T) {
	origLook := arpLookPath
	defer func() { arpLookPath = origLook }()
	arpLookPath = func(string) (string, error) {
		return "", errors.New("not found")
	}
	got, err := ReadARPTable()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("expected empty map, got %+v", got)
	}
}

func TestReadARPTableIntegration(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("arp integration only on darwin/linux")
	}
	got, err := ReadARPTable()
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("expected non-nil map")
	}
}
