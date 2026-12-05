package crawl

import "testing"

func TestClassifyPrinter(t *testing.T) {
	if got := Classify([]int{9100}, ""); got != "printer" {
		t.Fatalf("got %q", got)
	}
}

func TestClassifyRouter(t *testing.T) {
	if got := Classify([]int{7547}, ""); got != "router" {
		t.Fatalf("got %q", got)
	}
}

func TestClassifyAppleComputer(t *testing.T) {
	if got := Classify([]int{548}, "Apple, Inc."); got != "computer" {
		t.Fatalf("got %q", got)
	}
}

func TestClassifyUnknown(t *testing.T) {
	if got := Classify(nil, ""); got != "unknown" {
		t.Fatalf("got %q", got)
	}
}

func TestClassifyServerOverridesDefault(t *testing.T) {
	if got := Classify([]int{22, 80}, ""); got != "server" {
		t.Fatalf("got %q", got)
	}
}

func TestClassifyTableDriven(t *testing.T) {
	cases := []struct {
		name   string
		ports  []int
		vendor string
		want   string
	}{
		{"camera-rtsp", []int{554}, "", "camera"},
		{"camera-alt", []int{8554}, "", "camera"},
		{"nas-synology", []int{5000}, "", "nas"},
		{"nas-plex", []int{32400}, "", "nas"},
		{"nas-vendor", nil, "Synology Inc.", "nas"},
		{"iot-mdns", []int{5353}, "", "iot"},
		{"computer-rdp", []int{3389}, "", "computer"},
		{"computer-smb", []int{445}, "", "computer"},
		{"apple-phone", []int{62078}, "Apple, Inc.", "phone"},
		{"hikvision", nil, "Hikvision Digital", "camera"},
		{"cisco-router", []int{80, 443}, "Cisco Systems", "router"},
		{"snmp-switch", []int{161}, "", "switch"},
		{"web-server", []int{8080}, "", "server"},
		{"brother-printer", nil, "Brother Industries", "printer"},
		{"qnap", nil, "QNAP Systems", "nas"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Classify(tc.ports, tc.vendor); got != tc.want {
				t.Fatalf("Classify(%v, %q)=%q want %q", tc.ports, tc.vendor, got, tc.want)
			}
		})
	}
}
