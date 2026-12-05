package crawl

import "strings"

// Classify returns a device type from open ports and OUI vendor heuristics.
// Possible values: router, switch, ap, nas, printer, camera, tv, phone,
// computer, server, iot, unknown.
func Classify(ports []int, vendor string) string {
	portSet := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		portSet[p] = struct{}{}
	}
	has := func(p int) bool {
		_, ok := portSet[p]
		return ok
	}
	v := strings.ToLower(vendor)

	// Port signals — first match wins (priority order from the plan).
	switch {
	case has(9100):
		return "printer"
	case has(7547):
		return "router"
	case has(161):
		if vendorSuggests(v, "cisco", "ubiquiti", "mikrotik", "tp-link", "netgear", "aruba", "juniper") {
			if vendorSuggests(v, "ubiquiti") && !has(22) {
				return "ap"
			}
			return "router"
		}
		return "switch"
	case has(5000) || has(32400):
		return "nas"
	case has(554) || has(8554):
		return "camera"
	case has(5353) && len(ports) == 1:
		return "iot"
	case has(548) || has(445) || has(3389):
		return "computer"
	case has(22) && has(80):
		return "server"
	}

	// Vendor substring signals.
	switch {
	case vendorSuggests(v, "apple"):
		if has(548) {
			return "computer"
		}
		return "phone"
	case vendorSuggests(v, "samsung"):
		if has(8001) || has(8002) || has(55000) {
			return "tv"
		}
		return "phone"
	case vendorSuggests(v, "xiaomi", "huawei"):
		return "phone"
	case vendorSuggests(v, "synology", "qnap", "buffalo"):
		return "nas"
	case vendorSuggests(v, "hikvision", "dahua", "axis"):
		return "camera"
	case vendorSuggests(v, "canon", "brother", "epson") || (strings.Contains(v, "hp") && (strings.Contains(v, "inc") || strings.Contains(v, "hewlett"))):
		return "printer"
	case vendorSuggests(v, "cisco", "ubiquiti", "mikrotik", "tp-link", "netgear"):
		if has(8080) || has(443) || has(80) {
			if vendorSuggests(v, "ubiquiti") {
				return "ap"
			}
			return "router"
		}
		return "router"
	}

	// Late web-port heuristic.
	if has(8080) || has(443) || has(80) {
		return "server"
	}
	if len(ports) == 0 && v == "" {
		return "unknown"
	}
	return "unknown"
}

func vendorSuggests(vendor string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(vendor, n) {
			return true
		}
	}
	return false
}
