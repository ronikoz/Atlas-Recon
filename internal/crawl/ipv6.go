package crawl

import (
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

// IPv6Neighbor is one entry from the OS NDP neighbor cache.
type IPv6Neighbor struct {
	IP    string `json:"ip"`
	MAC   string `json:"mac,omitempty"`
	State string `json:"state,omitempty"`
	Iface string `json:"iface,omitempty"`
}

// ipv6Exec runs NDP-related commands. Tests may replace this.
var ipv6Exec = func(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// ipv6LookPath finds NDP helper binaries. Tests may replace this.
var ipv6LookPath = exec.LookPath

var (
	linuxNeighRe = regexp.MustCompile(`^(\S+)\s+dev\s+(\S+)(?:\s+lladdr\s+([0-9a-fA-F:]+))?(?:\s+(\S+))?`)
	macOSNDPRe   = regexp.MustCompile(`^(\S+)\s+([0-9a-fA-F:]+)\s+(\S+)\s+(\S+)`)
)

// ReadIPv6Neighbors returns entries from the OS IPv6 neighbor cache.
// Missing binaries or command failures yield an empty slice and nil error.
func ReadIPv6Neighbors() ([]IPv6Neighbor, error) {
	switch runtime.GOOS {
	case "linux":
		path, err := ipv6LookPath("ip")
		if err != nil {
			return nil, nil
		}
		out, err := ipv6Exec(path, "-6", "neigh", "show")
		if err != nil && len(out) == 0 {
			return nil, nil
		}
		return parseIPv6Linux(out), nil
	case "darwin":
		path, err := ipv6LookPath("ndp")
		if err != nil {
			return nil, nil
		}
		out, err := ipv6Exec(path, "-an")
		if err != nil && len(out) == 0 {
			return nil, nil
		}
		return parseIPv6MacOS(out), nil
	case "windows":
		path, err := ipv6LookPath("netsh")
		if err != nil {
			return nil, nil
		}
		out, err := ipv6Exec(path, "interface", "ipv6", "show", "neighbors")
		if err != nil && len(out) == 0 {
			return nil, nil
		}
		return parseIPv6Windows(out), nil
	default:
		return nil, nil
	}
}

func parseIPv6Linux(out []byte) []IPv6Neighbor {
	var result []IPv6Neighbor
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := linuxNeighRe.FindStringSubmatch(line)
		if len(m) == 0 {
			continue
		}
		ip := stripZone(m[1])
		n := IPv6Neighbor{IP: ip, Iface: m[2], MAC: strings.ToLower(m[3]), State: strings.ToUpper(m[4])}
		if n.MAC != "" {
			n.MAC = normalizeMAC(n.MAC)
		}
		result = append(result, n)
	}
	return result
}

func parseIPv6MacOS(out []byte) []IPv6Neighbor {
	var result []IPv6Neighbor
	for i, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if i == 0 && strings.Contains(strings.ToLower(line), "neighbor") {
			continue
		}
		m := macOSNDPRe.FindStringSubmatch(line)
		if len(m) != 5 {
			continue
		}
		mac := strings.ToLower(m[2])
		if !looksLikeMAC(mac) {
			continue
		}
		result = append(result, IPv6Neighbor{
			IP:    stripZone(m[1]),
			MAC:   normalizeMAC(mac),
			Iface: m[3],
			State: strings.ToUpper(m[4]),
		})
	}
	return result
}

func parseIPv6Windows(out []byte) []IPv6Neighbor {
	var result []IPv6Neighbor
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 4 {
			continue
		}
		// Example: 1  fe80::1  aa-bb-cc-dd-ee-ff  Reachable
		ip := fields[1]
		mac := strings.ToLower(strings.ReplaceAll(fields[2], "-", ":"))
		if !looksLikeMAC(mac) {
			continue
		}
		result = append(result, IPv6Neighbor{
			IP:    stripZone(ip),
			MAC:   normalizeMAC(mac),
			State: strings.ToUpper(fields[3]),
		})
	}
	return result
}

func stripZone(ip string) string {
	if i := strings.IndexByte(ip, '%'); i >= 0 {
		return ip[:i]
	}
	return ip
}

// MergeIPv6Neighbors attaches IPv6 addresses to matching hosts by MAC,
// or appends new HostResult entries for unmatched neighbors.
func MergeIPv6Neighbors(hosts []HostResult, neighbors []IPv6Neighbor) []HostResult {
	if len(neighbors) == 0 {
		return hosts
	}
	byMAC := make(map[string]int, len(hosts))
	for i, h := range hosts {
		if h.MAC == "" {
			continue
		}
		byMAC[strings.ToLower(h.MAC)] = i
	}
	seenIP := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		seenIP[h.IP] = struct{}{}
	}
	for _, n := range neighbors {
		if n.IP == "" {
			continue
		}
		if _, ok := seenIP[n.IP]; ok {
			continue
		}
		mac := strings.ToLower(n.MAC)
		if idx, ok := byMAC[mac]; ok && mac != "" {
			hosts[idx].IPv6Addresses = appendUnique(hosts[idx].IPv6Addresses, n.IP)
			continue
		}
		hr := HostResult{IP: n.IP, MAC: n.MAC}
		if n.MAC != "" {
			// Vendor filled by caller via oui.Lookup when desired.
			hr.Vendor = ""
		}
		hr.IPv6Addresses = []string{n.IP}
		hosts = append(hosts, hr)
		seenIP[n.IP] = struct{}{}
		if mac != "" {
			byMAC[mac] = len(hosts) - 1
		}
	}
	return hosts
}

func appendUnique(list []string, v string) []string {
	for _, existing := range list {
		if existing == v {
			return list
		}
	}
	return append(list, v)
}
