package crawl

import (
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

// arpExec runs an arp-related command. Tests replace this to feed mock output.
var arpExec = func(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// arpLookPath finds the arp binary. Tests may replace this.
var arpLookPath = exec.LookPath

var macOSARPRe = regexp.MustCompile(`\(([^)]+)\) at ([0-9a-fA-F:]+)`)

// ReadARPTable returns a map of IP → MAC from the OS ARP table.
// If the arp binary is missing, returns an empty map and a nil error.
func ReadARPTable() (map[string]string, error) {
	path, err := arpLookPath("arp")
	if err != nil {
		return map[string]string{}, nil
	}

	var out []byte
	switch runtime.GOOS {
	case "linux":
		out, err = arpExec(path, "-n")
	default:
		out, err = arpExec(path, "-a")
	}
	if err != nil && len(out) == 0 {
		return map[string]string{}, nil
	}
	switch runtime.GOOS {
	case "linux":
		return parseARPLinux(out), nil
	case "windows":
		return parseARPWindows(out), nil
	default:
		return parseARPMacOS(out), nil
	}
}

func parseARPLinux(out []byte) map[string]string {
	result := make(map[string]string)
	lines := strings.Split(string(out), "\n")
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if i == 0 && strings.Contains(strings.ToLower(line), "address") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		ip := fields[0]
		hwType := strings.ToLower(fields[1])
		mac := strings.ToLower(fields[2])
		if hwType != "ether" {
			continue
		}
		if !looksLikeMAC(mac) {
			continue
		}
		result[ip] = normalizeMAC(mac)
	}
	return result
}

func parseARPMacOS(out []byte) map[string]string {
	result := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		m := macOSARPRe.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		ip := m[1]
		mac := strings.ToLower(m[2])
		if strings.Contains(mac, "incomplete") || !looksLikeMAC(mac) {
			continue
		}
		result[ip] = normalizeMAC(mac)
	}
	return result
}

func parseARPWindows(out []byte) map[string]string {
	result := make(map[string]string)
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(strings.ToLower(line), "interface:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := fields[0]
		mac := strings.ToLower(strings.ReplaceAll(fields[1], "-", ":"))
		if !looksLikeMAC(mac) {
			continue
		}
		result[ip] = normalizeMAC(mac)
	}
	return result
}

func looksLikeMAC(mac string) bool {
	parts := strings.Split(mac, ":")
	if len(parts) != 6 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 2 {
			return false
		}
		for _, r := range p {
			if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
				return false
			}
		}
	}
	return true
}

func normalizeMAC(mac string) string {
	parts := strings.Split(strings.ToLower(mac), ":")
	for i, p := range parts {
		if len(p) == 1 {
			parts[i] = "0" + p
		}
	}
	return strings.Join(parts, ":")
}
