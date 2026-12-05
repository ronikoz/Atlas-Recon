package crawl

import (
	"context"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// lookupAddr resolves PTR records. Tests may replace this.
var lookupAddr = net.LookupAddr

// hostnameExec runs hostname-related helpers. Tests may replace this.
var hostnameExec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.CombinedOutput()
}

// hostnameLookPath finds optional hostname helper binaries.
var hostnameLookPath = exec.LookPath

var mdnsPtrRe = regexp.MustCompile(`(?i)\s([A-Za-z0-9._-]+\.local)\.?`)

// ResolveHostname tries PTR DNS, then mDNS, returning the first success.
// Each method uses a 2-second deadline. Returns "" if all methods fail.
func ResolveHostname(ctx context.Context, ip string) string {
	if strings.TrimSpace(ip) == "" {
		return ""
	}
	if name := resolvePTR(ctx, ip); name != "" {
		return name
	}
	if name := resolveMDNS(ctx, ip); name != "" {
		return name
	}
	return ""
}

func resolvePTR(ctx context.Context, ip string) string {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	type result struct {
		names []string
		err   error
	}
	ch := make(chan result, 1)
	go func() {
		names, err := lookupAddr(ip)
		ch <- result{names: names, err: err}
	}()
	select {
	case <-cctx.Done():
		return ""
	case r := <-ch:
		if r.err != nil || len(r.names) == 0 {
			return ""
		}
		return strings.TrimSuffix(strings.TrimSpace(r.names[0]), ".")
	}
}

func resolveMDNS(ctx context.Context, ip string) string {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	switch runtime.GOOS {
	case "darwin":
		return resolveDNSD(cctx, ip)
	case "linux":
		return resolveAvahi(cctx, ip)
	default:
		return ""
	}
}

func resolveDNSD(ctx context.Context, ip string) string {
	path, err := hostnameLookPath("dns-sd")
	if err != nil {
		return ""
	}
	rev := reverseIPv4(ip)
	if rev == "" {
		return ""
	}
	out, err := hostnameExec(ctx, path, "-t", "1", "-Q", rev+".in-addr.arpa.", "PTR")
	if err != nil && len(out) == 0 {
		return ""
	}
	m := mdnsPtrRe.FindStringSubmatch(string(out))
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSuffix(m[1], ".")
}

func resolveAvahi(ctx context.Context, ip string) string {
	path, err := hostnameLookPath("avahi-resolve-address")
	if err != nil {
		return ""
	}
	out, err := hostnameExec(ctx, path, ip)
	if err != nil && len(out) == 0 {
		return ""
	}
	// Output: "192.168.1.1\trouter.local"
	fields := strings.Fields(string(out))
	if len(fields) < 2 {
		return ""
	}
	return strings.TrimSuffix(fields[len(fields)-1], ".")
}

func reverseIPv4(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	v4 := parsed.To4()
	if v4 == nil {
		return ""
	}
	return strings.Join([]string{
		strconv.Itoa(int(v4[3])),
		strconv.Itoa(int(v4[2])),
		strconv.Itoa(int(v4[1])),
		strconv.Itoa(int(v4[0])),
	}, ".")
}
