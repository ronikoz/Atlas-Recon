package web

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/version"
)

// RobotsTxt is a parsed robots.txt summary.
type RobotsTxt struct {
	Present       bool     `json:"present"`
	Crawlable     bool     `json:"crawlable"`
	DisallowCount int      `json:"disallow_count"`
	UserAgents    []string `json:"user_agents,omitempty"`
	SitemapURLs   []string `json:"sitemap_urls,omitempty"`
	Raw           string   `json:"raw,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// Sitemap summarizes a fetched sitemap.xml (or gzip variant).
type Sitemap struct {
	URL        string `json:"url"`
	URLCount   int    `json:"url_count"`
	IsIndex    bool   `json:"is_index"`
	Compressed bool   `json:"compressed"`
	Error      string `json:"error,omitempty"`
}

// siteFetch is injectable for tests.
var siteFetch = fetchURLBytes

// ProbeSite fetches robots.txt and the first listed sitemap for baseURL.
func ProbeSite(baseURL string, timeout time.Duration) (*RobotsTxt, *Sitemap) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	origin := originOf(baseURL)
	if origin == "" {
		r := &RobotsTxt{Error: "invalid base URL"}
		return r, nil
	}
	robots := fetchRobots(origin+"/robots.txt", timeout)
	var sm *Sitemap
	if len(robots.SitemapURLs) > 0 {
		sm = fetchSitemap(robots.SitemapURLs[0], origin, timeout)
	} else {
		// Common fallback when robots omits Sitemap:
		candidate := origin + "/sitemap.xml"
		sm = fetchSitemap(candidate, origin, timeout)
		if sm.Error != "" && sm.URLCount == 0 {
			sm = nil
		}
	}
	return robots, sm
}

func fetchRobots(robotsURL string, timeout time.Duration) *RobotsTxt {
	res := &RobotsTxt{Crawlable: true}
	body, status, _, err := siteFetch(robotsURL, timeout)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if status == http.StatusNotFound {
		res.Present = false
		return res
	}
	if status < 200 || status >= 300 {
		res.Error = fmt.Sprintf("HTTP %d", status)
		return res
	}
	res.Present = true
	raw := string(body)
	if len(raw) > 8192 {
		res.Raw = raw[:8192]
	} else {
		res.Raw = raw
	}
	parseRobots(raw, res)
	return res
}

func parseRobots(raw string, res *RobotsTxt) {
	uaSeen := map[string]bool{}
	currentUA := "*"
	starDisallowAll := false
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "user-agent:"):
			ua := strings.TrimSpace(line[len("user-agent:"):])
			currentUA = ua
			if ua != "" && !uaSeen[ua] {
				uaSeen[ua] = true
				res.UserAgents = append(res.UserAgents, ua)
			}
		case strings.HasPrefix(lower, "disallow:"):
			path := strings.TrimSpace(line[len("disallow:"):])
			if path != "" {
				res.DisallowCount++
			}
			if currentUA == "*" && (path == "/" || path == "/*") {
				starDisallowAll = true
			}
		case strings.HasPrefix(lower, "sitemap:"):
			u := strings.TrimSpace(line[len("sitemap:"):])
			if u != "" {
				res.SitemapURLs = append(res.SitemapURLs, u)
			}
		}
	}
	res.Crawlable = !starDisallowAll
}

func fetchSitemap(sitemapURL, origin string, timeout time.Duration) *Sitemap {
	sm := &Sitemap{URL: sitemapURL}
	if err := requireSameOriginHTTP(sitemapURL, origin); err != nil {
		sm.Error = err.Error()
		return sm
	}
	body, status, enc, err := siteFetch(sitemapURL, timeout)
	if err != nil {
		sm.Error = err.Error()
		return sm
	}
	if status < 200 || status >= 300 {
		sm.Error = fmt.Sprintf("HTTP %d", status)
		return sm
	}
	sm.Compressed = strings.Contains(strings.ToLower(enc), "gzip") ||
		strings.HasSuffix(strings.ToLower(sitemapURL), ".gz")
	data := body
	if sm.Compressed && !looksLikeXML(body) {
		zr, zerr := gzip.NewReader(bytes.NewReader(body))
		if zerr == nil {
			unzipped, rerr := io.ReadAll(io.LimitReader(zr, 2<<20))
			_ = zr.Close()
			if rerr == nil {
				data = unzipped
			}
		}
	}
	text := string(data)
	lower := strings.ToLower(text)
	sm.IsIndex = strings.Contains(lower, "<sitemapindex")
	sm.URLCount = strings.Count(lower, "<url>")
	if sm.IsIndex {
		sm.URLCount = strings.Count(lower, "<sitemap>")
	}
	return sm
}

func looksLikeXML(b []byte) bool {
	s := strings.TrimSpace(string(b))
	return strings.HasPrefix(s, "<") || strings.HasPrefix(s, "<?xml")
}

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// requireSameOriginHTTP ensures sitemapURL is http(s) and shares the robots origin host.
func requireSameOriginHTTP(sitemapURL, origin string) error {
	u, err := url.Parse(sitemapURL)
	if err != nil {
		return fmt.Errorf("invalid sitemap URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("sitemap scheme not allowed")
	}
	if u.Host == "" {
		return fmt.Errorf("sitemap host missing")
	}
	o, err := url.Parse(origin)
	if err != nil || o.Host == "" {
		return fmt.Errorf("invalid origin")
	}
	if !strings.EqualFold(u.Host, o.Host) {
		return fmt.Errorf("sitemap host not same-origin")
	}
	return nil
}

func fetchURLBytes(rawURL string, timeout time.Duration) (body []byte, status int, encoding string, err error) {
	if err := validateFetchURL(rawURL); err != nil {
		return nil, 0, "", err
	}
	transport := &http.Transport{
		DialContext: dialContextSafe,
		Proxy:       http.ProxyFromEnvironment,
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return validateFetchURL(req.URL.String())
		},
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, "", err
	}
	req.Header.Set("User-Agent", version.UserAgent())
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, resp.StatusCode, resp.Header.Get("Content-Encoding"), err
	}
	return b, resp.StatusCode, resp.Header.Get("Content-Encoding"), nil
}

func validateFetchURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme not allowed")
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("missing host")
	}
	if ip := net.ParseIP(host); ip != nil {
		if isBlockedIP(ip) {
			return fmt.Errorf("blocked address")
		}
		return nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return err
	}
	if len(ips) == 0 {
		return fmt.Errorf("no addresses for host")
	}
	for _, ip := range ips {
		if isBlockedIP(ip) {
			return fmt.Errorf("blocked address")
		}
	}
	return nil
}

func dialContextSafe(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ipa := range ips {
		if isBlockedIP(ipa.IP) {
			lastErr = fmt.Errorf("blocked address")
			continue
		}
		var d net.Dialer
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ipa.IP.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no dialable addresses")
	}
	return nil, lastErr
}

// isBlockedIP rejects loopback, private, link-local, CGNAT, and metadata-range addresses.
func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	// CGNAT / shared address space (RFC 6598): 100.64.0.0/10
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return true
		}
	}
	return false
}
