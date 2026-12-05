package web

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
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
		sm = fetchSitemap(robots.SitemapURLs[0], timeout)
	} else {
		// Common fallback when robots omits Sitemap:
		candidate := origin + "/sitemap.xml"
		sm = fetchSitemap(candidate, timeout)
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

func fetchSitemap(sitemapURL string, timeout time.Duration) *Sitemap {
	sm := &Sitemap{URL: sitemapURL}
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

func fetchURLBytes(rawURL string, timeout time.Duration) (body []byte, status int, encoding string, err error) {
	client := &http.Client{Timeout: timeout}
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
