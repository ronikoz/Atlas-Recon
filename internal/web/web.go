// Package web provides HTTP/HTTPS probing and metadata extraction.
package web

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/htmlutil"
	"github.com/ronikoz/atlas-recon/internal/techfp"
	"github.com/ronikoz/atlas-recon/internal/version"
)

// ProbeOptions controls HTTP/HTTPS probe behavior.
type ProbeOptions struct {
	Timeout         time.Duration
	FollowRedirects bool
	Insecure        bool
	Site            bool // fetch robots.txt + sitemap
}

// TLSInfo holds extracted TLS certificate metadata.
type TLSInfo struct {
	Subject           string    `json:"subject"`
	Issuer            string    `json:"issuer"`
	DNSNames          []string  `json:"dns_names"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
	SelfSigned        bool      `json:"self_signed"`
}

// CookieInfo describes Set-Cookie security attributes.
type CookieInfo struct {
	Name     string   `json:"name"`
	Secure   bool     `json:"secure"`
	HttpOnly bool     `json:"http_only"`
	SameSite string   `json:"same_site"`
	Domain   string   `json:"domain,omitempty"`
	Path     string   `json:"path,omitempty"`
	Session  bool     `json:"session"`
	Issues   []string `json:"issues,omitempty"`
}

// ProbeResult contains the result of an HTTP/HTTPS probe.
type ProbeResult struct {
	URL             string                 `json:"url"`
	StatusCode      int                    `json:"status_code"`
	FinalURL        string                 `json:"final_url"`
	Title           string                 `json:"title"`
	ContentType     string                 `json:"content_type"`
	Headers         map[string]string      `json:"headers"`
	TLS             *TLSInfo               `json:"tls,omitempty"`
	CertChain       *CertChain             `json:"cert_chain,omitempty"`
	SecurityHeaders *SecurityHeadersResult `json:"security_headers,omitempty"`
	Cookies         []CookieInfo           `json:"cookies,omitempty"`
	Technologies    []techfp.Technology    `json:"technologies,omitempty"`
	Social          *SocialTags            `json:"social,omitempty"`
	Robots          *RobotsTxt             `json:"robots,omitempty"`
	Sitemap         *Sitemap               `json:"sitemap,omitempty"`
	RedirectChain   []string               `json:"redirect_chain"`
	DurationMs      int64                  `json:"duration_ms"`
	Error           string                 `json:"error,omitempty"`
}

// Probe performs an HTTP/HTTPS probe against a target URL or domain.
// If target has no scheme, https:// is tried first, then http:// as fallback.
func Probe(target string, opts ProbeOptions) (*ProbeResult, error) {
	if opts.Timeout == 0 {
		opts.Timeout = 10 * time.Second
	}

	// Ensure target has a scheme.
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme == "" {
		// Try https first, then http.
		httpsResult, httpsErr := probeURL("https://"+target, opts)
		if httpsErr == nil && httpsResult.Error == "" {
			return httpsResult, nil
		}
		return probeURL("http://"+target, opts)
	}

	return probeURL(target, opts)
}

func probeURL(rawURL string, opts ProbeOptions) (*ProbeResult, error) {
	result := &ProbeResult{URL: rawURL}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: opts.Insecure,
		},
	}

	client := &http.Client{
		Timeout:   opts.Timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			result.RedirectChain = append(result.RedirectChain, req.URL.String())
			if !opts.FollowRedirects && len(via) >= 1 {
				return http.ErrUseLastResponse
			}
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	req.Header.Set("User-Agent", version.UserAgent())

	started := time.Now()
	resp, err := client.Do(req)
	result.DurationMs = time.Since(started).Milliseconds()

	if err != nil {
		result.Error = err.Error()
		return result, nil
	}
	defer resp.Body.Close()

	result.StatusCode = resp.StatusCode
	result.FinalURL = resp.Request.URL.String()
	result.ContentType = resp.Header.Get("Content-Type")

	result.Headers = make(map[string]string)
	for k := range resp.Header {
		result.Headers[k] = resp.Header.Get(k)
	}

	// Extract title from body.
	var bodyStr string
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<19)) // 512KB max
	if err == nil {
		bodyStr = string(bodyBytes)
		result.Title = extractTitle(bodyStr)
	}

	https := strings.HasPrefix(strings.ToLower(result.FinalURL), "https://") ||
		strings.HasPrefix(strings.ToLower(rawURL), "https://")
	result.Cookies = ParseCookies(resp, https)
	sec := AnalyzeHeaders(result.Headers)
	result.SecurityHeaders = &sec
	cookieHeader := resp.Header.Get("Set-Cookie")
	result.Technologies = techfp.Fingerprint(result.Headers, bodyStr, cookieHeader)
	if social := ParseSocialTags(bodyStr); !social.empty() {
		result.Social = &social
	}

	// Extract TLS info + full chain.
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		chain := ExtractChain(resp.TLS)
		result.CertChain = &chain
		leaf := chain.Leaf
		result.TLS = &TLSInfo{
			Subject:           leaf.Subject,
			Issuer:            leaf.Issuer,
			DNSNames:          leaf.SubjectAltNames,
			NotBefore:         leaf.NotBefore,
			NotAfter:          leaf.NotAfter,
			FingerprintSHA256: leaf.FingerprintSHA256,
			SelfSigned:        leaf.SelfSigned,
		}
	}

	if opts.Site {
		base := result.FinalURL
		if base == "" {
			base = rawURL
		}
		robots, sm := ProbeSite(base, opts.Timeout)
		result.Robots = robots
		result.Sitemap = sm
	}

	return result, nil
}

// ParseCookies inspects Set-Cookie attributes for common security gaps.
func ParseCookies(resp *http.Response, overHTTPS bool) []CookieInfo {
	if resp == nil {
		return nil
	}
	var out []CookieInfo
	for _, c := range resp.Cookies() {
		info := CookieInfo{
			Name:     c.Name,
			Secure:   c.Secure,
			HttpOnly: c.HttpOnly,
			Domain:   c.Domain,
			Path:     c.Path,
			Session:  c.RawExpires == "" && c.MaxAge == 0,
		}
		switch c.SameSite {
		case http.SameSiteDefaultMode:
			info.SameSite = ""
		case http.SameSiteLaxMode:
			info.SameSite = "Lax"
		case http.SameSiteStrictMode:
			info.SameSite = "Strict"
		case http.SameSiteNoneMode:
			info.SameSite = "None"
		}
		if overHTTPS && !c.Secure {
			info.Issues = append(info.Issues, "Missing Secure flag")
		}
		if !c.HttpOnly {
			info.Issues = append(info.Issues, "Missing HttpOnly flag")
		}
		if info.SameSite == "" {
			info.Issues = append(info.Issues, "Missing SameSite attribute")
		}
		if info.SameSite == "None" && !c.Secure {
			info.Issues = append(info.Issues, "SameSite=None requires Secure")
		}
		out = append(out, info)
	}
	return out
}

func extractTitle(html string) string {
	if title := htmlutil.Title(html); title != "" {
		return title
	}
	lower := strings.ToLower(html)
	start := strings.Index(lower, "<title>")
	if start == -1 {
		return ""
	}
	start += len("<title>")
	end := strings.Index(lower[start:], "</title>")
	if end == -1 {
		return ""
	}
	return strings.TrimSpace(html[start : start+end])
}

// FormatProbe returns a human-readable summary of the probe result.
func FormatProbe(result *ProbeResult) string {
	if result == nil {
		return "No probe result."
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("URL: %s\n", result.URL))
	if result.FinalURL != "" && result.FinalURL != result.URL {
		b.WriteString(fmt.Sprintf("Final URL: %s\n", result.FinalURL))
	}
	b.WriteString(fmt.Sprintf("Status: %d", result.StatusCode))
	if statusText := http.StatusText(result.StatusCode); statusText != "" {
		b.WriteString(" " + statusText)
	}
	b.WriteString("\n")

	if result.Error != "" {
		b.WriteString(fmt.Sprintf("Error: %s\n", result.Error))
	}
	if result.Title != "" {
		b.WriteString(fmt.Sprintf("Title: %s\n", result.Title))
	}
	if result.ContentType != "" {
		b.WriteString(fmt.Sprintf("Content-Type: %s\n", result.ContentType))
	}
	if server := result.Headers["Server"]; server != "" {
		b.WriteString(fmt.Sprintf("Server: %s\n", server))
	}
	if powered := result.Headers["X-Powered-By"]; powered != "" {
		b.WriteString(fmt.Sprintf("X-Powered-By: %s\n", powered))
	}
	if result.TLS != nil {
		b.WriteString(fmt.Sprintf("TLS Subject: %s\n", result.TLS.Subject))
		b.WriteString(fmt.Sprintf("TLS Issuer: %s\n", result.TLS.Issuer))
		b.WriteString(fmt.Sprintf("TLS Valid: %s to %s\n",
			result.TLS.NotBefore.Format("2006-01-02"), result.TLS.NotAfter.Format("2006-01-02")))
		if result.TLS.SelfSigned {
			b.WriteString("TLS: self-signed\n")
		}
	}
	if result.CertChain != nil {
		b.WriteString(fmt.Sprintf("Cert chain valid: %v · expires in %d days\n", result.CertChain.Valid, result.CertChain.ExpiresInDays))
	}
	if result.SecurityHeaders != nil {
		b.WriteString(fmt.Sprintf("Security Headers: %s", result.SecurityHeaders.Grade))
		if len(result.SecurityHeaders.Issues) > 0 {
			b.WriteString(" · " + strings.Join(result.SecurityHeaders.Issues, "; "))
		}
		b.WriteString("\n")
		writeHeaderLine := func(name string, e HeaderEntry) {
			mark := "✗"
			if e.Present && e.Valid {
				mark = "✓"
			} else if e.Present {
				mark = "⚠"
			}
			b.WriteString(fmt.Sprintf("  %s %s\n", mark, name))
		}
		writeHeaderLine("Strict-Transport-Security", result.SecurityHeaders.StrictTransportSecurity)
		writeHeaderLine("Content-Security-Policy", result.SecurityHeaders.ContentSecurityPolicy)
		writeHeaderLine("X-Frame-Options", result.SecurityHeaders.XFrameOptions)
		writeHeaderLine("X-Content-Type-Options", result.SecurityHeaders.XContentTypeOptions)
		writeHeaderLine("Referrer-Policy", result.SecurityHeaders.ReferrerPolicy)
		writeHeaderLine("Permissions-Policy", result.SecurityHeaders.PermissionsPolicy)
	}
	if len(result.Cookies) > 0 {
		b.WriteString("Cookies:\n")
		for _, c := range result.Cookies {
			b.WriteString(fmt.Sprintf("  %s", c.Name))
			if len(c.Issues) > 0 {
				b.WriteString(" · " + strings.Join(c.Issues, "; "))
			}
			b.WriteString("\n")
		}
	}
	if len(result.Technologies) > 0 {
		b.WriteString("Technologies:")
		for i, tech := range result.Technologies {
			if i > 0 {
				b.WriteString(",")
			}
			b.WriteString(" " + tech.Name)
			if tech.Version != "" {
				b.WriteString("/" + tech.Version)
			}
		}
		b.WriteString("\n")
	}
	if result.Social != nil && !result.Social.empty() {
		b.WriteString("Social tags:\n")
		if result.Social.OGTitle != "" {
			b.WriteString(fmt.Sprintf("  og:title: %s\n", result.Social.OGTitle))
		}
		if result.Social.OGDescription != "" {
			b.WriteString(fmt.Sprintf("  og:description: %s\n", result.Social.OGDescription))
		}
		if result.Social.OGImage != "" {
			b.WriteString(fmt.Sprintf("  og:image: %s\n", result.Social.OGImage))
		}
		if result.Social.TwitterCard != "" {
			b.WriteString(fmt.Sprintf("  twitter:card: %s\n", result.Social.TwitterCard))
		}
	}
	if result.Robots != nil {
		if result.Robots.Error != "" && !result.Robots.Present {
			b.WriteString(fmt.Sprintf("robots.txt: error (%s)\n", result.Robots.Error))
		} else if !result.Robots.Present {
			b.WriteString("robots.txt: absent\n")
		} else {
			crawl := "crawlable"
			if !result.Robots.Crawlable {
				crawl = "blocked"
			}
			b.WriteString(fmt.Sprintf("robots.txt: present · %s · %d disallow · %d sitemap refs\n",
				crawl, result.Robots.DisallowCount, len(result.Robots.SitemapURLs)))
		}
	}
	if result.Sitemap != nil {
		if result.Sitemap.Error != "" && result.Sitemap.URLCount == 0 {
			b.WriteString(fmt.Sprintf("sitemap: error (%s)\n", result.Sitemap.Error))
		} else {
			kind := "urlset"
			if result.Sitemap.IsIndex {
				kind = "index"
			}
			b.WriteString(fmt.Sprintf("sitemap: %s · %d entries · %s\n", result.Sitemap.URL, result.Sitemap.URLCount, kind))
		}
	}
	if len(result.RedirectChain) > 0 {
		b.WriteString(fmt.Sprintf("Redirects: %s\n", strings.Join(result.RedirectChain, " -> ")))
	}
	b.WriteString(fmt.Sprintf("Duration: %dms", result.DurationMs))
	return b.String()
}

// ProbeToJSON marshals a probe result to indented JSON.
func ProbeToJSON(result *ProbeResult) ([]byte, error) {
	return json.MarshalIndent(result, "", "  ")
}
