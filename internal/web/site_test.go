package web

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseRobots(t *testing.T) {
	raw := `User-agent: *
Disallow: /admin
Disallow: /private
Sitemap: https://example.com/sitemap.xml
User-agent: Googlebot
Disallow: /
`
	res := &RobotsTxt{Crawlable: true}
	parseRobots(raw, res)
	if res.DisallowCount != 3 {
		t.Fatalf("disallow=%d", res.DisallowCount)
	}
	if len(res.SitemapURLs) != 1 || res.SitemapURLs[0] != "https://example.com/sitemap.xml" {
		t.Fatalf("%v", res.SitemapURLs)
	}
	if !res.Crawlable {
		t.Fatal("star disallow /admin should still be crawlable")
	}
	res2 := &RobotsTxt{Crawlable: true}
	parseRobots("User-agent: *\nDisallow: /\n", res2)
	if res2.Crawlable {
		t.Fatal("expected blocked")
	}
}

func TestProbeSiteWithFixtures(t *testing.T) {
	orig := siteFetch
	siteFetch = func(rawURL string, timeout time.Duration) ([]byte, int, string, error) {
		switch {
		case strings.HasSuffix(rawURL, "/robots.txt"):
			body := "User-agent: *\nDisallow: /tmp\nSitemap: https://example.com/sitemap.xml\n"
			return []byte(body), 200, "", nil
		case strings.HasSuffix(rawURL, "/sitemap.xml"):
			body := `<?xml version="1.0"?><urlset><url><loc>https://example.com/</loc></url><url><loc>https://example.com/a</loc></url></urlset>`
			return []byte(body), 200, "", nil
		default:
			return nil, 404, "", nil
		}
	}
	t.Cleanup(func() { siteFetch = orig })

	robots, sm := ProbeSite("https://example.com/page", time.Second)
	if robots == nil || !robots.Present || robots.DisallowCount != 1 {
		t.Fatalf("%+v", robots)
	}
	if sm == nil || sm.URLCount != 2 || sm.IsIndex {
		t.Fatalf("%+v", sm)
	}
}

func TestParseSocialTags(t *testing.T) {
	html := `<html><head>
<meta property="og:title" content="Hello">
<meta property="og:description" content="World">
<meta property="og:image" content="https://example.com/i.png">
<meta name="twitter:card" content="summary">
<meta name="twitter:title" content="Tw">
</head></html>`
	tags := ParseSocialTags(html)
	if tags.OGTitle != "Hello" || tags.OGDescription != "World" || tags.TwitterCard != "summary" {
		t.Fatalf("%+v", tags)
	}
}

func TestProbeSiteRefusesCrossOriginAndPrivateSitemap(t *testing.T) {
	cases := []struct {
		name    string
		sitemap string
	}{
		{"cross-origin", "https://evil.example/sitemap.xml"},
		{"metadata", "http://169.254.169.254/latest/meta-data/"},
		{"loopback", "http://127.0.0.1/sitemap.xml"},
		{"private", "http://192.168.1.1/sitemap.xml"},
		{"cgnat", "http://100.64.0.1/sitemap.xml"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fetchHits := 0
			orig := siteFetch
			siteFetch = func(rawURL string, timeout time.Duration) ([]byte, int, string, error) {
				fetchHits++
				if strings.HasSuffix(rawURL, "/robots.txt") {
					body := "User-agent: *\nSitemap: " + tc.sitemap + "\n"
					return []byte(body), 200, "", nil
				}
				t.Fatalf("siteFetch must not be called for refused sitemap %q, got %q", tc.sitemap, rawURL)
				return nil, 0, "", nil
			}
			t.Cleanup(func() { siteFetch = orig })

			robots, sm := ProbeSite("https://example.com/page", time.Second)
			if robots == nil || !robots.Present {
				t.Fatalf("robots: %+v", robots)
			}
			if len(robots.SitemapURLs) != 1 || robots.SitemapURLs[0] != tc.sitemap {
				t.Fatalf("sitemap urls: %v", robots.SitemapURLs)
			}
			if sm == nil || sm.Error == "" {
				t.Fatalf("expected sitemap refusal error, got %+v", sm)
			}
			if fetchHits != 1 {
				t.Fatalf("expected only robots fetch, got %d siteFetch calls", fetchHits)
			}
		})
	}
}

func TestRequireSameOriginHTTP(t *testing.T) {
	if err := requireSameOriginHTTP("https://example.com/sitemap.xml", "https://example.com"); err != nil {
		t.Fatal(err)
	}
	if err := requireSameOriginHTTP("http://evil.com/s.xml", "https://example.com"); err == nil {
		t.Fatal("expected cross-origin rejection")
	}
	if err := requireSameOriginHTTP("ftp://example.com/s.xml", "https://example.com"); err == nil {
		t.Fatal("expected scheme rejection")
	}
}

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{"127.0.0.1", "::1", "10.0.0.1", "192.168.0.1", "172.16.5.1",
		"169.254.169.254", "100.64.0.1", "100.127.255.255", "0.0.0.0"}
	for _, s := range blocked {
		if !isBlockedIP(net.ParseIP(s)) {
			t.Fatalf("expected blocked: %s", s)
		}
	}
	if isBlockedIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("8.8.8.8 should be allowed")
	}
}
