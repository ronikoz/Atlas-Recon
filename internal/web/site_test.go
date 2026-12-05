package web

import (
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
