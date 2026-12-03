package war

import (
	"strings"
	"testing"
)

func TestParseFeed(t *testing.T) {
	raw := []byte(`<?xml version="1.0"?><rss version="2.0"><channel><item><title>Update</title><link>https://example.com/r</link><pubDate>Mon, 18 May 2026</pubDate><description>short</description></item></channel></rss>`)
	items, err := ParseFeed(raw, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Title != "Update" || items[0].Link != "https://example.com/r" {
		t.Fatalf("%+v", items)
	}
	text := Format(Result{Target: "Ukraine", Reports: items, MapLinks: map[string]string{"Google Maps": "https://maps.example"}})
	if !strings.Contains(text, "Update") || !strings.Contains(text, "Google Maps") {
		t.Fatal(text)
	}
}
