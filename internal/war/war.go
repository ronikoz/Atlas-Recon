// Package war reads Institute for the Study of War RSS items and map links for a place.
package war

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/geo"
	"github.com/ronikoz/atlas-recon/internal/httpclient"
)

// Item is one RSS entry.
type Item struct {
	Title   string `json:"title"`
	Link    string `json:"link"`
	PubDate string `json:"pub_date"`
	Summary string `json:"summary"`
}

// Result is a war-intel lookup.
type Result struct {
	Target   string            `json:"target"`
	MapLinks map[string]string `json:"map_links,omitempty"`
	Reports  []Item            `json:"reports"`
	Error    string            `json:"error,omitempty"`
}

type rss struct {
	XMLName xml.Name `xml:"rss"`
	Channel struct {
		Items []struct {
			Title   string `xml:"title"`
			Link    string `xml:"link"`
			PubDate string `xml:"pubDate"`
			Desc    string `xml:"description"`
		} `xml:"item"`
	} `xml:"channel"`
}

// Search geocodes target for map links and reads the ISW feed.
func Search(ctx context.Context, target string, limit int) (Result, error) {
	return SearchWith(ctx, target, limit, nil)
}

// SearchWith uses client for the RSS feed. Geocoding still uses Nominatim
// unless target is coordinates.
func SearchWith(ctx context.Context, target string, limit int, client *http.Client) (Result, error) {
	if limit <= 0 {
		limit = 5
	}
	out := Result{Target: target, MapLinks: map[string]string{}, Reports: []Item{}}
	if place, err := geo.Search(ctx, target, ""); err == nil && place.Found {
		out.MapLinks = map[string]string{
			"DeepStateMap": fmt.Sprintf("https://deepstatemap.live/en#10/%f/%f", place.Lat, place.Lon),
			"Google Maps":  fmt.Sprintf("https://www.google.com/maps/@%f,%f,11z", place.Lat, place.Lon),
		}
	}
	if client == nil {
		client = httpclient.New(20*time.Second, false)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feedURL, nil)
	if err != nil {
		out.Error = err.Error()
		return out, err
	}
	resp, err := client.Do(req)
	if err != nil {
		out.Error = err.Error()
		return out, nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		out.Error = err.Error()
		return out, nil
	}
	items, err := ParseFeed(body, limit)
	if err != nil {
		out.Error = err.Error()
		return out, nil
	}
	out.Reports = items
	return out, nil
}

// ParseFeed extracts RSS items. A feed error is returned to the caller.
func ParseFeed(data []byte, limit int) ([]Item, error) {
	var doc rss
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var items []Item
	for _, raw := range doc.Channel.Items {
		if len(items) >= limit {
			break
		}
		summary := strings.TrimSpace(raw.Desc)
		if len(summary) > 200 {
			summary = summary[:200] + "..."
		}
		title := strings.TrimSpace(raw.Title)
		if title == "" {
			title = "Untitled"
		}
		items = append(items, Item{Title: title, Link: strings.TrimSpace(raw.Link), PubDate: raw.PubDate, Summary: summary})
	}
	if items == nil {
		items = []Item{}
	}
	return items, nil
}

var feedURL = "https://www.understandingwar.org/feeds.xml"

// Format prints map links and report titles.
func Format(result Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "War intel: %s\n", result.Target)
	for name, link := range result.MapLinks {
		fmt.Fprintf(&b, "%s: %s\n", name, link)
	}
	if result.Error != "" {
		fmt.Fprintf(&b, "Feed: %s\n", result.Error)
	}
	if len(result.Reports) == 0 {
		b.WriteString("No reports parsed.\n")
		return b.String()
	}
	for _, item := range result.Reports {
		fmt.Fprintf(&b, "- %s\n  %s\n", item.Title, item.Link)
	}
	return b.String()
}
