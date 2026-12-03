// Package conflict reads article lists from the GDELT 2.0 Doc API.
package conflict

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/httpclient"
)

// Article is one GDELT article.
type Article struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Seen    string `json:"seendate"`
	Domain  string `json:"domain"`
	Country string `json:"sourcecountry"`
}

// Result is a conflict query.
type Result struct {
	Query    string    `json:"query"`
	Articles []Article `json:"articles"`
	Error    string    `json:"error,omitempty"`
}

type gdeltResponse struct {
	Articles []Article `json:"articles"`
}

// Search queries GDELT. limit caps the article list.
func Search(ctx context.Context, query string, limit int) (Result, error) {
	return SearchWith(ctx, query, limit, nil)
}

// SearchWith uses client. A nil client uses the shared client.
func SearchWith(ctx context.Context, query string, limit int, client *http.Client) (Result, error) {
	query = strings.TrimSpace(query)
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}
	out := Result{Query: query, Articles: []Article{}}
	if query == "" {
		return out, fmt.Errorf("empty query")
	}
	if client == nil {
		client = httpclient.New(15*time.Second, false)
	}
	endpoint := fmt.Sprintf("%s?query=%s&mode=artlist&maxrecords=%d&format=json&sort=DateDesc",
		endpointBase, url.QueryEscape(query), limit)
	var payload gdeltResponse
	if err := httpclient.GetJSON(ctx, client, endpoint, &payload); err != nil {
		out.Error = err.Error()
		return out, err
	}
	out.Articles = payload.Articles
	if out.Articles == nil {
		out.Articles = []Article{}
	}
	return out, nil
}

// endpointBase is replaced in tests.
var endpointBase = "https://api.gdeltproject.org/api/v2/doc/doc"

// Format prints article titles and URLs.
func Format(result Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Conflict: %s\n", result.Query)
	if result.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", result.Error)
		return b.String()
	}
	if len(result.Articles) == 0 {
		b.WriteString("No articles found.\n")
		return b.String()
	}
	for _, article := range result.Articles {
		fmt.Fprintf(&b, "- %s\n  %s\n", article.Title, article.URL)
		if article.Seen != "" || article.Domain != "" {
			fmt.Fprintf(&b, "  %s %s\n", article.Seen, article.Domain)
		}
	}
	return b.String()
}
