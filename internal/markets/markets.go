// Package markets reads open Polymarket events.
package markets

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/httpclient"
)

// Market is one contract inside an event.
type Market struct {
	Question      string `json:"question"`
	OutcomePrices string `json:"outcomePrices"`
}

// Event is a Polymarket event.
type Event struct {
	Title   string   `json:"title"`
	Markets []Market `json:"markets"`
}

// Result is a filtered event list.
type Result struct {
	Query  string  `json:"query"`
	Events []Event `json:"events"`
	Error  string  `json:"error,omitempty"`
}

// Search returns open events whose title or question contains query.
func Search(ctx context.Context, query string, limit int) (Result, error) {
	return SearchWith(ctx, query, limit, nil)
}

// SearchWith uses client.
func SearchWith(ctx context.Context, query string, limit int, client *http.Client) (Result, error) {
	query = strings.TrimSpace(query)
	if limit <= 0 {
		limit = 5
	}
	out := Result{Query: query, Events: []Event{}}
	if query == "" {
		return out, fmt.Errorf("empty query")
	}
	if client == nil {
		client = httpclient.New(15*time.Second, false)
	}
	endpoint := fmt.Sprintf("%s?q=%s&limit=100&closed=false", endpointBase, url.QueryEscape(query))
	var events []Event
	if err := httpclient.GetJSON(ctx, client, endpoint, &events); err != nil {
		out.Error = err.Error()
		return out, err
	}
	needle := strings.ToLower(query)
	for _, event := range events {
		if len(out.Events) >= limit {
			break
		}
		titleHit := strings.Contains(strings.ToLower(event.Title), needle)
		var kept []Market
		for _, market := range event.Markets {
			if titleHit || strings.Contains(strings.ToLower(market.Question), needle) {
				kept = append(kept, market)
			}
		}
		if titleHit || len(kept) > 0 {
			event.Markets = kept
			out.Events = append(out.Events, event)
		}
	}
	return out, nil
}

var endpointBase = "https://gamma-api.polymarket.com/events"

// Prices decodes the outcomePrices field, which the API sometimes returns as a JSON string.
func Prices(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var parsed []string
	if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
		return parsed
	}
	return []string{raw}
}

// Format prints matching events.
func Format(result Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Markets: %s\n", result.Query)
	if result.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", result.Error)
		return b.String()
	}
	if len(result.Events) == 0 {
		b.WriteString("No markets found.\n")
		return b.String()
	}
	for _, event := range result.Events {
		fmt.Fprintf(&b, "- %s\n", event.Title)
		for _, market := range event.Markets {
			fmt.Fprintf(&b, "  %s", market.Question)
			if prices := Prices(market.OutcomePrices); len(prices) > 0 {
				fmt.Fprintf(&b, " [%s]", strings.Join(prices, ", "))
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}
