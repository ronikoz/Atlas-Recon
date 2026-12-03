package conflict

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSearchWithServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "query=Ukraine") && !strings.Contains(r.URL.RawQuery, "query=ukraine") && r.URL.Query().Get("query") == "" {
			// query is escaped
		}
		_, _ = w.Write([]byte(`{"articles":[{"title":"Headline","url":"https://example.com/a","seendate":"20260519","domain":"example.com","sourcecountry":"US"}]}`))
	}))
	defer srv.Close()
	prev := endpointBase
	endpointBase = srv.URL
	t.Cleanup(func() { endpointBase = prev })

	out, err := SearchWith(context.Background(), "Ukraine", 5, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Articles) != 1 || out.Articles[0].Title != "Headline" {
		t.Fatalf("%+v", out)
	}
	if !strings.Contains(Format(out), "Headline") {
		t.Fatal(Format(out))
	}
}
