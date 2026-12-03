package markets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSearchFilters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[
			{"title":"Election night","markets":[{"question":"Winner?","outcomePrices":"[\"0.4\",\"0.6\"]"}]},
			{"title":"Other","markets":[{"question":"Unrelated","outcomePrices":"0.1"}]}
		]`))
	}))
	defer srv.Close()
	prev := endpointBase
	endpointBase = srv.URL
	t.Cleanup(func() { endpointBase = prev })
	out, err := SearchWith(context.Background(), "election", 5, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Events) != 1 || out.Events[0].Title != "Election night" {
		t.Fatalf("%+v", out)
	}
	if len(Prices(out.Events[0].Markets[0].OutcomePrices)) != 2 {
		t.Fatal(Prices(out.Events[0].Markets[0].OutcomePrices))
	}
	if !strings.Contains(Format(out), "Winner?") {
		t.Fatal(Format(out))
	}
}
