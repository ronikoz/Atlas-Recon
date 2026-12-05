package ipgeo

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLookupPrivateIP(t *testing.T) {
	res, err := Lookup(context.Background(), "192.168.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsPrivate {
		t.Fatalf("%+v", res)
	}
}

func TestLookupLoopback(t *testing.T) {
	res, err := Lookup(context.Background(), "127.0.0.1")
	if err != nil || !res.IsPrivate {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestLookupPublic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success", "isp": "Cloudflare", "org": "Cloudflare Inc",
			"as": "AS13335", "country": "United States", "countryCode": "US",
			"regionName": "California", "city": "San Francisco", "lat": 37.7, "lon": -122.4,
			"timezone": "America/Los_Angeles",
		})
	}))
	defer srv.Close()
	client := srv.Client()
	// Override by calling LookupWith against a custom URL via a redirecting client is hard;
	// instead hit the test server by temporarily wrapping LookupWith's request path.
	// Use LookupWith with a transport that rewrites host.
	client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		req.URL.Scheme = "http"
		req.URL.Host = srv.Listener.Addr().String()
		return http.DefaultTransport.RoundTrip(req)
	})
	res, err := LookupWith(context.Background(), "1.1.1.1", client)
	if err != nil {
		t.Fatal(err)
	}
	if res.ISP != "Cloudflare" || res.CountryCode != "US" || res.ASN != "AS13335" {
		t.Fatalf("%+v", res)
	}
}

func TestLookupWith429(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	client := srv.Client()
	client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		req.URL.Scheme = "http"
		req.URL.Host = srv.Listener.Addr().String()
		return http.DefaultTransport.RoundTrip(req)
	})
	_, err := LookupWith(context.Background(), "8.8.8.8", client)
	if err == nil {
		t.Fatal("expected rate limit error")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
