package recon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExtractDedupAndWildcard(t *testing.T) {
	names := Extract([]crtEntry{
		{NameValue: "*.Example.com\napi.example.com"},
		{NameValue: "api.example.com"},
		{NameValue: "other.org"},
		{CommonName: "www.example.com"},
	}, "example.com")
	if len(names) != 3 {
		t.Fatalf("names %+v", names)
	}
	if names[0] != "api.example.com" || names[1] != "example.com" || names[2] != "www.example.com" {
		t.Fatalf("order %+v", names)
	}
}

func TestEnumerateWithServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"name_value":"a.example.com\nwww.example.com"}]`))
	}))
	defer srv.Close()
	prev := endpointFor
	endpointFor = func(domain string) string { return srv.URL }
	t.Cleanup(func() { endpointFor = prev })

	out, err := EnumerateWith(context.Background(), "example.com", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Subdomains) != 2 || out.Subdomains[0] != "a.example.com" {
		t.Fatalf("%+v", out)
	}
	if !strings.Contains(Format(out), "www.example.com") {
		t.Fatalf("format %q", Format(out))
	}
}
