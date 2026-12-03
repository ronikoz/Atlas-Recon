package social

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAuthorFeed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, "getAuthorFeed") {
			t.Errorf("path %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"feed":[{"post":{"author":{"handle":"jay.bsky.team","displayName":"Jay"},"record":{"text":"hello","createdAt":"2026-05-19T00:00:00Z"},"likeCount":2}}]}`))
	}))
	defer srv.Close()
	prev := apiBase
	apiBase = srv.URL
	t.Cleanup(func() { apiBase = prev })
	out, err := SearchWith(context.Background(), "@jay.bsky.team", 5, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Posts) != 1 || out.Posts[0].Text != "hello" || out.Posts[0].Likes != 2 {
		t.Fatalf("%+v", out)
	}
	if !strings.Contains(Format(out), "hello") {
		t.Fatal(Format(out))
	}
}
