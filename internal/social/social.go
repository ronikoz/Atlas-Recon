// Package social reads public Bluesky posts.
package social

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/httpclient"
)

// Post is a public Bluesky post.
type Post struct {
	Text     string `json:"text"`
	Handle   string `json:"author_handle"`
	Name     string `json:"display_name"`
	PostedAt string `json:"posted_at"`
	Replies  int    `json:"replies"`
	Reposts  int    `json:"reposts"`
	Likes    int    `json:"likes"`
}

// Result is a social query.
type Result struct {
	Query string `json:"query"`
	Posts []Post `json:"posts"`
	Error string `json:"error,omitempty"`
}

type feedResponse struct {
	Feed []struct {
		Post struct {
			Author struct {
				Handle      string `json:"handle"`
				DisplayName string `json:"displayName"`
			} `json:"author"`
			Record struct {
				Text      string `json:"text"`
				CreatedAt string `json:"createdAt"`
			} `json:"record"`
			ReplyCount  int `json:"replyCount"`
			RepostCount int `json:"repostCount"`
			LikeCount   int `json:"likeCount"`
		} `json:"post"`
	} `json:"feed"`
}

type searchResponse struct {
	Posts []struct {
		Author struct {
			Handle      string `json:"handle"`
			DisplayName string `json:"displayName"`
		} `json:"author"`
		Record struct {
			Text      string `json:"text"`
			CreatedAt string `json:"createdAt"`
		} `json:"record"`
		ReplyCount  int `json:"replyCount"`
		RepostCount int `json:"repostCount"`
		LikeCount   int `json:"likeCount"`
	} `json:"posts"`
}

// Search looks up a handle feed when query contains a dot and no spaces.
// Otherwise it calls the public search endpoint.
func Search(ctx context.Context, query string, limit int) (Result, error) {
	return SearchWith(ctx, query, limit, nil)
}

// SearchWith uses client.
func SearchWith(ctx context.Context, query string, limit int, client *http.Client) (Result, error) {
	query = strings.TrimPrefix(strings.TrimSpace(query), "@")
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}
	out := Result{Query: query, Posts: []Post{}}
	if query == "" {
		return out, fmt.Errorf("empty query")
	}
	if client == nil {
		client = httpclient.New(15*time.Second, false)
	}
	var endpoint string
	authorFeed := strings.Contains(query, ".") && !strings.Contains(query, " ")
	if authorFeed {
		endpoint = fmt.Sprintf("%s/xrpc/app.bsky.feed.getAuthorFeed?actor=%s&limit=%d", apiBase, url.QueryEscape(query), limit)
		var payload feedResponse
		if err := httpclient.GetJSON(ctx, client, endpoint, &payload); err != nil {
			out.Error = err.Error()
			return out, err
		}
		for _, item := range payload.Feed {
			out.Posts = append(out.Posts, Post{
				Text:     item.Post.Record.Text,
				Handle:   item.Post.Author.Handle,
				Name:     item.Post.Author.DisplayName,
				PostedAt: item.Post.Record.CreatedAt,
				Replies:  item.Post.ReplyCount,
				Reposts:  item.Post.RepostCount,
				Likes:    item.Post.LikeCount,
			})
		}
		return out, nil
	}
	endpoint = fmt.Sprintf("%s/xrpc/app.bsky.feed.searchPosts?q=%s&limit=%d", apiBase, url.QueryEscape(query), limit)
	var payload searchResponse
	if err := httpclient.GetJSON(ctx, client, endpoint, &payload); err != nil {
		out.Error = err.Error()
		return out, err
	}
	for _, item := range payload.Posts {
		out.Posts = append(out.Posts, Post{
			Text:     item.Record.Text,
			Handle:   item.Author.Handle,
			Name:     item.Author.DisplayName,
			PostedAt: item.Record.CreatedAt,
			Replies:  item.ReplyCount,
			Reposts:  item.RepostCount,
			Likes:    item.LikeCount,
		})
	}
	return out, nil
}

var apiBase = "https://public.api.bsky.app"

// Format prints posts.
func Format(result Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Social: %s\n", result.Query)
	if result.Error != "" {
		fmt.Fprintf(&b, "Error: %s\n", result.Error)
		return b.String()
	}
	if len(result.Posts) == 0 {
		b.WriteString("No posts found.\n")
		return b.String()
	}
	for _, post := range result.Posts {
		fmt.Fprintf(&b, "- @%s: %s\n", post.Handle, post.Text)
	}
	return b.String()
}
