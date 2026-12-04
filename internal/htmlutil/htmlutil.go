// Package htmlutil extracts titles and links from HTML documents.
package htmlutil

import (
	"strings"

	"golang.org/x/net/html"
)

// Title returns the text of the first title element.
func Title(src string) string {
	doc, err := html.Parse(strings.NewReader(src))
	if err != nil {
		return ""
	}
	var title string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if title != "" {
			return
		}
		if n.Type == html.ElementNode && n.Data == "title" {
			title = strings.TrimSpace(textContent(n))
			return
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return title
}

// Refs returns href and src values in document order.
func Refs(src string) []string {
	tokenizer := html.NewTokenizer(strings.NewReader(src))
	var refs []string
	for {
		tt := tokenizer.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		_, hasAttr := tokenizer.TagName()
		if !hasAttr {
			continue
		}
		for {
			key, val, more := tokenizer.TagAttr()
			name := strings.ToLower(string(key))
			if name == "href" || name == "src" {
				ref := strings.TrimSpace(string(val))
				if ref != "" {
					refs = append(refs, ref)
				}
			}
			if !more {
				break
			}
		}
	}
	return refs
}

func textContent(n *html.Node) string {
	var b strings.Builder
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return b.String()
}
