package web

import (
	"strings"

	"golang.org/x/net/html"
)

// SocialTags holds Open Graph and Twitter Card meta values.
type SocialTags struct {
	OGTitle       string `json:"og_title,omitempty"`
	OGDescription string `json:"og_description,omitempty"`
	OGImage       string `json:"og_image,omitempty"`
	OGType        string `json:"og_type,omitempty"`
	TwitterCard   string `json:"twitter_card,omitempty"`
	TwitterTitle  string `json:"twitter_title,omitempty"`
}

// ParseSocialTags extracts og:* and twitter:* meta tags from HTML.
func ParseSocialTags(src string) SocialTags {
	var tags SocialTags
	if strings.TrimSpace(src) == "" {
		return tags
	}
	tokenizer := html.NewTokenizer(strings.NewReader(src))
	for {
		tt := tokenizer.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		name, hasAttr := tokenizer.TagName()
		if string(name) != "meta" || !hasAttr {
			continue
		}
		var prop, nameAttr, content string
		for {
			key, val, more := tokenizer.TagAttr()
			k := strings.ToLower(string(key))
			v := strings.TrimSpace(string(val))
			switch k {
			case "property":
				prop = strings.ToLower(v)
			case "name":
				nameAttr = strings.ToLower(v)
			case "content":
				content = v
			}
			if !more {
				break
			}
		}
		if content == "" {
			continue
		}
		switch prop {
		case "og:title":
			if tags.OGTitle == "" {
				tags.OGTitle = content
			}
		case "og:description":
			if tags.OGDescription == "" {
				tags.OGDescription = content
			}
		case "og:image":
			if tags.OGImage == "" {
				tags.OGImage = content
			}
		case "og:type":
			if tags.OGType == "" {
				tags.OGType = content
			}
		}
		switch nameAttr {
		case "twitter:card":
			if tags.TwitterCard == "" {
				tags.TwitterCard = content
			}
		case "twitter:title":
			if tags.TwitterTitle == "" {
				tags.TwitterTitle = content
			}
		}
	}
	return tags
}

func (s SocialTags) empty() bool {
	return s.OGTitle == "" && s.OGDescription == "" && s.OGImage == "" &&
		s.OGType == "" && s.TwitterCard == "" && s.TwitterTitle == ""
}
