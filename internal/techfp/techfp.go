// Package techfp fingerprints web technologies from response signals.
package techfp

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"strings"
)

//go:embed signatures.json
var signaturesJSON []byte

// Technology is one detected product.
type Technology struct {
	Name       string `json:"name"`
	Category   string `json:"category"`
	Confidence string `json:"confidence"`
	Version    string `json:"version,omitempty"`
}

type signature struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Signals  struct {
		Headers      map[string]string `json:"headers"`
		BodyContains []string          `json:"body_contains"`
		Cookies      []string          `json:"cookies"`
	} `json:"signals"`
}

var (
	sigs       []signature
	versionRe  = regexp.MustCompile(`(?i)(?:^|[/ ])(\d+\.\d+(?:\.\d+)?)`)
	sigsLoaded bool
)

func loadSigs() {
	if sigsLoaded {
		return
	}
	_ = json.Unmarshal(signaturesJSON, &sigs)
	sigsLoaded = true
}

// Fingerprint detects technologies from headers, body, and cookie header text.
func Fingerprint(headers map[string]string, body, cookies string) []Technology {
	loadSigs()
	norm := map[string]string{}
	for k, v := range headers {
		norm[strings.ToLower(k)] = v
	}
	bodyLower := strings.ToLower(body)
	cookiesLower := strings.ToLower(cookies)
	var out []Technology
	for _, sig := range sigs {
		groups := 0
		matched := 0
		if len(sig.Signals.Headers) > 0 {
			groups++
			headerOK := true
			anyHeader := false
			for hk, want := range sig.Signals.Headers {
				got, ok := norm[strings.ToLower(hk)]
				if !ok {
					headerOK = false
					continue
				}
				if want == "" || strings.Contains(strings.ToLower(got), strings.ToLower(want)) {
					anyHeader = true
				} else {
					headerOK = false
				}
			}
			if headerOK && anyHeader {
				matched++
			}
		}
		if len(sig.Signals.BodyContains) > 0 {
			groups++
			for _, needle := range sig.Signals.BodyContains {
				if strings.Contains(bodyLower, strings.ToLower(needle)) {
					matched++
					break
				}
			}
		}
		if len(sig.Signals.Cookies) > 0 {
			groups++
			for _, needle := range sig.Signals.Cookies {
				if strings.Contains(cookiesLower, strings.ToLower(needle)) {
					matched++
					break
				}
			}
		}
		if groups == 0 || matched == 0 {
			continue
		}
		conf := "medium"
		if matched == groups {
			conf = "high"
		} else if matched == 1 && groups > 2 {
			conf = "low"
		}
		tech := Technology{Name: sig.Name, Category: sig.Category, Confidence: conf}
		if server := norm["server"]; server != "" && strings.EqualFold(sig.Category, "Web Server") {
			if m := versionRe.FindStringSubmatch(server); len(m) > 1 {
				tech.Version = m[1]
			}
		}
		out = append(out, tech)
	}
	return out
}
