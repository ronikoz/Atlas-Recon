// Package mailsec checks SPF, DMARC, and DKIM DNS records.
package mailsec

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strings"
)

var lookupTXT = net.LookupTXT

// SPFResult is a parsed SPF policy.
type SPFResult struct {
	Present  bool     `json:"present"`
	Record   string   `json:"record,omitempty"`
	Policy   string   `json:"policy"`
	AllQual  string   `json:"all_qualifier"`
	Includes []string `json:"includes,omitempty"`
	Issues   []string `json:"issues,omitempty"`
}

// DMARCResult is a parsed DMARC policy.
type DMARCResult struct {
	Present         bool     `json:"present"`
	Record          string   `json:"record,omitempty"`
	Policy          string   `json:"policy"`
	SubdomainPolicy string   `json:"subdomain_policy,omitempty"`
	Coverage        int      `json:"coverage_pct"`
	ReportingURI    string   `json:"reporting_uri,omitempty"`
	Issues          []string `json:"issues,omitempty"`
}

// DKIMResult is one selector probe result.
type DKIMResult struct {
	Selector string   `json:"selector"`
	Present  bool     `json:"present"`
	KeyType  string   `json:"key_type,omitempty"`
	KeyBits  int      `json:"key_bits,omitempty"`
	Issues   []string `json:"issues,omitempty"`
}

// MailSecResult aggregates SPF/DMARC/DKIM.
type MailSecResult struct {
	Domain string       `json:"domain"`
	SPF    SPFResult    `json:"spf"`
	DMARC  DMARCResult  `json:"dmarc"`
	DKIM   []DKIMResult `json:"dkim"`
}

// DefaultDKIMSelectors are commonly used selectors.
var DefaultDKIMSelectors = []string{
	"default", "google", "mail", "selector1", "selector2", "dkim", "k1", "s1", "s2",
}

// Lookup runs SPF, DMARC, and DKIM checks for domain.
func Lookup(ctx context.Context, domain string) (MailSecResult, error) {
	_ = ctx
	domain = strings.TrimSpace(strings.TrimSuffix(domain, "."))
	res := MailSecResult{Domain: domain}
	res.SPF = CheckSPF(ctx, domain)
	res.DMARC = CheckDMARC(ctx, domain)
	res.DKIM = CheckDKIM(ctx, domain, DefaultDKIMSelectors)
	return res, nil
}

// CheckSPF parses the domain TXT SPF record.
func CheckSPF(ctx context.Context, domain string) SPFResult {
	_ = ctx
	recs, err := lookupTXT(domain)
	if err != nil {
		return SPFResult{Issues: []string{"TXT lookup failed"}}
	}
	var spf string
	for _, r := range recs {
		if strings.HasPrefix(strings.TrimSpace(r), "v=spf1") {
			spf = strings.TrimSpace(r)
			break
		}
	}
	if spf == "" {
		return SPFResult{Issues: []string{"missing SPF record"}}
	}
	out := SPFResult{Present: true, Record: spf, Policy: "neutral"}
	for _, tok := range strings.Fields(spf) {
		switch {
		case strings.HasPrefix(tok, "include:"):
			out.Includes = append(out.Includes, strings.TrimPrefix(tok, "include:"))
		case tok == "+all" || tok == "-all" || tok == "~all" || tok == "?all" || tok == "all":
			if tok == "all" {
				tok = "+all"
			}
			out.AllQual = tok
			switch tok {
			case "+all":
				out.Policy = "pass"
				out.Issues = append(out.Issues, "+all is permissive")
			case "-all":
				out.Policy = "fail"
			case "~all":
				out.Policy = "softfail"
			default:
				out.Policy = "neutral"
			}
		}
	}
	return out
}

// CheckDMARC parses _dmarc.{domain}.
func CheckDMARC(ctx context.Context, domain string) DMARCResult {
	_ = ctx
	recs, err := lookupTXT("_dmarc." + domain)
	if err != nil {
		return DMARCResult{Issues: []string{"DMARC lookup failed"}, Coverage: 100}
	}
	var raw string
	for _, r := range recs {
		if strings.Contains(strings.ToLower(r), "v=dmarc1") {
			raw = strings.TrimSpace(r)
			break
		}
	}
	if raw == "" {
		return DMARCResult{Issues: []string{"missing DMARC record"}, Coverage: 100}
	}
	out := DMARCResult{Present: true, Record: raw, Coverage: 100}
	for _, part := range strings.Split(raw, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])
		switch k {
		case "p":
			out.Policy = strings.ToLower(v)
		case "sp":
			out.SubdomainPolicy = strings.ToLower(v)
		case "pct":
			var n int
			fmt.Sscanf(v, "%d", &n)
			out.Coverage = n
		case "rua":
			out.ReportingURI = v
		}
	}
	if out.Policy == "none" {
		out.Issues = append(out.Issues, "p=none provides no enforcement")
	}
	if out.Coverage > 0 && out.Coverage < 100 {
		out.Issues = append(out.Issues, "pct<100 partial coverage")
	}
	return out
}

// CheckDKIM probes selectors for DKIM TXT records.
func CheckDKIM(ctx context.Context, domain string, selectors []string) []DKIMResult {
	_ = ctx
	var out []DKIMResult
	for _, sel := range selectors {
		name := sel + "._domainkey." + domain
		recs, err := lookupTXT(name)
		if err != nil || len(recs) == 0 {
			out = append(out, DKIMResult{Selector: sel, Present: false})
			continue
		}
		joined := strings.Join(recs, "")
		if !strings.Contains(strings.ToUpper(joined), "V=DKIM1") && !strings.Contains(joined, "p=") {
			out = append(out, DKIMResult{Selector: sel, Present: false})
			continue
		}
		dr := DKIMResult{Selector: sel, Present: true, KeyType: "rsa"}
		for _, part := range strings.Split(joined, ";") {
			part = strings.TrimSpace(part)
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(kv[0])) {
			case "k":
				dr.KeyType = strings.ToLower(strings.TrimSpace(kv[1]))
			case "p":
				key := strings.TrimSpace(kv[1])
				if key == "" {
					dr.Issues = append(dr.Issues, "revoked key (empty p=)")
					continue
				}
				if raw, err := base64.StdEncoding.DecodeString(key); err == nil && dr.KeyType == "rsa" {
					dr.KeyBits = len(raw) * 8
					if dr.KeyBits < 1024 {
						dr.Issues = append(dr.Issues, "RSA key < 1024 bits")
					}
				}
			}
		}
		out = append(out, dr)
	}
	return out
}

// Format renders a human-readable mailsec summary.
func Format(res MailSecResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Domain: %s\n", res.Domain)
	spfMark := "✗"
	if res.SPF.Present {
		spfMark = "✓"
	}
	fmt.Fprintf(&b, "SPF:   %s %s (%s)\n", spfMark, res.SPF.AllQual, res.SPF.Policy)
	dmarcMark := "✗"
	if res.DMARC.Present {
		dmarcMark = "✓"
	}
	fmt.Fprintf(&b, "DMARC: %s %s (%d%%)\n", dmarcMark, res.DMARC.Policy, res.DMARC.Coverage)
	for _, d := range res.DKIM {
		mark := "✗"
		detail := "not found"
		if d.Present {
			mark = "✓"
			detail = fmt.Sprintf("%s", d.KeyType)
			if d.KeyBits > 0 {
				detail = fmt.Sprintf("%s %d", d.KeyType, d.KeyBits)
			}
		}
		fmt.Fprintf(&b, "DKIM:  %s %s (%s)\n", mark, d.Selector, detail)
	}
	return b.String()
}

// ToJSON marshals the result.
func ToJSON(res MailSecResult) ([]byte, error) {
	return json.MarshalIndent(res, "", "  ")
}
