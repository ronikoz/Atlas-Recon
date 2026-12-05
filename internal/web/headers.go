package web

import (
	"strconv"
	"strings"
)

// HeaderEntry describes one security header observation.
type HeaderEntry struct {
	Present bool     `json:"present"`
	Value   string   `json:"value,omitempty"`
	Valid   bool     `json:"valid"`
	Notes   []string `json:"notes,omitempty"`
}

// SecurityHeadersResult is the graded security-headers analysis.
type SecurityHeadersResult struct {
	StrictTransportSecurity HeaderEntry `json:"strict_transport_security"`
	ContentSecurityPolicy   HeaderEntry `json:"content_security_policy"`
	XFrameOptions           HeaderEntry `json:"x_frame_options"`
	XContentTypeOptions     HeaderEntry `json:"x_content_type_options"`
	ReferrerPolicy          HeaderEntry `json:"referrer_policy"`
	PermissionsPolicy       HeaderEntry `json:"permissions_policy"`
	CORSOrigin              HeaderEntry `json:"cors_origin,omitempty"`
	Grade                   string      `json:"grade"`
	Issues                  []string    `json:"issues,omitempty"`
}

var referrerPolicies = map[string]bool{
	"no-referrer":                     true,
	"no-referrer-when-downgrade":      true,
	"origin":                          true,
	"origin-when-cross-origin":        true,
	"same-origin":                     true,
	"strict-origin":                   true,
	"strict-origin-when-cross-origin": true,
	"unsafe-url":                      true,
}

// AnalyzeHeaders grades HTTP security headers.
func AnalyzeHeaders(headers map[string]string) SecurityHeadersResult {
	h := normalizeHeaders(headers)
	var res SecurityHeadersResult
	var issues []string

	res.StrictTransportSecurity = analyzeHSTS(h["strict-transport-security"], &issues)
	res.ContentSecurityPolicy = analyzeCSP(h["content-security-policy"], &issues)
	res.XFrameOptions = analyzeXFO(h["x-frame-options"], &issues)
	res.XContentTypeOptions = analyzeXCTO(h["x-content-type-options"], &issues)
	res.ReferrerPolicy = analyzeReferrer(h["referrer-policy"], &issues)
	res.PermissionsPolicy = analyzePresent(h["permissions-policy"])
	if v := h["access-control-allow-origin"]; v != "" {
		res.CORSOrigin = HeaderEntry{Present: true, Value: v, Valid: true}
		if v == "*" {
			note := "Access-Control-Allow-Origin is *"
			res.CORSOrigin.Notes = append(res.CORSOrigin.Notes, note)
			issues = append(issues, note)
		}
	}

	res.Grade = gradeHeaders(res)
	res.Issues = issues
	return res
}

func normalizeHeaders(headers map[string]string) map[string]string {
	out := make(map[string]string, len(headers))
	for k, v := range headers {
		out[strings.ToLower(k)] = v
	}
	return out
}

func analyzeHSTS(value string, issues *[]string) HeaderEntry {
	e := HeaderEntry{Present: value != "", Value: value}
	if !e.Present {
		*issues = append(*issues, "Missing Strict-Transport-Security")
		return e
	}
	e.Valid = true
	lower := strings.ToLower(value)
	maxAge := int64(-1)
	for _, part := range strings.Split(lower, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "max-age=") {
			n, err := strconv.ParseInt(strings.TrimPrefix(part, "max-age="), 10, 64)
			if err != nil || n <= 0 {
				e.Valid = false
				e.Notes = append(e.Notes, "invalid max-age")
				*issues = append(*issues, "HSTS max-age invalid")
			} else {
				maxAge = n
			}
		}
	}
	if maxAge >= 0 && maxAge < 15768000 {
		note := "HSTS max-age < 180 days"
		e.Notes = append(e.Notes, note)
		*issues = append(*issues, note)
	}
	if !strings.Contains(lower, "includesubdomains") {
		e.Notes = append(e.Notes, "missing includeSubDomains")
	}
	return e
}

func analyzeCSP(value string, issues *[]string) HeaderEntry {
	e := HeaderEntry{Present: value != "", Value: value}
	if !e.Present {
		*issues = append(*issues, "Missing Content-Security-Policy")
		return e
	}
	e.Valid = true
	lower := strings.ToLower(value)
	if !strings.Contains(lower, "default-src") {
		e.Notes = append(e.Notes, "missing default-src")
	}
	if strings.Contains(lower, "unsafe-inline") {
		note := "CSP contains unsafe-inline"
		e.Notes = append(e.Notes, note)
		*issues = append(*issues, note)
	}
	if strings.Contains(lower, "unsafe-eval") {
		note := "CSP contains unsafe-eval"
		e.Notes = append(e.Notes, note)
		*issues = append(*issues, note)
	}
	return e
}

func analyzeXFO(value string, issues *[]string) HeaderEntry {
	e := HeaderEntry{Present: value != "", Value: value}
	if !e.Present {
		*issues = append(*issues, "Missing X-Frame-Options")
		return e
	}
	upper := strings.ToUpper(strings.TrimSpace(value))
	if upper == "DENY" || upper == "SAMEORIGIN" {
		e.Valid = true
	} else {
		e.Valid = false
		e.Notes = append(e.Notes, "deprecated or invalid X-Frame-Options value")
		*issues = append(*issues, "Invalid X-Frame-Options")
	}
	return e
}

func analyzeXCTO(value string, issues *[]string) HeaderEntry {
	e := HeaderEntry{Present: value != "", Value: value}
	if !e.Present {
		*issues = append(*issues, "Missing X-Content-Type-Options")
		return e
	}
	if strings.EqualFold(strings.TrimSpace(value), "nosniff") {
		e.Valid = true
	} else {
		e.Valid = false
		*issues = append(*issues, "Invalid X-Content-Type-Options")
	}
	return e
}

func analyzeReferrer(value string, issues *[]string) HeaderEntry {
	e := HeaderEntry{Present: value != "", Value: value}
	if !e.Present {
		return e
	}
	if referrerPolicies[strings.ToLower(strings.TrimSpace(value))] {
		e.Valid = true
	} else {
		e.Valid = false
		*issues = append(*issues, "Invalid Referrer-Policy")
	}
	return e
}

func analyzePresent(value string) HeaderEntry {
	return HeaderEntry{Present: value != "", Value: value, Valid: value != ""}
}

func gradeHeaders(res SecurityHeadersResult) string {
	grades := []string{"A+", "A", "B", "C", "D", "F"}
	idx := 0
	capAt := func(max string) {
		for i, g := range grades {
			if g == max {
				if idx < i {
					idx = i
				}
				return
			}
		}
	}
	bump := func() {
		if idx < len(grades)-1 {
			idx++
		}
	}

	if !res.StrictTransportSecurity.Present {
		capAt("D")
	}
	if !res.ContentSecurityPolicy.Present {
		capAt("B")
	}
	if !res.XFrameOptions.Present {
		bump()
	}
	if !res.XContentTypeOptions.Present {
		bump()
	}
	for _, note := range res.StrictTransportSecurity.Notes {
		if strings.Contains(note, "max-age") {
			bump()
		}
	}
	for _, note := range res.ContentSecurityPolicy.Notes {
		if strings.Contains(note, "unsafe-") {
			bump()
		}
	}
	if res.XFrameOptions.Present && !res.XFrameOptions.Valid {
		bump()
	}
	return grades[idx]
}
