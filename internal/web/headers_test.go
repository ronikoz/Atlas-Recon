package web

import "testing"

func TestGradeAPlus(t *testing.T) {
	res := AnalyzeHeaders(map[string]string{
		"Strict-Transport-Security": "max-age=63072000; includeSubDomains",
		"Content-Security-Policy":   "default-src 'self'",
		"X-Frame-Options":           "DENY",
		"X-Content-Type-Options":    "nosniff",
		"Referrer-Policy":           "no-referrer",
		"Permissions-Policy":        "geolocation=()",
	})
	if res.Grade != "A+" {
		t.Fatalf("grade=%q issues=%v", res.Grade, res.Issues)
	}
}

func TestGradeDMissingHSTS(t *testing.T) {
	res := AnalyzeHeaders(map[string]string{
		"Content-Security-Policy": "default-src 'self'",
		"X-Frame-Options":         "DENY",
		"X-Content-Type-Options":  "nosniff",
	})
	if res.Grade != "D" {
		t.Fatalf("grade=%q", res.Grade)
	}
}

func TestGradeCapCSP(t *testing.T) {
	res := AnalyzeHeaders(map[string]string{
		"Strict-Transport-Security": "max-age=63072000; includeSubDomains",
		"X-Frame-Options":           "DENY",
		"X-Content-Type-Options":    "nosniff",
	})
	if res.Grade != "B" {
		t.Fatalf("grade=%q", res.Grade)
	}
}

func TestHSTSMaxAgeShort(t *testing.T) {
	res := AnalyzeHeaders(map[string]string{
		"Strict-Transport-Security": "max-age=1000",
		"Content-Security-Policy":   "default-src 'self'",
		"X-Frame-Options":           "DENY",
		"X-Content-Type-Options":    "nosniff",
	})
	found := false
	for _, issue := range res.Issues {
		if issue == "HSTS max-age < 180 days" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected short max-age issue, got %v", res.Issues)
	}
}

func TestCSPUnsafeInline(t *testing.T) {
	res := AnalyzeHeaders(map[string]string{
		"Strict-Transport-Security": "max-age=63072000",
		"Content-Security-Policy":   "default-src 'self' 'unsafe-inline'",
		"X-Frame-Options":           "DENY",
		"X-Content-Type-Options":    "nosniff",
	})
	found := false
	for _, n := range res.ContentSecurityPolicy.Notes {
		if n == "CSP contains unsafe-inline" {
			found = true
		}
	}
	if !found {
		t.Fatalf("notes=%v", res.ContentSecurityPolicy.Notes)
	}
}

func TestXFrameOptionsInvalid(t *testing.T) {
	res := AnalyzeHeaders(map[string]string{
		"X-Frame-Options": "ALLOW-FROM https://example.com",
	})
	if res.XFrameOptions.Valid {
		t.Fatal("expected invalid X-Frame-Options")
	}
}
