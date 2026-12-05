package techfp

import "testing"

func TestFingerprintNginx(t *testing.T) {
	got := Fingerprint(map[string]string{"Server": "nginx/1.18.0"}, "", "")
	found := false
	for _, tech := range got {
		if tech.Name == "nginx" {
			found = true
			if tech.Version != "1.18.0" {
				t.Fatalf("version=%q", tech.Version)
			}
		}
	}
	if !found {
		t.Fatalf("%+v", got)
	}
}

func TestFingerprintWordPress(t *testing.T) {
	got := Fingerprint(nil, `<link href="/wp-content/themes/x.css">`, "")
	found := false
	for _, tech := range got {
		if tech.Name == "WordPress" {
			found = true
		}
	}
	if !found {
		t.Fatalf("%+v", got)
	}
}

func TestFingerprintNoMatch(t *testing.T) {
	got := Fingerprint(nil, "", "")
	if len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestFingerprintMultiple(t *testing.T) {
	got := Fingerprint(map[string]string{"Server": "nginx"}, `<script src="/wp-includes/js/x.js"></script>`, "")
	names := map[string]bool{}
	for _, tech := range got {
		names[tech.Name] = true
	}
	if !names["nginx"] || !names["WordPress"] {
		t.Fatalf("%+v", got)
	}
}
