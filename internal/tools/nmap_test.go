package tools

import "testing"

func TestRejectsUnsafeTarget(t *testing.T) {
	if _, err := Nmap(t.Context(), "example.com;id", "80", 0); err == nil {
		t.Fatal("expected invalid target")
	}
	if _, err := Nmap(t.Context(), "example.com", "80;id", 0); err == nil {
		t.Fatal("expected invalid ports")
	}
}
