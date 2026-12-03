package report

import (
	"strings"
	"testing"
	"time"

	"github.com/ronikoz/atlas-recon/internal/storage"
)

func TestGenerateIncludesPayload(t *testing.T) {
	doc := Generate("LAN", []storage.Record{{
		ID:         "dns-1",
		Command:    "dns",
		Status:     "success",
		StartedAt:  time.Date(2026, 5, 19, 12, 0, 0, 0, time.UTC),
		DurationMs: 12,
		Args:       []string{"example.com"},
		Payload:    `{"records":[]}`,
	}}, time.Date(2026, 5, 19, 12, 1, 0, 0, time.UTC))
	if doc.Records != 1 {
		t.Fatalf("records %d", doc.Records)
	}
	for _, want := range []string{"# LAN", "dns-1", `"records"`, "example.com"} {
		if !strings.Contains(doc.Body, want) {
			t.Fatalf("missing %q in %s", want, doc.Body)
		}
	}
}

func TestGenerateEmpty(t *testing.T) {
	doc := Generate("", nil, time.Time{})
	if !strings.Contains(doc.Body, "No stored results") {
		t.Fatal(doc.Body)
	}
}
