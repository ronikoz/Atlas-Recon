// Package report builds Markdown summaries from stored command results.
package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/storage"
)

// Document is a generated report.
type Document struct {
	Title   string `json:"title"`
	Records int    `json:"records"`
	Body    string `json:"body"`
}

// Generate renders records as Markdown. Payload JSON is included when present.
func Generate(title string, records []storage.Record, now time.Time) Document {
	if title == "" {
		title = "Security Scan Report"
	}
	if now.IsZero() {
		now = time.Now()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", title)
	fmt.Fprintf(&b, "**Date:** %s\n\n", now.Format(time.RFC3339))
	fmt.Fprintf(&b, "Records included: %d\n\n", len(records))
	if len(records) == 0 {
		b.WriteString("No stored results.\n")
	}
	for _, rec := range records {
		fmt.Fprintf(&b, "## %s\n\n", rec.Command)
		fmt.Fprintf(&b, "- ID: `%s`\n", rec.ID)
		fmt.Fprintf(&b, "- Status: %s\n", rec.Status)
		fmt.Fprintf(&b, "- Started: %s\n", rec.StartedAt.Format(time.RFC3339))
		fmt.Fprintf(&b, "- Duration: %dms\n", rec.DurationMs)
		if len(rec.Args) > 0 {
			fmt.Fprintf(&b, "- Args: `%s`\n", strings.Join(rec.Args, " "))
		}
		b.WriteString("\n")
		if rec.Payload != "" {
			b.WriteString("```json\n")
			b.WriteString(rec.Payload)
			if !strings.HasSuffix(rec.Payload, "\n") {
				b.WriteString("\n")
			}
			b.WriteString("```\n\n")
		} else if rec.Stdout != "" {
			b.WriteString("```\n")
			b.WriteString(rec.Stdout)
			if !strings.HasSuffix(rec.Stdout, "\n") {
				b.WriteString("\n")
			}
			b.WriteString("```\n\n")
		}
		if rec.Error != "" {
			fmt.Fprintf(&b, "Error: %s\n\n", rec.Error)
		}
	}
	return Document{Title: title, Records: len(records), Body: b.String()}
}
