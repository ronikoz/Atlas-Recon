// Package oui provides offline MAC-to-vendor resolution using the IEEE OUI database.
package oui

import (
	"bytes"
	_ "embed"
	"encoding/csv"
	"fmt"
	"os"
	"strings"
	"sync"
	"unicode"
)

//go:embed oui.csv
var embedded []byte

var (
	mu     sync.RWMutex
	table  map[string]string // "AABBCC" → "Apple, Inc."
	custom map[string]string // overrides from LoadFromFile
	loaded bool
)

// Lookup returns the organization name for a MAC address.
// mac may be in any common format: "AA:BB:CC:DD:EE:FF", "AA-BB-CC-DD-EE-FF", "aabbccddeeff".
// Returns "" if not found.
func Lookup(mac string) string {
	if err := Load(); err != nil {
		return ""
	}
	key := normalize(mac)
	if key == "" {
		return ""
	}
	mu.RLock()
	defer mu.RUnlock()
	if custom != nil {
		if name, ok := custom[key]; ok {
			return name
		}
	}
	if table != nil {
		if name, ok := table[key]; ok {
			return name
		}
	}
	return ""
}

// Load initializes the in-memory table from the embedded CSV.
// Called automatically on first Lookup; safe to call multiple times.
func Load() error {
	mu.RLock()
	if loaded {
		mu.RUnlock()
		return nil
	}
	mu.RUnlock()

	mu.Lock()
	defer mu.Unlock()
	if loaded {
		return nil
	}
	parsed, err := parseCSV(embedded)
	if err != nil {
		return err
	}
	table = parsed
	loaded = true
	return nil
}

// LoadFromFile loads an external OUI CSV, overriding the embedded data for lookups.
func LoadFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	parsed, err := parseCSV(data)
	if err != nil {
		return err
	}
	mu.Lock()
	defer mu.Unlock()
	custom = parsed
	if !loaded {
		// Ensure embedded table is also ready for fallbacks that miss custom.
		if table == nil {
			table, err = parseCSV(embedded)
			if err != nil {
				return err
			}
		}
		loaded = true
	}
	return nil
}

// Count returns the number of embedded (or custom) OUI entries currently loaded.
func Count() int {
	_ = Load()
	mu.RLock()
	defer mu.RUnlock()
	if custom != nil {
		return len(custom)
	}
	return len(table)
}

func parseCSV(data []byte) (map[string]string, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	rows, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("parse oui csv: %w", err)
	}
	out := make(map[string]string, len(rows))
	for _, row := range rows {
		prefix, org := columns(row)
		if prefix == "" || org == "" {
			continue
		}
		// Skip header-like rows.
		if strings.EqualFold(prefix, "Assignment") || strings.EqualFold(org, "Organization Name") {
			continue
		}
		key := strings.ReplaceAll(strings.ToUpper(prefix), "-", "")
		key = strings.ReplaceAll(key, ":", "")
		if len(key) < 6 {
			continue
		}
		key = key[:6]
		if !isHex(key) {
			continue
		}
		out[key] = org
	}
	return out, nil
}

func columns(row []string) (prefix, org string) {
	switch {
	case len(row) >= 4:
		// IEEE format: Registry, Assignment, Organization Name, Organization Address
		return strings.TrimSpace(row[1]), strings.TrimSpace(row[2])
	case len(row) >= 3:
		// Trimmed-with-registry or Assignment, Org, Address
		if looksLikePrefix(row[0]) {
			return strings.TrimSpace(row[0]), strings.TrimSpace(row[1])
		}
		return strings.TrimSpace(row[1]), strings.TrimSpace(row[2])
	case len(row) == 2:
		return strings.TrimSpace(row[0]), strings.TrimSpace(row[1])
	default:
		return "", ""
	}
}

func looksLikePrefix(s string) bool {
	n := normalize(s)
	return len(n) == 6
}

func normalize(mac string) string {
	var b strings.Builder
	b.Grow(12)
	for _, r := range mac {
		switch {
		case r == ':' || r == '-' || r == '.' || r == ' ':
			continue
		case unicode.Is(unicode.Hex_Digit, r):
			b.WriteRune(unicode.ToUpper(r))
		default:
			return ""
		}
	}
	s := b.String()
	if len(s) < 6 {
		return ""
	}
	return s[:6]
}

func isHex(s string) bool {
	for _, r := range s {
		if !unicode.Is(unicode.Hex_Digit, r) {
			return false
		}
	}
	return true
}
