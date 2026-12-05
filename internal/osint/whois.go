package osint

import (
	"regexp"
	"strings"
	"time"
)

var (
	reWhoisField = regexp.MustCompile(`(?i)^\s*([A-Za-z0-9 _/-]+):\s*(.+?)\s*$`)
)

// ParseWhois extracts common WHOIS fields from raw text.
func ParseWhois(raw string) ParsedWhois {
	var out ParsedWhois
	nsSeen := map[string]bool{}
	statusSeen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		m := reWhoisField.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(m[1]))
		val := strings.TrimSpace(m[2])
		if val == "" {
			continue
		}
		switch {
		case strings.Contains(key, "registrar") && !strings.Contains(key, "url") && !strings.Contains(key, "whois") && out.Registrar == "":
			out.Registrar = val
		case (strings.Contains(key, "creation") || strings.Contains(key, "created") || strings.Contains(key, "registered")) && out.Registered == "":
			out.Registered = val
		case (strings.Contains(key, "expir") || strings.Contains(key, "registry expiry")) && out.Expires == "":
			out.Expires = val
		case (strings.Contains(key, "updated") || strings.Contains(key, "last modified")) && out.Updated == "":
			out.Updated = val
		case strings.Contains(key, "name server") || key == "nserver":
			host := strings.ToLower(strings.Fields(val)[0])
			if !nsSeen[host] {
				nsSeen[host] = true
				out.NameServers = append(out.NameServers, host)
			}
		case strings.Contains(key, "domain status") || key == "status":
			code := strings.Fields(val)[0]
			if !statusSeen[code] {
				statusSeen[code] = true
				out.StatusCodes = append(out.StatusCodes, code)
			}
		}
	}
	if out.Expires != "" {
		if t, ok := parseWhoisTime(out.Expires); ok {
			days := int(time.Until(t).Hours() / 24)
			out.DaysToExpiry = days
		}
	}
	return out
}

func parseWhoisTime(s string) (time.Time, bool) {
	layouts := []string{
		time.RFC3339,
		"2006-01-02T15:04:05Z",
		"2006-01-02 15:04:05",
		"2006-01-02",
		"02-Jan-2006",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
