// Package suite runs optional external OSINT tools and two public reading lists.
// Missing programs are reported as not installed. Nothing is invoked through a shell.
package suite

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// Source is one optional tool or reading list.
type Source struct {
	Name     string
	Category string
	Kind     string // cli or http
}

// RunResult is the outcome of one source.
type RunResult struct {
	Source   string `json:"source"`
	Category string `json:"category"`
	Status   string `json:"status"`
	Command  string `json:"command,omitempty"`
	Output   string `json:"output,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Report is a suite run.
type Report struct {
	Category string      `json:"category,omitempty"`
	Source   string      `json:"source,omitempty"`
	Results  []RunResult `json:"results"`
}

type tool struct {
	source Source
	build  func(Input) []string
	url    string
}

// Input is the target material a source may use.
type Input struct {
	Target    string
	Domain    string
	IP        string
	Username  string
	Email     string
	Path      string
	Repo      string
	URL       string
	Query     string
	Ports     string
	Filetypes string
	Limit     int
	Timeout   time.Duration
	// Config carries optional integration URLs keyed by source name
	// (e.g. "netalertx" → "http://localhost:20211").
	Config map[string]string
}

var catalog = []tool{
	{source: Source{"sherlock", "core", "cli"}, build: func(in Input) []string {
		if in.Username == "" {
			return nil
		}
		return []string{"sherlock", in.Username}
	}},
	{source: Source{"maigret", "core", "cli"}, build: func(in Input) []string {
		if in.Username == "" {
			return nil
		}
		return []string{"maigret", in.Username}
	}},
	{source: Source{"subfinder", "domain_dns", "cli"}, build: func(in Input) []string {
		if in.Domain == "" {
			return nil
		}
		return []string{"subfinder", "-d", in.Domain, "-silent"}
	}},
	{source: Source{"amass", "domain_dns", "cli"}, build: func(in Input) []string {
		if in.Domain == "" {
			return nil
		}
		return []string{"amass", "enum", "-d", in.Domain}
	}},
	{source: Source{"naabu", "ip_infra", "cli"}, build: func(in Input) []string {
		target := first(in.Target, in.IP, in.Domain)
		if target == "" {
			return nil
		}
		return []string{"naabu", "-host", target}
	}},
	{source: Source{"masscan", "ip_infra", "cli"}, build: func(in Input) []string {
		target := first(in.Target, in.IP, in.Domain)
		ports := in.Ports
		if ports == "" {
			ports = "80,443"
		}
		if target == "" {
			return nil
		}
		return []string{"masscan", target, "-p", ports}
	}},
	{source: Source{"exiftool", "metadata", "cli"}, build: func(in Input) []string {
		if in.Path == "" {
			return nil
		}
		return []string{"exiftool", in.Path}
	}},
	{source: Source{"trufflehog", "leaks", "cli"}, build: func(in Input) []string {
		if in.Repo != "" {
			return []string{"trufflehog", "git", "--repo", in.Repo}
		}
		if in.Path != "" {
			return []string{"trufflehog", "filesystem", in.Path}
		}
		return nil
	}},
	{source: Source{"gitleaks", "leaks", "cli"}, build: func(in Input) []string {
		if in.Path == "" {
			return nil
		}
		return []string{"gitleaks", "detect", "--source", in.Path}
	}},
	{source: Source{"waybackurls", "archives", "cli"}, build: func(in Input) []string {
		target := first(in.URL, in.Domain, in.Target)
		if target == "" {
			return nil
		}
		return []string{"waybackurls", target}
	}},
	{source: Source{"awesome-osint", "search", "http"}, url: "https://raw.githubusercontent.com/jivoi/awesome-osint/master/README.md"},
	{source: Source{"osint-stuff", "search", "http"}, url: "https://raw.githubusercontent.com/cipher387/osint_stuff_tool_collection/main/README.md"},
	{source: Source{"arp-scan", "lan_discover", "cli"}, build: func(in Input) []string {
		// arp-scan requires root/sudo. Caller is responsible for privilege.
		target := first(in.Target, in.Domain)
		if target == "" {
			return []string{"arp-scan", "--localnet"}
		}
		return []string{"arp-scan", target}
	}},
	{source: Source{"nbtscan", "lan_discover", "cli"}, build: func(in Input) []string {
		target := first(in.Target, in.Domain)
		if target == "" {
			return nil
		}
		return []string{"nbtscan", "-r", target}
	}},
	{source: Source{"nmap-ping", "lan_discover", "cli"}, build: func(in Input) []string {
		target := first(in.Target, in.Domain)
		if target == "" {
			return nil
		}
		return []string{"nmap", "-sn", target}
	}},
	{source: Source{"avahi-browse", "lan_discover", "cli"}, build: func(in Input) []string {
		return []string{"avahi-browse", "--all", "--resolve", "--terminate"}
	}},
	{source: Source{"netalertx", "lan_monitor", "http"}, url: ""}, // URL from Input.Config["netalertx"]
}

// Categories lists suite categories in stable order.
func Categories() []string {
	seen := map[string]bool{}
	var out []string
	for _, item := range catalog {
		if seen[item.source.Category] {
			continue
		}
		seen[item.source.Category] = true
		out = append(out, item.source.Category)
	}
	sort.Strings(out)
	return out
}

// Sources lists the catalog.
func Sources() []Source {
	out := make([]Source, len(catalog))
	for i, item := range catalog {
		out[i] = item.source
	}
	return out
}

// ListText groups sources by category.
func ListText() string {
	groups := map[string][]string{}
	for _, item := range catalog {
		groups[item.source.Category] = append(groups[item.source.Category], item.source.Name)
	}
	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		sort.Strings(groups[key])
		fmt.Fprintf(&b, "%s: %s\n", key, strings.Join(groups[key], ", "))
	}
	return b.String()
}

// Run executes one source or every source in a category.
func Run(ctx context.Context, category, source string, in Input) (Report, error) {
	if in.Timeout <= 0 {
		in.Timeout = 30 * time.Second
	}
	if in.Limit <= 0 {
		in.Limit = 50
	}
	assign(&in)
	report := Report{Category: category, Source: source, Results: []RunResult{}}
	if category == "" && source == "" {
		return report, fmt.Errorf("provide a category or a source")
	}
	for _, item := range catalog {
		if source != "" && item.source.Name != source {
			continue
		}
		if source == "" && item.source.Category != category {
			continue
		}
		report.Results = append(report.Results, runOne(ctx, item, in))
	}
	if len(report.Results) == 0 {
		return report, fmt.Errorf("no matching source")
	}
	return report, nil
}

func assign(in *Input) {
	if in.Path == "" && looksLikePath(in.Target) {
		in.Path = in.Target
	}
	if in.Target == "" {
		return
	}
	if strings.Contains(in.Target, " ") {
		if in.Query == "" {
			in.Query = in.Target
		}
		if in.Username == "" {
			in.Username = strings.Fields(in.Target)[0]
		}
		return
	}
	if strings.Contains(in.Target, "@") && in.Email == "" {
		in.Email = in.Target
	}
	if strings.Contains(in.Target, ".") && in.Domain == "" && !strings.Contains(in.Target, "@") {
		in.Domain = in.Target
	}
	if in.Username == "" && !strings.Contains(in.Target, ".") {
		in.Username = in.Target
	}
	if in.Query == "" {
		in.Query = in.Target
	}
}

func runOne(ctx context.Context, item tool, in Input) RunResult {
	res := RunResult{Source: item.source.Name, Category: item.source.Category, Status: "failed"}
	if item.source.Kind == "http" {
		url := item.url
		if url == "" && in.Config != nil {
			url = in.Config[item.source.Name]
		}
		if strings.TrimSpace(url) == "" {
			res.Status = "skipped"
			res.Error = item.source.Name + " URL not configured (set integrations." + item.source.Name + ".url)"
			return res
		}
		// NetAlertX devices live at {base}/api/devices (same as lan import).
		if item.source.Name == "netalertx" {
			url = strings.TrimRight(strings.TrimSpace(url), "/") + "/api/devices"
		}
		text, err := fetchText(ctx, url, in.Timeout)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.Status = "success"
		res.Output = filterLines(text, in.Query, in.Limit)
		return res
	}
	argv := item.build(in)
	if len(argv) == 0 {
		res.Error = "missing required input for source"
		return res
	}
	if _, err := exec.LookPath(argv[0]); err != nil {
		res.Status = "skipped"
		res.Error = argv[0] + " is not installed"
		res.Command = strings.Join(argv, " ")
		return res
	}
	cctx, cancel := context.WithTimeout(ctx, in.Timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, argv[0], argv[1:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res.Command = strings.Join(argv, " ")
	res.Output = trim(stdout.String() + stderr.String())
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Status = "success"
	return res
}

func fetchText(ctx context.Context, rawURL string, timeout time.Duration) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return string(body), nil
}

func filterLines(text, query string, limit int) string {
	var lines []string
	q := strings.ToLower(query)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(line), q) {
			continue
		}
		lines = append(lines, line)
		if len(lines) >= limit {
			break
		}
	}
	return strings.Join(lines, "\n")
}

func trim(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 8000 {
		return s[:8000] + "\n... truncated\n"
	}
	return s
}

func looksLikePath(value string) bool {
	return strings.Contains(value, "/") || strings.Contains(value, `\`) || strings.HasPrefix(value, ".")
}

func first(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

// Format renders a suite report.
func Format(report Report) string {
	var b strings.Builder
	for _, result := range report.Results {
		fmt.Fprintf(&b, "[%s] %s: %s\n", result.Category, result.Source, result.Status)
		if result.Command != "" {
			fmt.Fprintf(&b, "  %s\n", result.Command)
		}
		if result.Error != "" {
			fmt.Fprintf(&b, "  %s\n", result.Error)
		}
		if result.Output != "" {
			fmt.Fprintf(&b, "%s\n", result.Output)
		}
	}
	return b.String()
}
