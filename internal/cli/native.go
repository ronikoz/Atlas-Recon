package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/conflict"
	"github.com/ronikoz/atlas-recon/internal/flight"
	"github.com/ronikoz/atlas-recon/internal/geo"
	"github.com/ronikoz/atlas-recon/internal/gui"
	"github.com/ronikoz/atlas-recon/internal/markets"
	"github.com/ronikoz/atlas-recon/internal/osint"
	"github.com/ronikoz/atlas-recon/internal/phone"
	"github.com/ronikoz/atlas-recon/internal/recon"
	"github.com/ronikoz/atlas-recon/internal/report"
	"github.com/ronikoz/atlas-recon/internal/social"
	"github.com/ronikoz/atlas-recon/internal/storage"
	"github.com/ronikoz/atlas-recon/internal/suite"
	"github.com/ronikoz/atlas-recon/internal/tools"
	"github.com/ronikoz/atlas-recon/internal/version"
	"github.com/ronikoz/atlas-recon/internal/war"
	"github.com/spf13/cobra"
)

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the Atlas-Recon version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintln(os.Stdout, version.String())
		},
	}
}

func guiCmd() *cobra.Command {
	var addr string
	var noOpen bool
	cmd := &cobra.Command{
		Use:   "gui",
		Short: "Open the local graphical interface",
		RunE: func(cmd *cobra.Command, args []string) error {
			return gui.Serve(cfg, addr, !noOpen, gui.Options{ConfigPath: resolvedCfgPath})
		},
	}
	cmd.Flags().StringVar(&addr, "addr", "127.0.0.1:8787", "loopback address to listen on")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "do not open a browser")
	return cmd
}

// batchPayloads collects JSON payloads when a targets file has more than one row.
var (
	batchPayloads   []any
	collectingBatch bool
)

func runEachTarget(args []string, targetsFile, usage string, fn func(target string) error) error {
	if len(args) == 0 && targetsFile == "" {
		fmt.Fprintln(os.Stderr, usage)
		return nil
	}
	targets, err := resolveTargets(args, targetsFile)
	if err != nil {
		return err
	}
	collecting := len(targets) > 1 && cfg.Output.JSON
	if collecting {
		collectingBatch = true
		batchPayloads = []any{}
		defer func() {
			collectingBatch = false
			batchPayloads = nil
		}()
	}
	var had error
	for _, targetArgs := range targets {
		if len(targets) > 1 && !cfg.Output.JSON {
			fmt.Printf("\n--- target: %s ---\n", targetArgs[0])
		}
		if err := fn(targetArgs[0]); err != nil {
			had = err
			if !cfg.Output.JSON {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
			}
		}
	}
	if collecting {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(batchPayloads); err != nil {
			return err
		}
	}
	return had
}

func emitPayload(command, kind string, args []string, payload any, text string, started time.Time, runErr error) error {
	status := ""
	if runErr != nil {
		status = "failed"
	}
	storeNativePayload(command, kind, args, payload, started, time.Now(), status)
	if cfg.Output.JSON {
		if collectingBatch {
			batchPayloads = append(batchPayloads, payload)
			return runErr
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			return err
		}
		return runErr
	}
	if text != "" {
		fmt.Print(text)
		if !strings.HasSuffix(text, "\n") {
			fmt.Println()
		}
	}
	return runErr
}

func runRecon(domain string) error {
	started := time.Now()
	ctx, cancel := commandContext()
	defer cancel()
	out, err := recon.Enumerate(ctx, domain)
	return emitPayload("recon", "recon", []string{domain}, out, recon.Format(out), started, err)
}

func runOsint(domain string, enrich bool, limit int) error {
	started := time.Now()
	ctx, cancel := commandContext()
	defer cancel()
	out, err := osint.Lookup(ctx, domain, osint.Options{
		EnrichDNS: enrich,
		Limit:     limit,
		WhoisBin:  cfg.Paths.Whois,
		Timeout:   commandTimeout(),
	})
	return emitPayload("osint", "osint", []string{domain}, out, osint.Format(out), started, err)
}

func runSuite(target, category, source, path, repo string, list bool) error {
	if list {
		fmt.Print(suite.ListText())
		return nil
	}
	started := time.Now()
	ctx, cancel := commandContext()
	defer cancel()
	cfgMap := map[string]string{}
	if cfg.Integrations.NetAlertX.URL != "" {
		cfgMap["netalertx"] = cfg.Integrations.NetAlertX.URL
	}
	out, err := suite.Run(ctx, category, source, suite.Input{
		Target:  target,
		Path:    path,
		Repo:    repo,
		Timeout: commandTimeout(),
		Config:  cfgMap,
	})
	return emitPayload("osint", "osint_suite", []string{target, category, source}, out, suite.Format(out), started, err)
}

func runReport(title, output string, limit int) error {
	if resultStore == nil {
		return fmt.Errorf("results storage is disabled")
	}
	if limit <= 0 {
		limit = 20
	}
	records, err := resultStore.ListRecords(storage.ListOptions{Limit: limit})
	if err != nil {
		return err
	}
	doc := report.Generate(title, records, time.Now())
	if output != "" {
		if err := os.WriteFile(output, []byte(doc.Body), 0600); err != nil {
			return err
		}
		fmt.Printf("Report generated: %s\n", output)
	}
	if cfg.Output.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(doc)
	}
	if output == "" {
		fmt.Print(doc.Body)
	} else {
		fmt.Printf("Records included: %d\n", doc.Records)
	}
	return nil
}

func runPhone(number string) error {
	started := time.Now()
	out := phone.Analyze(number)
	var err error
	if !out.Valid {
		err = fmt.Errorf("%s", out.Error)
	}
	return emitPayload("phone", "phone", []string{number}, out, phone.Format(out), started, err)
}

func runGeo(query, nasaKey string) error {
	started := time.Now()
	if nasaKey == "" {
		nasaKey = cfg.APIKeys["nasa"]
	}
	ctx, cancel := commandContext()
	defer cancel()
	out, err := geo.Search(ctx, query, nasaKey)
	return emitPayload("geo", "geo", []string{query}, out, geo.Format(out), started, err)
}

func runConflict(query string, limit int) error {
	started := time.Now()
	ctx, cancel := commandContext()
	defer cancel()
	out, err := conflict.Search(ctx, query, limit)
	return emitPayload("conflict", "conflict", []string{query}, out, conflict.Format(out), started, err)
}

func runMarkets(query string, limit int) error {
	started := time.Now()
	ctx, cancel := commandContext()
	defer cancel()
	out, err := markets.Search(ctx, query, limit)
	return emitPayload("markets", "markets", []string{query}, out, markets.Format(out), started, err)
}

func runSocial(query string, limit int) error {
	started := time.Now()
	ctx, cancel := commandContext()
	defer cancel()
	out, err := social.Search(ctx, query, limit)
	return emitPayload("social", "social", []string{query}, out, social.Format(out), started, err)
}

func runFlight(target string, radius int) error {
	started := time.Now()
	ctx, cancel := commandContext()
	defer cancel()
	out, err := flight.Search(ctx, target, radius)
	return emitPayload("flight", "flight", []string{target}, out, flight.Format(out), started, err)
}

func runWar(target string, limit int) error {
	started := time.Now()
	ctx, cancel := commandContext()
	defer cancel()
	out, err := war.Search(ctx, target, limit)
	return emitPayload("war", "war", []string{target}, out, war.Format(out), started, err)
}

func runNmap(target, ports string) error {
	started := time.Now()
	ctx, cancel := commandContext()
	defer cancel()
	text, err := tools.Nmap(ctx, target, ports, commandTimeout())
	payload := map[string]string{"output": text}
	return emitPayload("scan", "nmap", []string{target, "--ports", ports}, payload, text, started, err)
}

func commandTimeout() time.Duration {
	seconds := cfg.Timeouts.CommandSeconds
	if seconds <= 0 {
		seconds = 120
	}
	return time.Duration(seconds) * time.Second
}

func commandContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), commandTimeout())
}
