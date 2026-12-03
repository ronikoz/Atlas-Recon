// Package tools wraps optional local programs. They run only when installed.
package tools

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

var safeTarget = regexp.MustCompile(`^[a-zA-Z0-9.\-:]+$`)

// NmapAvailable reports whether nmap is on PATH.
func NmapAvailable() bool {
	_, err := exec.LookPath("nmap")
	return err == nil
}

// Nmap runs `nmap -sV` against one validated target.
func Nmap(ctx context.Context, target, ports string, timeout time.Duration) (string, error) {
	if !safeTarget.MatchString(target) {
		return "", fmt.Errorf("invalid target")
	}
	if ports != "" && !regexp.MustCompile(`^[0-9,\-]+$`).MatchString(ports) {
		return "", fmt.Errorf("invalid ports")
	}
	if _, err := exec.LookPath("nmap"); err != nil {
		return "", fmt.Errorf("nmap is not installed")
	}
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	argv := []string{"-sV", target}
	if ports != "" {
		argv = []string{"-sV", "-p", ports, target}
	}
	cmd := exec.CommandContext(cctx, "nmap", argv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	text := strings.TrimSpace(stdout.String() + "\n" + stderr.String())
	if err != nil {
		if text == "" {
			text = err.Error()
		}
		return text, fmt.Errorf("nmap: %w", err)
	}
	return text, nil
}
