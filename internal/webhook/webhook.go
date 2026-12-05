// Package webhook sends outbound LAN monitor event notifications.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/graph"
	"github.com/ronikoz/atlas-recon/internal/httpclient"
)

// Options controls webhook delivery format and signing.
type Options struct {
	URL    string
	Format string // "json", "slack", "ntfy"
	Secret string // HMAC-SHA256 secret for X-Hub-Signature-256
}

// Send POSTs event JSON to webhookURL.
// Returns nil if webhookURL is empty (noop).
// Retries once on 5xx or network error. Timeout: 10 seconds.
func Send(ctx context.Context, webhookURL string, event graph.EventRecord) error {
	return SendWith(ctx, Options{URL: webhookURL, Format: "json"}, event)
}

// SendWith POSTs using Options for format and signing.
func SendWith(ctx context.Context, opts Options, event graph.EventRecord) error {
	if strings.TrimSpace(opts.URL) == "" {
		return nil
	}
	if opts.Format == "" {
		opts.Format = "json"
	}
	body, contentType, headers, err := buildPayload(opts, event)
	if err != nil {
		return err
	}
	client := httpclient.New(10*time.Second, false)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, opts.URL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", contentType)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("webhook HTTP %d", resp.StatusCode)
		if resp.StatusCode < 500 {
			return lastErr
		}
	}
	return lastErr
}

func buildPayload(opts Options, event graph.EventRecord) ([]byte, string, map[string]string, error) {
	headers := map[string]string{}
	var body []byte
	var contentType string
	var err error
	switch strings.ToLower(opts.Format) {
	case "slack":
		text := formatText(event)
		body, err = json.Marshal(map[string]string{"text": text})
		contentType = "application/json"
	case "ntfy":
		body = []byte(formatText(event))
		contentType = "text/plain"
		headers["Title"] = event.EventType
		headers["Priority"] = "default"
	default:
		body, err = json.Marshal(event)
		contentType = "application/json"
	}
	if err != nil {
		return nil, "", nil, err
	}
	if opts.Secret != "" {
		mac := hmac.New(sha256.New, []byte(opts.Secret))
		_, _ = mac.Write(body)
		headers["X-Hub-Signature-256"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	return body, contentType, headers, nil
}

func formatText(event graph.EventRecord) string {
	prefix := event.EventType
	switch event.EventType {
	case "new_device":
		prefix = "🚨 New device"
	case "device_offline":
		prefix = "⚠️ Device offline"
	case "new_port":
		prefix = "🔓 New port"
	case "duplicate_mac":
		prefix = "❗ Duplicate MAC"
	}
	parts := []string{prefix}
	if event.DeviceMAC != "" {
		parts = append(parts, event.DeviceMAC)
	}
	if event.Detail != "" && event.EventType == "new_device" {
		parts = append(parts, "("+event.Detail+")")
	}
	if event.DeviceIP != "" {
		parts = append(parts, "at "+event.DeviceIP)
	}
	if event.Hostname != "" && event.EventType != "new_device" {
		parts = append(parts, "("+event.Hostname+")")
	}
	if event.Detail != "" && event.EventType != "new_device" {
		parts = append(parts, "- "+event.Detail)
	}
	return strings.Join(parts, " ")
}
