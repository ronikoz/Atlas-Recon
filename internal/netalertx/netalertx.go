// Package netalertx fetches device inventory from a user-hosted NetAlertX instance.
// It is an HTTP client only — no NetAlertX GPL code is vendored or copied.
package netalertx

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/graph"
	"github.com/ronikoz/atlas-recon/internal/httpclient"
)

// rawDevice mirrors common NetAlertX /api/devices JSON fields.
type rawDevice struct {
	DeviceMac               string `json:"DeviceMac"`
	DeviceIP                string `json:"DeviceIP"`
	Devicename              string `json:"Devicename"`
	DeviceCustomName        string `json:"DeviceCustomName"`
	DeviceVendor            string `json:"DeviceVendor"`
	Networkid               string `json:"Networkid"`
	DateTimeFirstConnection string `json:"DateTimeFirstConnection"`
	DateTimeLastConnection  string `json:"DateTimeLastConnection"`
	DeviceStatus            string `json:"DeviceStatus"`
}

// FetchDevices GETs {baseURL}/api/devices and maps rows to DeviceRecord.
// If apiKey is set, Authorization: Bearer {apiKey} is sent.
func FetchDevices(ctx context.Context, baseURL, apiKey string) ([]graph.DeviceRecord, error) {
	return FetchDevicesWith(ctx, baseURL, apiKey, nil)
}

// FetchDevicesWith is FetchDevices with an injectable HTTP client.
func FetchDevicesWith(ctx context.Context, baseURL, apiKey string, client *http.Client) ([]graph.DeviceRecord, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("netalertx URL is empty")
	}
	if client == nil {
		client = httpclient.New(30*time.Second, false)
	}
	endpoint := baseURL + "/api/devices"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(apiKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("netalertx HTTP %d", resp.StatusCode)
	}
	var raw []rawDevice
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("decode netalertx devices: %w", err)
	}
	out := make([]graph.DeviceRecord, 0, len(raw))
	for _, d := range raw {
		mac := strings.TrimSpace(d.DeviceMac)
		if mac == "" {
			continue
		}
		name := strings.TrimSpace(d.DeviceCustomName)
		if name == "" {
			name = strings.TrimSpace(d.Devicename)
		}
		rec := graph.DeviceRecord{
			MAC:         mac,
			IP:          strings.TrimSpace(d.DeviceIP),
			Hostname:    strings.TrimSpace(d.Devicename),
			Vendor:      strings.TrimSpace(d.DeviceVendor),
			CustomName:  name,
			CustomGroup: strings.TrimSpace(d.Networkid),
			DeviceType:  "unknown",
			Status:      mapStatus(d.DeviceStatus),
			FirstSeen:   parseTime(d.DateTimeFirstConnection),
			LastSeen:    parseTime(d.DateTimeLastConnection),
		}
		out = append(out, rec)
	}
	return out, nil
}

func mapStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "connected", "online":
		return "online"
	case "disconnected", "offline", "archived":
		return "offline"
	default:
		if s == "" {
			return "offline"
		}
		return "offline"
	}
}

func parseTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
