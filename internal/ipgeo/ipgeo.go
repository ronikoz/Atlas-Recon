// Package ipgeo resolves IP geolocation via ip-api.com.
package ipgeo

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/ronikoz/atlas-recon/internal/crawl"
	"github.com/ronikoz/atlas-recon/internal/httpclient"
	"github.com/ronikoz/atlas-recon/internal/ratelimit"
)

// GeoLimiter is ~45 req/min for the free ip-api tier.
var GeoLimiter = ratelimit.New(45.0/60.0, 1)

// GeoResult is IP geolocation / ASN metadata.
type GeoResult struct {
	IP          string  `json:"ip"`
	ISP         string  `json:"isp"`
	Org         string  `json:"org"`
	ASN         string  `json:"as"`
	Country     string  `json:"country"`
	CountryCode string  `json:"country_code"`
	Region      string  `json:"region"`
	City        string  `json:"city"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	Timezone    string  `json:"timezone"`
	IsPrivate   bool    `json:"is_private"`
}

type apiResponse struct {
	Status      string  `json:"status"`
	Message     string  `json:"message"`
	ISP         string  `json:"isp"`
	Org         string  `json:"org"`
	AS          string  `json:"as"`
	Country     string  `json:"country"`
	CountryCode string  `json:"countryCode"`
	RegionName  string  `json:"regionName"`
	City        string  `json:"city"`
	Lat         float64 `json:"lat"`
	Lon         float64 `json:"lon"`
	Timezone    string  `json:"timezone"`
}

// Lookup resolves geolocation for an IP.
func Lookup(ctx context.Context, ip string) (GeoResult, error) {
	return LookupWith(ctx, ip, nil)
}

// LookupWith is Lookup with an injectable HTTP client.
func LookupWith(ctx context.Context, ip string, client *http.Client) (GeoResult, error) {
	ip = strings.TrimSpace(ip)
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return GeoResult{}, fmt.Errorf("invalid IP %q", ip)
	}
	if isPrivateIP(parsed) {
		return GeoResult{IP: ip, IsPrivate: true}, nil
	}
	if client == nil {
		client = httpclient.New(15*time.Second, false)
	}
	if err := GeoLimiter.Wait(ctx); err != nil {
		return GeoResult{}, err
	}
	url := fmt.Sprintf("http://ip-api.com/json/%s?fields=status,message,isp,org,as,country,countryCode,regionName,city,lat,lon,timezone", ip)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return GeoResult{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return GeoResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		return GeoResult{}, httpclient.ErrRateLimited
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return GeoResult{}, fmt.Errorf("ip-api HTTP %d", resp.StatusCode)
	}
	var raw apiResponse
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return GeoResult{}, err
	}
	if raw.Status != "success" {
		return GeoResult{}, fmt.Errorf("ip-api: %s", raw.Message)
	}
	return GeoResult{
		IP: ip, ISP: raw.ISP, Org: raw.Org, ASN: raw.AS,
		Country: raw.Country, CountryCode: raw.CountryCode, Region: raw.RegionName,
		City: raw.City, Lat: raw.Lat, Lon: raw.Lon, Timezone: raw.Timezone,
	}, nil
}

// Format renders a short human summary.
func Format(r GeoResult) string {
	if r.IsPrivate {
		return fmt.Sprintf("IP: %s (private)\n", r.IP)
	}
	return fmt.Sprintf("IP: %s\nISP: %s\nASN: %s\nCountry: %s (%s)\nCity: %s\nCoords: %.4f,%.4f\n",
		r.IP, r.ISP, r.ASN, r.Country, r.CountryCode, r.City, r.Lat, r.Lon)
}

func isPrivateIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() {
		return true
	}
	// Also treat RFC1918 via crawl helper when given as a /32 CIDR.
	_, cidr, err := net.ParseCIDR(ip.String() + "/32")
	if err != nil {
		return false
	}
	return crawl.IsPrivateRange(cidr)
}
