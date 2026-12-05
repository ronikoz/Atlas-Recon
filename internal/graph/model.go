// Package graph stores and exports LAN discovery/crawl graph data.
package graph

import "time"

type ScanNode struct {
	ID        string         `json:"id"`
	CIDRs     []string       `json:"cidrs"`
	StartedAt time.Time      `json:"started_at"`
	EndedAt   time.Time      `json:"ended_at"`
	Hosts     []HostNode     `json:"hosts"`
	Pages     []PageNode     `json:"pages,omitempty"`
	Links     []LinkEdge     `json:"links,omitempty"`
	Redirects []RedirectEdge `json:"redirects,omitempty"`
}

type HostNode struct {
	IP            string        `json:"ip"`
	CIDR          string        `json:"cidr"`
	OpenPorts     []PortNode    `json:"open_ports"`
	Services      []ServiceNode `json:"services,omitempty"`
	MAC           string        `json:"mac,omitempty"`
	Vendor        string        `json:"vendor,omitempty"`
	Hostname      string        `json:"hostname,omitempty"`
	IPv6Addresses []string      `json:"ipv6_addresses,omitempty"`
	DeviceType    string        `json:"device_type,omitempty"`
}

// DeviceRecord is a persistent inventory entry keyed by MAC.
type DeviceRecord struct {
	MAC         string    `json:"mac"`
	IP          string    `json:"ip"`
	IPv6        string    `json:"ipv6,omitempty"`
	Hostname    string    `json:"hostname,omitempty"`
	Vendor      string    `json:"vendor,omitempty"`
	DeviceType  string    `json:"device_type"`
	CustomName  string    `json:"custom_name,omitempty"`
	CustomGroup string    `json:"custom_group,omitempty"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	Status      string    `json:"status"` // online, idle, offline
}

// EventRecord is one LAN monitoring / inventory event.
type EventRecord struct {
	ID        string    `json:"id"`
	EventType string    `json:"event_type"` // new_device, device_offline, new_port, duplicate_mac, unidentified
	DeviceMAC string    `json:"mac,omitempty"`
	DeviceIP  string    `json:"ip,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	ScanID    string    `json:"scan_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type PortNode struct {
	Port    int    `json:"port"`
	State   string `json:"state"`
	Service string `json:"service"`
}

type ServiceNode struct {
	HostIP         string    `json:"host_ip"`
	Port           int       `json:"port"`
	Scheme         string    `json:"scheme"`
	Protocol       string    `json:"protocol"`
	StatusCode     int       `json:"status_code"`
	Title          string    `json:"title"`
	TLSSubject     string    `json:"tls_subject,omitempty"`
	TLSIssuer      string    `json:"tls_issuer,omitempty"`
	TLSNotBefore   time.Time `json:"tls_not_before,omitempty"`
	TLSNotAfter    time.Time `json:"tls_not_after,omitempty"`
	TLSFingerprint string    `json:"tls_fingerprint,omitempty"`
	Error          string    `json:"error,omitempty"`
}

type PageNode struct {
	URL         string `json:"url"`
	ServiceKey  string `json:"service_key,omitempty"`
	StatusCode  int    `json:"status_code"`
	Title       string `json:"title"`
	ContentType string `json:"content_type"`
	Depth       int    `json:"depth"`
}

type CertNode struct {
	Fingerprint string    `json:"fingerprint"`
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	DNSNames    []string  `json:"dns_names"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
}

type LinkEdge struct {
	FromURL string `json:"from_url"`
	ToURL   string `json:"to_url"`
}

type RedirectEdge struct {
	FromURL string `json:"from_url"`
	ToURL   string `json:"to_url"`
}
