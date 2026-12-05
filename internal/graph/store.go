package graph

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS lan_scans (
	id TEXT PRIMARY KEY,
	cidrs TEXT NOT NULL,
	started_at TEXT NOT NULL,
	ended_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS lan_hosts (
	scan_id TEXT NOT NULL,
	ip TEXT NOT NULL,
	cidr TEXT NOT NULL,
	open_ports TEXT NOT NULL,
	mac TEXT NOT NULL DEFAULT '',
	vendor TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	ipv6_addrs TEXT NOT NULL DEFAULT '[]',
	device_type TEXT NOT NULL DEFAULT 'unknown',
	PRIMARY KEY (scan_id, ip),
	FOREIGN KEY (scan_id) REFERENCES lan_scans(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS lan_services (
	scan_id TEXT NOT NULL,
	host_ip TEXT NOT NULL,
	port INTEGER NOT NULL,
	scheme TEXT NOT NULL,
	protocol TEXT NOT NULL,
	status_code INTEGER NOT NULL,
	title TEXT NOT NULL,
	tls_subject TEXT NOT NULL,
	tls_issuer TEXT NOT NULL,
	tls_not_before TEXT NOT NULL,
	tls_not_after TEXT NOT NULL,
	tls_fingerprint TEXT NOT NULL,
	error TEXT NOT NULL,
	PRIMARY KEY (scan_id, host_ip, port, scheme),
	FOREIGN KEY (scan_id, host_ip) REFERENCES lan_hosts(scan_id, ip) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS lan_pages (
	scan_id TEXT NOT NULL,
	url TEXT NOT NULL,
	service_key TEXT NOT NULL,
	status_code INTEGER NOT NULL,
	title TEXT NOT NULL,
	content_type TEXT NOT NULL,
	depth INTEGER NOT NULL,
	PRIMARY KEY (scan_id, url),
	FOREIGN KEY (scan_id) REFERENCES lan_scans(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS lan_links (
	scan_id TEXT NOT NULL,
	from_url TEXT NOT NULL,
	to_url TEXT NOT NULL,
	PRIMARY KEY (scan_id, from_url, to_url),
	FOREIGN KEY (scan_id) REFERENCES lan_scans(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS lan_certs (
	scan_id TEXT NOT NULL,
	fingerprint TEXT NOT NULL,
	subject TEXT NOT NULL,
	issuer TEXT NOT NULL,
	dns_names TEXT NOT NULL,
	not_before TEXT NOT NULL,
	not_after TEXT NOT NULL,
	PRIMARY KEY (scan_id, fingerprint),
	FOREIGN KEY (scan_id) REFERENCES lan_scans(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS lan_devices (
	mac TEXT PRIMARY KEY,
	ip TEXT NOT NULL DEFAULT '',
	ipv6 TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	vendor TEXT NOT NULL DEFAULT '',
	device_type TEXT NOT NULL DEFAULT 'unknown',
	custom_name TEXT NOT NULL DEFAULT '',
	custom_group TEXT NOT NULL DEFAULT '',
	first_seen TEXT NOT NULL,
	last_seen TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'online'
);
CREATE INDEX IF NOT EXISTS lan_devices_ip_idx ON lan_devices(ip);
CREATE INDEX IF NOT EXISTS lan_devices_status_idx ON lan_devices(status);
CREATE TABLE IF NOT EXISTS lan_events (
	id TEXT PRIMARY KEY,
	event_type TEXT NOT NULL,
	device_mac TEXT NOT NULL DEFAULT '',
	device_ip TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	detail TEXT NOT NULL DEFAULT '',
	scan_id TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS lan_events_created_idx ON lan_events(created_at);
CREATE INDEX IF NOT EXISTS lan_events_type_idx ON lan_events(event_type);
CREATE INDEX IF NOT EXISTS lan_scans_started_idx ON lan_scans(started_at);
`

type Store struct {
	db *sql.DB
}

func DefaultDBPath() string {
	if env := os.Getenv("CT_GRAPH_DB"); env != "" {
		return env
	}
	cacheDir, err := os.UserCacheDir()
	if err != nil || cacheDir == "" {
		return "lan-graph.db"
	}
	return filepath.Join(cacheDir, "atlas-recon", "lan-graph.db")
}

func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("graph db path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil && filepath.Dir(path) != "." {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	// WAL + busy_timeout reduce "database is locked" when GUI and monitor share the DB.
	// Avoid SetMaxOpenConns(1): loadHosts nests loadServices queries and would deadlock.
	if _, err := db.Exec(`PRAGMA journal_mode=WAL`); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec(`PRAGMA busy_timeout=5000`); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, err
	}
	migrateHostColumns(db)
	return &Store{db: db}, nil
}

func migrateHostColumns(db *sql.DB) {
	alters := []string{
		`ALTER TABLE lan_hosts ADD COLUMN mac TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE lan_hosts ADD COLUMN vendor TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE lan_hosts ADD COLUMN hostname TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE lan_hosts ADD COLUMN ipv6_addrs TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE lan_hosts ADD COLUMN device_type TEXT NOT NULL DEFAULT 'unknown'`,
	}
	for _, stmt := range alters {
		_, _ = db.Exec(stmt)
	}
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) SaveScan(scan *ScanNode) error {
	if scan == nil {
		return errors.New("scan is nil")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	cidrs, err := json.Marshal(scan.CIDRs)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT OR REPLACE INTO lan_scans (id, cidrs, started_at, ended_at) VALUES (?, ?, ?, ?)`,
		scan.ID, string(cidrs), formatTime(scan.StartedAt), formatTime(scan.EndedAt),
	); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM lan_services WHERE scan_id = ?`, scan.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM lan_hosts WHERE scan_id = ?`, scan.ID); err != nil {
		return err
	}
	for _, host := range scan.Hosts {
		ports, err := json.Marshal(host.OpenPorts)
		if err != nil {
			return err
		}
		ipv6, err := json.Marshal(host.IPv6Addresses)
		if err != nil {
			return err
		}
		deviceType := host.DeviceType
		if deviceType == "" {
			deviceType = "unknown"
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO lan_hosts (scan_id, ip, cidr, open_ports, mac, vendor, hostname, ipv6_addrs, device_type)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			scan.ID, host.IP, host.CIDR, string(ports), host.MAC, host.Vendor, host.Hostname, string(ipv6), deviceType,
		); err != nil {
			return err
		}
		for _, svc := range host.Services {
			if _, err := tx.ExecContext(ctx,
				`INSERT OR REPLACE INTO lan_services
				(scan_id, host_ip, port, scheme, protocol, status_code, title, tls_subject, tls_issuer, tls_not_before, tls_not_after, tls_fingerprint, error)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				scan.ID, host.IP, svc.Port, svc.Scheme, svc.Protocol, svc.StatusCode, svc.Title,
				svc.TLSSubject, svc.TLSIssuer, formatTime(svc.TLSNotBefore), formatTime(svc.TLSNotAfter), svc.TLSFingerprint, svc.Error,
			); err != nil {
				return err
			}
		}
	}
	for _, page := range scan.Pages {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO lan_pages (scan_id, url, service_key, status_code, title, content_type, depth)
			VALUES (?, ?, ?, ?, ?, ?, ?)`,
			scan.ID, page.URL, page.ServiceKey, page.StatusCode, page.Title, page.ContentType, page.Depth,
		); err != nil {
			return err
		}
	}
	for _, link := range scan.Links {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR REPLACE INTO lan_links (scan_id, from_url, to_url) VALUES (?, ?, ?)`,
			scan.ID, link.FromURL, link.ToURL,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) LoadScan(scanID string) (*ScanNode, error) {
	if strings.TrimSpace(scanID) == "" {
		return s.LoadLatestScan()
	}
	return s.loadScan(`WHERE id = ?`, scanID)
}

func (s *Store) LoadLatestScan() (*ScanNode, error) {
	return s.loadScan(`ORDER BY started_at DESC LIMIT 1`)
}

func (s *Store) loadScan(suffix string, args ...any) (*ScanNode, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	query := `SELECT id, cidrs, started_at, ended_at FROM lan_scans ` + suffix
	var scan ScanNode
	var cidrsJSON string
	var startedAt string
	var endedAt string
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&scan.ID, &cidrsJSON, &startedAt, &endedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(cidrsJSON), &scan.CIDRs)
	scan.StartedAt = parseTime(startedAt)
	scan.EndedAt = parseTime(endedAt)
	hosts, err := s.loadHosts(ctx, scan.ID)
	if err != nil {
		return nil, err
	}
	scan.Hosts = hosts
	pages, err := s.loadPages(ctx, scan.ID)
	if err != nil {
		return nil, err
	}
	scan.Pages = pages
	links, err := s.loadLinks(ctx, scan.ID)
	if err != nil {
		return nil, err
	}
	scan.Links = links
	return &scan, nil
}

func (s *Store) loadHosts(ctx context.Context, scanID string) ([]HostNode, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT ip, cidr, open_ports, mac, vendor, hostname, ipv6_addrs, device_type
		FROM lan_hosts WHERE scan_id = ? ORDER BY ip`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var hosts []HostNode
	for rows.Next() {
		var host HostNode
		var portsJSON string
		var ipv6JSON string
		if err := rows.Scan(&host.IP, &host.CIDR, &portsJSON, &host.MAC, &host.Vendor, &host.Hostname, &ipv6JSON, &host.DeviceType); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(portsJSON), &host.OpenPorts)
		_ = json.Unmarshal([]byte(ipv6JSON), &host.IPv6Addresses)
		services, err := s.loadServices(ctx, scanID, host.IP)
		if err != nil {
			return nil, err
		}
		host.Services = services
		hosts = append(hosts, host)
	}
	return hosts, rows.Err()
}

func (s *Store) loadServices(ctx context.Context, scanID string, hostIP string) ([]ServiceNode, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host_ip, port, scheme, protocol, status_code, title, tls_subject, tls_issuer, tls_not_before, tls_not_after, tls_fingerprint, error
		FROM lan_services WHERE scan_id = ? AND host_ip = ? ORDER BY port, scheme`, scanID, hostIP)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var services []ServiceNode
	for rows.Next() {
		var svc ServiceNode
		var notBefore string
		var notAfter string
		if err := rows.Scan(&svc.HostIP, &svc.Port, &svc.Scheme, &svc.Protocol, &svc.StatusCode, &svc.Title, &svc.TLSSubject, &svc.TLSIssuer, &notBefore, &notAfter, &svc.TLSFingerprint, &svc.Error); err != nil {
			return nil, err
		}
		svc.TLSNotBefore = parseTime(notBefore)
		svc.TLSNotAfter = parseTime(notAfter)
		services = append(services, svc)
	}
	return services, rows.Err()
}

func (s *Store) loadPages(ctx context.Context, scanID string) ([]PageNode, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT url, service_key, status_code, title, content_type, depth FROM lan_pages WHERE scan_id = ? ORDER BY url`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var pages []PageNode
	for rows.Next() {
		var page PageNode
		if err := rows.Scan(&page.URL, &page.ServiceKey, &page.StatusCode, &page.Title, &page.ContentType, &page.Depth); err != nil {
			return nil, err
		}
		pages = append(pages, page)
	}
	return pages, rows.Err()
}

func (s *Store) loadLinks(ctx context.Context, scanID string) ([]LinkEdge, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT from_url, to_url FROM lan_links WHERE scan_id = ? ORDER BY from_url, to_url`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var links []LinkEdge
	for rows.Next() {
		var link LinkEdge
		if err := rows.Scan(&link.FromURL, &link.ToURL); err != nil {
			return nil, err
		}
		links = append(links, link)
	}
	return links, rows.Err()
}

// UpsertDevice inserts or updates a device inventory row keyed by MAC.
func (s *Store) UpsertDevice(d DeviceRecord) error {
	if strings.TrimSpace(d.MAC) == "" {
		return errors.New("device mac is empty")
	}
	now := time.Now().UTC()
	if d.LastSeen.IsZero() {
		d.LastSeen = now
	}
	if d.Status == "" {
		d.Status = "online"
	}
	if d.DeviceType == "" {
		d.DeviceType = "unknown"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	existing, err := s.GetDevice(d.MAC)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if errors.Is(err, sql.ErrNoRows) {
		if d.FirstSeen.IsZero() {
			d.FirstSeen = now
		}
		_, err = s.db.ExecContext(ctx,
			`INSERT INTO lan_devices
			(mac, ip, ipv6, hostname, vendor, device_type, custom_name, custom_group, first_seen, last_seen, status)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			d.MAC, d.IP, d.IPv6, d.Hostname, d.Vendor, d.DeviceType, d.CustomName, d.CustomGroup,
			formatTime(d.FirstSeen), formatTime(d.LastSeen), d.Status,
		)
		return err
	}
	// Preserve custom fields once set; only fill when existing is empty.
	customName := existing.CustomName
	customGroup := existing.CustomGroup
	if customName == "" {
		customName = d.CustomName
	}
	if customGroup == "" {
		customGroup = d.CustomGroup
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE lan_devices SET
			ip = ?, ipv6 = ?, hostname = ?, vendor = ?, device_type = ?,
			custom_name = ?, custom_group = ?, last_seen = ?, status = ?
		WHERE mac = ?`,
		d.IP, d.IPv6, d.Hostname, d.Vendor, d.DeviceType,
		customName, customGroup, formatTime(d.LastSeen), d.Status, d.MAC,
	)
	return err
}

// ListDevices returns the full device inventory.
func (s *Store) ListDevices() ([]DeviceRecord, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := s.db.QueryContext(ctx,
		`SELECT mac, ip, ipv6, hostname, vendor, device_type, custom_name, custom_group, first_seen, last_seen, status
		FROM lan_devices ORDER BY last_seen DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var devices []DeviceRecord
	for rows.Next() {
		var d DeviceRecord
		var first, last string
		if err := rows.Scan(&d.MAC, &d.IP, &d.IPv6, &d.Hostname, &d.Vendor, &d.DeviceType,
			&d.CustomName, &d.CustomGroup, &first, &last, &d.Status); err != nil {
			return nil, err
		}
		d.FirstSeen = parseTime(first)
		d.LastSeen = parseTime(last)
		devices = append(devices, d)
	}
	return devices, rows.Err()
}

// GetDevice returns one device by MAC.
func (s *Store) GetDevice(mac string) (DeviceRecord, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var d DeviceRecord
	var first, last string
	err := s.db.QueryRowContext(ctx,
		`SELECT mac, ip, ipv6, hostname, vendor, device_type, custom_name, custom_group, first_seen, last_seen, status
		FROM lan_devices WHERE mac = ?`, mac,
	).Scan(&d.MAC, &d.IP, &d.IPv6, &d.Hostname, &d.Vendor, &d.DeviceType,
		&d.CustomName, &d.CustomGroup, &first, &last, &d.Status)
	if err != nil {
		return DeviceRecord{}, err
	}
	d.FirstSeen = parseTime(first)
	d.LastSeen = parseTime(last)
	return d, nil
}

// UpdateDeviceStatus sets status and last_seen for a device.
func (s *Store) UpdateDeviceStatus(mac, status string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx,
		`UPDATE lan_devices SET status = ?, last_seen = ? WHERE mac = ?`,
		status, formatTime(time.Now().UTC()), mac,
	)
	return err
}

// MarkDevicesOffline marks devices not present in seenMACs whose last_seen
// is older than threshold as offline. Returns MACs newly marked offline.
func (s *Store) MarkDevicesOffline(seenMACs map[string]bool, threshold time.Duration) ([]string, error) {
	devices, err := s.ListDevices()
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().UTC().Add(-threshold)
	var offline []string
	for _, d := range devices {
		if seenMACs[d.MAC] {
			continue
		}
		if d.Status == "offline" {
			continue
		}
		if !d.LastSeen.IsZero() && d.LastSeen.After(cutoff) {
			continue
		}
		if err := s.UpdateDeviceStatus(d.MAC, "offline"); err != nil {
			return offline, err
		}
		offline = append(offline, d.MAC)
	}
	return offline, nil
}

// LogEvent inserts an event into lan_events.
func (s *Store) LogEvent(e EventRecord) error {
	if e.ID == "" {
		e.ID = "evt-" + uuid.NewString()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO lan_events (id, event_type, device_mac, device_ip, hostname, detail, scan_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.EventType, e.DeviceMAC, e.DeviceIP, e.Hostname, e.Detail, e.ScanID, formatTime(e.CreatedAt),
	)
	return err
}

// ListEvents returns recent events, optionally filtered by type and since time.
func (s *Store) ListEvents(limit int, since time.Time) ([]EventRecord, error) {
	return s.ListEventsFiltered(limit, since, "")
}

// ListEventsFiltered returns events with optional type filter.
func (s *Store) ListEventsFiltered(limit int, since time.Time, eventType string) ([]EventRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	query := `SELECT id, event_type, device_mac, device_ip, hostname, detail, scan_id, created_at FROM lan_events WHERE 1=1`
	args := []any{}
	if !since.IsZero() {
		query += ` AND created_at >= ?`
		args = append(args, formatTime(since))
	}
	if eventType != "" {
		query += ` AND event_type = ?`
		args = append(args, eventType)
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []EventRecord
	for rows.Next() {
		var e EventRecord
		var created string
		if err := rows.Scan(&e.ID, &e.EventType, &e.DeviceMAC, &e.DeviceIP, &e.Hostname, &e.Detail, &e.ScanID, &created); err != nil {
			return nil, err
		}
		e.CreatedAt = parseTime(created)
		events = append(events, e)
	}
	return events, rows.Err()
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTime(value string) time.Time {
	if value == "" {
		return time.Time{}
	}
	parsed, _ := time.Parse(time.RFC3339Nano, value)
	return parsed
}
