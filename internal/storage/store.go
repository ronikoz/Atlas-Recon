package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS results (
	id TEXT PRIMARY KEY,
	kind TEXT NOT NULL,
	command TEXT NOT NULL,
	args TEXT NOT NULL,
	started_at TEXT NOT NULL,
	finished_at TEXT NOT NULL,
	duration_ms INTEGER NOT NULL,
	exit_code INTEGER NOT NULL,
	status TEXT NOT NULL,
	stdout TEXT NOT NULL,
	stderr TEXT NOT NULL,
	error TEXT NOT NULL,
	payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS results_command_idx ON results(command);
CREATE INDEX IF NOT EXISTS results_started_idx ON results(started_at);
`

const recordSelectCols = `id, kind, command, args, started_at, finished_at, duration_ms, exit_code, status, stdout, stderr, error, payload`

type Store struct {
	db         *sql.DB
	maxRecords int
}

type Record struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	Command    string    `json:"command"`
	Args       []string  `json:"args"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	DurationMs int64     `json:"duration_ms"`
	ExitCode   int       `json:"exit_code"`
	Status     string    `json:"status"`
	Stdout     string    `json:"stdout"`
	Stderr     string    `json:"stderr"`
	Error      string    `json:"error"`
	Payload    string    `json:"payload"`
}

type ListOptions struct {
	Limit   int
	Offset  int
	Command string
	Search  string // matched against stdout, command, args (LIKE %search%)
	SortBy  string // "started_at" (default) | "command" | "status"
	SortDir string // "desc" (default) | "asc"
}

func Open(path string, maxRecords int) (*Store, error) {
	if path == "" {
		return nil, errors.New("results db path is empty")
	}
	if err := ensureDir(path); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	if err := initSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	s := &Store{db: db, maxRecords: maxRecords}
	if maxRecords > 0 {
		_ = s.autoPrune()
	}
	return s, nil
}

func (s *Store) autoPrune() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM results`).Scan(&count); err != nil {
		return err
	}
	if count <= s.maxRecords {
		return nil
	}
	keep := s.maxRecords * 80 / 100
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM results WHERE id NOT IN (
            SELECT id FROM results ORDER BY started_at DESC LIMIT ?
        )`, keep)
	return err
}

func (s *Store) ready() error {
	if s == nil || s.db == nil {
		return errors.New("store not initialized")
	}
	return nil
}

func (s *Store) DeleteAllRecords() (int, error) {
	if err := s.ready(); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM results`).Scan(&count); err != nil {
		return 0, err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM results`); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *Store) PruneOldRecords(olderThan time.Duration) (int, error) {
	if err := s.ready(); err != nil {
		return 0, err
	}
	cutoff := time.Now().UTC().Add(-olderThan).Format(time.RFC3339Nano)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := s.db.ExecContext(ctx, `DELETE FROM results WHERE started_at < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) SaveRecord(record Record) error {
	if err := s.ready(); err != nil {
		return err
	}
	argsJSON, err := json.Marshal(record.Args)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = s.db.ExecContext(ctx,
		`INSERT OR REPLACE INTO results
			(id, kind, command, args, started_at, finished_at, duration_ms, exit_code, status, stdout, stderr, error, payload)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		record.ID,
		record.Kind,
		record.Command,
		string(argsJSON),
		record.StartedAt.UTC().Format(time.RFC3339Nano),
		record.FinishedAt.UTC().Format(time.RFC3339Nano),
		record.DurationMs,
		record.ExitCode,
		record.Status,
		record.Stdout,
		record.Stderr,
		record.Error,
		record.Payload,
	)
	return err
}

func (s *Store) GetRecord(id string) (Record, error) {
	if err := s.ready(); err != nil {
		return Record{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	row := s.db.QueryRowContext(ctx,
		`SELECT `+recordSelectCols+` FROM results WHERE id = ?`, id)
	return scanRecord(row)
}

func (s *Store) CountRecords(opts ListOptions) (int, error) {
	if err := s.ready(); err != nil {
		return 0, err
	}
	where, args := buildWhere(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM results`+where, args...).Scan(&total); err != nil {
		return 0, err
	}
	return total, nil
}

func (s *Store) ListRecords(opts ListOptions) ([]Record, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	where, args := buildWhere(opts)
	query := `SELECT ` + recordSelectCols + ` FROM results` + where +
		fmt.Sprintf(" ORDER BY %s %s", normalizeSortBy(opts.SortBy), normalizeSortDir(opts.SortDir))

	if opts.Limit >= 0 {
		limit := opts.Limit
		if limit == 0 {
			limit = 20
		}
		query += " LIMIT ?"
		args = append(args, limit)
		if opts.Offset > 0 {
			query += " OFFSET ?"
			args = append(args, opts.Offset)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var records []Record
	for rows.Next() {
		record, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return records, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRecord(row rowScanner) (Record, error) {
	var record Record
	var argsJSON string
	var startedAt string
	var finishedAt string
	if err := row.Scan(
		&record.ID,
		&record.Kind,
		&record.Command,
		&argsJSON,
		&startedAt,
		&finishedAt,
		&record.DurationMs,
		&record.ExitCode,
		&record.Status,
		&record.Stdout,
		&record.Stderr,
		&record.Error,
		&record.Payload,
	); err != nil {
		return Record{}, err
	}
	record.StartedAt = parseTime(startedAt)
	record.FinishedAt = parseTime(finishedAt)
	if argsJSON != "" {
		_ = json.Unmarshal([]byte(argsJSON), &record.Args)
	}
	return record, nil
}

func buildWhere(opts ListOptions) (string, []any) {
	var clauses []string
	var args []any
	if opts.Command != "" {
		clauses = append(clauses, "command = ?")
		args = append(args, opts.Command)
	}
	if search := strings.TrimSpace(opts.Search); search != "" {
		like := "%" + search + "%"
		clauses = append(clauses, "(stdout LIKE ? OR command LIKE ? OR args LIKE ?)")
		args = append(args, like, like, like)
	}
	if len(clauses) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func normalizeSortBy(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "command":
		return "command"
	case "status":
		return "status"
	default:
		return "started_at"
	}
}

func normalizeSortDir(v string) string {
	if strings.EqualFold(strings.TrimSpace(v), "asc") {
		return "ASC"
	}
	return "DESC"
}

func initSchema(db *sql.DB) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := db.ExecContext(ctx, schema)
	return err
}

func ensureDir(path string) error {
	dir := filepath.Dir(path)
	if dir == "." || dir == "" {
		return nil
	}
	return os.MkdirAll(dir, 0o755)
}

func parseTime(value string) time.Time {
	if value == "" {
		return time.Time{}
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}
	}
	return parsed
}
