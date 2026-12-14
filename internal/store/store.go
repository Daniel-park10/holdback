// Package store keeps the policy, exemptions and decision log in SQLite.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure Go SQLite driver

	"github.com/Daniel-park10/holdback/internal/policy"
)

// Store is safe for concurrent use.
type Store struct {
	db *sql.DB

	mu         sync.RWMutex
	exemptions map[string]bool // ecosystem \x00 package \x00 version ("*" for any)
}

const schema = `
CREATE TABLE IF NOT EXISTS settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS decisions (
  ecosystem  TEXT NOT NULL,
  package    TEXT NOT NULL,
  version    TEXT NOT NULL,
  allowed    INTEGER NOT NULL,
  exempted   INTEGER NOT NULL DEFAULT 0,
  reasons    TEXT NOT NULL DEFAULT '',
  published  TEXT NOT NULL DEFAULT '',
  hits       INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL,
  PRIMARY KEY (ecosystem, package, version)
);
CREATE INDEX IF NOT EXISTS decisions_last_seen ON decisions (last_seen);
CREATE TABLE IF NOT EXISTS exemptions (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  ecosystem  TEXT NOT NULL,
  package    TEXT NOT NULL,
  version    TEXT NOT NULL,
  note       TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE (ecosystem, package, version)
);
`

// Open opens (and creates) the database at path. Use ":memory:" in tests.
func Open(ctx context.Context, path string) (*Store, error) {
	dsn := path
	if path != ":memory:" {
		dsn = "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	// SQLite allows one writer; a single connection keeps ":memory:" shared too.
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create schema: %w", err)
	}
	s := &Store{db: db}
	if err := s.loadExemptions(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks the database for the readiness probe.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// Policy returns the stored policy, or the default when none was saved.
func (s *Store) Policy(ctx context.Context) (policy.Policy, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'policy'`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return policy.Default(), nil
	}
	if err != nil {
		return policy.Policy{}, fmt.Errorf("read policy: %w", err)
	}
	p := policy.Default()
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return policy.Policy{}, fmt.Errorf("decode policy: %w", err)
	}
	return p, nil
}

// SetPolicy saves p.
func (s *Store) SetPolicy(ctx context.Context, p policy.Policy) error {
	if p.CooldownHours < 0 || p.CooldownHours > 24*365 {
		return errors.New("cooldown must be between 0 and 8760 hours")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES ('policy', ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, string(raw))
	return err
}

// Record upserts one decision and counts how often it was seen.
func (s *Store) Record(ctx context.Context, v policy.Version, d policy.Decision) error {
	allowed, exempted := 0, 0
	if d.Allowed {
		allowed = 1
	}
	if d.Exempted {
		exempted = 1
	}
	published := ""
	if !v.Published.IsZero() {
		published = v.Published.UTC().Format(time.RFC3339)
	}
	t := now()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO decisions (ecosystem, package, version, allowed, exempted, reasons, published, hits, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
		ON CONFLICT(ecosystem, package, version) DO UPDATE SET
		  allowed = excluded.allowed, exempted = excluded.exempted, reasons = excluded.reasons,
		  published = excluded.published, hits = decisions.hits + 1, last_seen = excluded.last_seen`,
		v.Ecosystem, v.Package, v.Version, allowed, exempted, strings.Join(d.Reasons, ","), published, t, t)
	return err
}

// DecisionRow is one line of the audit log.
type DecisionRow struct {
	Ecosystem string   `json:"ecosystem"`
	Package   string   `json:"package"`
	Version   string   `json:"version"`
	Allowed   bool     `json:"allowed"`
	Exempted  bool     `json:"exempted"`
	Reasons   []string `json:"reasons"`
	Published string   `json:"published,omitempty"`
	Hits      int      `json:"hits"`
	FirstSeen string   `json:"first_seen"`
	LastSeen  string   `json:"last_seen"`
}

// DecisionFilter narrows the audit log.
type DecisionFilter struct {
	Ecosystem string
	Blocked   *bool
	Query     string
	Limit     int
	Offset    int
}

// Decisions returns matching rows, newest first, and the total count.
func (s *Store) Decisions(ctx context.Context, f DecisionFilter) ([]DecisionRow, int, error) {
	var where []string
	var args []any
	if f.Ecosystem != "" {
		where = append(where, "ecosystem = ?")
		args = append(args, f.Ecosystem)
	}
	if f.Blocked != nil {
		where = append(where, "allowed = ?")
		if *f.Blocked {
			args = append(args, 0)
		} else {
			args = append(args, 1)
		}
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		where = append(where, "package LIKE ? ESCAPE '\\'")
		args = append(args, "%"+escapeLike(q)+"%")
	}
	cond := ""
	if len(where) > 0 {
		cond = " WHERE " + strings.Join(where, " AND ")
	}
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM decisions"+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT ecosystem, package, version, allowed, exempted, reasons, published, hits, first_seen, last_seen
		FROM decisions`+cond+` ORDER BY last_seen DESC, package, version LIMIT ? OFFSET ?`, append(args, limit, max(f.Offset, 0))...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []DecisionRow{}
	for rows.Next() {
		var r DecisionRow
		var allowed, exempted int
		var reasons string
		if err := rows.Scan(&r.Ecosystem, &r.Package, &r.Version, &allowed, &exempted, &reasons, &r.Published, &r.Hits, &r.FirstSeen, &r.LastSeen); err != nil {
			return nil, 0, err
		}
		r.Allowed, r.Exempted = allowed == 1, exempted == 1
		r.Reasons = []string{}
		if reasons != "" {
			r.Reasons = strings.Split(reasons, ",")
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// Stats summarises the decision log.
type Stats struct {
	Blocked24h   int            `json:"blocked_24h"`
	Allowed24h   int            `json:"allowed_24h"`
	BlockedTotal int            `json:"blocked_total"`
	ByReason     map[string]int `json:"by_reason"`
	TopBlocked   []DecisionRow  `json:"top_blocked"`
}

// Stats returns counts for the dashboard.
func (s *Store) Stats(ctx context.Context) (Stats, error) {
	st := Stats{ByReason: map[string]int{}}
	since := time.Now().UTC().Add(-24 * time.Hour).Format(time.RFC3339)
	if err := s.db.QueryRowContext(ctx, `SELECT
		  coalesce(sum(CASE WHEN allowed = 0 AND last_seen >= ? THEN 1 ELSE 0 END), 0),
		  coalesce(sum(CASE WHEN allowed = 1 AND last_seen >= ? THEN 1 ELSE 0 END), 0),
		  coalesce(sum(CASE WHEN allowed = 0 THEN 1 ELSE 0 END), 0)
		FROM decisions`, since, since).Scan(&st.Blocked24h, &st.Allowed24h, &st.BlockedTotal); err != nil {
		return st, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT reasons FROM decisions WHERE allowed = 0`)
	if err != nil {
		return st, err
	}
	for rows.Next() {
		var reasons string
		if err := rows.Scan(&reasons); err != nil {
			rows.Close()
			return st, err
		}
		for _, r := range strings.Split(reasons, ",") {
			if r != "" {
				st.ByReason[r]++
			}
		}
	}
	rows.Close()
	blocked := true
	st.TopBlocked, _, err = s.Decisions(ctx, DecisionFilter{Blocked: &blocked, Limit: 10})
	return st, err
}

// Exemption allows a package, or one version of it, through the policy.
type Exemption struct {
	ID        int64  `json:"id"`
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Note      string `json:"note"`
	CreatedAt string `json:"created_at"`
}

func exemptionKey(eco, pkg, ver string) string {
	return strings.ToLower(eco) + "\x00" + policy.NormalizeName(eco, pkg) + "\x00" + ver
}

func (s *Store) loadExemptions(ctx context.Context) error {
	list, err := s.Exemptions(ctx)
	if err != nil {
		return err
	}
	m := make(map[string]bool, len(list))
	for _, e := range list {
		m[exemptionKey(e.Ecosystem, e.Package, e.Version)] = true
	}
	s.mu.Lock()
	s.exemptions = m
	s.mu.Unlock()
	return nil
}

// Exempt implements policy.Exemptions.
func (s *Store) Exempt(ecosystem, pkg, version string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.exemptions[exemptionKey(ecosystem, pkg, version)] || s.exemptions[exemptionKey(ecosystem, pkg, "*")]
}

// Exemptions lists every exemption.
func (s *Store) Exemptions(ctx context.Context) ([]Exemption, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, ecosystem, package, version, note, created_at FROM exemptions ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Exemption{}
	for rows.Next() {
		var e Exemption
		if err := rows.Scan(&e.ID, &e.Ecosystem, &e.Package, &e.Version, &e.Note, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AddExemption stores e. Version "*" covers every version.
func (s *Store) AddExemption(ctx context.Context, e Exemption) (Exemption, error) {
	e.Ecosystem = strings.TrimSpace(e.Ecosystem)
	e.Package = strings.TrimSpace(e.Package)
	e.Version = strings.TrimSpace(e.Version)
	if e.Version == "" {
		e.Version = "*"
	}
	switch e.Ecosystem {
	case "npm", "PyPI":
	default:
		return e, errors.New(`ecosystem must be "npm" or "PyPI"`)
	}
	switch {
	case e.Package == "":
		return e, errors.New("package name is required")
	case len(e.Package) > 214:
		return e, errors.New("package name is longer than 214 characters")
	case len(e.Version) > 128:
		return e, errors.New("version is longer than 128 characters")
	case len(e.Note) > 500:
		return e, errors.New("note is longer than 500 characters")
	}
	e.Package = policy.NormalizeName(e.Ecosystem, e.Package)
	e.CreatedAt = now()
	res, err := s.db.ExecContext(ctx, `INSERT INTO exemptions (ecosystem, package, version, note, created_at) VALUES (?, ?, ?, ?, ?)`,
		e.Ecosystem, e.Package, e.Version, e.Note, e.CreatedAt)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return e, errors.New("this exemption already exists")
		}
		return e, err
	}
	e.ID, _ = res.LastInsertId()
	return e, s.loadExemptions(ctx)
}

// DeleteExemption removes an exemption by id.
func (s *Store) DeleteExemption(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM exemptions WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return s.loadExemptions(ctx)
}
