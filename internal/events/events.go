// Package events records security events and traffic counts in SQLite.
package events

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	_ "modernc.org/sqlite"
)

// Outcomes counted per minute.
const (
	Allowed    = "allowed"
	Welcomed   = "welcomed" // shown the opening page before a first visit
	Blocked    = "blocked"
	Challenged = "challenged"
	Solved     = "solved"
	Failed     = "failed"
)

type Event struct {
	ID       int64           `json:"id"`
	Time     int64           `json:"time"` // unix milliseconds
	Ray      string          `json:"ray"`
	Action   string          `json:"action"`
	Site     string          `json:"site"`
	Source   string          `json:"source"` // access, rule, rate_limit, bots, level, managed, ban
	RuleID   string          `json:"rule_id"`
	RuleName string          `json:"rule_name"`
	IP       string          `json:"ip"`
	Country  string          `json:"country"`
	ASN      int64           `json:"asn"`
	Method   string          `json:"method"`
	Host     string          `json:"host"`
	Path     string          `json:"path"`
	Query    string          `json:"query"`
	UA       string          `json:"ua"`
	BotScore int64           `json:"bot_score"`
	Detail   json.RawMessage `json:"detail,omitempty"`
}

const schema = `
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, time INTEGER NOT NULL, ray TEXT NOT NULL,
  action TEXT NOT NULL, source TEXT NOT NULL, rule_id TEXT NOT NULL, rule_name TEXT NOT NULL,
  ip TEXT NOT NULL, country TEXT NOT NULL, asn INTEGER NOT NULL,
  method TEXT NOT NULL, host TEXT NOT NULL, path TEXT NOT NULL, query TEXT NOT NULL,
  ua TEXT NOT NULL, bot_score INTEGER NOT NULL, detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_time ON events(time);
CREATE INDEX IF NOT EXISTS events_ip ON events(ip, id);
CREATE INDEX IF NOT EXISTS events_ray ON events(ray);
DROP TABLE IF EXISTS traffic;
CREATE TABLE IF NOT EXISTS site_traffic (
  minute INTEGER NOT NULL, site TEXT NOT NULL, outcome TEXT NOT NULL, n INTEGER NOT NULL,
  PRIMARY KEY (minute, site, outcome)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY, time INTEGER NOT NULL, ip TEXT NOT NULL,
  summary TEXT NOT NULL, policy TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;`

type key struct{ site, outcome string }

type Store struct {
	db      *sql.DB
	ch      chan Event
	Dropped atomic.Int64
	keep    time.Duration
	maxRows int

	mu     sync.Mutex
	counts map[key]int64    // since the last flush
	totals map[string]int64 // since start
}

func Open(file string, retentionDays, maxRows int) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+file+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	// Columns that older databases lack.
	for _, c := range [][2]string{{"events", "site"}, {"audit", "actor"}} {
		var has int
		err = db.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name=?`, c[0], c[1]).Scan(&has)
		if err == nil && has == 0 {
			_, err = db.Exec(`ALTER TABLE ` + c[0] + ` ADD COLUMN ` + c[1] + ` TEXT NOT NULL DEFAULT ''`)
		}
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("%s: %w", file, err)
		}
	}
	return &Store{db: db, ch: make(chan Event, 8192), keep: time.Duration(retentionDays) * 24 * time.Hour,
		maxRows: maxRows, counts: map[key]int64{}, totals: map[string]int64{}}, nil
}

// Add queues an event. It never blocks: during a flood, surplus events are
// dropped and counted rather than slowing down traffic.
func (s *Store) Add(e Event) {
	e.Path, e.Query, e.UA, e.Host = clip(e.Path, 1024), clip(e.Query, 1024), clip(e.UA, 512), clip(e.Host, 255)
	select {
	case s.ch <- e:
	default:
		s.Dropped.Add(1)
	}
}

func clip(v string, n int) string {
	if len(v) > n {
		v = v[:n]
	}
	if !utf8.ValidString(v) {
		v = strings.ToValidUTF8(v, "�")
	}
	return v
}

func (s *Store) Count(site, outcome string) {
	s.mu.Lock()
	s.counts[key{site, outcome}]++
	s.totals[outcome]++
	s.mu.Unlock()
}

func (s *Store) Totals() map[string]int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.totals)
}

// Run writes queued data until ctx ends, then flushes and closes the database.
func (s *Store) Run(ctx context.Context) {
	flush := time.NewTicker(time.Second)
	prune := time.NewTicker(10 * time.Minute)
	defer flush.Stop()
	defer prune.Stop()
	for {
		select {
		case <-ctx.Done():
			s.Flush()
			s.db.Close()
			return
		case <-flush.C:
			s.Flush()
		case <-prune.C:
			if err := s.prune(); err != nil {
				slog.Error("gagal membersihkan event lama", "error", err)
			}
		}
	}
}

// Flush writes everything queued so far.
func (s *Store) Flush() {
	s.mu.Lock()
	counts := s.counts
	s.counts = map[key]int64{}
	s.mu.Unlock()
	n := len(s.ch)
	if n == 0 && len(counts) == 0 {
		return
	}
	batch := make([]Event, n)
	for i := range batch {
		batch[i] = <-s.ch
	}
	if err := s.write(batch, counts); err != nil {
		s.Dropped.Add(int64(n))
		slog.Error("gagal menulis event", "error", err)
	}
}

func (s *Store) write(batch []Event, counts map[key]int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(batch) > 0 {
		st, err := tx.Prepare(`INSERT INTO events(time,ray,action,source,rule_id,rule_name,ip,country,asn,method,host,path,query,ua,bot_score,detail,site) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer st.Close()
		for _, e := range batch {
			if _, err := st.Exec(e.Time, e.Ray, e.Action, e.Source, e.RuleID, e.RuleName, e.IP, e.Country, e.ASN, e.Method, e.Host, e.Path, e.Query, e.UA, e.BotScore, string(e.Detail), e.Site); err != nil {
				return err
			}
		}
	}
	minute := time.Now().Unix() / 60
	for k, n := range counts {
		if _, err := tx.Exec(`INSERT INTO site_traffic VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n`, minute, k.site, k.outcome, n); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) prune() error {
	cut := time.Now().Add(-s.keep)
	if _, err := s.db.Exec(`DELETE FROM events WHERE time < ? OR id <= (SELECT max(id) FROM events) - ?`, cut.UnixMilli(), s.maxRows); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM site_traffic WHERE minute < ?`, cut.Unix()/60)
	return err
}

type Filter struct {
	Action, Source, Search string
	Site                   string
	Before                 int64 // only events with a smaller id
	Since                  time.Time
	Limit                  int
}

func (s *Store) List(ctx context.Context, f Filter) ([]Event, error) {
	where, args := []string{"1"}, []any{}
	add := func(cond string, a ...any) { where = append(where, cond); args = append(args, a...) }
	if f.Action != "" {
		add("action=?", f.Action)
	}
	if f.Source != "" {
		add("source=?", f.Source)
	}
	if f.Site != "" {
		add("site=?", f.Site)
	}
	if f.Before > 0 {
		add("id<?", f.Before)
	}
	if !f.Since.IsZero() {
		add("time>=?", f.Since.UnixMilli())
	}
	if f.Search != "" {
		add("(ip=? OR ray=? OR country=? OR rule_id=? OR instr(path,?) OR instr(host,?) OR instr(ua,?))",
			f.Search, f.Search, strings.ToUpper(f.Search), f.Search, f.Search, f.Search, f.Search)
	}
	args = append(args, f.Limit)
	rows, err := s.db.QueryContext(ctx, `SELECT id,time,ray,action,source,rule_id,rule_name,ip,country,asn,method,host,path,query,ua,bot_score,detail,site
		FROM events WHERE `+strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		var detail string
		if err := rows.Scan(&e.ID, &e.Time, &e.Ray, &e.Action, &e.Source, &e.RuleID, &e.RuleName, &e.IP, &e.Country, &e.ASN, &e.Method, &e.Host, &e.Path, &e.Query, &e.UA, &e.BotScore, &detail, &e.Site); err != nil {
			return nil, err
		}
		e.Detail = json.RawMessage(detail)
		out = append(out, e)
	}
	return out, rows.Err()
}

type Bucket struct {
	Time   int64            `json:"time"` // unix seconds
	Counts map[string]int64 `json:"counts"`
}

type Top struct {
	Value string `json:"value"`
	Label string `json:"label,omitempty"`
	Count int64  `json:"count"`
}

type Overview struct {
	Step    int64            `json:"step"` // seconds per bucket
	Series  []Bucket         `json:"series"`
	Totals  map[string]int64 `json:"totals"`
	Top     map[string][]Top `json:"top"`
	Dropped int64            `json:"dropped"`
}

// Overview aggregates the last span into about buckets columns, for one site or
// for all if site is empty.
func (s *Store) Overview(ctx context.Context, site string, span time.Duration, buckets int) (*Overview, error) {
	step := max(int64(span.Minutes())/int64(buckets), 1) // minutes
	last := time.Now().Unix() / 60 / step
	first := last - int64(buckets) + 1
	o := &Overview{Step: step * 60, Totals: map[string]int64{}, Top: map[string][]Top{}, Dropped: s.Dropped.Load()}
	for b := first; b <= last; b++ {
		o.Series = append(o.Series, Bucket{b * step * 60, map[string]int64{}})
	}
	rows, err := s.db.QueryContext(ctx, `SELECT minute/?, outcome, sum(n) FROM site_traffic WHERE minute>=? AND (?='' OR site=?) GROUP BY 1,2`, step, first*step, site, site)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b, n int64
		var outcome string
		if err := rows.Scan(&b, &outcome, &n); err != nil {
			return nil, err
		}
		if b >= first && b <= last {
			o.Series[b-first].Counts[outcome] = n
			o.Totals[outcome] += n
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	since := first * step * 60000
	for name, q := range map[string]string{
		"rules":     `SELECT rule_id, max(rule_name), count(*) FROM events WHERE time>=?1 AND (?2='' OR site=?2) GROUP BY source, rule_id`,
		"ips":       `SELECT ip, max(country), count(*) FROM events WHERE time>=?1 AND (?2='' OR site=?2) GROUP BY ip`,
		"paths":     `SELECT path, '', count(*) FROM events WHERE time>=?1 AND (?2='' OR site=?2) GROUP BY path`,
		"countries": `SELECT country, '', count(*) FROM events WHERE time>=?1 AND (?2='' OR site=?2) AND country<>'' GROUP BY country`,
		"agents":    `SELECT ua, '', count(*) FROM events WHERE time>=?1 AND (?2='' OR site=?2) GROUP BY ua`,
	} {
		o.Top[name] = []Top{}
		rows, err := s.db.QueryContext(ctx, q+` ORDER BY 3 DESC LIMIT 8`, since, site)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var t Top
			if err := rows.Scan(&t.Value, &t.Label, &t.Count); err != nil {
				rows.Close()
				return nil, err
			}
			o.Top[name] = append(o.Top[name], t)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return o, nil
}

// Between counts requests by outcome between two moments.
func (s *Store) Between(ctx context.Context, from, to time.Time) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT outcome, sum(n) FROM site_traffic WHERE minute>=? AND minute<=? GROUP BY 1`, from.Unix()/60, to.Unix()/60)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var k string
		var n int64
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// Meta returns a small value that must survive a restart, or "".
func (s *Store) Meta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return v, err
}

func (s *Store) SetMeta(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// Audit is an entry in the history of administrative actions. Entries about
// policy changes keep the resulting policy, so that it can be restored.
type Audit struct {
	ID         int64  `json:"id"`
	Time       int64  `json:"time"`
	IP         string `json:"ip"`
	Actor      string `json:"actor"` // account name, or "" for the token
	Summary    string `json:"summary"`
	Restorable bool   `json:"restorable"`
}

const keepAudit = 500

func (s *Store) AddAudit(ip, actor, summary, policy string) error {
	if _, err := s.db.Exec(`INSERT INTO audit(time,ip,actor,summary,policy) VALUES(?,?,?,?,?)`, time.Now().UnixMilli(), ip, actor, clip(summary, 1000), policy); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM audit WHERE id <= (SELECT max(id) FROM audit) - ?`, keepAudit)
	return err
}

func (s *Store) ListAudit(ctx context.Context) ([]Audit, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,time,ip,actor,summary,policy<>'' FROM audit ORDER BY id DESC LIMIT 200`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Audit{}
	for rows.Next() {
		var a Audit
		if err := rows.Scan(&a.ID, &a.Time, &a.IP, &a.Actor, &a.Summary, &a.Restorable); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// LastPolicy returns the most recently stored policy, or "".
func (s *Store) LastPolicy(ctx context.Context) string {
	var p string
	s.db.QueryRowContext(ctx, `SELECT policy FROM audit WHERE policy<>'' ORDER BY id DESC LIMIT 1`).Scan(&p)
	return p
}

// AuditPolicy returns the policy stored with an entry.
func (s *Store) AuditPolicy(ctx context.Context, id int64) (string, error) {
	var p string
	err := s.db.QueryRowContext(ctx, `SELECT policy FROM audit WHERE id=? AND policy<>''`, id).Scan(&p)
	return p, err
}
