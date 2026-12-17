// Package events records security events and traffic counts in SQLite.
package events

import (
	"context"
	"database/sql"
	"encoding/json"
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
CREATE TABLE IF NOT EXISTS traffic (
  minute INTEGER NOT NULL, outcome TEXT NOT NULL, n INTEGER NOT NULL,
  PRIMARY KEY (minute, outcome)) WITHOUT ROWID;`

type Store struct {
	db      *sql.DB
	ch      chan Event
	Dropped atomic.Int64
	keep    time.Duration
	maxRows int

	mu     sync.Mutex
	counts map[string]int64 // since the last flush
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
	return &Store{db: db, ch: make(chan Event, 8192), keep: time.Duration(retentionDays) * 24 * time.Hour,
		maxRows: maxRows, counts: map[string]int64{}, totals: map[string]int64{}}, nil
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

func (s *Store) Count(outcome string) {
	s.mu.Lock()
	s.counts[outcome]++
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
	s.counts = map[string]int64{}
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

func (s *Store) write(batch []Event, counts map[string]int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(batch) > 0 {
		st, err := tx.Prepare(`INSERT INTO events(time,ray,action,source,rule_id,rule_name,ip,country,asn,method,host,path,query,ua,bot_score,detail) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			return err
		}
		defer st.Close()
		for _, e := range batch {
			if _, err := st.Exec(e.Time, e.Ray, e.Action, e.Source, e.RuleID, e.RuleName, e.IP, e.Country, e.ASN, e.Method, e.Host, e.Path, e.Query, e.UA, e.BotScore, string(e.Detail)); err != nil {
				return err
			}
		}
	}
	minute := time.Now().Unix() / 60
	for o, n := range counts {
		if _, err := tx.Exec(`INSERT INTO traffic VALUES(?,?,?) ON CONFLICT DO UPDATE SET n=n+excluded.n`, minute, o, n); err != nil {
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
	_, err := s.db.Exec(`DELETE FROM traffic WHERE minute < ?`, cut.Unix()/60)
	return err
}

type Filter struct {
	Action, Source, Search string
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
	rows, err := s.db.QueryContext(ctx, `SELECT id,time,ray,action,source,rule_id,rule_name,ip,country,asn,method,host,path,query,ua,bot_score,detail
		FROM events WHERE `+strings.Join(where, " AND ")+` ORDER BY id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		var detail string
		if err := rows.Scan(&e.ID, &e.Time, &e.Ray, &e.Action, &e.Source, &e.RuleID, &e.RuleName, &e.IP, &e.Country, &e.ASN, &e.Method, &e.Host, &e.Path, &e.Query, &e.UA, &e.BotScore, &detail); err != nil {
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

// Overview aggregates the last span into about buckets columns.
func (s *Store) Overview(ctx context.Context, span time.Duration, buckets int) (*Overview, error) {
	step := max(int64(span.Minutes())/int64(buckets), 1) // minutes
	last := time.Now().Unix() / 60 / step
	first := last - int64(buckets) + 1
	o := &Overview{Step: step * 60, Totals: map[string]int64{}, Top: map[string][]Top{}, Dropped: s.Dropped.Load()}
	for b := first; b <= last; b++ {
		o.Series = append(o.Series, Bucket{b * step * 60, map[string]int64{}})
	}
	rows, err := s.db.QueryContext(ctx, `SELECT minute/?, outcome, sum(n) FROM traffic WHERE minute>=? GROUP BY 1,2`, step, first*step)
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
		"rules":     `SELECT rule_id, max(rule_name), count(*) FROM events WHERE time>=? GROUP BY source, rule_id`,
		"ips":       `SELECT ip, max(country), count(*) FROM events WHERE time>=? GROUP BY ip`,
		"paths":     `SELECT path, '', count(*) FROM events WHERE time>=? GROUP BY path`,
		"countries": `SELECT country, '', count(*) FROM events WHERE time>=? AND country<>'' GROUP BY country`,
		"agents":    `SELECT ua, '', count(*) FROM events WHERE time>=? GROUP BY ua`,
	} {
		o.Top[name] = []Top{}
		rows, err := s.db.QueryContext(ctx, q+` ORDER BY 3 DESC LIMIT 8`, since)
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
