package engine

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"senopati/internal/brand"
	"senopati/internal/ipset"
	"senopati/internal/policy"
)

const maxFeed = 32 << 20

// feeds keeps address lists that are downloaded from a URL. The last good copy
// is stored on disk, so a restart or an outage does not empty a list.
type feeds struct {
	dir    string
	client *http.Client

	mu   sync.RWMutex
	sets map[string]*feed // by URL
}

type feed struct {
	set  *ipset.Map[struct{}]
	next time.Time
	err  string
	at   time.Time
}

func newFeeds(dir string) *feeds {
	return &feeds{dir: dir, client: &http.Client{Timeout: time.Minute}, sets: map[string]*feed{}}
}

func (f *feeds) contains(url string, ip netip.Addr) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	s := f.sets[url]
	return s != nil && s.set.Contains(ip)
}

// refresh downloads every list that is due.
func (f *feeds) refresh(ctx context.Context, lists []policy.List) {
	for _, l := range lists {
		if l.URL == "" {
			continue
		}
		cache := filepath.Join(f.dir, l.Name+".txt")
		f.mu.RLock()
		cur := f.sets[l.URL]
		f.mu.RUnlock()
		if cur == nil {
			cur = &feed{}
			// The first line of a cached copy names its source.
			if b, err := os.ReadFile(cache); err == nil && bytes.HasPrefix(b, []byte("# "+l.URL+"\n")) {
				cur.set = parseFeed(b)
			}
		} else if time.Now().Before(cur.next) {
			continue
		}
		next := &feed{set: cur.set, at: cur.at, next: time.Now().Add(time.Duration(l.RefreshHours) * time.Hour)}
		b, err := f.get(ctx, l.URL)
		if err == nil {
			if set := parseFeed(b); set.Len() > 0 {
				next.set, next.at = set, time.Now()
				if os.MkdirAll(f.dir, 0o700) == nil {
					os.WriteFile(cache, append([]byte("# "+l.URL+"\n"), b...), 0o600)
				}
			} else {
				err = fmt.Errorf("tidak ada alamat IP di dalamnya")
			}
		}
		if err != nil {
			next.err, next.next = err.Error(), time.Now().Add(10*time.Minute)
			slog.Warn("gagal memperbarui list", "list", l.Name, "error", err)
		}
		f.mu.Lock()
		f.sets[l.URL] = next
		f.mu.Unlock()
	}
}

func (f *feeds) get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", brand.Slug)
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server membalas %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxFeed+1))
	if len(b) > maxFeed {
		return nil, fmt.Errorf("list lebih besar dari %d MB", maxFeed>>20)
	}
	return b, err
}

// parseFeed reads one address or prefix per line; comments and extra columns are ignored.
func parseFeed(b []byte) *ipset.Map[struct{}] {
	set := &ipset.Map[struct{}]{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line, _, _ = strings.Cut(line, ";")
		if w := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' }); len(w) > 0 {
			if p, err := ipset.Parse(w[0]); err == nil {
				set.Add(p, struct{}{})
			}
		}
	}
	return set
}

// ListStatus describes a list for the dashboard.
type ListStatus struct {
	Name    string `json:"name"`
	Entries int    `json:"entries"`
	Updated int64  `json:"updated,omitempty"`
	Error   string `json:"error,omitempty"`
}

func (f *feeds) status(c *policy.Compiled) []ListStatus {
	f.mu.RLock()
	defer f.mu.RUnlock()
	out := []ListStatus{}
	for _, l := range c.Lists {
		s := ListStatus{Name: l.Name, Entries: c.Static[l.Name].Len()}
		if d := f.sets[l.URL]; l.URL != "" && d != nil {
			s.Entries += d.set.Len()
			s.Error = d.err
			if !d.at.IsZero() {
				s.Updated = d.at.Unix()
			}
		}
		out = append(out, s)
	}
	return out
}
