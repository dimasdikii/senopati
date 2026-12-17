package policy

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Target is a parsed upstream address.
type Target struct {
	URL    *url.URL
	Socket string // path of a unix socket, if any
}

// Target parses the upstream, which is an http(s) URL or unix:/path.
func (s *Site) Target() (Target, error) {
	if sock, ok := strings.CutPrefix(s.Upstream, "unix:"); ok {
		if !strings.HasPrefix(sock, "/") {
			return Target{}, fmt.Errorf("upstream %q: path socket harus absolut", s.Upstream)
		}
		return Target{&url.URL{Scheme: "http", Host: "localhost"}, sock}, nil
	}
	u, err := url.Parse(s.Upstream)
	if err != nil || u.Hostname() == "" || !oneOf(u.Scheme, "http", "https") {
		return Target{}, fmt.Errorf("upstream %q tidak valid (contoh: http://127.0.0.1:3000)", s.Upstream)
	}
	return Target{URL: u}, nil
}

// Name identifies the site in events and statistics.
func (s *Site) Name() string { return s.Hosts[0] }

var hostRE = regexp.MustCompile(`^(\*|(\*\.)?[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?|[0-9a-f:]+)$`)

// CheckSites validates and normalizes the sites.
func (p *Policy) CheckSites() error {
	seen := map[string]bool{}
	for i := range p.Sites {
		s := &p.Sites[i]
		if len(s.Hosts) == 0 {
			return fmt.Errorf("situs %d: host kosong", i+1)
		}
		for j, h := range s.Hosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if !hostRE.MatchString(h) {
				return fmt.Errorf("host %q tidak valid (contoh: example.com, *.example.com, *)", h)
			}
			if seen[h] {
				return fmt.Errorf("host %q dipakai dua kali", h)
			}
			seen[h] = true
			s.Hosts[j] = h
		}
		s.Upstream = strings.TrimSpace(s.Upstream)
		if _, err := s.Target(); err != nil {
			return fmt.Errorf("situs %s: %w", s.Name(), err)
		}
		if _, ok := levels[s.SecurityLevel]; !ok && s.SecurityLevel != "" {
			return fmt.Errorf("situs %s: security_level %q tidak dikenal", s.Name(), s.SecurityLevel)
		}
		if !oneOf(s.Managed, "", "block", "log", "off") {
			return fmt.Errorf("situs %s: managed %q tidak dikenal", s.Name(), s.Managed)
		}
	}
	return nil
}

// Site finds the site for a host: exact name first, then the most specific
// wildcard, then "*".
func (p *Policy) Site(host string) *Site {
	var best *Site
	bestLen := -1
	for i := range p.Sites {
		for _, h := range p.Sites[i].Hosts {
			switch {
			case h == host:
				return &p.Sites[i]
			case h == "*":
				if bestLen < 0 {
					best, bestLen = &p.Sites[i], 0
				}
			case strings.HasPrefix(h, "*.") && strings.HasSuffix(host, h[1:]) && len(h) > bestLen:
				best, bestLen = &p.Sites[i], len(h)
			}
		}
	}
	return best
}

func httpURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Hostname() != "" && oneOf(u.Scheme, "http", "https")
}

var (
	extRE    = regexp.MustCompile(`^[a-z0-9]{1,10}$`)
	domainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	botRE    = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]+$`)
)

// Redacted returns a copy without the secrets that administrators entered.
func (p *Policy) Redacted() *Policy {
	q := *p
	q.Notify.URL, q.Notify.Token, q.Notify.SMTP.Password = "", "", ""
	q.Sites = slices.Clone(p.Sites)
	for i := range q.Sites {
		if u, err := url.Parse(q.Sites[i].Upstream); err == nil && u.User != nil {
			u.User = nil
			q.Sites[i].Upstream = u.String()
		}
	}
	return &q
}

func (p *Policy) checkExtras() error {
	if err := errors.Join(
		between("auto_attack.requests_per_minute", p.AutoAttack.RequestsPerMinute, 10, 100_000_000),
		between("auto_attack.minutes", p.AutoAttack.Minutes, 1, 1440),
		between("notify.blocked_per_minute", p.Notify.BlockedPerMinute, 1, 100_000_000),
	); err != nil {
		return err
	}
	for i, x := range p.Hotlink.Extensions {
		x = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(x), "."))
		if !extRE.MatchString(x) {
			return fmt.Errorf("hotlink: ekstensi %q tidak valid", x)
		}
		p.Hotlink.Extensions[i] = x
	}
	for i, d := range p.Hotlink.Allowed {
		d = strings.ToLower(strings.TrimSpace(d))
		if !domainRE.MatchString(d) {
			return fmt.Errorf("hotlink: domain %q tidak valid", d)
		}
		p.Hotlink.Allowed[i] = d
	}
	if !oneOf(p.Headers.FrameOptions, "", "SAMEORIGIN", "DENY") {
		return fmt.Errorf("headers.frame_options %q tidak dikenal", p.Headers.FrameOptions)
	}
	if !oneOf(p.Headers.ReferrerPolicy, "", "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin") {
		return fmt.Errorf("headers.referrer_policy %q tidak dikenal", p.Headers.ReferrerPolicy)
	}
	if len(p.Pages.Message) > 500 {
		return errors.New("pesan halaman blokir maksimal 500 karakter")
	}
	if c := p.Pages.Contact; c != "" && !httpURL(c) {
		if a, err := mail.ParseAddress(c); err != nil || a.Address != c {
			return fmt.Errorf("kontak %q harus berupa alamat email atau URL", c)
		}
	}
	n := p.Notify
	switch n.Type {
	case "":
	case "discord", "slack", "webhook":
		if !httpURL(n.URL) {
			return errors.New("notifikasi: URL webhook tidak valid")
		}
	case "telegram":
		if !botRE.MatchString(n.Token) || strings.TrimSpace(n.ChatID) == "" {
			return errors.New("notifikasi: token bot atau chat ID Telegram tidak valid")
		}
	case "email":
		c := n.SMTP
		if !domainRE.MatchString(strings.ToLower(c.Host)) || c.Port < 1 || c.Port > 65535 {
			return errors.New("notifikasi: server atau port email tidak valid")
		}
		if len(c.To) == 0 || len(c.To) > 20 {
			return errors.New("notifikasi: isi 1 sampai 20 alamat penerima")
		}
		for _, a := range append([]string{c.From}, c.To...) {
			if m, err := mail.ParseAddress(a); err != nil || m.Address != a {
				return fmt.Errorf("notifikasi: alamat email %q tidak valid", a)
			}
		}
	default:
		return fmt.Errorf("notify.type %q tidak dikenal", n.Type)
	}
	return nil
}
