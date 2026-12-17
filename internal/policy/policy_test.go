package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStore(t *testing.T) {
	file := filepath.Join(t.TempDir(), "policy.yaml")
	var active *Compiled
	var reject error
	s, err := Open(file, []Site{{Hosts: []string{"a.test"}, Upstream: "http://127.0.0.1:1"}}, func(c *Compiled) error {
		if reject == nil {
			active = c
		}
		return reject
	})
	if err != nil {
		t.Fatal(err)
	}
	p, rev := s.Get()
	if len(p.Rules) == 0 || active == nil {
		t.Fatal("default policy not active")
	}

	next := *p
	next.SecurityLevel = "high"
	rev2, err := s.Save(&next, rev)
	if err != nil || active.SecurityLevel != "high" {
		t.Fatal(err)
	}
	if _, err := s.Save(&next, rev); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale save: %v", err)
	}

	// A hand edit is picked up, and guards against a concurrent save.
	b, _ := os.ReadFile(file)
	os.WriteFile(file, []byte(strings.Replace(string(b), "security_level: high", "security_level: medium", 1)), 0o600)
	if _, err := s.Save(&next, rev2); !errors.Is(err, ErrConflict) {
		t.Fatalf("save over a hand edit: %v", err)
	}
	if err := s.Reload(); err != nil || active.SecurityLevel != "medium" {
		t.Fatalf("reload: %v, level %s", err, active.SecurityLevel)
	}
	// A broken file keeps the running policy.
	os.WriteFile(file, []byte("security_level: medum\n"), 0o600)
	if s.Reload() == nil || active.SecurityLevel != "medium" {
		t.Fatal("broken policy accepted")
	}
	os.WriteFile(file, b, 0o600)
	if err := s.Reload(); err != nil {
		t.Fatal(err)
	}
	// If activation fails, nothing is written.
	_, rev = s.Get()
	reject = errors.New("no")
	if _, err := s.Save(&next, rev); err == nil {
		t.Fatal("failed activation reported as saved")
	}
	if after, _ := os.ReadFile(file); string(after) != string(b) {
		t.Fatal("rejected policy was written")
	}
}

func TestValidation(t *testing.T) {
	for name, edit := range map[string]func(*Policy){
		"level":        func(p *Policy) { p.SecurityLevel = "x" },
		"paranoia":     func(p *Policy) { p.Managed.Paranoia = 5 },
		"method":       func(p *Policy) { p.Managed.AllowedMethods = []string{`GET'"`} },
		"difficulty":   func(p *Policy) { p.Challenge.Difficulty = 60 },
		"access":       func(p *Policy) { p.Access = []Access{{Value: "Indonesia", Action: Block}} },
		"expression":   func(p *Policy) { p.Rules[0].Expression = "nope" },
		"duplicate id": func(p *Policy) { p.RateLimits[0].ID = p.Rules[0].ID },
		"unknown list": func(p *Policy) { p.Rules[0].Expression = "ip.src in $nope" },
		"empty skip":   func(p *Policy) { p.Rules[0].Action = Skip },
		"by":           func(p *Policy) { p.RateLimits[0].By = []string{"header:"} },
		"no by":        func(p *Policy) { p.RateLimits[0].By = nil },
		"period":       func(p *Policy) { p.RateLimits[0].Period = 0 },
		"list url":     func(p *Policy) { p.Lists = []List{{Name: "a", URL: "file:///etc/passwd", RefreshHours: 1}} },
	} {
		p := Default()
		edit(p)
		if _, err := p.Compile(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Default().Compile(); err != nil {
		t.Error(err)
	}
}
