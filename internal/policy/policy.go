// Package policy defines the security policy: everything an operator tunes at
// runtime, from the dashboard or by editing policy.yaml.
package policy

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"senopati/internal/expr"
	"senopati/internal/ipset"
)

type Action string

const (
	Allow     Action = "allow"     // stop evaluating, forward
	Block     Action = "block"     // answer with the block page
	Challenge Action = "challenge" // require a solved proof of work
	Log       Action = "log"       // record and continue
	Skip      Action = "skip"      // exempt from the phases in Rule.Skip
)

// Phases that a skip rule can name.
const (
	PhaseRateLimit = "rate_limit"
	PhaseBots      = "bots"
	PhaseManaged   = "managed"
)

type Policy struct {
	// SecurityLevel sets how low a bot score must be to trigger a challenge.
	SecurityLevel string       `yaml:"security_level" json:"security_level"`
	Managed       Managed      `yaml:"managed" json:"managed"`
	Bots          Bots         `yaml:"bots" json:"bots"`
	Challenge     ChallengeCfg `yaml:"challenge" json:"challenge"`
	AutoBan       AutoBan      `yaml:"auto_ban" json:"auto_ban"`
	Access        []Access     `yaml:"access" json:"access"`
	Lists         []List       `yaml:"lists" json:"lists"`
	Rules         []Rule       `yaml:"rules" json:"rules"`
	RateLimits    []RateLimit  `yaml:"rate_limits" json:"rate_limits"`
}

// Managed configures the OWASP Core Rule Set.
type Managed struct {
	Mode            string   `yaml:"mode" json:"mode"` // block, log or off
	Paranoia        int      `yaml:"paranoia" json:"paranoia"`
	Threshold       int      `yaml:"threshold" json:"threshold"`
	MaxBodyMB       int      `yaml:"max_body_mb" json:"max_body_mb"`
	InspectResponse bool     `yaml:"inspect_response" json:"inspect_response"`
	AllowedMethods  []string `yaml:"allowed_methods" json:"allowed_methods"`
	DisabledRules   []int    `yaml:"disabled_rules" json:"disabled_rules"`
}

type Bots struct {
	Verified     Action `yaml:"verified" json:"verified"`
	Impersonator Action `yaml:"impersonator" json:"impersonator"`
	AI           Action `yaml:"ai" json:"ai"`
}

type ChallengeCfg struct {
	Difficulty            int  `yaml:"difficulty" json:"difficulty"` // leading zero bits
	UnderAttackDifficulty int  `yaml:"under_attack_difficulty" json:"under_attack_difficulty"`
	PassMinutes           int  `yaml:"pass_minutes" json:"pass_minutes"`
	BindIP                bool `yaml:"bind_ip" json:"bind_ip"`
}

// AutoBan blocks a client outright after repeated blocked requests.
type AutoBan struct {
	Enabled  bool `yaml:"enabled" json:"enabled"`
	Blocks   int  `yaml:"blocks" json:"blocks"`
	Period   int  `yaml:"period" json:"period"`
	Duration int  `yaml:"duration" json:"duration"`
}

// Access matches a whole client: an IP, CIDR, ASN (AS7713) or country (ID).
type Access struct {
	Value  string `yaml:"value" json:"value"`
	Action Action `yaml:"action" json:"action"`
	Note   string `yaml:"note,omitempty" json:"note"`
}

// List is a named set of addresses for use in expressions as $name.
type List struct {
	Name  string   `yaml:"name" json:"name"`
	Items []string `yaml:"items,omitempty" json:"items"`
	// URL is an optional plain-text feed, refreshed periodically.
	URL          string `yaml:"url,omitempty" json:"url"`
	RefreshHours int    `yaml:"refresh_hours,omitempty" json:"refresh_hours"`
}

type Rule struct {
	ID         string   `yaml:"id" json:"id"`
	Name       string   `yaml:"name" json:"name"`
	Enabled    bool     `yaml:"enabled" json:"enabled"`
	Expression string   `yaml:"expression" json:"expression"`
	Action     Action   `yaml:"action" json:"action"`
	Skip       []string `yaml:"skip,omitempty" json:"skip"`

	Program *expr.Program `yaml:"-" json:"-"`
}

type RateLimit struct {
	ID         string   `yaml:"id" json:"id"`
	Name       string   `yaml:"name" json:"name"`
	Enabled    bool     `yaml:"enabled" json:"enabled"`
	Expression string   `yaml:"expression" json:"expression"`
	By         []string `yaml:"by" json:"by"` // ip, host, path, method, country, asn, ua, header:X, cookie:X
	Requests   int      `yaml:"requests" json:"requests"`
	Period     int      `yaml:"period" json:"period"` // seconds
	Action     Action   `yaml:"action" json:"action"`
	Duration   int      `yaml:"duration" json:"duration"` // seconds the action stays in force
	// CountStatus counts only responses with these codes, e.g. failed logins.
	CountStatus []int `yaml:"count_status,omitempty" json:"count_status"`

	Program *expr.Program `yaml:"-" json:"-"`
}

// Threshold maps the security level to the bot score below which a client is
// challenged. Under attack everyone but verified bots is.
func (p *Policy) Threshold() int64 {
	return map[string]int64{"off": 0, "low": 10, "medium": 30, "high": 60, "under_attack": 100}[p.SecurityLevel]
}

func (p *Policy) UnderAttack() bool { return p.SecurityLevel == "under_attack" }

// Compiled is an immutable, validated policy ready for evaluation.
type Compiled struct {
	*Policy
	AccessIP      ipset.Map[Access]
	AccessASN     map[int64]Access
	AccessCountry map[string]Access
	Static        map[string]*ipset.Map[struct{}] // inline list items by list name
}

var (
	idRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	listRE    = regexp.MustCompile(`^[a-z0-9_]{1,50}$`)
	methodRE  = regexp.MustCompile(`^[A-Z]{1,20}$`)
	countryRE = regexp.MustCompile(`^[A-Z]{2}$`)
	tokenRE   = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")
	asnRE     = regexp.MustCompile(`^AS([0-9]{1,10})$`)
)

func oneOf[T comparable](v T, allowed ...T) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

func between(name string, v, lo, hi int) error {
	if v < lo || v > hi {
		return fmt.Errorf("%s harus antara %d dan %d", name, lo, hi)
	}
	return nil
}

// Compile validates p and prepares it for evaluation.
func (p *Policy) Compile() (*Compiled, error) {
	c := &Compiled{Policy: p, AccessASN: map[int64]Access{}, AccessCountry: map[string]Access{}, Static: map[string]*ipset.Map[struct{}]{}}

	if !oneOf(p.SecurityLevel, "off", "low", "medium", "high", "under_attack") {
		return nil, fmt.Errorf("security_level %q tidak dikenal", p.SecurityLevel)
	}
	if !oneOf(p.Managed.Mode, "block", "log", "off") {
		return nil, fmt.Errorf("managed.mode %q tidak dikenal", p.Managed.Mode)
	}
	for _, e := range []error{
		between("managed.paranoia", p.Managed.Paranoia, 1, 4),
		between("managed.threshold", p.Managed.Threshold, 1, 1000),
		between("managed.max_body_mb", p.Managed.MaxBodyMB, 1, 1024),
		between("challenge.difficulty", p.Challenge.Difficulty, 8, 24),
		between("challenge.under_attack_difficulty", p.Challenge.UnderAttackDifficulty, 8, 24),
		between("challenge.pass_minutes", p.Challenge.PassMinutes, 1, 43200),
		between("auto_ban.blocks", p.AutoBan.Blocks, 1, 100000),
		between("auto_ban.period", p.AutoBan.Period, 1, 86400),
		between("auto_ban.duration", p.AutoBan.Duration, 1, 30*86400),
	} {
		if e != nil {
			return nil, e
		}
	}
	if len(p.Managed.AllowedMethods) == 0 {
		return nil, fmt.Errorf("managed.allowed_methods kosong")
	}
	for _, m := range p.Managed.AllowedMethods {
		if !methodRE.MatchString(m) {
			return nil, fmt.Errorf("managed.allowed_methods: %q tidak valid", m)
		}
	}
	for _, id := range p.Managed.DisabledRules {
		if id < 1 {
			return nil, fmt.Errorf("managed.disabled_rules: %d tidak valid", id)
		}
	}
	for name, a := range map[string]Action{"bots.verified": p.Bots.Verified, "bots.impersonator": p.Bots.Impersonator, "bots.ai": p.Bots.AI} {
		if !oneOf(a, Allow, Block, Challenge, Log) {
			return nil, fmt.Errorf("%s: aksi %q tidak dikenal", name, a)
		}
	}

	for i, a := range p.Access {
		if !oneOf(a.Action, Allow, Block, Challenge, Log) {
			return nil, fmt.Errorf("access %q: aksi %q tidak dikenal", a.Value, a.Action)
		}
		v := strings.ToUpper(strings.TrimSpace(a.Value))
		p.Access[i].Value = v
		a.Value = v
		if m := asnRE.FindStringSubmatch(v); m != nil {
			var n int64
			fmt.Sscan(m[1], &n)
			c.AccessASN[n] = a
		} else if countryRE.MatchString(v) {
			c.AccessCountry[v] = a
		} else {
			pfx, err := ipset.Parse(v)
			if err != nil {
				return nil, fmt.Errorf("access: %q harus berupa IP, CIDR, ASN (AS7713) atau kode negara (ID)", a.Value)
			}
			c.AccessIP.Add(pfx, a)
		}
	}

	for _, l := range p.Lists {
		if !listRE.MatchString(l.Name) {
			return nil, fmt.Errorf("list %q: nama hanya boleh huruf kecil, angka dan garis bawah", l.Name)
		}
		if c.Static[l.Name] != nil {
			return nil, fmt.Errorf("list %q didefinisikan dua kali", l.Name)
		}
		if l.URL != "" {
			u, err := url.Parse(l.URL)
			if err != nil || u.Host == "" || !oneOf(u.Scheme, "http", "https") {
				return nil, fmt.Errorf("list %q: url tidak valid", l.Name)
			}
			if err := between("refresh_hours", l.RefreshHours, 1, 720); err != nil {
				return nil, fmt.Errorf("list %q: %w", l.Name, err)
			}
		}
		set := &ipset.Map[struct{}]{}
		for _, it := range l.Items {
			pfx, err := ipset.Parse(it)
			if err != nil {
				return nil, fmt.Errorf("list %q: %w", l.Name, err)
			}
			set.Add(pfx, struct{}{})
		}
		c.Static[l.Name] = set
	}

	ids := map[string]bool{}
	compile := func(id, name, src string) (*expr.Program, error) {
		if !idRE.MatchString(id) {
			return nil, fmt.Errorf("rule %q: id %q tidak valid", name, id)
		}
		if ids[id] {
			return nil, fmt.Errorf("id rule %q dipakai dua kali", id)
		}
		ids[id] = true
		if strings.TrimSpace(name) == "" || len(name) > 200 {
			return nil, fmt.Errorf("rule %q: nama harus 1 sampai 200 karakter", id)
		}
		prog, err := expr.Compile(src)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", name, err)
		}
		for _, l := range prog.Lists() {
			if c.Static[l] == nil {
				return nil, fmt.Errorf("rule %q: list $%s tidak ada", name, l)
			}
		}
		return prog, nil
	}
	var err error
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Program, err = compile(r.ID, r.Name, r.Expression); err != nil {
			return nil, err
		}
		if !oneOf(r.Action, Allow, Block, Challenge, Log, Skip) {
			return nil, fmt.Errorf("rule %q: aksi %q tidak dikenal", r.Name, r.Action)
		}
		if r.Action != Skip {
			r.Skip = nil
		} else if len(r.Skip) == 0 {
			return nil, fmt.Errorf("rule %q: pilih minimal satu fase yang dilewati", r.Name)
		}
		for _, s := range r.Skip {
			if !oneOf(s, PhaseRateLimit, PhaseBots, PhaseManaged) {
				return nil, fmt.Errorf("rule %q: fase %q tidak dikenal", r.Name, s)
			}
		}
	}
	for i := range p.RateLimits {
		r := &p.RateLimits[i]
		if r.Program, err = compile(r.ID, r.Name, r.Expression); err != nil {
			return nil, err
		}
		if !oneOf(r.Action, Block, Challenge, Log) {
			return nil, fmt.Errorf("rate limit %q: aksi %q tidak dikenal", r.Name, r.Action)
		}
		if len(r.By) == 0 {
			return nil, fmt.Errorf("rate limit %q: \"by\" kosong", r.Name)
		}
		for _, b := range r.By {
			k, arg, has := strings.Cut(b, ":")
			ok := !has && oneOf(k, "ip", "host", "path", "method", "country", "asn", "ua") ||
				has && oneOf(k, "header", "cookie") && tokenRE.MatchString(arg)
			if !ok {
				return nil, fmt.Errorf("rate limit %q: pengelompokan %q tidak dikenal", r.Name, b)
			}
		}
		for _, e := range []error{
			between("requests", r.Requests, 1, 10_000_000),
			between("period", r.Period, 1, 86400),
			between("duration", r.Duration, 0, 7*86400),
		} {
			if e != nil {
				return nil, fmt.Errorf("rate limit %q: %w", r.Name, e)
			}
		}
		for _, s := range r.CountStatus {
			if err := between("count_status", s, 100, 599); err != nil {
				return nil, fmt.Errorf("rate limit %q: %w", r.Name, err)
			}
		}
	}
	return c, nil
}

func (c ChallengeCfg) PassTTL() time.Duration { return time.Duration(c.PassMinutes) * time.Minute }

// Default is the policy written on first start.
func Default() *Policy {
	return &Policy{
		SecurityLevel: "low",
		Managed: Managed{Mode: "block", Paranoia: 1, Threshold: 5, MaxBodyMB: 13,
			AllowedMethods: []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE"}},
		Bots:      Bots{Verified: Allow, Impersonator: Block, AI: Challenge},
		Challenge: ChallengeCfg{Difficulty: 16, UnderAttackDifficulty: 19, PassMinutes: 1440, BindIP: true},
		AutoBan:   AutoBan{Blocks: 20, Period: 60, Duration: 600},
		Rules: []Rule{{
			ID: "sensitive-files", Name: "Blokir akses file sensitif", Enabled: true, Action: Block,
			Expression: `lower(http.request.uri.path) matches "/(\.git|\.svn|\.hg|\.env[^/]*|\.htpasswd|\.aws|\.ssh)(/|$)" or lower(http.request.uri.path) matches "\.(sql|bak|swp)(\.(gz|zip))?$"`,
		}},
		RateLimits: []RateLimit{{
			ID: "login", Name: "Brute force login", Enabled: true,
			Expression: `http.request.method eq "POST" and lower(http.request.uri.path) matches "/(login|signin|wp-login\.php|xmlrpc\.php)/?$"`,
			By:         []string{"ip", "host"}, Requests: 10, Period: 60, Action: Block, Duration: 300,
		}, {
			ID: "flood", Name: "Banjir request per IP", Enabled: true,
			Expression: `true`, By: []string{"ip"}, Requests: 1000, Period: 60, Action: Challenge, Duration: 60,
		}},
	}
}
