// Package engine evaluates every request against the policy and forwards the
// ones that pass to the protected application.
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"senopati/internal/bots"
	"senopati/internal/brand"
	"senopati/internal/challenge"
	"senopati/internal/config"
	"senopati/internal/events"
	"senopati/internal/expr"
	"senopati/internal/geo"
	"senopati/internal/ipset"
	"senopati/internal/managed"
	"senopati/internal/notify"
	"senopati/internal/policy"
	"senopati/internal/ratelimit"
)

type Engine struct {
	cfg    *config.Config
	issuer *challenge.Issuer
	bots   *bots.Detector
	geo    *geo.DB
	events *events.Store
	limits *ratelimit.Limiter
	bans   *bans
	feeds  *feeds
	notify *notify.Notifier

	applyMu sync.Mutex
	state   atomic.Pointer[state]
	kick    chan struct{}

	seen atomic.Int64 // requests since start

	noClientIP atomic.Bool  // the proxy did not say who sent the latest request
	refusals   atomic.Int64 // blocked or challenged since start
	autoUntil  atomic.Int64 // unix time until which a spike keeps the level raised

	warnIP sync.Once
}

// state is swapped as a whole, so a request sees one consistent policy.
type state struct {
	*policy.Compiled
	wafs    map[string]*managed.WAF // by mode; "off" is absent
	proxies map[string]*httputil.ReverseProxy
}

func proxyKey(s *policy.Site) string { return fmt.Sprintf("%s|%v", s.Upstream, s.InsecureSkipVerify) }

func New(cfg *config.Config, key []byte, db *geo.DB, ev *events.Store, dns bots.Resolver, listDir string) *Engine {
	return &Engine{
		notify: notify.New(),
		cfg:    cfg, issuer: challenge.New(key), bots: bots.New(dns), geo: db, events: ev,
		limits: ratelimit.New(1_000_000), bans: &bans{m: map[netip.Addr]Ban{}}, feeds: newFeeds(listDir),
		kick: make(chan struct{}, 1),
	}
}

// Apply activates a policy. The rule set is rebuilt only when its own settings
// changed, because that takes a while.
func (e *Engine) Apply(c *policy.Compiled) error {
	e.applyMu.Lock()
	defer e.applyMu.Unlock()
	next := &state{Compiled: c, wafs: map[string]*managed.WAF{}, proxies: map[string]*httputil.ReverseProxy{}}
	old := e.state.Load()
	if old == nil {
		old = &state{Compiled: &policy.Compiled{Policy: &policy.Policy{}}}
	}

	rules, was := c.Managed, old.Managed
	rules.Mode, was.Mode = "", ""
	same := reflect.DeepEqual(rules, was)
	modes := map[string]bool{c.Managed.Mode: true}
	for i := range c.Sites {
		s := &c.Sites[i]
		if s.Managed != "" {
			modes[s.Managed] = true
		}
		k := proxyKey(s)
		if p := old.proxies[k]; p != nil {
			next.proxies[k] = p // keeps its open connections
			continue
		}
		t, err := s.Target()
		if err != nil {
			return err
		}
		next.proxies[k] = e.proxy(s, t)
	}
	delete(modes, "off")
	for mode := range modes {
		if w := old.wafs[mode]; w != nil && same {
			next.wafs[mode] = w
			continue
		}
		rules.Mode = mode
		w, err := managed.Build(rules, e.cfg.SecLangFiles)
		if err != nil {
			return err
		}
		next.wafs[mode] = w
	}
	e.state.Store(next)
	for k, p := range old.proxies {
		if next.proxies[k] == nil {
			p.Transport.(*http.Transport).CloseIdleConnections()
		}
	}
	select {
	case e.kick <- struct{}{}:
	default:
	}
	return nil
}

// Run performs background upkeep until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-e.kick:
			case <-t.C:
			}
			e.feeds.refresh(ctx, e.state.Load().Lists)
		}
	}()
	go e.watchTraffic(ctx, 10*time.Second)
	go e.watchReports(ctx)
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.limits.Sweep()
			e.issuer.Sweep()
			e.bans.sweep()
		}
	}
}

func (e *Engine) Bans() []Ban         { return e.bans.list() }
func (e *Engine) Unban(ip netip.Addr) { e.bans.remove(ipset.ClientKey(ip)) }
func (e *Engine) Lists() []ListStatus { return e.feeds.status(e.state.Load().Compiled) }
func (e *Engine) Tracked() int        { return e.limits.Len() }

// request is the state of one request on its way through the pipeline.
type request struct {
	*expr.Context
	st     *state
	site   *policy.Site
	ray    string
	key    netip.Addr // the address limits and bans apply to
	client challenge.Client
	passed int // 0 unknown, 1 valid pass, -1 none
	skip   map[string]bool
	except []int // managed rules that do not apply
	tx     *managed.Tx
	onResp []func(status int)

	refused   bool // the response was withheld
	inspected bool // the bot fields are filled in
	trace     *Trace
}

type ctxKey struct{}

// verdict is a decision to not forward a request.
type verdict struct {
	action   policy.Action
	source   string
	id, name string
	detail   any
	status   int
	retry    time.Duration
}

func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var id [8]byte
	rand.Read(id[:])
	ray := hex.EncodeToString(id[:])
	w.Header().Set(brand.RayHeader, ray)
	w.Header().Set(brand.ProtectedHeader, brand.Name+" ("+brand.URL+")")
	e.seen.Add(1)

	if r.URL.Path == brand.PathPrefix+"logo.png" {
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(brand.Logo)
		return
	}

	ip, tls, err := e.origin(r)
	if err != nil {
		http.Error(w, "400 Bad Request", http.StatusBadRequest)
		return
	}
	host := hostname(r.Host)
	st := e.state.Load()
	site := st.Site(host)
	if site == nil {
		e.page(w, r, page{Status: http.StatusNotFound, Kind: "nosite", Ray: ray})
		return
	}
	rq := e.newRequest(st, site, r, ip, tls, host, ray)
	defer rq.close()
	if v := e.evaluate(rq); v != nil {
		e.refuse(w, rq, v)
		return
	}
	if r.URL.Path == brand.PathPrefix+"verify" {
		e.verify(w, rq)
		return
	}
	if strings.HasPrefix(r.URL.Path, brand.PathPrefix) {
		e.page(w, r, page{Status: http.StatusNotFound, Kind: "nosite", Ray: ray})
		return
	}
	if e.needsWelcome(rq) {
		e.events.Count(site.Name(), events.Welcomed)
		e.challengePage(w, rq)
		return
	}
	st.proxies[proxyKey(site)].ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, rq)))
	if !rq.refused {
		e.events.Count(site.Name(), events.Allowed)
	}
}

func (rq *request) close() {
	if rq.tx != nil {
		rq.tx.Close()
	}
}

// needsWelcome tells whether to show the "Protected by" page first. This
// applies to every browser that opens a page without a valid pass, whatever
// the policy says; there is deliberately no setting for it. Search engines,
// API clients and requests a page makes for its parts are not affected.
func (e *Engine) needsWelcome(rq *request) bool {
	r := rq.Req
	if r.Method != http.MethodGet || r.Header.Get("Upgrade") != "" || exempt(rq.NormalizedPath()) {
		return false
	}
	if dest := r.Header.Get("Sec-Fetch-Dest"); dest != "" {
		if dest != "document" {
			return false
		}
	} else if !strings.HasPrefix(r.UserAgent(), "Mozilla/") || !strings.Contains(r.Header.Get("Accept"), "text/html") ||
		r.Header.Get("X-Requested-With") != "" || r.Header.Get("HX-Request") != "" {
		return false
	}
	e.inspect(rq)
	return rq.BotCategory == bots.Human && !rq.hasPass(e.issuer)
}

// inspect fills in the bot fields once.
func (e *Engine) inspect(rq *request) {
	if rq.inspected {
		return
	}
	rq.inspected = true
	b := e.bots.Inspect(rq.Req, rq.IP, rq.TLS)
	rq.BotScore, rq.VerifiedBot, rq.BotCategory, rq.AIBot = b.Score, b.Verified, b.Category, b.Category == bots.AI
}

func (e *Engine) newRequest(st *state, site *policy.Site, r *http.Request, ip netip.Addr, tls bool, host, ray string) *request {
	rq := &request{st: st, site: site, ray: ray, key: ipset.ClientKey(ip), skip: map[string]bool{},
		Context: &expr.Context{IP: ip, TLS: tls, Host: host, Req: r}}
	rq.InList = func(name string, a netip.Addr) bool {
		if st.Static[name].Contains(a) {
			return true
		}
		for _, l := range st.Lists {
			if l.Name == name && l.URL != "" {
				return e.feeds.contains(l.URL, a)
			}
		}
		return false
	}
	rq.client = challenge.Client{UserAgent: r.UserAgent(), Host: host}
	if st.Challenge.BindIP {
		rq.client.IP = rq.key.String()
	}
	rq.Country, rq.ASN = e.geo.Lookup(ip)
	return rq
}

// level is the security level in force for a site. A spike overrides it unless
// the site opted out of challenges altogether.
func (e *Engine) level(st *state, s *policy.Site) string {
	l := st.SecurityLevel
	if s.SecurityLevel != "" {
		l = s.SecurityLevel
	}
	if s.SecurityLevel != "off" && time.Now().Unix() < e.autoUntil.Load() {
		return policy.UnderAttack
	}
	return l
}

// waf returns the managed rules for the site, or nil if they are off.
func (rq *request) waf() *managed.WAF {
	mode := rq.st.Managed.Mode
	if rq.site.Managed != "" {
		mode = rq.site.Managed
	}
	return rq.st.wafs[mode]
}

// accessRule finds the most specific access entry for the client.
func (rq *request) accessRule() (policy.Access, bool) {
	a, ok := rq.st.AccessIP.Lookup(rq.IP)
	if !ok {
		if a, ok = rq.st.AccessASN[rq.ASN]; !ok {
			a, ok = rq.st.AccessCountry[rq.Country]
		}
	}
	return a, ok
}

// origin determines who the visitor is. Only trusted proxies may tell.
func (e *Engine) origin(r *http.Request) (ip netip.Addr, tls bool, err error) {
	trusted := true // a unix socket peer has no address; file permissions guard it
	if ap, perr := netip.ParseAddrPort(r.RemoteAddr); perr == nil {
		ip = ap.Addr().Unmap().WithZone("")
		trusted = e.cfg.Trusted(ip)
	}
	if !trusted {
		return ip, r.TLS != nil, nil
	}
	tls = strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	// Walk a comma-separated chain from the right, past our own proxies: what
	// stands further left is supplied by the client.
	chain := strings.Split(strings.Join(r.Header.Values(e.cfg.ClientIPHeader), ","), ",")
	for i := len(chain) - 1; i >= 0; i-- {
		a, perr := netip.ParseAddr(strings.TrimSpace(chain[i]))
		if perr != nil {
			break
		}
		ip = a.Unmap().WithZone("")
		if !e.cfg.Trusted(ip) {
			break
		}
	}
	missing := strings.TrimSpace(chain[0]) == ""
	if e.noClientIP.Load() != missing {
		e.noClientIP.Store(missing)
	}
	if missing {
		e.warnIP.Do(func() {
			slog.Warn("proxy tidak mengirim alamat pengunjung; semua pengunjung akan terlihat sebagai satu IP",
				"header", e.cfg.ClientIPHeader)
		})
	}
	if !ip.IsValid() {
		return ip, tls, errors.New("alamat pengunjung tidak diketahui")
	}
	return ip, tls, nil
}

func hostname(h string) string {
	if n, _, err := net.SplitHostPort(h); err == nil {
		h = n
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(h, "[]"), "."))
}

// evaluate runs the phases in order and returns the first terminal decision.
func (e *Engine) evaluate(rq *request) *verdict {
	st, r := rq.st, rq.Req

	a, listed := rq.accessRule()
	if listed && a.Action == policy.Allow {
		rq.step("access", a.Value, a.Note, policy.Allow)
		return nil
	}
	if b, ok := e.bans.active(rq.key); ok {
		return &verdict{action: policy.Block, source: "ban", name: b.Reason, retry: time.Until(time.Unix(b.Until, 0))}
	}
	if listed {
		if v := e.act(rq, &verdict{action: a.Action, source: "access", id: a.Value, name: a.Note}); v != nil {
			return v
		}
	}
	if strings.HasPrefix(r.URL.Path, brand.PathPrefix) {
		return nil
	}

	e.inspect(rq)
	for i := range st.Rules {
		rule := &st.Rules[i]
		if !rule.Enabled || !rule.Program.Eval(rq.Context) {
			continue
		}
		switch rule.Action {
		case policy.Allow:
			rq.step("rule", rule.ID, rule.Name, policy.Allow)
			return nil
		case policy.Skip:
			rq.step("rule", rule.ID, rule.Name, policy.Skip)
			for _, p := range rule.Skip {
				rq.skip[p] = true
			}
			rq.except = append(rq.except, rule.SkipRules...)
			continue
		}
		if v := e.act(rq, &verdict{action: rule.Action, source: "rule", id: rule.ID, name: rule.Name}); v != nil {
			return v
		}
	}
	if v := hotlink(rq); v != nil {
		return e.act(rq, v)
	}
	if !rq.skip[policy.PhaseRateLimit] {
		if v := e.rateLimits(rq); v != nil {
			return v
		}
	}
	if !rq.skip[policy.PhaseBots] {
		if v := e.botRules(rq); v != nil {
			return v
		}
	}
	if rq.waf() != nil && !rq.skip[policy.PhaseManaged] {
		return e.managed(rq)
	}
	return nil
}

// act turns a matched rule into a verdict, or nil if evaluation continues.
func (e *Engine) act(rq *request, v *verdict) *verdict {
	rq.step(v.source, v.id, v.name, v.action)
	switch v.action {
	case policy.Block:
		return v
	case policy.Challenge:
		// The answer to a challenge must get through, or nobody could pass one.
		if rq.hasPass(e.issuer) || strings.HasPrefix(rq.Req.URL.Path, brand.PathPrefix) {
			return nil
		}
		return v
	case policy.Log:
		e.record(rq, v)
	}
	return nil
}

func (rq *request) hasPass(i *challenge.Issuer) bool {
	if rq.passed == 0 {
		rq.passed = -1
		for _, c := range rq.Req.CookiesNamed(brand.PassCookie) {
			if i.Valid(c.Value, rq.client) {
				rq.passed = 1
				break
			}
		}
	}
	return rq.passed == 1
}

func (e *Engine) rateLimits(rq *request) *verdict {
	for i := range rq.st.RateLimits {
		rl := &rq.st.RateLimits[i]
		if !rl.Enabled || !rl.Program.Eval(rq.Context) {
			continue
		}
		var k strings.Builder
		// The limits are part of the key, so that editing a rule starts afresh.
		fmt.Fprintf(&k, "%s|%d|%d|%d", rl.ID, rl.Requests, rl.Period, rl.Duration)
		for _, by := range rl.By {
			v := rq.characteristic(by)
			fmt.Fprintf(&k, "|%d:%s", len(v), v)
		}
		rule := ratelimit.Rule{Limit: rl.Requests, Period: time.Duration(rl.Period) * time.Second, Duration: time.Duration(rl.Duration) * time.Second}
		key := k.String()
		onStatus := len(rl.CountStatus) > 0
		over, retry := e.limits.Hit(key, rule, !onStatus && rq.trace == nil)
		if rq.trace != nil && !over {
			rq.step("rate_limit", rl.ID, rl.Name+" (cocok, belum melewati batas)", "")
		}
		if onStatus {
			rq.onResp = append(rq.onResp, func(status int) {
				for _, s := range rl.CountStatus {
					if s == status {
						e.limits.Hit(key, rule, true)
					}
				}
			})
		}
		if !over {
			continue
		}
		if v := e.act(rq, &verdict{action: rl.Action, source: "rate_limit", id: rl.ID, name: rl.Name,
			status: http.StatusTooManyRequests, retry: retry}); v != nil {
			return v
		}
	}
	return nil
}

func (rq *request) characteristic(by string) string {
	k, arg, _ := strings.Cut(by, ":")
	switch k {
	case "ip":
		return rq.key.String()
	case "host":
		return rq.Host
	case "path":
		return rq.NormalizedPath()
	case "method":
		return rq.Req.Method
	case "country":
		return rq.Country
	case "asn":
		return strconv.FormatInt(rq.ASN, 10)
	case "ua":
		return rq.Req.UserAgent()
	case "header":
		return strings.Join(rq.Req.Header.Values(arg), ",")
	case "cookie":
		if c, err := rq.Req.Cookie(arg); err == nil {
			return c.Value
		}
	}
	return ""
}

// Paths that automated clients must be able to read for a site to function.
func exempt(path string) bool {
	return path == "/robots.txt" || path == "/favicon.ico" || strings.HasPrefix(path, "/.well-known/")
}

func (e *Engine) botRules(rq *request) *verdict {
	b, level := rq.st.Bots, e.level(rq.st, rq.site)
	special := func(a policy.Action, name string) *verdict {
		return e.act(rq, &verdict{action: a, source: "bots", id: rq.BotCategory, name: name})
	}
	switch rq.BotCategory {
	case bots.Search:
		return special(b.Verified, "Bot mesin pencari terverifikasi")
	case bots.Impersonator:
		return special(b.Impersonator, "Menyamar sebagai bot mesin pencari")
	}
	if exempt(rq.NormalizedPath()) {
		return nil
	}
	if rq.BotCategory == bots.AI {
		if v := special(b.AI, "Crawler AI"); v != nil || b.AI == policy.Allow || b.AI == policy.Log {
			return v
		}
	}
	if rq.BotScore < policy.Threshold(level) {
		name := "Skor bot " + strconv.FormatInt(rq.BotScore, 10)
		if level == policy.UnderAttack {
			name = "Mode sedang diserang"
		}
		return e.act(rq, &verdict{action: policy.Challenge, source: "level", id: level, name: name})
	}
	return nil
}

func (e *Engine) managed(rq *request) *verdict {
	rq.tx = rq.waf().Begin(rq.ray)
	rq.tx.Exclude(rq.except)
	res, err := rq.tx.Request(rq.Req, rq.IP, rq.Host)
	if err != nil {
		if !errors.Is(err, managed.ErrBody) {
			slog.Error("managed rules gagal memeriksa request", "ray", rq.ray, "error", err)
		}
		return &verdict{action: policy.Block, source: "managed", name: "Request tidak bisa dibaca", status: http.StatusBadRequest}
	}
	return e.finding(rq, res)
}

// finding converts a managed rules result, honoring log mode.
func (e *Engine) finding(rq *request, res *managed.Result) *verdict {
	if res == nil {
		return nil
	}
	top := res.Matches[0]
	v := &verdict{action: policy.Block, source: "managed", id: strconv.Itoa(top.ID), name: top.Message, status: res.Status,
		detail: map[string]any{"score": res.Score, "matches": res.Matches}}
	if !rq.waf().Blocks() {
		v.action = policy.Log
	}
	return e.act(rq, v)
}

// refuse answers a request that is not forwarded.
func (e *Engine) refuse(w http.ResponseWriter, rq *request, v *verdict) {
	rq.refused = true
	e.refusals.Add(1)
	if v.action == policy.Challenge {
		e.events.Count(rq.site.Name(), events.Challenged)
		e.record(rq, v)
		e.challengePage(w, rq)
		return
	}
	e.events.Count(rq.site.Name(), events.Blocked)
	if v.source != "ban" { // a ban is recorded once, when it starts
		e.record(rq, v)
		if ab := rq.st.AutoBan; ab.Enabled {
			over, _ := e.limits.Hit("ban|"+rq.key.String(), ratelimit.Rule{Limit: ab.Blocks - 1,
				Period: time.Duration(ab.Period) * time.Second, Duration: time.Second}, true)
			if over {
				d := time.Duration(ab.Duration) * time.Second
				reason := fmt.Sprintf("%d blokir dalam %d detik", ab.Blocks, ab.Period)
				e.bans.add(rq.key, d, reason)
				e.record(rq, &verdict{action: policy.Block, source: "ban", id: "auto-ban", name: reason})
				if rq.st.Notify.Bans {
					e.notify.Alert(rq.st.Notify, "ban", fmt.Sprintf("IP %s di-ban selama %s setelah %s di %s.", rq.key, d, reason, rq.site.Name()))
				}
			}
		}
	}
	p := page{Status: http.StatusForbidden, Kind: "blocked", Ray: rq.ray, custom: &rq.st.Pages}
	if v.status != 0 {
		p.Status = v.status
	}
	if v.retry > 0 {
		p.Status = http.StatusTooManyRequests
		p.Kind = "limited"
		w.Header().Set("Retry-After", strconv.Itoa(int(v.retry/time.Second)+1))
	}
	w.Header().Set(brand.MitigatedHeader, "block")
	e.page(w, rq.Req, p)
}

func (e *Engine) record(rq *request, v *verdict) {
	if rq.trace != nil {
		return
	}
	ev := events.Event{
		Time: time.Now().UnixMilli(), Ray: rq.ray, Action: string(v.action), Source: v.source, RuleID: v.id, RuleName: v.name,
		IP: rq.IP.String(), Country: rq.Country, ASN: rq.ASN, Method: rq.Req.Method, Host: rq.Host, Site: rq.site.Name(),
		Path: rq.Req.URL.EscapedPath(), Query: rq.Req.URL.RawQuery, UA: rq.Req.UserAgent(), BotScore: rq.BotScore,
	}
	if v.detail != nil {
		ev.Detail, _ = json.Marshal(v.detail)
	}
	e.events.Add(ev)
	if e.cfg.Events.Log {
		slog.Info("event", "ray", ev.Ray, "action", ev.Action, "source", ev.Source, "rule", ev.RuleID, "ip", ev.IP,
			"method", ev.Method, "host", ev.Host, "path", ev.Path)
	}
}
