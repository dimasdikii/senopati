// Package admin serves the dashboard and its JSON API.
package admin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"senopati/internal/brand"
	"senopati/internal/config"
	"senopati/internal/engine"
	"senopati/internal/events"
	"senopati/internal/expr"
	"senopati/internal/geo"
	"senopati/internal/managed"
	"senopati/internal/policy"
)

//go:embed ui
var uiFS embed.FS

const sessionTTL = 12 * time.Hour

type Server struct {
	cfg       *config.Config
	tokenFile string // empty if the token comes from the environment
	policy    *policy.Store
	engine    *engine.Engine
	events    *events.Store
	geo       *geo.DB
	start     time.Time

	mu       sync.Mutex
	token    [32]byte
	lastFail time.Time
	sessions map[[32]byte]time.Time // by hash of the cookie value
}

// New returns the dashboard server. tokenFile is where a new token is saved; it
// is empty if the token is set from outside and cannot be changed here.
func New(cfg *config.Config, token, tokenFile string, p *policy.Store, e *engine.Engine, ev *events.Store, g *geo.DB) *Server {
	return &Server{cfg: cfg, token: sha256.Sum256([]byte(token)), tokenFile: tokenFile, policy: p, engine: e, events: ev, geo: g,
		start: time.Now(), sessions: map[[32]byte]time.Time{}}
}

func (s *Server) Handler() http.Handler {
	ui, _ := fs.Sub(uiFS, "ui")
	static := http.FileServerFS(ui)
	img := func(b []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "image/png")
			w.Write(b)
		}
	}
	m := http.NewServeMux()
	m.Handle("GET /", static)
	m.Handle("GET /logo.png", img(brand.Logo))
	m.Handle("GET /favicon.ico", img(brand.Favicon))
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	m.HandleFunc("POST /api/login", s.login)
	m.HandleFunc("POST /api/logout", s.logout)
	m.HandleFunc("GET /metrics", s.auth(s.metrics))
	m.HandleFunc("GET /api/status", s.auth(s.status))
	m.HandleFunc("GET /api/overview", s.auth(s.overview))
	m.HandleFunc("GET /api/events", s.auth(s.listEvents))
	m.HandleFunc("GET /api/policy", s.auth(s.getPolicy))
	m.HandleFunc("PUT /api/policy", s.auth(s.putPolicy))
	m.HandleFunc("POST /api/expression", s.auth(s.checkExpression))
	m.HandleFunc("POST /api/trace", s.auth(s.trace))
	m.HandleFunc("POST /api/upstream", s.auth(s.checkUpstream))
	m.HandleFunc("GET /api/events.csv", s.auth(s.exportEvents))
	m.HandleFunc("GET /api/audit", s.auth(s.listAudit))
	m.HandleFunc("GET /api/audit/{id}", s.auth(s.auditPolicy))
	m.HandleFunc("POST /api/notify/test", s.auth(s.testNotify))
	m.HandleFunc("POST /api/token", s.auth(s.rotateToken))
	m.HandleFunc("DELETE /api/auto-attack", s.auth(func(w http.ResponseWriter, r *http.Request) {
		s.engine.StopAutoAttack()
		s.audit(r, "Mode serangan otomatis dihentikan", "")
		w.WriteHeader(http.StatusNoContent)
	}))
	m.HandleFunc("GET /api/bans", s.auth(func(w http.ResponseWriter, _ *http.Request) { reply(w, 200, s.engine.Bans()) }))
	m.HandleFunc("DELETE /api/bans/{ip}", s.auth(s.unban))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if strings.HasPrefix(r.URL.Path, "/assets/") { // file names carry a content hash
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		// Custom headers cannot be sent cross-site without a preflight, which is never granted.
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-Requested-With") == "" && r.Header.Get("Authorization") == "" {
			fail(w, http.StatusForbidden, errors.New("header X-Requested-With wajib ada"))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
		m.ServeHTTP(w, r)
	})
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, err error) {
	reply(w, code, map[string]string{"error": err.Error()})
}

func (s *Server) tokenOK(t string) bool {
	h := sha256.Sum256([]byte(t))
	s.mu.Lock()
	defer s.mu.Unlock()
	return subtle.ConstantTimeCompare(h[:], s.token[:]) == 1
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ok := false
		if t, has := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); has {
			ok = s.tokenOK(t)
		} else if c, err := r.Cookie(brand.AdminCookie); err == nil {
			s.mu.Lock()
			exp, found := s.sessions[sha256.Sum256([]byte(c.Value))]
			s.mu.Unlock()
			ok = found && time.Now().Before(exp)
		}
		if !ok {
			fail(w, http.StatusUnauthorized, errors.New("perlu login"))
			return
		}
		next(w, r)
	}
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !s.tokenOK(strings.TrimSpace(in.Token)) {
		time.Sleep(500 * time.Millisecond)
		s.mu.Lock()
		note := time.Since(s.lastFail) > 10*time.Second // a guessing run must not flush the history
		s.lastFail = time.Now()
		s.mu.Unlock()
		if note {
			s.audit(r, "Login gagal", "")
		}
		fail(w, http.StatusUnauthorized, errors.New("token salah"))
		return
	}
	id := rand.Text()
	now := time.Now()
	s.mu.Lock()
	for k, exp := range s.sessions {
		if now.After(exp) {
			delete(s.sessions, k)
		}
	}
	s.sessions[sha256.Sum256([]byte(id))] = now.Add(sessionTTL)
	s.mu.Unlock()
	s.audit(r, "Login berhasil", "")
	http.SetCookie(w, &http.Cookie{Name: brand.AdminCookie, Value: id, Path: "/", MaxAge: int(sessionTTL.Seconds()),
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(brand.AdminCookie); err == nil {
		s.mu.Lock()
		delete(s.sessions, sha256.Sum256([]byte(c.Value)))
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: brand.AdminCookie, Path: "/", MaxAge: -1})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	fields := expr.Fields()
	slices.Sort(fields)
	reply(w, 200, map[string]any{
		"brand": brand.Name, "url": brand.URL, "version": brand.Version, "uptime": int(time.Since(s.start).Seconds()),
		"geo_country": s.geo.HasCountry(), "geo_asn": s.geo.HasASN(),
		"lists": s.engine.Lists(), "fields": fields, "groups": policy.Groups, "rule_counts": managed.Counts(),
		"listen": s.cfg.Listen, "data_dir": s.cfg.DataDir, "retention_days": s.cfg.Events.RetentionDays,
		"token_managed": s.tokenFile != "", "missing_client_ip": s.engine.MissingClientIP(), "auto_attack_until": s.engine.AutoAttackUntil(),
	})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	span, buckets := time.Hour, 60
	switch r.URL.Query().Get("range") {
	case "24h":
		span, buckets = 24*time.Hour, 48
	case "7d":
		span, buckets = 7*24*time.Hour, 56
	case "30d":
		span, buckets = 30*24*time.Hour, 60
	}
	o, err := s.events.Overview(r.Context(), r.URL.Query().Get("site"), span, buckets)
	if err != nil {
		fail(w, 500, err)
		return
	}
	reply(w, 200, o)
}

func (s *Server) listEvents(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	list, err := s.events.List(ctx, filter(r, 50))
	if err != nil {
		fail(w, 500, err)
		return
	}
	reply(w, 200, list)
}

func (s *Server) getPolicy(w http.ResponseWriter, _ *http.Request) {
	p, rev := s.policy.Get()
	reply(w, 200, map[string]any{"revision": rev, "policy": p})
}

func (s *Server) putPolicy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Revision string         `json:"revision"`
		Policy   *policy.Policy `json:"policy"`
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil || in.Policy == nil {
		fail(w, http.StatusBadRequest, fmt.Errorf("dokumen policy tidak valid: %v", err))
		return
	}
	old, _ := s.policy.Get()
	rev, err := s.policy.Save(in.Policy, in.Revision)
	switch {
	case errors.Is(err, policy.ErrConflict):
		fail(w, http.StatusConflict, err)
	case err != nil:
		fail(w, http.StatusUnprocessableEntity, err)
	default:
		if changes := policy.Diff(old, in.Policy); len(changes) > 0 {
			// The first change, or one after a manual edit of the file, must be reversible too.
			var last policy.Policy
			if json.Unmarshal([]byte(s.events.LastPolicy(r.Context())), &last) != nil || len(policy.Diff(&last, old)) > 0 {
				before, _ := json.Marshal(old)
				s.audit(r, "Pengaturan sebelum perubahan berikutnya", string(before))
			}
			snapshot, _ := json.Marshal(in.Policy)
			s.audit(r, strings.Join(changes, "; "), string(snapshot))
		}
		reply(w, 200, map[string]any{"revision": rev, "policy": in.Policy})
	}
}

func (s *Server) checkExpression(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Expression string `json:"expression"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if _, err := expr.Compile(in.Expression); err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) unban(w http.ResponseWriter, r *http.Request) {
	ip, err := netip.ParseAddr(r.PathValue("ip"))
	if err != nil {
		fail(w, http.StatusBadRequest, errors.New("alamat IP tidak valid"))
		return
	}
	s.engine.Unban(ip)
	s.audit(r, "Ban dicabut: "+ip.String(), "")
	w.WriteHeader(http.StatusNoContent)
}

// metrics uses the Prometheus text format.
func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	var b bytes.Buffer
	metric := func(name, typ, help string) {
		fmt.Fprintf(&b, "# HELP %s_%s %s\n# TYPE %[1]s_%[2]s %[4]s\n", brand.Slug, name, help, typ)
	}
	metric("requests_total", "counter", "Requests by outcome.")
	t := s.events.Totals()
	for _, o := range []string{events.Allowed, events.Welcomed, events.Blocked, events.Challenged, events.Solved, events.Failed} {
		fmt.Fprintf(&b, "%s_requests_total{outcome=%q} %d\n", brand.Slug, o, t[o])
	}
	metric("events_dropped_total", "counter", "Events not recorded because the queue was full.")
	fmt.Fprintf(&b, "%s_events_dropped_total %d\n", brand.Slug, s.events.Dropped.Load())
	metric("bans", "gauge", "Clients currently banned.")
	fmt.Fprintf(&b, "%s_bans %d\n", brand.Slug, len(s.engine.Bans()))
	metric("rate_limit_keys", "gauge", "Tracked rate limit counters.")
	fmt.Fprintf(&b, "%s_rate_limit_keys %d\n", brand.Slug, s.engine.Tracked())
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	metric("memory_bytes", "gauge", "Memory obtained from the system.")
	fmt.Fprintf(&b, "%s_memory_bytes %d\n", brand.Slug, ms.Sys)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	b.WriteTo(w)
}
