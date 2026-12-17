package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"senopati/internal/engine"
	"senopati/internal/events"
	"senopati/internal/policy"
)

// audit records an administrative action together with who did it.
func (s *Server) audit(r *http.Request, summary, policy string) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = "lokal"
	}
	if err := s.events.AddAudit(ip, actor(r).Name, summary, policy); err != nil {
		slog.Error("gagal mencatat riwayat", "error", err)
	}
}

func filter(r *http.Request, limit int) events.Filter {
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	f := events.Filter{Action: q.Get("action"), Source: q.Get("source"), Site: q.Get("site"),
		Search: strings.TrimSpace(q.Get("q")), Before: before, Limit: limit}
	if h, err := strconv.Atoi(q.Get("hours")); err == nil && h > 0 {
		f.Since = time.Now().Add(-time.Duration(h) * time.Hour)
	}
	return f
}

// cell keeps a spreadsheet from running attacker-supplied text as a formula.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (s *Server) exportEvents(w http.ResponseWriter, r *http.Request) {
	list, err := s.events.List(r.Context(), filter(r, 10000))
	if err != nil {
		fail(w, 500, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="senopati-event.csv"`)
	c := csv.NewWriter(w)
	c.Write([]string{"waktu", "id_request", "aksi", "sumber", "id_rule", "rule", "ip", "negara", "asn", "situs", "host", "method", "path", "query", "user_agent", "skor_bot"})
	for _, e := range list {
		row := []string{time.UnixMilli(e.Time).Format(time.RFC3339), e.Ray, e.Action, e.Source, e.RuleID, e.RuleName, e.IP, e.Country,
			strconv.FormatInt(e.ASN, 10), e.Site, e.Host, e.Method, e.Path, e.Query, e.UA, strconv.FormatInt(e.BotScore, 10)}
		for i := range row {
			row[i] = cell(row[i])
		}
		c.Write(row)
	}
	c.Flush()
}

func (s *Server) trace(w http.ResponseWriter, r *http.Request) {
	var in engine.TraceInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	t, err := s.engine.Trace(r.Context(), in)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	reply(w, 200, t)
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	list, err := s.events.ListAudit(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	reply(w, 200, list)
}

func (s *Server) auditPolicy(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	p, err := s.events.AuditPolicy(r.Context(), id)
	if err != nil {
		fail(w, http.StatusNotFound, errors.New("versi ini tidak tersedia lagi"))
		return
	}
	reply(w, 200, json.RawMessage(p))
}

func (s *Server) testNotify(w http.ResponseWriter, r *http.Request) {
	var cfg policy.Notify
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := s.engine.TestNotify(r.Context(), cfg); err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// sendReport sends this week's report with the settings being edited.
func (s *Server) sendReport(w http.ResponseWriter, r *http.Request) {
	var cfg policy.Notify
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := s.engine.SendReport(r.Context(), cfg, time.Now()); err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) updateGeo(w http.ResponseWriter, r *http.Request) {
	if err := s.geo.Update(r.Context()); err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	reply(w, 200, s.geo.Status())
}

func (s *Server) checkUpstream(w http.ResponseWriter, r *http.Request) {
	var site policy.Site
	if err := json.NewDecoder(r.Body).Decode(&site); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.engine.CheckUpstream(r.Context(), &site)
	if err != nil {
		fail(w, http.StatusBadGateway, err)
		return
	}
	reply(w, 200, res)
}

// rotateToken replaces the dashboard token and ends every session.
func (s *Server) rotateToken(w http.ResponseWriter, r *http.Request) {
	if s.tokenFile == "" {
		fail(w, http.StatusConflict, errors.New("token diatur lewat environment variable, ganti di sana"))
		return
	}
	var b [32]byte
	rand.Read(b[:])
	token := hex.EncodeToString(b[:])
	tmp := s.tokenFile + ".baru"
	if err := os.WriteFile(tmp, []byte(token+"\n"), 0o600); err != nil {
		fail(w, 500, err)
		return
	}
	if err := os.Rename(tmp, s.tokenFile); err != nil {
		fail(w, 500, err)
		return
	}
	s.mu.Lock()
	s.token = sha256.Sum256([]byte(token))
	clear(s.sessions)
	s.mu.Unlock()
	s.audit(r, "Token dashboard diganti", "")
	reply(w, 200, map[string]string{"token": token})
}
