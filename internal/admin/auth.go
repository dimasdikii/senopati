package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"senopati/internal/accounts"
	"senopati/internal/brand"
)

// session belongs to an account, or to whoever knows the token if user is "".
type session struct {
	user    string
	expires time.Time
	totp    string // secret being set up
}

type actorKey struct{}

// person is who makes a request. The token acts as a nameless administrator.
type person struct {
	Name, Role string
	key        [32]byte // of the session; zero for API calls with the token
}

func actor(r *http.Request) person {
	p, _ := r.Context().Value(actorKey{}).(person)
	return p
}

// identify returns the person behind a request, looking the account up each
// time so that a removed or demoted account loses access at once.
func (s *Server) identify(r *http.Request) (person, bool) {
	if t, has := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); has {
		return person{Role: accounts.Admin}, s.tokenOK(t)
	}
	c, err := r.Cookie(brand.AdminCookie)
	if err != nil {
		return person{}, false
	}
	key := sha256.Sum256([]byte(c.Value))
	s.mu.Lock()
	ses, ok := s.sessions[key]
	s.mu.Unlock()
	if !ok || time.Now().After(ses.expires) {
		return person{}, false
	}
	if ses.user == "" {
		return person{Role: accounts.Admin, key: key}, true
	}
	u, ok := s.accounts.Get(ses.user)
	return person{Name: u.Name, Role: u.Role, key: key}, ok
}

// auth lets everyone with access in.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.identify(r)
		if !ok {
			fail(w, http.StatusUnauthorized, errors.New("perlu login"))
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), actorKey{}, p)))
	}
}

// admin lets only administrators in.
func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request) {
		if actor(r).Role != accounts.Admin {
			fail(w, http.StatusForbidden, errors.New("akun pemantau tidak bisa melakukan ini"))
			return
		}
		next(w, r)
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token    string `json:"token"`
		Name     string `json:"name"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	var user string
	var err error
	if in.Name != "" {
		var u accounts.User
		u, err = s.accounts.Login(in.Name, in.Password, in.Code)
		user = u.Name
	} else if !s.tokenOK(strings.TrimSpace(in.Token)) {
		err = errors.New("token salah")
	}
	if errors.Is(err, accounts.ErrCode) {
		reply(w, http.StatusUnauthorized, map[string]any{"error": err.Error(), "code_required": true})
		return
	}
	if err != nil {
		time.Sleep(500 * time.Millisecond)
		s.mu.Lock()
		note := time.Since(s.lastFail) > 10*time.Second // a guessing run must not flush the history
		s.lastFail = time.Now()
		s.mu.Unlock()
		if note {
			s.audit(r, "Login gagal", "")
		}
		fail(w, http.StatusUnauthorized, err)
		return
	}
	id := rand.Text()
	now := time.Now()
	s.mu.Lock()
	for k, ses := range s.sessions {
		if now.After(ses.expires) {
			delete(s.sessions, k)
		}
	}
	s.sessions[sha256.Sum256([]byte(id))] = session{user: user, expires: now.Add(sessionTTL)}
	s.mu.Unlock()
	how := "Login berhasil"
	if user == "" {
		how = "Login dengan token"
	}
	s.audit(r.WithContext(context.WithValue(r.Context(), actorKey{}, person{Name: user})), how, "")
	http.SetCookie(w, &http.Cookie{Name: brand.AdminCookie, Value: id, Path: "/", MaxAge: int(sessionTTL.Seconds()),
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")})
	w.WriteHeader(http.StatusNoContent)
}

// endSessions logs an account out everywhere except in the session keep.
func (s *Server) endSessions(user string, keep [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, ses := range s.sessions {
		if ses.user == user && k != keep {
			delete(s.sessions, k)
		}
	}
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := actor(r)
	u, _ := s.accounts.Get(p.Name)
	reply(w, 200, map[string]any{"name": p.Name, "role": p.Role, "totp": u.TOTP != "", "recovery_left": len(u.Recovery), "accounts": s.accounts.Any()})
}

var errNoAccount = errors.New("Anda masuk dengan token, bukan akun")

// own decodes the request body and checks that the person has an account.
func own(w http.ResponseWriter, r *http.Request, in any) (person, bool) {
	p := actor(r)
	if p.Name == "" {
		fail(w, http.StatusConflict, errNoAccount)
		return p, false
	}
	if err := json.NewDecoder(r.Body).Decode(in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return p, false
	}
	return p, true
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	var in struct{ Current, New string }
	p, ok := own(w, r, &in)
	if !ok {
		return
	}
	err := s.accounts.CheckPassword(p.Name, in.Current)
	if err == nil {
		err = s.accounts.SetPassword(p.Name, in.New)
	}
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	s.endSessions(p.Name, p.key)
	s.audit(r, "Mengganti password sendiri", "")
	w.WriteHeader(http.StatusNoContent)
}

// startTOTP proposes a secret; it takes effect once enableTOTP sees a code.
func (s *Server) startTOTP(w http.ResponseWriter, r *http.Request) {
	var in struct{ Password string }
	p, ok := own(w, r, &in)
	if !ok {
		return
	}
	if err := s.accounts.CheckPassword(p.Name, in.Password); err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	secret := accounts.NewSecret()
	s.mu.Lock()
	if ses, ok := s.sessions[p.key]; ok {
		ses.totp = secret
		s.sessions[p.key] = ses
	}
	s.mu.Unlock()
	reply(w, 200, map[string]string{"secret": secret, "uri": accounts.URI(brand.Name, p.Name, secret)})
}

func (s *Server) enableTOTP(w http.ResponseWriter, r *http.Request) {
	var in struct{ Code string }
	p, ok := own(w, r, &in)
	if !ok {
		return
	}
	s.mu.Lock()
	secret := s.sessions[p.key].totp
	s.mu.Unlock()
	if secret == "" {
		fail(w, http.StatusConflict, errors.New("mulai lagi dari awal"))
		return
	}
	codes, err := s.accounts.EnableTOTP(p.Name, secret, in.Code)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	s.endSessions(p.Name, p.key)
	s.audit(r, "Mengaktifkan verifikasi dua langkah", "")
	reply(w, 200, map[string]any{"recovery": codes})
}

func (s *Server) disableTOTP(w http.ResponseWriter, r *http.Request) {
	var in struct{ Password string }
	p, ok := own(w, r, &in)
	if !ok {
		return
	}
	err := s.accounts.CheckPassword(p.Name, in.Password)
	if err == nil {
		err = s.accounts.DisableTOTP(p.Name)
	}
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	s.audit(r, "Mematikan verifikasi dua langkah", "")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listUsers(w http.ResponseWriter, _ *http.Request) {
	out := []map[string]any{}
	for _, u := range s.accounts.List() {
		out = append(out, map[string]any{"name": u.Name, "role": u.Role, "totp": u.TOTP != "", "created": u.Created, "last_login": u.LastLogin})
	}
	reply(w, 200, out)
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name, Password, Role string }
	err := json.NewDecoder(r.Body).Decode(&in)
	if err == nil {
		if !s.accounts.Any() && in.Role != accounts.Admin {
			err = errors.New("akun pertama harus admin")
		} else {
			err = s.accounts.Create(in.Name, in.Password, in.Role)
		}
	}
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	s.audit(r, "Akun "+accounts.Normalize(in.Name)+" dibuat", "")
	w.WriteHeader(http.StatusNoContent)
}

// editUser changes another person's account. One's own goes through /api/me,
// which asks for the current password.
func (s *Server) editUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var in struct {
		Role, Password string
		ResetTOTP      bool `json:"reset_totp"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if name == actor(r).Name {
		fail(w, http.StatusConflict, errors.New("akun sendiri diubah lewat bagian Akun saya"))
		return
	}
	var err error
	var done []string
	step := func(what string, f func() error) {
		if err == nil {
			if err = f(); err == nil {
				done = append(done, what)
			}
		}
	}
	if in.Role != "" {
		step("peran menjadi "+in.Role, func() error { return s.accounts.SetRole(name, in.Role) })
	}
	if in.Password != "" {
		step("password diganti", func() error { return s.accounts.SetPassword(name, in.Password) })
	}
	if in.ResetTOTP {
		step("verifikasi dua langkah dimatikan", func() error { return s.accounts.DisableTOTP(name) })
	}
	if len(done) > 0 {
		s.endSessions(name, [32]byte{})
		s.audit(r, "Akun "+name+": "+strings.Join(done, ", "), "")
	}
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == actor(r).Name {
		fail(w, http.StatusConflict, errors.New("akun sendiri tidak bisa dihapus"))
		return
	}
	if err := s.accounts.Delete(name); err != nil {
		fail(w, http.StatusNotFound, err)
		return
	}
	s.endSessions(name, [32]byte{})
	s.audit(r, "Akun "+name+" dihapus", "")
	w.WriteHeader(http.StatusNoContent)
}
