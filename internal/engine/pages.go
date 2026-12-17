package engine

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"
	"time"

	"senopati/internal/brand"
	"senopati/internal/events"
	"senopati/internal/policy"
)

var (
	//go:embed pages/page.html
	pageHTML string
	//go:embed pages/style.css
	pageCSS string
	//go:embed pages/challenge.js
	challengeJS string

	pageTmpl = template.Must(template.New("page").Parse(pageHTML))
)

type page struct {
	Status int
	Kind   string // blocked, limited, nosite, upstream, challenge
	Ray    string
	data   any
	custom *policy.Pages
}

// welcomeTime is how long the opening page stays visible even if the browser
// finishes the check sooner; a flash of it would only look like a glitch.
const welcomeTime = 1500 * time.Millisecond

type text struct{ title, body string }

var texts = map[string]map[string]text{
	"id": {
		"blocked":   {"Akses ditolak", "Permintaan ini diblokir karena terlihat berbahaya bagi situs. Kalau menurut Anda ini keliru, hubungi pengelola situs dan sertakan ID di bawah."},
		"limited":   {"Terlalu banyak permintaan", "Anda mengirim permintaan terlalu cepat. Tunggu sebentar, lalu coba lagi."},
		"nosite":    {"Halaman tidak ditemukan", "Tidak ada situs yang dikonfigurasi untuk alamat ini."},
		"upstream":  {"Situs sedang tidak bisa dihubungi", "Server di balik situs ini tidak merespons. Coba lagi beberapa saat lagi."},
		"challenge": {"Protected by " + brand.Name, "Memeriksa keamanan koneksi Anda. Anda akan diteruskan secara otomatis."},
	},
	"en": {
		"blocked":   {"Access denied", "This request was blocked because it looks harmful to the site. If you think this is a mistake, contact the site owner and include the ID below."},
		"limited":   {"Too many requests", "You are sending requests too quickly. Wait a moment, then try again."},
		"nosite":    {"Page not found", "No site is configured for this address."},
		"upstream":  {"The site can't be reached", "The server behind this site is not responding. Try again in a moment."},
		"challenge": {"Protected by " + brand.Name, "Checking the security of your connection. You will continue automatically."},
	},
}

var strs = map[string]map[string]string{
	"id": {"wait": "Mohon tunggu…", "noscript": "Aktifkan JavaScript untuk melanjutkan.", "contact": "Hubungi pengelola situs",
		"retry": "Coba lagi", "failed": "Pemeriksaan gagal.", "cookies": "Aktifkan cookie untuk melanjutkan."},
	"en": {"wait": "Please wait…", "noscript": "Enable JavaScript to continue.", "contact": "Contact the site owner",
		"retry": "Try again", "failed": "The check failed.", "cookies": "Enable cookies to continue."},
}

// language picks Indonesian unless the visitor's first preference is another one.
func language(r *http.Request) string {
	al := strings.ToLower(strings.TrimSpace(r.Header.Get("Accept-Language")))
	if al == "" || strings.HasPrefix(al, "id") || strings.HasPrefix(al, "ms") {
		return "id"
	}
	return "en"
}

func wantsJSON(r *http.Request) bool {
	a := r.Header.Get("Accept")
	return strings.Contains(a, "json") && !strings.Contains(a, "text/html")
}

func (e *Engine) page(w http.ResponseWriter, r *http.Request, p page) {
	lang := language(r)
	t := texts[lang][p.Kind]
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if wantsJSON(r) {
		h.Set("Content-Type", "application/json")
		w.WriteHeader(p.Status)
		json.NewEncoder(w).Encode(map[string]any{"error": p.Kind, "message": t.title, "ray": p.Ray})
		return
	}
	nonce := rand.Text()
	s := strs[lang]
	data := map[string]any{
		"Lang": lang, "Title": t.title, "Body": t.body, "Ray": p.Ray, "Brand": brand.Name, "Logo": brand.PathPrefix + "logo.png",
		"Style": template.CSS(pageCSS), "Nonce": nonce, "URL": brand.URL, "Host": hostname(r.Host),
	}
	if c := p.custom; c != nil {
		if c.Message != "" && p.Kind == "blocked" {
			data["Body"] = c.Message
		}
		if c.Contact != "" {
			data["ContactText"], data["Contact"] = s["contact"], c.Contact
			if !strings.Contains(c.Contact, "://") {
				data["Contact"] = "mailto:" + c.Contact
			}
		}
	}
	if p.Kind == "challenge" {
		data["Script"], data["Data"], data["Wait"], data["NoScript"] = template.JS(challengeJS), p.data, s["wait"], s["noscript"]
	}
	var buf bytes.Buffer
	if err := pageTmpl.Execute(&buf, data); err != nil {
		http.Error(w, http.StatusText(p.Status), p.Status)
		return
	}
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; img-src 'self'; style-src 'nonce-%[1]s'; style-src-attr 'unsafe-inline'; script-src 'nonce-%[1]s'; worker-src blob:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'", nonce))
	w.WriteHeader(p.Status)
	if r.Method != http.MethodHead {
		buf.WriteTo(w)
	}
}

func (e *Engine) challengePage(w http.ResponseWriter, rq *request) {
	bits := rq.st.Challenge.Difficulty
	if e.level(rq.st, rq.site) == policy.UnderAttack {
		bits = rq.st.Challenge.UnderAttackDifficulty
	}
	s := strs[language(rq.Req)]
	tok, nonce := e.issuer.Challenge(rq.client, bits)
	w.Header().Set(brand.MitigatedHeader, "challenge")
	e.page(w, rq.Req, page{Status: http.StatusForbidden, Kind: "challenge", Ray: rq.ray, data: map[string]any{
		"token": tok, "nonce": nonce, "bits": bits, "verify": brand.PathPrefix + "verify", "show": welcomeTime.Milliseconds(),
		"retry": s["retry"], "failed": s["failed"], "cookies": s["cookies"],
	}})
}

// verify checks a solved challenge and hands out the pass cookie.
func (e *Engine) verify(w http.ResponseWriter, rq *request) {
	w.Header().Set("Cache-Control", "no-store")
	if rq.Req.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var in struct {
		Token     string `json:"token"`
		Counter   string `json:"counter"`
		Automated bool   `json:"automated"`
	}
	err := json.NewDecoder(io.LimitReader(rq.Req.Body, 4096)).Decode(&in)
	var pass string
	ttl := rq.st.Challenge.PassTTL()
	// An allowed address may run automated browsers, for tests and monitoring.
	if a, ok := rq.accessRule(); ok && a.Action == policy.Allow {
		in.Automated = false
	}
	if err == nil && in.Automated {
		err = fmt.Errorf("browser dikendalikan otomatis")
	}
	if err == nil {
		pass, err = e.issuer.Solve(in.Token, in.Counter, rq.client, ttl)
	}
	if err != nil {
		e.events.Count(rq.site.Name(), events.Failed)
		e.record(rq, &verdict{action: policy.Block, source: "challenge", id: "challenge", name: "Challenge gagal: " + err.Error()})
		w.WriteHeader(http.StatusForbidden)
		return
	}
	e.events.Count(rq.site.Name(), events.Solved)
	http.SetCookie(w, &http.Cookie{Name: brand.PassCookie, Value: pass, Path: "/", MaxAge: int(ttl.Seconds()),
		HttpOnly: true, Secure: rq.TLS, SameSite: http.SameSiteLaxMode})
	w.WriteHeader(http.StatusNoContent)
}
