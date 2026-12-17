package admin

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"senopati/internal/accounts"
	"senopati/internal/config"
	"senopati/internal/engine"
	"senopati/internal/events"
	"senopati/internal/geo"
	"senopati/internal/policy"
)

const token = "a-token-that-is-long-enough"

func server(t *testing.T) *httptest.Server {
	dir := t.TempDir()
	file := filepath.Join(dir, "c.yaml")
	os.WriteFile(file, fmt.Appendf(nil, "data_dir: %s\nsites: [{hosts: ['*'], upstream: 'http://user:secret@127.0.0.1:1'}]\n", dir), 0o600)
	cfg, err := config.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := events.Open(filepath.Join(dir, "e.db"), 30, 100)
	if err != nil {
		t.Fatal(err)
	}
	db, _ := geo.Open("", "", "")
	e := engine.New(cfg, []byte("k"), db, ev, nil, dir)
	st, err := policy.Open(filepath.Join(dir, "p.yaml"), cfg.Sites, e.Apply)
	if err != nil {
		t.Fatal(err)
	}
	acc, _ := accounts.Open(filepath.Join(dir, "users.json"))
	s := httptest.NewServer(New(cfg, token, filepath.Join(dir, "admin-token"), st, e, ev, db, acc).Handler())
	t.Cleanup(s.Close)
	return s
}

func call(t *testing.T, s *httptest.Server, method, path, body string, hdr ...string) (int, string, *http.Response) {
	r, _ := http.NewRequest(method, s.URL+path, strings.NewReader(body))
	for i := 0; i < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp
}

func TestAuth(t *testing.T) {
	s := server(t)
	for _, p := range []string{"/api/policy", "/api/events", "/api/overview", "/api/status", "/api/bans", "/metrics"} {
		if c, _, _ := call(t, s, "GET", p, ""); c != 401 {
			t.Errorf("%s without login: %d", p, c)
		}
		if c, _, _ := call(t, s, "GET", p, "", "Authorization", "Bearer wrong"); c != 401 {
			t.Errorf("%s with a wrong token: %d", p, c)
		}
		if c, _, _ := call(t, s, "GET", p, "", "Authorization", "Bearer "+token); c != 200 {
			t.Errorf("%s with the token: %d", p, c)
		}
	}
	if c, _, _ := call(t, s, "POST", "/api/login", `{"token":"`+token+`"}`); c != 403 {
		t.Errorf("login without the CSRF header: %d", c)
	}
	c, _, resp := call(t, s, "POST", "/api/login", `{"token":"`+token+`"}`, "X-Requested-With", "t")
	if c != 204 || len(resp.Cookies()) != 1 || !resp.Cookies()[0].HttpOnly || resp.Cookies()[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("login: %d %v", c, resp.Cookies())
	}
	ck := resp.Cookies()[0].Name + "=" + resp.Cookies()[0].Value
	if c, _, _ := call(t, s, "GET", "/api/policy", "", "Cookie", ck); c != 200 {
		t.Errorf("session: %d", c)
	}
	if c, _, _ := call(t, s, "PUT", "/api/policy", "{}", "Cookie", ck); c != 403 {
		t.Errorf("cross-site write: %d", c)
	}
	call(t, s, "POST", "/api/logout", "", "Cookie", ck, "X-Requested-With", "t")
	if c, _, _ := call(t, s, "GET", "/api/policy", "", "Cookie", ck); c != 401 {
		t.Errorf("session survives logout: %d", c)
	}
}

func TestPolicyRoundTrip(t *testing.T) {
	s := server(t)
	auth := []string{"Authorization", "Bearer " + token}
	_, b, _ := call(t, s, "GET", "/api/policy", "", auth...)
	var d map[string]any
	json.Unmarshal([]byte(b), &d)
	d["policy"].(map[string]any)["security_level"] = "high"
	put := func() (int, string) {
		j, _ := json.Marshal(d)
		c, b, _ := call(t, s, "PUT", "/api/policy", string(j), auth...)
		return c, b
	}
	if c, b := put(); c != 200 || !strings.Contains(b, `"security_level":"high"`) {
		t.Fatalf("save: %d %s", c, b)
	}
	if c, _ := put(); c != 409 {
		t.Errorf("stale revision: %d", c)
	}
	_, b, _ = call(t, s, "GET", "/api/policy", "", auth...)
	json.Unmarshal([]byte(b), &d)
	d["policy"].(map[string]any)["security_level"] = "bogus"
	if c, _ := put(); c != 422 {
		t.Errorf("invalid policy: %d", c)
	}
	if c, b, _ := call(t, s, "POST", "/api/expression", `{"expression":"http.host eq"}`, auth...); c != 422 || !strings.Contains(b, "posisi") {
		t.Errorf("bad expression: %d %s", c, b)
	}
}

func TestHistoryAndToken(t *testing.T) {
	s := server(t)
	auth := []string{"Authorization", "Bearer " + token}
	_, orig, _ := call(t, s, "GET", "/api/policy", "", auth...)
	edited := strings.Replace(orig, `"security_level":"low"`, `"security_level":"high"`, 1)
	edited = strings.ReplaceAll(edited, `"count_status":null`, `"count_status":[]`) // as the dashboard sends it
	if c, b, _ := call(t, s, "PUT", "/api/policy", edited, auth...); c != 200 {
		t.Fatalf("save: %d %s", c, b)
	}
	_, b, _ := call(t, s, "GET", "/api/audit", "", auth...)
	var list []events.Audit
	json.Unmarshal([]byte(b), &list)
	if len(list) != 2 || list[0].Summary != "Tingkat keamanan: Rendah → Tinggi" || !list[0].Restorable || !list[1].Restorable {
		t.Fatalf("history: %s", b)
	}
	if _, b, _ := call(t, s, "GET", fmt.Sprintf("/api/audit/%d", list[0].ID), "", auth...); !strings.Contains(b, `"security_level":"high"`) {
		t.Errorf("stored policy: %s", b)
	}
	if _, b, _ := call(t, s, "GET", fmt.Sprintf("/api/audit/%d", list[1].ID), "", auth...); !strings.Contains(b, `"security_level":"low"`) {
		t.Errorf("stored policy before the first change: %s", b)
	}
	if c, b, _ := call(t, s, "POST", "/api/trace", `{"method":"GET","url":"http://x.test/?q=<script>alert(1)</script>","ip":"203.0.113.1","headers":{"User-Agent":"Mozilla/5.0 Firefox/140.0","Accept-Language":"id","Accept-Encoding":"gzip","Accept":"text/html"}}`, auth...); c != 200 || !strings.Contains(b, `"action":"block"`) {
		t.Errorf("trace: %d %s", c, b)
	}
	if c, b, _ := call(t, s, "GET", "/api/events.csv", "", auth...); c != 200 || strings.Count(b, "\n") != 1 {
		t.Errorf("a trace left an event: %d %s", c, b)
	}
	c, b, _ := call(t, s, "POST", "/api/token", "", auth...)
	var n struct{ Token string }
	json.Unmarshal([]byte(b), &n)
	if c != 200 || len(n.Token) != 64 {
		t.Fatalf("rotate: %d", c)
	}
	if c, _, _ := call(t, s, "GET", "/api/policy", "", auth...); c != 401 {
		t.Errorf("old token still works: %d", c)
	}
	if c, _, _ := call(t, s, "GET", "/api/policy", "", "Authorization", "Bearer "+n.Token); c != 200 {
		t.Errorf("new token: %d", c)
	}
}

func TestCell(t *testing.T) {
	if cell("=HYPERLINK()") != "'=HYPERLINK()" || cell("/ok") != "/ok" {
		t.Error("formula not neutralized")
	}
}
