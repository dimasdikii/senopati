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
	db, _ := geo.Open("", "")
	e := engine.New(cfg, []byte("k"), db, ev, nil, dir)
	st, err := policy.Open(filepath.Join(dir, "p.yaml"), e.Apply)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(New(cfg, token, st, e, ev, db).Handler())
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
	if _, b, _ := call(t, s, "GET", "/api/status", "", "Authorization", "Bearer "+token); strings.Contains(b, "secret") {
		t.Error("status reveals upstream credentials")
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
