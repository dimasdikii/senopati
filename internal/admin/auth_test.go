package admin

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAccounts(t *testing.T) {
	s := server(t)
	master := []string{"Authorization", "Bearer " + token}
	const pw = "kata sandi panjang"
	want := func(code int, method, path, body string, hdr ...string) string {
		t.Helper()
		c, b, _ := call(t, s, method, path, body, hdr...)
		if c != code {
			t.Fatalf("%s %s: %d %s, want %d", method, path, c, b, code)
		}
		return b
	}
	login := func(code int, body string) []string {
		t.Helper()
		c, b, resp := call(t, s, "POST", "/api/login", body, "X-Requested-With", "t")
		if c != code {
			t.Fatalf("login: %d %s, want %d", c, b, code)
		}
		if c != 204 {
			return nil
		}
		return []string{"Cookie", resp.Cookies()[0].Name + "=" + resp.Cookies()[0].Value, "X-Requested-With", "t"}
	}
	if b := want(200, "GET", "/api/login", ""); !strings.Contains(b, "false") {
		t.Error(b)
	}
	want(422, "POST", "/api/users", `{"name":"ani","password":"`+pw+`","role":"viewer"}`, master...) // the first must be admin
	want(204, "POST", "/api/users", `{"name":"budi","password":"`+pw+`","role":"admin"}`, master...)
	want(204, "POST", "/api/users", `{"name":"ani","password":"`+pw+`","role":"viewer"}`, master...)
	budi := login(204, `{"name":"budi","password":"`+pw+`"}`)
	ani := login(204, `{"name":"ani","password":"`+pw+`"}`)
	login(401, `{"name":"ani","password":"x"}`)
	login(401, `{"name":"","password":"x"}`)

	// Secrets are for administrators only.
	var d struct {
		Revision string
		Policy   map[string]any
	}
	json.Unmarshal([]byte(want(200, "GET", "/api/policy", "", budi...)), &d)
	d.Policy["notify"].(map[string]any)["type"] = "telegram"
	d.Policy["notify"].(map[string]any)["token"] = "1:rahasia"
	d.Policy["notify"].(map[string]any)["chat_id"] = "5"
	j, _ := json.Marshal(map[string]any{"revision": d.Revision, "policy": d.Policy})
	want(200, "PUT", "/api/policy", string(j), budi...)
	if b := want(200, "GET", "/api/policy", "", budi...); !strings.Contains(b, "1:rahasia") || !strings.Contains(b, "user:secret@") {
		t.Error("admin does not see the settings")
	}
	if b := want(200, "GET", "/api/policy", "", ani...); strings.Contains(b, "rahasia") || strings.Contains(b, "secret") {
		t.Error("viewer sees secrets")
	}
	for _, p := range []string{"/api/status", "/api/overview", "/api/events", "/api/events.csv", "/api/bans", "/api/audit", "/api/me"} {
		want(200, "GET", p, "", ani...)
	}
	for _, p := range [][2]string{{"PUT", "/api/policy"}, {"POST", "/api/upstream"}, {"POST", "/api/notify/test"}, {"POST", "/api/report"}, {"POST", "/api/geoip"},
		{"POST", "/api/token"}, {"DELETE", "/api/auto-attack"}, {"DELETE", "/api/bans/1.2.3.4"}, {"GET", "/api/audit/1"},
		{"GET", "/api/users"}, {"POST", "/api/users"}, {"PATCH", "/api/users/budi"}, {"DELETE", "/api/users/budi"}} {
		want(403, p[0], p[1], "{}", ani...)
	}
	if b := want(200, "GET", "/api/audit", "", budi...); !strings.Contains(b, `"actor":"budi","summary":"Notifikasi diubah"`) {
		t.Errorf("history does not name the person: %s", b)
	}

	// The second factor needs the password, then a code.
	want(422, "POST", "/api/me/totp", `{"password":"salah"}`, budi...)
	want(409, "PUT", "/api/me/totp", `{"code":"123456"}`, budi...)
	if b := want(200, "POST", "/api/me/totp", `{"password":"`+pw+`"}`, budi...); !strings.Contains(b, "otpauth://totp/SENOPATI%20WAF:budi?") {
		t.Error(b)
	}
	want(422, "PUT", "/api/me/totp", `{"code":"abc"}`, budi...)
	want(409, "POST", "/api/me/totp", `{"password":"x"}`, master...)

	// Changes to an account take effect on sessions that are already open.
	second := login(204, `{"name":"budi","password":"`+pw+`"}`)
	want(204, "POST", "/api/me/password", `{"current":"`+pw+`","new":"`+pw+`2"}`, budi...)
	want(401, "GET", "/api/me", "", second...)
	want(200, "GET", "/api/me", "", budi...)
	want(409, "DELETE", "/api/users/budi", "", budi...)
	want(409, "PATCH", "/api/users/budi", `{"role":"viewer"}`, budi...)
	want(204, "PATCH", "/api/users/ani", `{"role":"admin"}`, budi...)
	want(401, "GET", "/api/me", "", ani...)
	ani = login(204, `{"name":"ani","password":"`+pw+`"}`)
	want(200, "GET", "/api/users", "", ani...)
	want(204, "DELETE", "/api/users/ani", "", budi...)
	want(401, "GET", "/api/me", "", ani...)
	if b := want(200, "GET", "/api/users", "", master...); strings.Contains(b, "$") {
		t.Errorf("password hashes are exposed: %s", b)
	}
}
