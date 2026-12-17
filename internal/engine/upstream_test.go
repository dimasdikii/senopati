package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"senopati/internal/policy"
)

func TestManagedException(t *testing.T) {
	const sqli, xss = "?id=1'%20OR%20'1'='1", "?q=<script>alert(1)</script>"
	var ids []int
	f := setup(t, nil)
	f.want(403, "GET", "/cms"+sqli, "")
	tr, err := f.e.Trace(context.Background(), TraceInput{Method: "GET", URL: "http://example.com/cms" + sqli, IP: "203.0.113.5", Headers: map[string]string{"User-Agent": "Mozilla/5.0 Firefox/140.0"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range tr.Steps {
		if s.Source == "managed" && s.ID != "942100" {
			t.Fatalf("unexpected rule: %+v", s)
		}
	}
	ids = []int{942100}
	f.apply(func(p *policy.Policy) {
		p.Rules = []policy.Rule{{ID: "e", Name: "e", Enabled: true, Action: policy.Skip, SkipRules: ids, Expression: `http.request.uri.path eq "/cms"`}}
	})
	f.want(200, "GET", "/cms"+sqli, "")
	f.want(403, "GET", "/cms"+xss, "")   // other attacks on the same page
	f.want(403, "GET", "/lain"+sqli, "") // the same attack elsewhere
}

func TestCheckUpstream(t *testing.T) {
	f := setup(t, nil)
	check := func(upstream string, insecure bool) string {
		s, err := f.e.CheckUpstream(context.Background(), &policy.Site{Hosts: []string{"a.test"}, Upstream: upstream, InsecureSkipVerify: insecure})
		if err != nil {
			return err.Error()
		}
		return http.StatusText(s.Status)
	}
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "a.test" {
			w.WriteHeader(500)
		}
	}))
	defer tls.Close()
	closed := httptest.NewServer(nil)
	closed.Close()
	for _, c := range []struct {
		upstream string
		insecure bool
		want     string
	}{
		{f.sites[0].Upstream, false, "OK"},
		{tls.URL, true, "OK"},
		{tls.URL, false, "sertifikat"},
		{strings.Replace(f.sites[0].Upstream, "http:", "https:", 1), false, "tidak memakai HTTPS"},
		{closed.URL, false, "ditolak"},
		{f.front.URL, false, "berputar"},
		{"unix:/tidak/ada.sock", false, "tidak ditemukan"},
		{"ftp://x", false, "tidak valid"},
	} {
		if got := check(c.upstream, c.insecure); !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.upstream, got, c.want)
		}
	}
}

func TestMissingClientIP(t *testing.T) {
	f := setup(t, nil)
	http.Get(f.front.URL)
	if !f.e.MissingClientIP() {
		t.Error("a proxy without X-Real-IP was not noticed")
	}
	f.do("GET", "/", "", from("203.0.113.8"))
	if f.e.MissingClientIP() {
		t.Error("still reported after the header arrived")
	}
}
