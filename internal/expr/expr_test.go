package expr

import (
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func ctx(method, target string) *Context {
	r := httptest.NewRequest(method, target, nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 Test")
	r.Header.Add("X-Api", "one")
	r.Header.Add("X-Api", "two")
	r.Header.Set("Cookie", "sid=abc; lang=id")
	return &Context{
		IP: netip.MustParseAddr("203.0.113.7"), Country: "ID", ASN: 7713, TLS: true,
		Host: "example.com", Req: r, BotScore: 20,
		InList: func(n string, ip netip.Addr) bool { return n == "office" && ip.String() == "203.0.113.7" },
	}
}

func TestEval(t *testing.T) {
	c := ctx("POST", "/x/..//%61dmin/login?user=Bob&q=a%20b")
	for src, want := range map[string]bool{
		`http.request.uri.path eq "/admin/login"`:                                        true,
		`raw.http.request.uri.path contains "%61dmin"`:                                   true,
		`starts_with(http.request.uri.path, "/admin") and http.request.method == "POST"`: true,
		`ends_with(lower(http.request.uri.path), ".php")`:                                false,
		`ip.src in {10.0.0.0/8 203.0.113.0/24}`:                                          true,
		`ip.src in {203.0.113.1..203.0.113.6}`:                                           false,
		`ip.src eq 203.0.113.7`:                                                          true,
		`ip.src in $office`:                                                              true,
		`not ip.src in $office`:                                                          false,
		`ip.geoip.country in {"ID" "SG"} and ip.geoip.asnum eq 7713`:                     true,
		`ip.src.asnum in {1..100, 7713}`:                                                 true,
		`http.request.uri.args["user"][0] eq "Bob"`:                                      true,
		`http.request.uri.args["q"] eq "a b"`:                                            true,
		`any(http.request.headers["x-api"][*] eq "two")`:                                 true,
		`http.request.headers["x-api"][0] eq "two"`:                                      false,
		`http.request.headers["x-none"] ne "two"`:                                        true,
		`len(http.request.headers["x-none"]) eq 0`:                                       true,
		`http.request.cookies["sid"] eq "abc"`:                                           true,
		`http.user_agent matches "(?i)mozilla/\d+\.\d"`:                                  true,
		`http.user_agent wildcard "mozilla*TEST"`:                                        true,
		`http.user_agent strict wildcard "mozilla*"`:                                     false,
		`cf.bot_management.score lt 30 and not cf.client.bot`:                            true,
		`ssl`:                                true,
		`ssl eq false`:                       false,
		`http.host eq "example.com" xor ssl`: false,
		// and binds tighter than or
		`ssl or ssl and false`:   true,
		`(ssl or ssl) and false`: false,
	} {
		p, err := Compile(src)
		if err != nil {
			t.Errorf("%s: %v", src, err)
			continue
		}
		if got := p.Eval(c); got != want {
			t.Errorf("%s = %v, want %v", src, got, want)
		}
	}
}

func TestErrors(t *testing.T) {
	for _, src := range []string{
		``, `foo eq "x"`, `http.host`, `http.host eq`, `http.host eq x`, `ip.src eq "1.2.3.4"x`,
		`http.host contains "a`, `bot.score contains 3`, `ip.src in {}`, `ip.src in {1.2.3.4`,
		`(ssl`, `ssl)`, `http.user_agent matches "("`, `ssl and`, `nope(ssl)`, `len(ssl) eq 1`,
		`http.host in $office`, `ip.src eq 10.0.0.0/8`, `"a" eq "a"`, `ssl @ ssl`,
		strings.Repeat("(", 5000) + "ssl" + strings.Repeat(")", 5000)[:100],
		strings.Repeat("!", 4000) + "ssl",
		strings.Repeat("lower(", 1000),
	} {
		if _, err := Compile(src); err == nil {
			t.Errorf("%.40q compiled", src)
		}
	}
}

func FuzzCompile(f *testing.F) {
	f.Add(`ip.src in {10.0.0.0/8} and any(http.request.headers["a"][*] ~ "x")`)
	c := ctx("GET", "/")
	f.Fuzz(func(t *testing.T, s string) {
		if p, err := Compile(s); err == nil {
			p.Eval(c)
		}
	})
}
