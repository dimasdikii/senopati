package expr

import (
	"net/netip"
	"net/url"
	"strings"
)

type typ int

const (
	tyBool typ = iota
	tyInt
	tyStr
	tyIP
	tyArr // a set of strings; a comparison holds if any element satisfies it
)

func (t typ) String() string {
	return [...]string{"boolean", "angka", "teks", "alamat IP", "daftar teks"}[t]
}

// value is a typed getter. Only the function matching typ is set.
type value struct {
	typ typ
	b   func(*Context) bool
	i   func(*Context) int64
	s   func(*Context) string
	ip  func(*Context) netip.Addr
	a   func(*Context) []string
}

func str(f func(*Context) string) value { return value{typ: tyStr, s: f} }
func num(f func(*Context) int64) value  { return value{typ: tyInt, i: f} }
func boolean(f func(*Context) bool) value {
	return value{typ: tyBool, b: f}
}
func header(name string) value {
	return str(func(c *Context) string { return strings.Join(c.Req.Header.Values(name), ", ") })
}

var fields = map[string]value{
	"ip.src":         {typ: tyIP, ip: func(c *Context) netip.Addr { return c.IP }},
	"ip.src.country": str(func(c *Context) string { return c.Country }),
	"ip.src.asnum":   num(func(c *Context) int64 { return c.ASN }),

	"ssl":       boolean(func(c *Context) bool { return c.TLS }),
	"http.host": str(func(c *Context) string { return c.Host }),

	"http.request.method":    str(func(c *Context) string { return c.Req.Method }),
	"http.request.uri.path":  str((*Context).NormalizedPath),
	"http.request.uri.query": str(func(c *Context) string { return c.Req.URL.RawQuery }),
	"http.request.uri": str(func(c *Context) string {
		if c.Req.URL.RawQuery == "" {
			return c.NormalizedPath()
		}
		return c.NormalizedPath() + "?" + c.Req.URL.RawQuery
	}),
	"http.request.full_uri": str(func(c *Context) string {
		u := c.scheme() + "://" + c.Host + c.NormalizedPath()
		if c.Req.URL.RawQuery != "" {
			u += "?" + c.Req.URL.RawQuery
		}
		return u
	}),
	"raw.http.request.uri":      str(func(c *Context) string { return c.Req.URL.RequestURI() }),
	"raw.http.request.uri.path": str(func(c *Context) string { return c.Req.URL.EscapedPath() }),
	"http.request.body.size":    num(func(c *Context) int64 { return max(c.Req.ContentLength, 0) }),

	"http.user_agent":      header("User-Agent"),
	"http.referer":         header("Referer"),
	"http.cookie":          header("Cookie"),
	"http.x_forwarded_for": header("X-Forwarded-For"),

	"bot.score":    num(func(c *Context) int64 { return c.BotScore }),
	"bot.verified": boolean(func(c *Context) bool { return c.VerifiedBot }),
	"bot.ai":       boolean(func(c *Context) bool { return c.AIBot }),
	"bot.category": str(func(c *Context) string { return c.BotCategory }),
}

// aliases accept the names used in Cloudflare expressions.
var aliases = map[string]string{
	"ip.geoip.country":               "ip.src.country",
	"ip.geoip.asnum":                 "ip.src.asnum",
	"cf.client.bot":                  "bot.verified",
	"cf.bot_management.score":        "bot.score",
	"cf.bot_management.verified_bot": "bot.verified",
	"cf.verified_bot_category":       "bot.category",
}

// maps are fields that need a key: http.request.headers["x-api-key"].
var maps = map[string]func(key string) value{
	"http.request.headers": func(k string) value {
		if strings.EqualFold(k, "host") {
			return value{typ: tyArr, a: func(c *Context) []string { return []string{c.Req.Host} }}
		}
		return value{typ: tyArr, a: func(c *Context) []string { return c.Req.Header.Values(k) }}
	},
	"http.request.cookies": func(k string) value {
		return value{typ: tyArr, a: func(c *Context) []string { return c.cookies(k) }}
	},
	"http.request.uri.args": func(k string) value {
		return value{typ: tyArr, a: func(c *Context) []string { return c.args()[k] }}
	},
}

var strFuncs = map[string]func(string) string{
	"lower": strings.ToLower,
	"upper": strings.ToUpper,
	"url_decode": func(s string) string {
		if d, err := url.QueryUnescape(s); err == nil {
			return d
		}
		return s
	},
}

// Fields lists the names available to expressions, for the dashboard's help.
func Fields() []string {
	var out []string
	for k := range fields {
		out = append(out, k)
	}
	for k := range maps {
		out = append(out, k+`["nama"]`)
	}
	return out
}
