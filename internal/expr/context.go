// Package expr implements the rule expression language. Its syntax follows the
// one Cloudflare uses for custom rules, so most expressions can be copied over:
//
//	http.request.uri.path contains "/admin" and not ip.src in {10.0.0.0/8}
package expr

import (
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
)

// Context carries everything an expression can inspect about one request.
type Context struct {
	IP      netip.Addr
	Country string // ISO 3166-1 alpha-2, empty if unknown
	ASN     int64  // 0 if unknown
	TLS     bool
	Host    string // lowercase, without port
	Req     *http.Request

	BotScore    int64 // 1 (certainly automated) to 99 (likely human)
	VerifiedBot bool
	AIBot       bool
	BotCategory string

	// InList reports whether an address is on a named list.
	InList func(name string, ip netip.Addr) bool

	path   string
	query  url.Values
	parsed bool
}

// NormalizedPath is the percent-decoded path with dot segments and repeated
// slashes resolved, so that /%61dmin and //x/../admin both read as /admin.
func (c *Context) NormalizedPath() string {
	if c.path == "" {
		p := strings.ReplaceAll(c.Req.URL.Path, "\\", "/")
		clean := path.Clean("/" + p)
		if strings.HasSuffix(p, "/") && clean != "/" {
			clean += "/"
		}
		c.path = clean
	}
	return c.path
}

func (c *Context) args() url.Values {
	if !c.parsed {
		c.query, _ = url.ParseQuery(c.Req.URL.RawQuery)
		c.parsed = true
	}
	return c.query
}

func (c *Context) scheme() string {
	if c.TLS {
		return "https"
	}
	return "http"
}

func (c *Context) cookies(name string) []string {
	var out []string
	for _, ck := range c.Req.CookiesNamed(name) {
		out = append(out, ck.Value)
	}
	return out
}
