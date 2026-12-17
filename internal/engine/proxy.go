package engine

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"time"

	"senopati/internal/brand"
	"senopati/internal/policy"
)

// refusal carries a response-phase verdict from ModifyResponse to ErrorHandler.
type refusal struct{ v *verdict }

func (*refusal) Error() string { return "response ditolak" }

func upstreamTransport(site *policy.Site, target policy.Target) *http.Transport {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	t := &http.Transport{
		DialContext: dialer.DialContext, MaxIdleConns: 512, MaxIdleConnsPerHost: 128,
		IdleConnTimeout: 60 * time.Second, TLSHandshakeTimeout: 10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true, // pass encodings through untouched
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: site.InsecureSkipVerify},
	}
	if target.Socket != "" {
		t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", target.Socket)
		}
	}
	return t
}

func (e *Engine) proxy(site *policy.Site, target policy.Target) *httputil.ReverseProxy {
	t := upstreamTransport(site, target)
	upstream := target.URL.Redacted()
	if target.Socket != "" {
		upstream = "unix:" + target.Socket
	}
	return &httputil.ReverseProxy{
		Transport: t,
		Rewrite: func(p *httputil.ProxyRequest) {
			rq := p.In.Context().Value(ctxKey{}).(*request)
			p.SetURL(target.URL)
			p.Out.Host = p.In.Host
			// Keep the query byte for byte; it was inspected as it is.
			p.Out.URL.RawQuery = p.In.URL.RawQuery
			h := p.Out.Header
			for k := range h {
				if strings.HasPrefix(strings.ToLower(k), "x-senopati-") {
					h.Del(k)
				}
			}
			ip := rq.IP.String()
			h.Set("X-Real-IP", ip)
			h.Set("X-Forwarded-For", ip)
			h.Set("X-Forwarded-Host", p.In.Host)
			h.Set("X-Forwarded-Proto", map[bool]string{true: "https", false: "http"}[rq.TLS])
			h.Set(brand.RayHeader, rq.ray)
			if rq.BotScore > 0 {
				h.Set(brand.ScoreHeader, strconv.FormatInt(rq.BotScore, 10))
			}
			stripCookie(h, brand.PassCookie)
			if rq.tx != nil && rq.waf().InspectsResponses() {
				h.Set("Accept-Encoding", "identity") // compressed bodies cannot be inspected
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			rq := resp.Request.Context().Value(ctxKey{}).(*request)
			for _, f := range rq.onResp {
				f(resp.StatusCode)
			}
			resp.Header.Del(brand.RayHeader) // ours are already set
			resp.Header.Del(brand.ProtectedHeader)
			harden(resp.Header, rq.st.Headers, rq.TLS)
			if rq.tx == nil {
				return nil
			}
			res, err := rq.tx.Response(resp)
			if err != nil {
				return err
			}
			if v := e.finding(rq, res); v != nil {
				return &refusal{v}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			rq := r.Context().Value(ctxKey{}).(*request)
			var ref *refusal
			if errors.As(err, &ref) {
				e.refuse(w, rq, ref.v)
				return
			}
			if errors.Is(err, context.Canceled) {
				return // the visitor left
			}
			slog.Error("upstream gagal", "upstream", upstream, "ray", rq.ray, "error", err)
			e.page(w, r, page{Status: http.StatusBadGateway, Kind: "upstream", Ray: rq.ray})
		},
	}
}

// stripCookie removes one cookie from the Cookie headers and leaves the rest as sent.
func stripCookie(h http.Header, name string) {
	lines := h["Cookie"]
	if len(lines) == 0 {
		return
	}
	var keep []string
	for _, line := range lines {
		var parts []string
		for _, c := range strings.Split(line, ";") {
			if n, _, _ := strings.Cut(strings.TrimSpace(c), "="); n != name {
				parts = append(parts, strings.TrimSpace(c))
			}
		}
		if len(parts) > 0 {
			keep = append(keep, strings.Join(parts, "; "))
		}
	}
	if len(keep) == 0 {
		h.Del("Cookie")
		return
	}
	h["Cookie"] = keep
}

// harden adds the security headers the application did not set itself.
func harden(h http.Header, c policy.Headers, tls bool) {
	set := func(name, value string) {
		if value != "" && h.Get(name) == "" {
			h.Set(name, value)
		}
	}
	if c.HSTS && tls {
		set("Strict-Transport-Security", "max-age=31536000")
	}
	if c.NoSniff {
		set("X-Content-Type-Options", "nosniff")
	}
	set("X-Frame-Options", c.FrameOptions)
	set("Referrer-Policy", c.ReferrerPolicy)
	if c.HideServer {
		for _, n := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"} {
			h.Del(n)
		}
	}
}
