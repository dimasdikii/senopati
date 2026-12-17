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
	"senopati/internal/config"
)

// refusal carries a response-phase verdict from ModifyResponse to ErrorHandler.
type refusal struct{ v *verdict }

func (*refusal) Error() string { return "response ditolak" }

func (e *Engine) proxy(site *config.Site) *httputil.ReverseProxy {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	t := &http.Transport{
		DialContext: dialer.DialContext, MaxIdleConns: 512, MaxIdleConnsPerHost: 128,
		IdleConnTimeout: 60 * time.Second, TLSHandshakeTimeout: 10 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true, // pass encodings through untouched
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: site.InsecureSkipVerify},
	}
	if site.Socket != "" {
		t.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", site.Socket)
		}
	}
	return &httputil.ReverseProxy{
		Transport: t,
		Rewrite: func(p *httputil.ProxyRequest) {
			rq := p.In.Context().Value(ctxKey{}).(*request)
			p.SetURL(site.URL)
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
			if rq.tx != nil && rq.st.waf.InspectsResponses() {
				h.Set("Accept-Encoding", "identity") // compressed bodies cannot be inspected
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			rq := resp.Request.Context().Value(ctxKey{}).(*request)
			for _, f := range rq.onResp {
				f(resp.StatusCode)
			}
			resp.Header.Del(brand.RayHeader) // ours is already set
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
			slog.Error("upstream gagal", "upstream", site.Upstream, "ray", rq.ray, "error", err)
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
