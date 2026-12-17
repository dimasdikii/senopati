package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"senopati/internal/policy"
)

// hotlink refuses media that another website embeds.
func hotlink(rq *request) *verdict {
	c := rq.st.Hotlink
	if !c.Enabled || !slices.Contains(c.Extensions, strings.ToLower(strings.TrimPrefix(path.Ext(rq.NormalizedPath()), "."))) {
		return nil
	}
	ref, err := url.Parse(rq.Req.Referer())
	if err != nil || ref.Hostname() == "" {
		return nil // opened directly, or the browser withholds the referrer
	}
	from := strings.ToLower(ref.Hostname())
	if from == rq.Host || rq.st.Site(from) == rq.site && !slices.Contains(rq.site.Hosts, "*") {
		return nil
	}
	for _, d := range c.Allowed {
		if from == d || strings.HasSuffix(from, "."+d) {
			return nil
		}
	}
	return &verdict{action: policy.Block, source: "hotlink", id: from, name: "Media disematkan situs lain"}
}

// watchTraffic raises the security level during a spike and reports attacks.
func (e *Engine) watchTraffic(ctx context.Context, every time.Duration) {
	perMinute := int(time.Minute / every)
	type sample struct{ seen, refused int64 }
	ring := []sample{{e.seen.Load(), e.refusals.Load()}}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		ring = append(ring, sample{e.seen.Load(), e.refusals.Load()})
		if len(ring) > perMinute+1 {
			ring = ring[1:]
		}
		last := ring[len(ring)-1]
		e.checkTraffic(last.seen-ring[0].seen, last.refused-ring[0].refused)
	}
}

// checkTraffic looks at the requests of the past minute.
func (e *Engine) checkTraffic(seen, refused int64) {
	st := e.state.Load()
	if a := st.AutoAttack; a.Enabled && seen >= int64(a.RequestsPerMinute) {
		now := time.Now()
		started := e.autoUntil.Swap(now.Add(time.Duration(a.Minutes)*time.Minute).Unix()) <= now.Unix()
		if started {
			slog.Warn("lonjakan trafik, mode sedang diserang aktif otomatis", "requests_per_minute", seen)
			if st.Notify.Attacks {
				e.notify.Alert(st.Notify, "auto_attack", fmt.Sprintf("Mode sedang diserang aktif otomatis: %d request per menit.", seen))
			}
		}
	}
	if n := st.Notify; n.Attacks && refused >= int64(n.BlockedPerMinute) {
		e.notify.Alert(n, "attack", fmt.Sprintf("%d request diblokir atau dikirimi challenge dalam satu menit terakhir.", refused))
	}
}

// AutoAttackUntil is when an automatic level increase ends, or 0.
func (e *Engine) AutoAttackUntil() int64 {
	if t := e.autoUntil.Load(); t > time.Now().Unix() {
		return t
	}
	return 0
}

func (e *Engine) StopAutoAttack() { e.autoUntil.Store(0) }

// TestNotify sends a test message with cfg.
func (e *Engine) TestNotify(ctx context.Context, cfg policy.Notify) error {
	return e.notify.Send(ctx, cfg, "test", "Notifikasi percobaan. Pengaturan Anda sudah benar.")
}

// TraceInput is a hypothetical request.
type TraceInput struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	IP      string            `json:"ip"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

type Step struct {
	Source string        `json:"source"`
	ID     string        `json:"id"`
	Name   string        `json:"name"`
	Action policy.Action `json:"action"` // empty if it had no effect
}

// Trace reports how the current policy treats a request.
type Trace struct {
	Site     string `json:"site"`
	Upstream string `json:"upstream"`
	Level    string `json:"level"`
	Action   string `json:"action"` // allow, block, challenge or welcome
	Status   int    `json:"status"`
	Country  string `json:"country"`
	ASN      int64  `json:"asn"`
	BotScore int64  `json:"bot_score"`
	Category string `json:"bot_category"`
	Steps    []Step `json:"steps"`
	Detail   any    `json:"detail,omitempty"`
}

func (rq *request) step(source, id, name string, a policy.Action) {
	if rq.trace != nil {
		rq.trace.Steps = append(rq.trace.Steps, Step{source, id, name, a})
	}
}

// Trace evaluates a request without sending, counting or recording it.
func (e *Engine) Trace(ctx context.Context, in TraceInput) (*Trace, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(in.IP))
	if err != nil {
		return nil, errors.New("alamat IP tidak valid")
	}
	u, err := url.Parse(strings.TrimSpace(in.URL))
	if err != nil || u.Hostname() == "" || u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("URL harus lengkap, misalnya https://example.com/login")
	}
	r, err := http.NewRequestWithContext(ctx, strings.ToUpper(in.Method), u.String(), strings.NewReader(in.Body))
	if err != nil {
		return nil, errors.New("method atau URL tidak valid")
	}
	r.RequestURI = u.RequestURI()
	for k, v := range in.Headers {
		if strings.EqualFold(k, "Host") {
			continue
		}
		r.Header.Set(k, v)
	}
	if in.Body == "" {
		r.Body = http.NoBody
	} else {
		r.Header.Set("Content-Length", fmt.Sprint(len(in.Body)))
	}
	st := e.state.Load()
	host := hostname(u.Host)
	site := st.Site(host)
	if site == nil {
		return nil, fmt.Errorf("tidak ada situs untuk host %s", host)
	}
	rq := e.newRequest(st, site, r, ip.Unmap().WithZone(""), u.Scheme == "https", host, "trace")
	rq.trace = &Trace{Site: site.Name(), Upstream: site.Upstream, Level: e.level(st, site), Action: "allow", Status: 200, Steps: []Step{}}
	defer rq.close()
	v := e.evaluate(rq)
	e.inspect(rq)
	t := rq.trace
	t.Country, t.ASN, t.BotScore, t.Category = rq.Country, rq.ASN, rq.BotScore, rq.BotCategory
	switch {
	case v != nil:
		t.Action, t.Detail, t.Status = string(v.action), v.detail, http.StatusForbidden
		if v.source == "ban" {
			rq.step("ban", "", v.name, policy.Block)
		}
		if v.status != 0 {
			t.Status = v.status
		}
	case e.needsWelcome(rq):
		t.Action, t.Status = "welcome", http.StatusForbidden
		rq.step("welcome", "", "Halaman pembuka untuk browser yang belum punya izin", policy.Challenge)
	}
	return t, nil
}
