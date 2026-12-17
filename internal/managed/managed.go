// Package managed runs the OWASP Core Rule Set on the Coraza engine.
package managed

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"senopati/internal/policy"
)

// Match is one rule that fired.
type Match struct {
	ID       int    `json:"id"`
	Message  string `json:"message"`
	Data     string `json:"data,omitempty"`
	Severity string `json:"severity"`
}

// Result describes a request or response the rule set objects to.
type Result struct {
	Status  int // suggested response status
	Score   int
	Matches []Match // most severe first
}

// WAF is an immutable rule set instance.
type WAF struct {
	waf     coraza.WAF
	block   bool
	respond bool
}

// Build compiles the rule set for a configuration. files are extra SecLang files.
func Build(m policy.Managed, files []string) (*WAF, error) {
	if m.Mode == "off" {
		return nil, nil
	}
	onOff := func(b bool, yes, no string) string {
		if b {
			return yes
		}
		return no
	}
	var d strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&d, format+"\n", a...) }
	line("Include @coraza.conf-recommended")
	line("SecRuleEngine %s", onOff(m.Mode == "block", "On", "DetectionOnly"))
	line("SecAuditEngine Off")
	line("SecRequestBodyLimit %d", m.MaxBodyMB<<20)
	line("SecResponseBodyAccess %s", onOff(m.InspectResponse, "On", "Off"))
	line("SecResponseBodyMimeType text/plain text/html text/xml application/json")
	line("Include @crs-setup.conf.example")
	line(`SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d"`, m.Paranoia, m.Paranoia)
	line(`SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=%d"`, m.Threshold, max(m.Threshold-1, 1))
	line(`SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=%s'"`, strings.Join(m.AllowedMethods, " "))
	line("Include @owasp_crs/*.conf")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		line("%s", b)
	}
	for _, g := range m.DisabledGroups {
		line("SecRuleRemoveById %d000-%d999", g, g)
	}
	for _, id := range m.DisabledRules {
		line("SecRuleRemoveById %d", id)
	}
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(d.String()))
	if err != nil {
		return nil, fmt.Errorf("managed rules: %w", err)
	}
	return &WAF{waf: w, block: m.Mode == "block", respond: m.InspectResponse}, nil
}

// Blocks tells whether findings should be enforced or only recorded.
func (w *WAF) Blocks() bool { return w.block }

// InspectsResponses tells whether Tx.Response does anything.
func (w *WAF) InspectsResponses() bool { return w.respond }

// Tx is the inspection of one request and its response.
type Tx struct {
	tx      types.Transaction
	respond bool
	seen    int
}

func (w *WAF) Begin(id string) *Tx {
	return &Tx{tx: w.waf.NewTransactionWithID(id), respond: w.respond}
}

// Exclude switches rules off for this request only. Call it before Request.
func (t *Tx) Exclude(ids []int) {
	if tx, ok := t.tx.(interface{ RemoveRuleByID(int) }); ok {
		for _, id := range ids {
			tx.RemoveRuleByID(id)
		}
	}
}

// Close frees buffers and temporary files. The request body must not be read afterwards.
func (t *Tx) Close() { t.tx.ProcessLogging(); t.tx.Close() }

// ErrBody means the client did not deliver the body it announced.
var ErrBody = errors.New("gagal membaca body request")

// Request inspects r, buffering its body and putting a replayable one in place.
func (t *Tx) Request(r *http.Request, client netip.Addr, host string) (*Result, error) {
	tx := t.tx
	tx.ProcessConnection(client.String(), 0, "", 0)
	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	tx.ProcessURI(uri, r.Method, r.Proto)
	for k, vs := range r.Header {
		for _, v := range vs {
			tx.AddRequestHeader(k, v)
		}
	}
	tx.AddRequestHeader("Host", r.Host)
	tx.SetServerName(host)
	for _, te := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", te)
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return t.result(it), nil
	}
	if tx.IsRequestBodyAccessible() && r.Body != nil && r.Body != http.NoBody {
		it, _, err := tx.ReadRequestBodyFrom(r.Body)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrBody, err)
		}
		if it != nil {
			return t.result(it), nil
		}
		buffered, err := tx.RequestBodyReader()
		if err != nil {
			return nil, err
		}
		// In log mode a body may exceed the limit; the rest follows uninspected.
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(buffered, r.Body), r.Body}
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		return nil, err
	}
	return t.result(it), nil
}

// Response inspects the upstream's answer. It buffers the start of text bodies
// and leaves everything else streaming.
func (t *Tx) Response(resp *http.Response) (*Result, error) {
	if !t.respond || resp.StatusCode == http.StatusSwitchingProtocols {
		return nil, nil
	}
	for k, vs := range resp.Header {
		for _, v := range vs {
			t.tx.AddResponseHeader(k, v)
		}
	}
	if it := t.tx.ProcessResponseHeaders(resp.StatusCode, resp.Proto); it != nil {
		return t.result(it), nil
	}
	if !t.tx.IsResponseBodyProcessable() || resp.Header.Get("Content-Encoding") != "" || resp.Body == nil {
		return nil, nil
	}
	const limit = 512 << 10
	br := bufio.NewReaderSize(resp.Body, limit)
	head, err := br.Peek(limit)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if it, _, err := t.tx.ReadResponseBodyFrom(bytes.NewReader(head)); err != nil {
		return nil, err
	} else if it != nil {
		return t.result(it), nil
	}
	it, err := t.tx.ProcessResponseBody()
	if err != nil {
		return nil, err
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{br, resp.Body}
	return t.result(it), nil
}

// verdictRules decide to block based on the accumulated score or a broken body.
var verdictRules = []int{949110, 949111, 959100, 959101, 200002, 200003}

var scoreRE = regexp.MustCompile(`Total (?:Inbound |Outbound )?Score: (\d+)`)

func (t *Tx) result(it *types.Interruption) *Result {
	all := t.tx.MatchedRules()
	fresh := all[min(t.seen, len(all)):]
	t.seen = len(all)
	res := &Result{Status: http.StatusForbidden}
	tripped := it != nil
	type scored struct {
		Match
		sev int
	}
	var ms []scored
	for _, m := range fresh {
		id, msg := m.Rule().ID(), m.Message()
		if slices.Contains(verdictRules, id) {
			tripped = true
		}
		if s := scoreRE.FindStringSubmatch(msg); s != nil {
			res.Score, _ = strconv.Atoi(s[1])
			continue
		}
		// 901-909 set the rule set up and 980 sums it up; neither describes an attack.
		if msg == "" || id >= 900000 && id < 910000 || id >= 980000 && id < 990000 {
			continue
		}
		ms = append(ms, scored{Match{id, msg, clip(m.Data(), 300), m.Rule().Severity().String()}, int(m.Rule().Severity())})
	}
	if !tripped {
		return nil
	}
	slices.SortStableFunc(ms, func(a, b scored) int { return a.sev - b.sev })
	for _, m := range ms[:min(len(ms), 20)] {
		res.Matches = append(res.Matches, m.Match)
	}
	if it != nil && it.Status >= 400 {
		res.Status = it.Status
	}
	if len(res.Matches) == 0 {
		m := Match{Message: "Request ditolak oleh managed rules"}
		if it != nil {
			m.ID = it.RuleID
		}
		if res.Status == http.StatusRequestEntityTooLarge {
			m.Message = "Body request melebihi batas"
		}
		res.Matches = []Match{m}
	}
	return res
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

var idRE = regexp.MustCompile(`"id:(\d{3})\d{3}`)

// Counts returns the number of rules in each group of the rule set.
var Counts = sync.OnceValue(func() map[string]int {
	n := map[string]int{}
	files, _ := fs.Glob(coreruleset.FS, "@owasp_crs/*.conf")
	for _, f := range files {
		b, _ := fs.ReadFile(coreruleset.FS, f)
		for line := range strings.Lines(string(b)) {
			if m := idRE.FindStringSubmatch(line); m != nil && !strings.HasPrefix(strings.TrimSpace(line), "#") {
				n[m[1]]++
			}
		}
	}
	return n
})
