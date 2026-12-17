// Package bots estimates whether a request comes from an automated client and
// verifies the identity of search engine crawlers.
package bots

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Categories reported in Result.
const (
	Human        = ""
	Search       = "search"
	Impersonator = "impersonator"
	AI           = "ai"
	Scanner      = "scanner"
	Headless     = "headless"
	Library      = "library"
	Crawler      = "crawler"
	Unknown      = "unknown"
)

type Result struct {
	Score    int64 // 1 (certainly automated) to 99 (likely human)
	Category string
	Verified bool // a search engine whose address checks out
}

// crawler is a search engine that documents reverse DNS verification.
type crawler struct {
	token   string
	domains []string
}

var crawlers = []crawler{
	{"googlebot", []string{".googlebot.com", ".google.com"}},
	{"storebot-google", []string{".googlebot.com", ".google.com"}},
	{"google-inspectiontool", []string{".googlebot.com", ".google.com"}},
	{"bingbot", []string{".search.msn.com"}},
	{"adidxbot", []string{".search.msn.com"}},
	{"applebot", []string{".applebot.apple.com"}},
	{"yandex.com/bots", []string{".yandex.ru", ".yandex.net", ".yandex.com"}},
	{"baiduspider", []string{".baidu.com", ".baidu.jp"}},
	{"petalbot", []string{".petalsearch.com", ".aspiegel.com"}},
	{"yahoo! slurp", []string{".crawl.yahoo.net"}},
	{"sogou web spider", []string{".crawl.sogou.com"}},
}

var (
	aiRE = regexp.MustCompile(`(?i)gptbot|chatgpt-user|oai-searchbot|claudebot|claude-user|claude-searchbot|claude-web|anthropic-ai|ccbot|bytespider|perplexitybot|perplexity-user|google-extended|applebot-extended|amazonbot|meta-externalagent|meta-externalfetcher|facebookbot|cohere-ai|diffbot|omgili|imagesiftbot|ai2bot|timpibot|youbot|mistralai-user|deepseekbot|duckassistbot`)
	// Vulnerability scanners that identify themselves.
	scannerRE  = regexp.MustCompile(`(?i)sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|gobuster|dirbuster|feroxbuster|ffuf|wfuzz|acunetix|nessus|openvas|netsparker|w3af|havij|jaeles|whatweb|httpx - |burpcollaborator|zmeu|morfeus`)
	headlessRE = regexp.MustCompile(`(?i)headlesschrome|phantomjs|puppeteer|playwright|selenium|slimerjs|electron/`)
	libraryRE  = regexp.MustCompile(`(?i)^(curl|wget|python|aiohttp|httpx|go-http-client|okhttp|axios|node|undici|java|apache-httpclient|libwww-perl|lwp|ruby|faraday|guzzlehttp|php|scrapy|colly|postmanruntime|insomnia|httpie|reqwest|hyper|dart|restsharp)\b`)
	crawlerRE  = regexp.MustCompile(`(?i)bot\b|bot/|crawler|spider|scrape|fetcher`)
	chromeRE   = regexp.MustCompile(`Chrome/(\d{3,})`)
)

// Resolver is the part of net.Resolver that verification needs.
type Resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Detector struct {
	dns Resolver
	sem chan struct{}

	mu    sync.Mutex
	cache map[cacheKey]verdict
}

type cacheKey struct {
	ip    netip.Addr
	token string
}

type outcome int

const (
	genuine outcome = iota
	fake
	undecided // DNS failed; neither trust nor punish
)

type verdict struct {
	outcome outcome
	expires time.Time
}

func New(r Resolver) *Detector {
	if r == nil {
		r = net.DefaultResolver
	}
	return &Detector{dns: r, sem: make(chan struct{}, 32), cache: map[cacheKey]verdict{}}
}

// Inspect scores a request. tls tells whether the visitor used HTTPS, because
// browsers send client hints and fetch metadata only then.
func (d *Detector) Inspect(r *http.Request, ip netip.Addr, tls bool) Result {
	ua := r.UserAgent()
	if strings.TrimSpace(ua) == "" {
		return Result{Score: 5, Category: Unknown}
	}
	low := strings.ToLower(ua)
	// Applebot-Extended and Google-Extended contain a search engine's name.
	if aiRE.MatchString(ua) {
		return Result{Score: 15, Category: AI}
	}
	for _, c := range crawlers {
		if strings.Contains(low, c.token) {
			switch d.verify(r.Context(), ip, c) {
			case genuine:
				return Result{Score: 1, Category: Search, Verified: true}
			case fake:
				return Result{Score: 1, Category: Impersonator}
			}
			return Result{Score: 20, Category: Crawler}
		}
	}
	switch {
	case scannerRE.MatchString(ua):
		return Result{Score: 1, Category: Scanner}
	case headlessRE.MatchString(ua):
		return Result{Score: 8, Category: Headless}
	case libraryRE.MatchString(ua):
		return Result{Score: 25, Category: Library}
	case crawlerRE.MatchString(ua):
		return Result{Score: 28, Category: Crawler}
	case !strings.HasPrefix(ua, "Mozilla/"):
		return Result{Score: 40, Category: Unknown}
	}

	// It claims to be a browser. Subtract for headers every browser sends.
	score := int64(95)
	h := r.Header
	if h.Get("Accept-Language") == "" {
		score -= 40
	}
	if h.Get("Accept-Encoding") == "" {
		score -= 30
	}
	if h.Get("Accept") == "" {
		score -= 20
	}
	if tls && r.Header.Get("Upgrade") == "" {
		if chromeRE.MatchString(ua) && h.Get("Sec-Ch-Ua") == "" {
			score -= 20
		}
		if h.Get("Sec-Fetch-Mode") == "" {
			score -= 15
		}
	}
	return Result{Score: max(score, 2)}
}

// verify resolves ip to a name under one of the crawler's domains and back.
func (d *Detector) verify(ctx context.Context, ip netip.Addr, c crawler) outcome {
	key := cacheKey{ip, c.token}
	now := time.Now()
	d.mu.Lock()
	v, ok := d.cache[key]
	d.mu.Unlock()
	if ok && now.Before(v.expires) {
		return v.outcome
	}
	select {
	case d.sem <- struct{}{}:
		defer func() { <-d.sem }()
	default:
		return undecided // a flood of fake crawlers must not pile up lookups
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	o := d.resolve(ctx, ip, c)
	ttl := 12 * time.Hour
	switch o {
	case fake:
		ttl = time.Hour
	case undecided:
		ttl = time.Minute
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.cache) >= 50_000 {
		for k := range d.cache {
			delete(d.cache, k)
			break
		}
	}
	d.cache[key] = verdict{o, now.Add(ttl)}
	return o
}

func (d *Detector) resolve(ctx context.Context, ip netip.Addr, c crawler) outcome {
	names, err := d.dns.LookupAddr(ctx, ip.String())
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			return fake
		}
		return undecided
	}
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		for _, dom := range c.domains {
			if !strings.HasSuffix(n, dom) {
				continue
			}
			addrs, err := d.dns.LookupNetIP(ctx, "ip", n)
			if err != nil {
				return undecided
			}
			for _, a := range addrs {
				if a.Unmap() == ip {
					return genuine
				}
			}
		}
	}
	return fake
}
