package bots

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
)

type fakeDNS struct {
	ptr map[string]string
	a   map[string]string
	err error
}

func (f fakeDNS) LookupAddr(_ context.Context, a string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	if n, ok := f.ptr[a]; ok {
		return []string{n}, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}
func (f fakeDNS) LookupNetIP(_ context.Context, _, h string) ([]netip.Addr, error) {
	if ip, ok := f.a[h]; ok {
		return []netip.Addr{netip.MustParseAddr(ip)}, nil
	}
	return nil, &net.DNSError{IsNotFound: true}
}

const google = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"

func inspect(d *Detector, ip, ua string, hdr ...string) Result {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", ua)
	for i := 0; i < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	return d.Inspect(r, netip.MustParseAddr(ip), true)
}

func TestVerification(t *testing.T) {
	d := New(fakeDNS{
		ptr: map[string]string{
			"66.249.66.1": "crawl-66-249-66-1.googlebot.com.",
			"6.6.6.6":     "crawl-66-249-66-1.googlebot.com.", // forged PTR
			"7.7.7.7":     "x.evilgooglebot.com.",
		},
		a: map[string]string{"crawl-66-249-66-1.googlebot.com": "66.249.66.1"},
	})
	if r := inspect(d, "66.249.66.1", google); !r.Verified || r.Category != Search {
		t.Errorf("real Googlebot: %+v", r)
	}
	for _, ip := range []string{"6.6.6.6", "7.7.7.7", "8.8.4.4"} {
		if r := inspect(d, ip, google); r.Verified || r.Category != Impersonator {
			t.Errorf("%s: %+v", ip, r)
		}
	}
	d = New(fakeDNS{err: errors.New("timeout")})
	if r := inspect(d, "66.249.66.1", google); r.Verified || r.Category != Crawler {
		t.Errorf("DNS outage: %+v", r)
	}
}

func TestScores(t *testing.T) {
	d := New(fakeDNS{})
	chrome := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	full := []string{"Accept", "text/html", "Accept-Language", "id", "Accept-Encoding", "gzip", "Sec-Ch-Ua", `"x"`, "Sec-Fetch-Mode", "navigate"}
	if r := inspect(d, "1.1.1.1", chrome, full...); r.Score < 90 {
		t.Errorf("browser: %+v", r)
	}
	if r := inspect(d, "1.1.1.1", chrome); r.Score >= 10 {
		t.Errorf("bare Chrome user agent: %+v", r)
	}
	for ua, cat := range map[string]string{
		"": Unknown, "curl/8.5": Library, "python-requests/2.31": Library, "sqlmap/1.8": Scanner,
		"Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)": AI,
		"Mozilla/5.0 HeadlessChrome/140.0":                                 Headless, "AhrefsBot/7.0": Crawler, "MyApp/1.0": Unknown,
	} {
		if r := inspect(d, "1.1.1.1", ua); r.Category != cat {
			t.Errorf("%q: %+v, want %q", ua, r, cat)
		}
	}
}
