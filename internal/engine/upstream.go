package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"

	"senopati/internal/brand"
	"senopati/internal/policy"
)

// MissingClientIP tells whether the proxy in front fails to name the visitor.
func (e *Engine) MissingClientIP() bool { return e.noClientIP.Load() }

// UpstreamStatus is the outcome of a successful connection to an application.
type UpstreamStatus struct {
	Status int   `json:"status"`
	Millis int64 `json:"ms"`
}

// CheckUpstream opens the front page of a site's application. Errors are
// phrased for the person filling in the address.
func (e *Engine) CheckUpstream(ctx context.Context, site *policy.Site) (*UpstreamStatus, error) {
	target, err := site.Target()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, target.URL.JoinPath("/").String(), nil)
	if err != nil {
		return nil, errors.New("alamat aplikasi tidak valid")
	}
	if len(site.Hosts) > 0 && !strings.Contains(site.Hosts[0], "*") {
		r.Host = site.Hosts[0]
	}
	t := upstreamTransport(site, target)
	defer t.CloseIdleConnections()
	start := time.Now()
	resp, err := t.RoundTrip(r)
	if err != nil {
		return nil, explain(err)
	}
	resp.Body.Close()
	if resp.Header.Get(brand.ProtectedHeader) != "" {
		return nil, errors.New("alamat ini mengarah kembali ke " + brand.Name + ", jadi request akan berputar terus. Isi dengan alamat aplikasi yang sebenarnya")
	}
	return &UpstreamStatus{resp.StatusCode, time.Since(start).Milliseconds()}, nil
}

func explain(err error) error {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	var record tls.RecordHeaderError
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return errors.New("koneksi ditolak. Pastikan aplikasi sedang berjalan dan port-nya benar")
	case errors.Is(err, syscall.ENOENT):
		return errors.New("file socket tidak ditemukan")
	case errors.Is(err, syscall.EACCES):
		return errors.New("tidak punya izin membuka socket")
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("tidak ada jawaban dalam 5 detik")
	case errors.As(err, &dns):
		return errors.New("nama server " + dns.Name + " tidak ditemukan")
	case errors.As(err, &cert), errors.As(err, &authority):
		return errors.New("sertifikat HTTPS aplikasi tidak dipercaya. Kalau self-signed, nyalakan \"Terima sertifikat apa pun\"")
	case errors.As(err, &record):
		return errors.New("aplikasi tidak memakai HTTPS di port ini. Coba ganti ke http://")
	}
	return errors.New("aplikasi tidak menjawab dengan benar: " + err.Error())
}
