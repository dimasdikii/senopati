// Package config loads the static settings that need a restart to change. The
// security policy, which can change at any time, lives in package policy.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"senopati/internal/brand"
	"senopati/internal/ipset"
)

type Config struct {
	// Listen is host:port or unix:/path/to.sock. nginx connects here.
	Listen string `yaml:"listen"`
	// AdminListen serves the dashboard. Keep it off public interfaces.
	AdminListen string `yaml:"admin_listen"`
	DataDir     string `yaml:"data_dir"`

	// TrustedProxies may set ClientIPHeader and X-Forwarded-Proto.
	TrustedProxies []string `yaml:"trusted_proxies"`
	ClientIPHeader string   `yaml:"client_ip_header"`

	Sites []Site `yaml:"sites"`

	GeoIP struct {
		Country string `yaml:"country_db"`
		ASN     string `yaml:"asn_db"`
	} `yaml:"geoip"`

	// SecLangFiles holds extra ModSecurity directives, such as CRS exclusions.
	SecLangFiles []string `yaml:"seclang_files"`

	Events struct {
		RetentionDays int  `yaml:"retention_days"`
		MaxRows       int  `yaml:"max_rows"`
		Log           bool `yaml:"log"`
	} `yaml:"events"`

	trusted ipset.Map[struct{}]
}

type Site struct {
	Hosts    []string `yaml:"hosts"`
	Upstream string   `yaml:"upstream"`
	// InsecureSkipVerify accepts any certificate from an https upstream.
	InsecureSkipVerify bool `yaml:"insecure_skip_verify"`

	URL    *url.URL `yaml:"-"`
	Socket string   `yaml:"-"`
}

func Default() *Config {
	c := &Config{
		Listen:         "127.0.0.1:8923",
		AdminListen:    "127.0.0.1:8924",
		DataDir:        "/var/lib/" + brand.Slug,
		TrustedProxies: []string{"127.0.0.0/8", "::1/128"},
		ClientIPHeader: "X-Real-IP",
	}
	c.Events.RetentionDays = 30
	c.Events.MaxRows = 1_000_000
	return c
}

func Load(file string) (*Config, error) {
	c := Default()
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if v := os.Getenv(brand.EnvPrefix + "DATA_DIR"); v != "" {
		c.DataDir = v
	}
	if v := os.Getenv(brand.EnvPrefix + "LISTEN"); v != "" {
		c.Listen = v
	}
	if v := os.Getenv(brand.EnvPrefix + "ADMIN_LISTEN"); v != "" {
		c.AdminListen = v
	}
	return c, c.prepare()
}

func (c *Config) prepare() error {
	if !filepath.IsAbs(c.DataDir) {
		return fmt.Errorf("data_dir harus path absolut, bukan %q", c.DataDir)
	}
	for _, s := range c.TrustedProxies {
		p, err := ipset.Parse(s)
		if err != nil {
			return fmt.Errorf("trusted_proxies: %w", err)
		}
		c.trusted.Add(p, struct{}{})
	}
	if len(c.Sites) == 0 {
		return errors.New("sites: minimal satu situs harus diisi")
	}
	seen := map[string]bool{}
	for i := range c.Sites {
		s := &c.Sites[i]
		if len(s.Hosts) == 0 {
			return fmt.Errorf("sites[%d]: hosts kosong", i)
		}
		for j, h := range s.Hosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" || strings.ContainsAny(h, "/ ") || strings.Contains(strings.TrimPrefix(h, "*"), "*") ||
				(strings.HasPrefix(h, "*") && h != "*" && !strings.HasPrefix(h, "*.")) {
				return fmt.Errorf("sites[%d]: host %q tidak valid (contoh: example.com, *.example.com, *)", i, h)
			}
			if seen[h] {
				return fmt.Errorf("sites[%d]: host %q dipakai dua kali", i, h)
			}
			seen[h] = true
			s.Hosts[j] = h
		}
		if sock, ok := strings.CutPrefix(s.Upstream, "unix:"); ok {
			s.Socket = sock
			s.URL = &url.URL{Scheme: "http", Host: "localhost"}
			continue
		}
		u, err := url.Parse(s.Upstream)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("sites[%d]: upstream %q tidak valid (contoh: http://127.0.0.1:3000)", i, s.Upstream)
		}
		s.URL = u
	}
	return nil
}

func (c *Config) Trusted(a netip.Addr) bool { return c.trusted.Contains(a) }

// Site finds the site for a host: exact name first, then the most specific
// wildcard, then "*".
func (c *Config) Site(host string) *Site {
	var best *Site
	bestLen := -1
	for i := range c.Sites {
		for _, h := range c.Sites[i].Hosts {
			switch {
			case h == host:
				return &c.Sites[i]
			case h == "*":
				if bestLen < 0 {
					best, bestLen = &c.Sites[i], 0
				}
			case strings.HasPrefix(h, "*.") && strings.HasSuffix(host, h[1:]) && len(h) > bestLen:
				best, bestLen = &c.Sites[i], len(h)
			}
		}
	}
	return best
}

// SiteNames lists the configured sites for display, without upstream credentials.
func (c *Config) SiteNames() []map[string]any {
	var out []map[string]any
	for _, s := range c.Sites {
		up := s.Upstream
		if s.Socket == "" {
			up = s.URL.Redacted()
		}
		out = append(out, map[string]any{"hosts": s.Hosts, "upstream": up})
	}
	return out
}
