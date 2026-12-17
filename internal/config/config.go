// Package config loads the static settings that need a restart to change. The
// security policy, which can change at any time, lives in package policy.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"

	"senopati/internal/brand"
	"senopati/internal/ipset"
	"senopati/internal/policy"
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

	// Sites is copied into a new policy; from then on the policy is in charge.
	Sites []policy.Site `yaml:"sites"`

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
	return (&policy.Policy{Sites: c.Sites}).CheckSites()
}

func (c *Config) Trusted(a netip.Addr) bool { return c.trusted.Contains(a) }
