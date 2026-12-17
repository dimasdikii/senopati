// Package geo maps addresses to countries and networks using MaxMind-format
// databases. Without a database every lookup is simply unknown.
package geo

import (
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/oschwald/geoip2-golang"
)

// DB holds the databases. They can be replaced while lookups are running.
type DB struct {
	country, asn atomic.Pointer[geoip2.Reader]

	// For the downloaded databases; see update.go.
	dir      string
	base     string
	client   *http.Client
	fixed    map[string]bool // kinds configured by the operator
	updating sync.Mutex

	mu      sync.Mutex
	version map[string]string // month of each downloaded database
	err     string
	tried   time.Time
}

// Open loads the files the operator configured, and from dir those that were
// downloaded earlier. dir may be empty.
func Open(countryFile, asnFile, dir string) (*DB, error) {
	d := &DB{dir: dir, base: "https://download.db-ip.com/free", client: &http.Client{Timeout: 5 * time.Minute},
		fixed: map[string]bool{}, version: map[string]string{}}
	for kind, file := range map[string]string{"country": countryFile, "asn": asnFile} {
		if file == "" {
			d.loadDownloaded(kind)
			continue
		}
		r, err := geoip2.Open(file)
		if err != nil {
			return nil, err
		}
		d.fixed[kind] = true
		d.slot(kind).Store(r)
	}
	return d, nil
}

func (d *DB) slot(kind string) *atomic.Pointer[geoip2.Reader] {
	if kind == "country" {
		return &d.country
	}
	return &d.asn
}

func (d *DB) Lookup(a netip.Addr) (country string, asn int64) {
	ip := net.IP(a.AsSlice())
	if db := d.country.Load(); db != nil {
		if r, err := db.Country(ip); err == nil {
			country = r.Country.IsoCode
		}
	}
	if db := d.asn.Load(); db != nil {
		if r, err := db.ASN(ip); err == nil {
			asn = int64(r.AutonomousSystemNumber)
		}
	}
	return country, asn
}

func (d *DB) HasCountry() bool { return d.country.Load() != nil }
func (d *DB) HasASN() bool     { return d.asn.Load() != nil }
