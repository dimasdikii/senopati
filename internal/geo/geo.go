// Package geo maps addresses to countries and networks using MaxMind-format
// databases. Without a database every lookup is simply unknown.
package geo

import (
	"net"
	"net/netip"

	"github.com/oschwald/geoip2-golang"
)

type DB struct{ country, asn *geoip2.Reader }

func Open(countryFile, asnFile string) (*DB, error) {
	d := &DB{}
	var err error
	if countryFile != "" {
		if d.country, err = geoip2.Open(countryFile); err != nil {
			return nil, err
		}
	}
	if asnFile != "" {
		if d.asn, err = geoip2.Open(asnFile); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func (d *DB) Lookup(a netip.Addr) (country string, asn int64) {
	ip := net.IP(a.AsSlice())
	if d.country != nil {
		if r, err := d.country.Country(ip); err == nil {
			country = r.Country.IsoCode
		}
	}
	if d.asn != nil {
		if r, err := d.asn.ASN(ip); err == nil {
			asn = int64(r.AutonomousSystemNumber)
		}
	}
	return country, asn
}

func (d *DB) HasCountry() bool { return d.country != nil }
func (d *DB) HasASN() bool     { return d.asn != nil }
