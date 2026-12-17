// Package ipset matches addresses against many prefixes by longest match.
package ipset

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Map associates prefixes with values. It is safe for concurrent reads once built.
type Map[V any] struct {
	m        map[netip.Prefix]V
	v4, v6   []int // prefix lengths in use, longest first
	has4, h6 [129]bool
}

// Parse accepts a single address or a CIDR prefix.
func Parse(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%q bukan CIDR yang valid", s)
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("%q bukan CIDR yang valid", s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%q bukan alamat IP yang valid", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func (t *Map[V]) Add(p netip.Prefix, v V) {
	if t.m == nil {
		t.m = map[netip.Prefix]V{}
	}
	p = p.Masked()
	t.m[p] = v
	seen, lens := &t.h6, &t.v6
	if p.Addr().Is4() {
		seen, lens = &t.has4, &t.v4
	}
	if !seen[p.Bits()] {
		seen[p.Bits()] = true
		*lens = append(*lens, p.Bits())
		sort.Sort(sort.Reverse(sort.IntSlice(*lens)))
	}
}

// Lookup returns the value of the longest prefix containing a.
func (t *Map[V]) Lookup(a netip.Addr) (v V, ok bool) {
	if t == nil || t.m == nil || !a.IsValid() {
		return v, false
	}
	a = a.Unmap().WithZone("")
	lens := t.v6
	if a.Is4() {
		lens = t.v4
	}
	for _, n := range lens {
		p, err := a.Prefix(n)
		if err != nil {
			continue
		}
		if v, ok = t.m[p]; ok {
			return v, true
		}
	}
	return v, false
}

func (t *Map[V]) Contains(a netip.Addr) bool { _, ok := t.Lookup(a); return ok }

func (t *Map[V]) Len() int {
	if t == nil {
		return 0
	}
	return len(t.m)
}

// ClientKey is the address that per-client limits apply to. An IPv6 client
// usually controls a whole /64, so counting single addresses would let it
// evade every limit.
func ClientKey(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return a
}
