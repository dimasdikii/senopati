package engine

import (
	"net/netip"
	"slices"
	"sync"
	"time"
)

const maxBans = 200_000

type Ban struct {
	IP     string `json:"ip"`
	Until  int64  `json:"until"`
	Reason string `json:"reason"`
}

type bans struct {
	mu sync.RWMutex
	m  map[netip.Addr]Ban
}

func (b *bans) active(ip netip.Addr) (Ban, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	v, ok := b.m[ip]
	return v, ok && time.Now().Unix() < v.Until
}

func (b *bans) add(ip netip.Addr, d time.Duration, reason string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.m) < maxBans {
		b.m[ip] = Ban{ip.String(), time.Now().Add(d).Unix(), reason}
	}
}

func (b *bans) remove(ip netip.Addr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.m, ip)
}

func (b *bans) sweep() {
	now := time.Now().Unix()
	b.mu.Lock()
	defer b.mu.Unlock()
	for k, v := range b.m {
		if v.Until <= now {
			delete(b.m, k)
		}
	}
}

func (b *bans) list() []Ban {
	now := time.Now().Unix()
	b.mu.RLock()
	out := []Ban{}
	for _, v := range b.m {
		if v.Until > now {
			out = append(out, v)
		}
	}
	b.mu.RUnlock()
	slices.SortFunc(out, func(x, y Ban) int { return int(y.Until - x.Until) })
	return out[:min(len(out), 1000)]
}
