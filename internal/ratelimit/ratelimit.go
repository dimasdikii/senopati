// Package ratelimit counts requests per key with a sliding window.
package ratelimit

import (
	"hash/maphash"
	"sync"
	"time"
)

const shards = 64

// Limiter keeps counters in memory. Keys are hashed with a random seed, so
// attacker-controlled values of any length cost a fixed amount of memory.
type Limiter struct {
	seed  maphash.Seed
	max   int // entries per shard
	shard [shards]shard
	now   func() time.Time
}

type shard struct {
	mu sync.Mutex
	m  map[uint64]*entry
}

type entry struct {
	window    int64 // index of the current window
	cur, prev float64
	until     int64 // penalty end, unix nano
	expires   int64
}

// Rule is the limit to apply to a key.
type Rule struct {
	Limit    int
	Period   time.Duration
	Duration time.Duration
}

func New(maxEntries int) *Limiter {
	l := &Limiter{seed: maphash.MakeSeed(), max: max(maxEntries/shards, 1), now: time.Now}
	for i := range l.shard {
		l.shard[i].m = map[uint64]*entry{}
	}
	return l
}

// Hit counts one request against key if count is set, and reports whether the
// key is over its limit together with the time until it may retry.
func (l *Limiter) Hit(key string, r Rule, count bool) (over bool, retry time.Duration) {
	h := maphash.String(l.seed, key)
	s := &l.shard[h%shards]
	now := l.now().UnixNano()
	period := int64(r.Period)

	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.m[h]
	if e == nil {
		if !count {
			return false, 0
		}
		if len(s.m) >= l.max {
			s.evict(now)
		}
		e = &entry{window: now / period}
		s.m[h] = e
	}
	if e.until > now {
		return true, time.Duration(e.until - now)
	}
	switch w := now / period; {
	case w == e.window:
	case w == e.window+1:
		e.prev, e.cur, e.window = e.cur, 0, w
	default:
		e.prev, e.cur, e.window = 0, 0, w
	}
	into := float64(now%period) / float64(period)
	used := e.prev*(1-into) + e.cur
	if count {
		// With a penalty the counter may saturate; without one, refused requests
		// do not count, so a client that slows down recovers.
		if used+1 <= float64(r.Limit) {
			e.cur++
			e.expires = max(e.expires, now+2*period)
			return false, 0
		}
		over = true
	} else {
		over = used >= float64(r.Limit)
	}
	if !over {
		return false, 0
	}
	retry = time.Duration(float64(period) * (1 - into))
	if r.Duration > 0 {
		e.until = now + int64(r.Duration)
		e.expires = max(e.expires, e.until)
		e.cur, e.prev = 0, 0
		retry = r.Duration
	}
	return true, retry
}

// evict makes room: expired entries first, otherwise an arbitrary one.
func (s *shard) evict(now int64) {
	var victim uint64
	n := 0
	for k, e := range s.m {
		if e.expires < now {
			delete(s.m, k)
			return
		}
		if n == 0 || e.until < now {
			victim = k
		}
		if n++; n == 16 {
			break
		}
	}
	delete(s.m, victim)
}

// Sweep drops expired entries. Call it periodically.
func (l *Limiter) Sweep() {
	now := l.now().UnixNano()
	for i := range l.shard {
		s := &l.shard[i]
		s.mu.Lock()
		for k, e := range s.m {
			if e.expires < now {
				delete(s.m, k)
			}
		}
		s.mu.Unlock()
	}
}

func (l *Limiter) Len() int {
	n := 0
	for i := range l.shard {
		l.shard[i].mu.Lock()
		n += len(l.shard[i].m)
		l.shard[i].mu.Unlock()
	}
	return n
}
