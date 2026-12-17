package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

func clock(l *Limiter) func(time.Duration) {
	t := time.Unix(1_000_000_000, 0) // aligned to a 10s window
	l.now = func() time.Time { return t }
	return func(d time.Duration) { t = t.Add(d) }
}

func TestSlidingWindow(t *testing.T) {
	l := New(1000)
	tick := clock(l)
	r := Rule{Limit: 10, Period: 10 * time.Second}
	tick(9 * time.Second)
	for i := range 10 {
		if over, _ := l.Hit("a", r, true); over {
			t.Fatalf("request %d limited", i)
		}
	}
	if over, _ := l.Hit("a", r, true); !over {
		t.Fatal("11th request passed")
	}
	if over, _ := l.Hit("b", r, true); over {
		t.Fatal("keys are not independent")
	}
	// A fixed window would allow a fresh burst of 10 right after the boundary.
	tick(2 * time.Second)
	passed := 0
	for range 10 {
		if over, _ := l.Hit("a", r, true); !over {
			passed++
		}
	}
	if passed != 1 {
		t.Fatalf("%d requests passed just after the window boundary, want 1", passed)
	}
	tick(30 * time.Second)
	if over, _ := l.Hit("a", r, true); over {
		t.Fatal("limit did not expire")
	}
}

func TestPenaltyAndPeek(t *testing.T) {
	l := New(1000)
	tick := clock(l)
	r := Rule{Limit: 2, Period: 10 * time.Second, Duration: time.Minute}
	// Counting on the response: peek first, count later.
	for range 2 {
		if over, _ := l.Hit("a", r, false); over {
			t.Fatal("limited too early")
		}
		l.Hit("a", r, true)
	}
	if over, retry := l.Hit("a", r, false); !over || retry != time.Minute {
		t.Fatalf("over=%v retry=%v", over, retry)
	}
	tick(59 * time.Second)
	if over, _ := l.Hit("a", r, false); !over {
		t.Fatal("penalty ended early")
	}
	tick(2 * time.Second)
	if over, _ := l.Hit("a", r, false); over {
		t.Fatal("penalty did not end")
	}
}

func TestBoundedMemory(t *testing.T) {
	l := New(640)
	for i := range 100_000 {
		l.Hit(fmt.Sprint(i), Rule{Limit: 1, Period: time.Minute}, true)
	}
	if n := l.Len(); n > 640 {
		t.Fatalf("%d entries kept", n)
	}
}
