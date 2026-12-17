package challenge

import (
	"crypto/sha256"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

func solve(nonce string, bits int) string {
	for n := 0; ; n++ {
		if s := strconv.Itoa(n); zeroBits(sha256.Sum256([]byte(nonce+":"+s))) >= bits {
			return s
		}
	}
}

func TestLifecycle(t *testing.T) {
	i := New([]byte("k"))
	now := time.Now()
	i.now = func() time.Time { return now }
	c := Client{"1.2.3.4", "UA", "example.com"}
	tok, nonce := i.Challenge(c, 10)
	ans := solve(nonce, 10)
	wrong := ""
	for n := 0; wrong == ""; n++ {
		if s := strconv.Itoa(n); zeroBits(sha256.Sum256([]byte(nonce+":"+s))) < 10 {
			wrong = s
		}
	}

	if _, err := i.Solve(tok, wrong, c, time.Hour); !errors.Is(err, ErrWork) {
		t.Fatalf("wrong answer: %v", err)
	}
	for _, other := range []Client{{"1.2.3.5", "UA", "example.com"}, {"1.2.3.4", "UA2", "example.com"}, {"1.2.3.4", "UA", "example.org"}} {
		if _, err := i.Solve(tok, ans, other, time.Hour); !errors.Is(err, ErrInvalid) {
			t.Fatalf("foreign client %v: %v", other, err)
		}
	}
	pass, err := i.Solve(tok, ans, c, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.Solve(tok, ans, c, time.Hour); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay: %v", err)
	}
	if !i.Valid(pass, c) {
		t.Fatal("fresh pass rejected")
	}
	if i.Valid(pass, Client{"9.9.9.9", "UA", "example.com"}) {
		t.Fatal("pass works for another client")
	}
	if i.Valid(tok, c) {
		t.Fatal("a challenge token works as a pass")
	}
	if New([]byte("other")).Valid(pass, c) {
		t.Fatal("pass signed with another key accepted")
	}
	if i.Valid(strings.ToUpper(pass[:1])+pass[1:]+"x", c) {
		t.Fatal("tampered pass accepted")
	}
	now = now.Add(2 * time.Hour)
	if i.Valid(pass, c) {
		t.Fatal("expired pass accepted")
	}
	if _, err := i.Solve(tok, ans, c, time.Hour); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired challenge: %v", err)
	}
}
