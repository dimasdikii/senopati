// Package challenge issues and verifies proof-of-work challenges. Challenges
// and passes are stateless signed tokens; only used nonces are remembered.
package challenge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/bits"
	"strings"
	"sync"
	"time"
)

// TTL is how long a visitor may take to solve a challenge.
const TTL = 5 * time.Minute

const maxUsed = 500_000

var (
	ErrInvalid = errors.New("token tidak valid")
	ErrExpired = errors.New("challenge kedaluwarsa")
	ErrWork    = errors.New("jawaban salah")
	ErrReplay  = errors.New("challenge sudah dipakai")
)

var b64 = base64.RawURLEncoding

// Client is what a token is bound to. A token issued to one client is useless
// to another.
type Client struct{ IP, UserAgent, Host string }

func (c Client) hash() string {
	h := sha256.New()
	for _, s := range []string{c.IP, c.UserAgent, c.Host} {
		n := len(s)
		h.Write([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
		h.Write([]byte(s))
	}
	return b64.EncodeToString(h.Sum(nil)[:16])
}

type Issuer struct {
	key []byte
	now func() time.Time

	mu   sync.Mutex
	used map[string]int64 // nonce -> expiry
}

type token struct {
	Nonce  string `json:"n,omitempty"`
	Bits   int    `json:"d,omitempty"`
	Expiry int64  `json:"e"`
	Client string `json:"c"`
}

// New returns an Issuer. Every instance behind the same site must share key.
func New(key []byte) *Issuer {
	return &Issuer{key: key, now: time.Now, used: map[string]int64{}}
}

// The kind keeps a challenge from being presented as a pass and vice versa.
func (i *Issuer) mac(kind, body string) []byte {
	m := hmac.New(sha256.New, i.key)
	m.Write([]byte(kind + "|" + body))
	return m.Sum(nil)
}

func (i *Issuer) sign(kind string, t token) string {
	j, _ := json.Marshal(t)
	body := b64.EncodeToString(j)
	return body + "." + b64.EncodeToString(i.mac(kind, body))
}

func (i *Issuer) open(kind, s string) (t token, err error) {
	body, sig, ok := strings.Cut(s, ".")
	if !ok || len(s) > 1024 {
		return t, ErrInvalid
	}
	got, err := b64.DecodeString(sig)
	if err != nil || !hmac.Equal(got, i.mac(kind, body)) {
		return t, ErrInvalid
	}
	j, err := b64.DecodeString(body)
	if err != nil || json.Unmarshal(j, &t) != nil {
		return t, ErrInvalid
	}
	if i.now().Unix() >= t.Expiry {
		return t, ErrExpired
	}
	return t, nil
}

// Challenge returns a token and the nonce the visitor must find a counter for:
// SHA-256(nonce ":" counter) has to start with difficulty zero bits.
func (i *Issuer) Challenge(c Client, difficulty int) (tok, nonce string) {
	var b [16]byte
	rand.Read(b[:])
	nonce = b64.EncodeToString(b[:])
	return i.sign("challenge", token{nonce, difficulty, i.now().Add(TTL).Unix(), c.hash()}), nonce
}

// Solve checks an answer and returns a pass valid for ttl.
func (i *Issuer) Solve(tok, counter string, c Client, ttl time.Duration) (string, error) {
	t, err := i.open("challenge", tok)
	if err != nil {
		return "", err
	}
	if t.Client != c.hash() {
		return "", ErrInvalid
	}
	if len(counter) == 0 || len(counter) > 20 || strings.Trim(counter, "0123456789") != "" {
		return "", ErrWork
	}
	if zeroBits(sha256.Sum256([]byte(t.Nonce+":"+counter))) < t.Bits {
		return "", ErrWork
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if _, dup := i.used[t.Nonce]; dup {
		return "", ErrReplay
	}
	if len(i.used) >= maxUsed {
		for k := range i.used { // bounded memory matters more than the odd replay
			delete(i.used, k)
			break
		}
	}
	i.used[t.Nonce] = t.Expiry
	return i.Pass(c, ttl), nil
}

// Pass issues a pass without a challenge.
func (i *Issuer) Pass(c Client, ttl time.Duration) string {
	return i.sign("pass", token{Expiry: i.now().Add(ttl).Unix(), Client: c.hash()})
}

// Valid reports whether pass was issued to c and has not expired.
func (i *Issuer) Valid(pass string, c Client) bool {
	if pass == "" {
		return false
	}
	t, err := i.open("pass", pass)
	return err == nil && t.Client == c.hash()
}

// Sweep forgets used nonces that have expired anyway.
func (i *Issuer) Sweep() {
	now := i.now().Unix()
	i.mu.Lock()
	defer i.mu.Unlock()
	for k, e := range i.used {
		if e <= now {
			delete(i.used, k)
		}
	}
}

func zeroBits(h [32]byte) int {
	n := 0
	for _, b := range h {
		if b != 0 {
			return n + bits.LeadingZeros8(b)
		}
		n += 8
	}
	return n
}
