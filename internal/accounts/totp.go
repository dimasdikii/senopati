package accounts

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a random TOTP secret in the form authenticator apps expect.
func NewSecret() string {
	var b [20]byte
	rand.Read(b[:])
	return b32.EncodeToString(b[:])
}

// URI is what the QR code of a secret contains.
func URI(issuer, name, secret string) string {
	q := url.Values{"secret": {secret}, "issuer": {issuer}}
	return "otpauth://totp/" + url.PathEscape(issuer+":"+name) + "?" + strings.ReplaceAll(q.Encode(), "+", "%20")
}

// code implements RFC 6238 with the parameters every app supports.
func code(secret string, step int64) string {
	k, err := b32.DecodeString(secret)
	if err != nil {
		return ""
	}
	m := hmac.New(sha1.New, k)
	binary.Write(m, binary.BigEndian, step)
	s := m.Sum(nil)
	o := s[len(s)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(s[o:])&0x7fffffff)%1_000_000)
}

// match returns the time step a code belongs to, or 0. A clock may be off by
// one step, and a step at or before last has been used already.
func match(secret, given string, now time.Time, last int64) int64 {
	given = strings.ReplaceAll(given, " ", "")
	cur := now.Unix() / 30
	for _, s := range []int64{cur, cur - 1, cur + 1} {
		if c := code(secret, s); s > last && c != "" && subtle.ConstantTimeCompare([]byte(c), []byte(given)) == 1 {
			return s
		}
	}
	return 0
}
