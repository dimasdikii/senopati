package accounts

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// Vectors from RFC 6238, appendix B, cut to six digits.
func TestCode(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 20000000000: "353130"} {
		if got := code(secret, unix/30); got != want {
			t.Errorf("%d: %s, want %s", unix, got, want)
		}
	}
}

func TestLogin(t *testing.T) {
	file := filepath.Join(t.TempDir(), "users.json")
	s, _ := Open(file)
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	const pw = "kata sandi panjang"
	if err := s.Create("Budi", pw, Admin); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][3]string{{"budi", pw, Admin}, {"a b", pw, Admin}, {"ani", "pendek", Admin}, {"ani", pw, "raja"}} {
		if s.Create(c[0], c[1], c[2]) == nil {
			t.Errorf("accepted %v", c)
		}
	}
	want := func(name, pass, code string, want error) {
		t.Helper()
		if _, err := s.Login(name, pass, code); !errors.Is(err, want) {
			t.Errorf("login %s: %v, want %v", name, err, want)
		}
	}
	want("BUDI ", pw, "", nil)
	want("budi", "salah salah", "", ErrWrong)
	want("hantu", pw, "", ErrWrong)
	want("hantu", "", "", ErrWrong)

	secret := NewSecret()
	if _, err := s.EnableTOTP("budi", secret, "000000"); err == nil && code(secret, now.Unix()/30) != "000000" {
		t.Error("enabled with a wrong code")
	}
	recovery, err := s.EnableTOTP("budi", secret, code(secret, now.Unix()/30))
	if err != nil || len(recovery) != 8 {
		t.Fatal(recovery, err)
	}
	want("budi", pw, "", ErrCode)
	want("budi", pw, code(secret, now.Unix()/30), ErrBad) // used while enabling
	now = now.Add(time.Minute)
	want("budi", pw, code(secret, now.Unix()/30), nil)
	want("budi", pw, code(secret, now.Unix()/30), ErrBad)
	want("budi", pw, recovery[0], nil)
	want("budi", pw, recovery[0], ErrBad)

	s, err = Open(file) // everything survives a restart
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return now }
	want("budi", pw, recovery[0], ErrBad)
	want("budi", pw, recovery[1], nil)

	for range maxFails {
		want("budi", "salah salah", "", ErrWrong)
	}
	want("budi", pw, recovery[2], ErrLocked)
	now = now.Add(2 * time.Minute)
	want("budi", pw, recovery[2], nil)
	for range maxFails - 1 {
		want("budi", pw, "000", ErrBad)
	}
	want("budi", pw, "", ErrCode)
	want("budi", pw, "000", ErrLocked)
	now = now.Add(2 * time.Minute)
	s.DisableTOTP("budi")
	want("budi", pw, "", nil)
	s.Delete("budi")
	want("budi", pw, "", ErrWrong)
	if s.Any() {
		t.Error("still has accounts")
	}
}
