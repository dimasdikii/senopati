// Package accounts keeps the people who may use the dashboard.
package accounts

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	Admin  = "admin"
	Viewer = "viewer" // sees everything except secrets, changes nothing
)

type User struct {
	Name      string   `json:"name"`
	Role      string   `json:"role"`
	Hash      string   `json:"hash"` // salt$argon2id
	TOTP      string   `json:"totp,omitempty"`
	LastStep  int64    `json:"last_step,omitempty"` // of the last code used
	Recovery  []string `json:"recovery,omitempty"`  // hashes of unused codes
	Created   int64    `json:"created"`
	LastLogin int64    `json:"last_login,omitempty"`
}

var (
	ErrWrong  = errors.New("nama atau password salah")
	ErrCode   = errors.New("masukkan kode dari aplikasi autentikator")
	ErrBad    = errors.New("kode salah atau sudah dipakai")
	ErrLocked = errors.New("terlalu banyak percobaan. Coba lagi dalam satu menit")
	ErrNone   = errors.New("akun tidak ditemukan")

	nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
)

const (
	minPassword = 10
	maxFails    = 5
	lockout     = time.Minute
)

type attempts struct {
	n     int
	until time.Time
}

type Store struct {
	file string
	now  func() time.Time

	hashing sync.Mutex // hashing is expensive on purpose; one at a time bounds memory

	mu    sync.Mutex
	users []User
	fails map[string]attempts
}

func Open(file string) (*Store, error) {
	s := &Store{file: file, now: time.Now, fails: map[string]attempts{}}
	b, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(b, &s.users)
}

// save writes the file. The caller holds mu.
func (s *Store) save(users []User) error {
	b, err := json.MarshalIndent(users, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.file + ".baru"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.file); err != nil {
		return err
	}
	s.users = users
	return nil
}

func (s *Store) hash(password string, salt []byte) []byte {
	s.hashing.Lock()
	defer s.hashing.Unlock()
	return argon2.IDKey([]byte(password), salt, 2, 19<<10, 1, 32)
}

func (s *Store) newHash(password string) (string, error) {
	if utf8.RuneCountInString(password) < minPassword {
		return "", errors.New("password minimal 10 karakter")
	}
	if len(password) > 1000 {
		return "", errors.New("password terlalu panjang")
	}
	var salt [16]byte
	rand.Read(salt[:])
	e := base64.RawStdEncoding
	return e.EncodeToString(salt[:]) + "$" + e.EncodeToString(s.hash(password, salt[:])), nil
}

func (s *Store) verify(hash, password string) bool {
	e := base64.RawStdEncoding
	a, b, _ := strings.Cut(hash, "$")
	salt, _ := e.DecodeString(a)
	want, _ := e.DecodeString(b)
	// An unknown account costs the same time as a known one.
	got := s.hash(password, salt)
	return len(want) > 0 && subtle.ConstantTimeCompare(got, want) == 1
}

func (s *Store) Any() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.users) > 0
}

func (s *Store) List() []User {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.users)
}

func (s *Store) Get(name string) (User, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.Name == name {
			return u, true
		}
	}
	return User{}, false
}

// edit applies f to a copy of one account and saves it.
func (s *Store) edit(name string, f func(*User) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	users := slices.Clone(s.users)
	for i := range users {
		if users[i].Name == name {
			if err := f(&users[i]); err != nil {
				return err
			}
			return s.save(users)
		}
	}
	return ErrNone
}

func Normalize(name string) string { return strings.ToLower(strings.TrimSpace(name)) }

func (s *Store) Create(name, password, role string) error {
	name = Normalize(name)
	if !nameRE.MatchString(name) {
		return errors.New("nama akun hanya boleh huruf kecil, angka, titik, garis bawah, dan strip")
	}
	if role != Admin && role != Viewer {
		return errors.New("peran tidak dikenal")
	}
	h, err := s.newHash(password)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.Name == name {
			return errors.New("nama akun sudah dipakai")
		}
	}
	return s.save(append(slices.Clone(s.users), User{Name: name, Role: role, Hash: h, Created: s.now().Unix()}))
}

func (s *Store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	users := slices.DeleteFunc(slices.Clone(s.users), func(u User) bool { return u.Name == name })
	if len(users) == len(s.users) {
		return ErrNone
	}
	return s.save(users)
}

func (s *Store) SetRole(name, role string) error {
	if role != Admin && role != Viewer {
		return errors.New("peran tidak dikenal")
	}
	return s.edit(name, func(u *User) error { u.Role = role; return nil })
}

func (s *Store) SetPassword(name, password string) error {
	h, err := s.newHash(password)
	if err != nil {
		return err
	}
	return s.edit(name, func(u *User) error { u.Hash = h; return nil })
}

// blocked counts an attempt before it is judged, so that parallel guesses do
// not slip past the limit.
func (s *Store) blocked(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, a := range s.fails {
		if now.After(a.until) {
			delete(s.fails, k)
		}
	}
	a := s.fails[name]
	if a.n >= maxFails {
		return true
	}
	if len(s.fails) < 10000 {
		s.fails[name] = attempts{a.n + 1, now.Add(lockout)}
	}
	return false
}

func (s *Store) forgive(name string) {
	s.mu.Lock()
	delete(s.fails, name)
	s.mu.Unlock()
}

// CheckPassword confirms who is at the keyboard before a sensitive change.
func (s *Store) CheckPassword(name, password string) error {
	if s.blocked(name) {
		return ErrLocked
	}
	u, _ := s.Get(name)
	if !s.verify(u.Hash, password) {
		return errors.New("password salah")
	}
	s.forgive(name)
	return nil
}

// Login checks a password and, if the account has one, a second factor.
// ErrCode means that the password is right and a code is needed.
func (s *Store) Login(name, password, second string) (User, error) {
	name = Normalize(name)
	if s.blocked(name) {
		return User{}, ErrLocked
	}
	u, _ := s.Get(name)
	if !s.verify(u.Hash, password) {
		return User{}, ErrWrong
	}
	if u.TOTP != "" && strings.TrimSpace(second) == "" {
		// Not forgiven: otherwise this step would reset the limit on guessing codes.
		return User{}, ErrCode
	}
	err := s.edit(name, func(v *User) error {
		if v.Hash != u.Hash {
			return ErrWrong
		}
		if v.TOTP != "" && !s.second(v, second) {
			return ErrBad
		}
		v.LastLogin = s.now().Unix()
		u = *v
		return nil
	})
	if err != nil {
		return User{}, err
	}
	s.forgive(name)
	return u, nil
}

func hashCode(c string) string {
	c = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(c))
	h := sha256.Sum256([]byte(c)) // 80 random bits need no slow hash
	return hex.EncodeToString(h[:])
}

// second accepts a current code or uses up a recovery code.
func (s *Store) second(u *User, given string) bool {
	if step := match(u.TOTP, given, s.now(), u.LastStep); step > 0 {
		u.LastStep = step
		return true
	}
	if i := slices.Index(u.Recovery, hashCode(given)); i >= 0 {
		u.Recovery = slices.Delete(slices.Clone(u.Recovery), i, i+1)
		return true
	}
	return false
}

// EnableTOTP turns on the second factor once a code proves that the app works,
// and returns recovery codes that are shown only once.
func (s *Store) EnableTOTP(name, secret, given string) ([]string, error) {
	var codes []string
	err := s.edit(name, func(u *User) error {
		step := match(secret, given, s.now(), 0)
		if step == 0 {
			return errors.New("kode salah. Pastikan jam di HP Anda benar, lalu masukkan kode terbaru")
		}
		u.TOTP, u.LastStep, u.Recovery = secret, step, nil
		for range 8 {
			var b [10]byte
			rand.Read(b[:])
			c := b32.EncodeToString(b[:])
			codes = append(codes, c[:4]+"-"+c[4:8]+"-"+c[8:12]+"-"+c[12:])
			u.Recovery = append(u.Recovery, hashCode(c))
		}
		return nil
	})
	return codes, err
}

func (s *Store) DisableTOTP(name string) error {
	return s.edit(name, func(u *User) error { u.TOTP, u.LastStep, u.Recovery = "", 0, nil; return nil })
}
