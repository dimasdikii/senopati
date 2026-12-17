package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// ErrConflict means the policy changed since the caller read it.
var ErrConflict = errors.New("policy sudah diubah pihak lain, muat ulang dulu")

// Store keeps policy.yaml and the running policy in step.
type Store struct {
	file string
	// seed supplies the sites of a policy that does not define any.
	seed []Site
	// apply activates a policy. If it fails the previous one stays in force.
	apply func(*Compiled) error

	mu  sync.Mutex
	cur *Compiled
	rev string
}

// Open loads file, creating it with the default policy if it does not exist.
func Open(file string, seed []Site, apply func(*Compiled) error) (*Store, error) {
	s := &Store{file: file, seed: seed, apply: apply}
	if _, err := os.Stat(file); errors.Is(err, fs.ErrNotExist) {
		p := Default()
		p.Sites = seed
		b, err := marshal(p)
		if err != nil {
			return nil, err
		}
		if err := write(file, b); err != nil {
			return nil, err
		}
	}
	return s, s.Reload()
}

func revision(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:8]) }

func marshal(p *Policy) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("# Kebijakan keamanan. File ini ditulis ulang oleh dashboard; perubahan manual\n# dimuat otomatis dalam beberapa detik.\n")
	e := yaml.NewEncoder(&buf)
	e.SetIndent(2)
	err := e.Encode(p)
	return buf.Bytes(), err
}

// Decode parses and validates a policy document. Missing sections keep their defaults.
func Decode(b []byte, seed []Site) (*Compiled, error) {
	p := Default()
	p.Rules, p.RateLimits = nil, nil
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(p); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if p.Sites == nil {
		p.Sites = slices.Clone(seed)
	}
	return p.Compile()
}

// Reload reads the file again if its content changed.
func (s *Store) Reload() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(s.file)
	if err != nil {
		return err
	}
	rev := revision(b)
	if rev == s.rev {
		return nil
	}
	c, err := Decode(b, s.seed)
	if err != nil {
		return fmt.Errorf("%s: %w", s.file, err)
	}
	if err := s.apply(c); err != nil {
		return err
	}
	s.cur, s.rev = c, rev
	return nil
}

func (s *Store) Get() (*Policy, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cur.Policy, s.rev
}

// Save validates, activates and persists p. rev must be the revision p was based on.
func (s *Store) Save(p *Policy, rev string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// A manual edit that has not been picked up yet must not be overwritten.
	if b, err := os.ReadFile(s.file); err == nil && revision(b) != rev {
		return "", ErrConflict
	}
	c, err := p.Compile()
	if err != nil {
		return "", err
	}
	b, err := marshal(p)
	if err != nil {
		return "", err
	}
	old := s.cur
	if err := s.apply(c); err != nil {
		return "", err
	}
	if err := write(s.file, b); err != nil {
		return "", errors.Join(err, s.apply(old))
	}
	s.cur, s.rev = c, revision(b)
	return s.rev, nil
}

// Watch reloads the policy when the file is edited.
func (s *Store) Watch(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var last string
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			err := s.Reload()
			msg := fmt.Sprint(err)
			if err != nil && msg != last {
				slog.Error("policy gagal dimuat, policy lama tetap dipakai", "error", err)
			}
			last = msg
		}
	}
}

func write(file string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(file), ".policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), file)
}
