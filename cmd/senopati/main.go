package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"senopati/internal/accounts"
	"senopati/internal/admin"
	"senopati/internal/brand"
	"senopati/internal/config"
	"senopati/internal/engine"
	"senopati/internal/events"
	"senopati/internal/geo"
	"senopati/internal/managed"
	"senopati/internal/policy"
)

const usage = `%s %s - %s

Pemakaian:
  %[4]s [-config FILE] [perintah]

Perintah:
  run       jalankan WAF (bawaan)
  check     periksa config dan policy tanpa menjalankan apa pun
  token     tampilkan token login dashboard
  version   tampilkan versi

`

func main() {
	file := flag.String("config", "/etc/"+brand.Slug+"/config.yaml", "lokasi file config")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, usage, brand.Name, brand.Version, brand.Tagline, brand.Slug)
		flag.PrintDefaults()
	}
	flag.Parse()
	cmd := flag.Arg(0)
	if cmd == "version" {
		fmt.Println(brand.Name, brand.Version)
		return
	}
	cfg, err := config.Load(*file)
	if err == nil {
		switch cmd {
		case "", "run":
			err = run(cfg)
		case "check":
			err = check(cfg)
		case "token":
			var t string
			if t, err = adminToken(cfg); err == nil {
				fmt.Println(t)
			}
		default:
			flag.Usage()
			os.Exit(2)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, brand.Slug+":", err)
		os.Exit(1)
	}
}

func policyFile(c *config.Config) string { return filepath.Join(c.DataDir, "policy.yaml") }

func check(cfg *config.Config) error {
	b, err := os.ReadFile(policyFile(cfg))
	if errors.Is(err, fs.ErrNotExist) {
		fmt.Println("config valid; policy belum ada dan akan dibuat saat pertama kali jalan")
		return nil
	} else if err != nil {
		return err
	}
	p, err := policy.Decode(b, cfg.Sites)
	if err != nil {
		return err
	}
	if _, err := managed.Build(p.Managed, cfg.SecLangFiles); err != nil {
		return err
	}
	fmt.Println("config dan policy valid")
	return nil
}

// secret reads a value from the environment or a file only the owner can read,
// generating it on first use.
func secret(cfg *config.Config, env, name string) (string, error) {
	if v := os.Getenv(brand.EnvPrefix + env); v != "" {
		if len(v) < 24 {
			return "", fmt.Errorf("%s%s terlalu pendek, minimal 24 karakter", brand.EnvPrefix, env)
		}
		return v, nil
	}
	file := filepath.Join(cfg.DataDir, name)
	b, err := os.ReadFile(file)
	if err == nil {
		if v := strings.TrimSpace(string(b)); len(v) >= 24 {
			return v, nil
		}
		return "", fmt.Errorf("%s: isinya terlalu pendek", file)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	var k [32]byte
	rand.Read(k[:])
	v := hex.EncodeToString(k[:])
	return v, os.WriteFile(file, []byte(v+"\n"), 0o600)
}

func adminToken(cfg *config.Config) (string, error) { return secret(cfg, "ADMIN_TOKEN", "admin-token") }

func listen(addr string) (net.Listener, error) {
	path, ok := strings.CutPrefix(addr, "unix:")
	if !ok {
		return net.Listen("tcp", addr)
	}
	// A socket left behind by a crash would make the bind fail.
	if fi, err := os.Stat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			return nil, fmt.Errorf("%s sedang dipakai proses lain", path)
		}
		os.Remove(path)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	return l, os.Chmod(path, 0o660)
}

func run(cfg *config.Config) error {
	syscall.Umask(0o077) // the database holds visitor addresses
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	token, err := adminToken(cfg)
	if err != nil {
		return err
	}
	tokenFile := filepath.Join(cfg.DataDir, "admin-token")
	if os.Getenv(brand.EnvPrefix+"ADMIN_TOKEN") != "" {
		tokenFile = ""
	}
	key, err := secret(cfg, "SIGNING_KEY", "signing.key")
	if err != nil {
		return err
	}
	db, err := geo.Open(cfg.GeoIP.Country, cfg.GeoIP.ASN, filepath.Join(cfg.DataDir, "geoip"))
	if err != nil {
		return fmt.Errorf("geoip: %w", err)
	}
	ev, err := events.Open(filepath.Join(cfg.DataDir, "events.db"), cfg.Events.RetentionDays, cfg.Events.MaxRows)
	if err != nil {
		return err
	}
	acc, err := accounts.Open(filepath.Join(cfg.DataDir, "users.json"))
	if err != nil {
		return fmt.Errorf("users.json: %w", err)
	}
	eng := engine.New(cfg, []byte(key), db, ev, nil, filepath.Join(cfg.DataDir, "lists"))
	store, err := policy.Open(policyFile(cfg), cfg.Sites, eng.Apply)
	if err != nil {
		return err
	}

	front, err := listen(cfg.Listen)
	if err != nil {
		return err
	}
	back, err := listen(cfg.AdminListen)
	if err != nil {
		return err
	}

	stop, cancelStop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancelStop()
	bg, cancelBG := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, f := range []func(){
		func() { ev.Run(bg) },
		func() { eng.Run(bg) },
		func() { store.Watch(bg, 2*time.Second) },
		func() { db.Run(bg, func() bool { p, _ := store.Get(); return p.GeoIPAuto }) },
	} {
		wg.Go(f)
	}

	logger := slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn)
	waf := &http.Server{Handler: eng, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10, ErrorLog: logger}
	adm := &http.Server{Handler: admin.New(cfg, token, tokenFile, store, eng, ev, db, acc).Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute, ErrorLog: logger}
	failed := make(chan error, 2)
	go func() { failed <- waf.Serve(front) }()
	go func() { failed <- adm.Serve(back) }()
	slog.Info(brand.Name+" berjalan", "version", brand.Version, "listen", cfg.Listen, "dashboard", cfg.AdminListen, "data", cfg.DataDir)

	select {
	case <-stop.Done():
	case err = <-failed:
	}
	cancelStop() // a second signal ends the process at once
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	waf.Shutdown(ctx)
	adm.Shutdown(ctx)
	cancelBG()
	wg.Wait()
	return err
}
