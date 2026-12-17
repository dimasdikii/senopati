package geo

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oschwald/geoip2-golang"
)

// The databases come from DB-IP Lite, which needs no account. Its licence
// (CC BY 4.0) asks for a link to db-ip.com wherever results are shown.

const maxSize = 200 << 20 // unpacked

// Status describes the downloaded databases.
type Status struct {
	Managed bool   `json:"managed"` // false if the operator configured both files
	Month   string `json:"month"`   // of the older of the two, or ""
	Error   string `json:"error"`
}

func (d *DB) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := Status{Error: d.err}
	for _, kind := range []string{"country", "asn"} {
		if d.fixed[kind] {
			continue
		}
		if v := d.version[kind]; !s.Managed || v < s.Month {
			s.Month = v
		}
		s.Managed = true
	}
	return s
}

func (d *DB) file(kind, month string) string {
	return filepath.Join(d.dir, kind+"-"+month+".mmdb")
}

func (d *DB) loadDownloaded(kind string) {
	if d.dir == "" {
		return
	}
	files, _ := filepath.Glob(d.file(kind, "*"))
	for i := len(files) - 1; i >= 0; i-- { // newest first
		b, err := os.ReadFile(files[i])
		if err == nil {
			err = d.use(kind, b)
		}
		if err != nil {
			slog.Warn("database GeoIP dilewati", "file", files[i], "error", err)
			continue
		}
		d.version[kind] = strings.TrimSuffix(strings.TrimPrefix(filepath.Base(files[i]), kind+"-"), ".mmdb")
		return
	}
}

// use switches to a database after checking that it answers.
func (d *DB) use(kind string, b []byte) error {
	// Kept in memory rather than mapped: unmapping the old one would pull it
	// out from under running lookups.
	r, err := geoip2.FromBytes(b)
	if err != nil {
		return err
	}
	probe := netip.MustParseAddr("8.8.8.8").AsSlice()
	if kind == "country" {
		_, err = r.Country(probe)
	} else {
		_, err = r.ASN(probe)
	}
	if err != nil {
		return err
	}
	d.slot(kind).Store(r)
	return nil
}

// Run keeps the databases current while enabled says so.
func (d *DB) Run(ctx context.Context, enabled func() bool) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if enabled() && d.due(time.Now()) {
			if err := d.Update(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("database GeoIP gagal diperbarui", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// due tells whether to try: at once if there is nothing, otherwise every few
// hours until this month's edition is in.
func (d *DB) due(now time.Time) bool {
	s := d.Status()
	d.mu.Lock()
	defer d.mu.Unlock()
	return s.Managed && s.Month < now.UTC().Format("2006-01") && now.Sub(d.tried) > 6*time.Hour
}

// Update downloads the newest edition of every database that is out of date.
func (d *DB) Update(ctx context.Context) error {
	d.updating.Lock()
	defer d.updating.Unlock()
	err := d.update(ctx, time.Now().UTC())
	d.mu.Lock()
	d.tried, d.err = time.Now(), ""
	if err != nil {
		d.err = err.Error()
	}
	d.mu.Unlock()
	return err
}

func (d *DB) update(ctx context.Context, now time.Time) error {
	if d.dir == "" {
		return errors.New("folder data belum diatur")
	}
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return err
	}
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	for _, kind := range []string{"country", "asn"} {
		if d.fixed[kind] {
			continue
		}
		d.mu.Lock()
		have := d.version[kind]
		d.mu.Unlock()
		var err error
		// A new edition may appear a little late; last month's will do until then.
		for _, month := range []string{first.Format("2006-01"), first.AddDate(0, -1, 0).Format("2006-01")} {
			if have >= month {
				err = nil
				break
			}
			if err = d.fetch(ctx, kind, month); err == nil || ctx.Err() != nil {
				break
			}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) fetch(ctx context.Context, kind, month string) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/dbip-%s-lite-%s.mmdb.gz", d.base, kind, month), nil)
	if err != nil {
		return err
	}
	resp, err := d.client.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("db-ip.com membalas %s", resp.Status)
	}
	z, err := gzip.NewReader(resp.Body)
	if err != nil {
		return fmt.Errorf("unduhan rusak: %w", err)
	}
	b, err := io.ReadAll(io.LimitReader(z, maxSize+1))
	if err != nil {
		return fmt.Errorf("unduhan rusak: %w", err)
	}
	if len(b) > maxSize {
		return errors.New("database GeoIP terlalu besar")
	}
	if err := d.use(kind, b); err != nil {
		return fmt.Errorf("database GeoIP tidak valid: %w", err)
	}
	target := d.file(kind, month)
	if err := os.WriteFile(target+".baru", b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(target+".baru", target); err != nil {
		return err
	}
	old, _ := filepath.Glob(d.file(kind, "*"))
	for _, f := range old {
		if f != target {
			os.Remove(f)
		}
	}
	d.mu.Lock()
	d.version[kind] = month
	d.mu.Unlock()
	slog.Info("database GeoIP diperbarui", "kind", kind, "month", month)
	return nil
}
