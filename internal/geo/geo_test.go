package geo

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUpdateFailures(t *testing.T) {
	var asked []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		if strings.Contains(r.URL.Path, "2026-12") {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte("not a database"))
	}))
	defer s.Close()
	dir := filepath.Join(t.TempDir(), "geoip")
	d, err := Open("", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	d.base = s.URL
	now := time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC)
	if !d.due(now) {
		t.Error("nothing installed, yet not due")
	}
	if err := d.update(t.Context(), now); err == nil || d.HasCountry() {
		t.Errorf("accepted a broken download: %v", err)
	}
	if want := "/dbip-country-lite-2026-12.mmdb.gz /dbip-country-lite-2026-11.mmdb.gz"; strings.Join(asked, " ") != want {
		t.Errorf("asked for %v", asked)
	}
	if err := d.Update(t.Context()); err == nil || d.Status().Error == "" {
		t.Error("failure is not reported")
	}
	if d.due(time.Now()) {
		t.Error("retries without a pause")
	}
	if files, _ := os.ReadDir(dir); len(files) != 0 {
		t.Errorf("left files behind: %v", files)
	}
}
