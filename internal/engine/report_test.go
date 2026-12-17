package engine

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"senopati/internal/policy"
)

func TestReportWeek(t *testing.T) {
	for now, want := range map[string]string{ // 2026-12-14 is a Monday
		"2026-12-14T07:59": "2026-12-07", "2026-12-14T08:00": "2026-12-14", "2026-12-17T12:00": "2026-12-14",
		"2026-12-20T23:59": "2026-12-14", "2027-01-01T00:00": "2026-12-28",
	} {
		n, _ := time.Parse("2006-01-02T15:04", now)
		if got := reportWeek(n).Format(time.DateOnly); got != want {
			t.Errorf("%s: %s, want %s", now, got, want)
		}
	}
}

func TestWeeklyReport(t *testing.T) {
	var sent []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		json.NewDecoder(r.Body).Decode(&m)
		sent = append(sent, m["message"])
	}))
	defer hook.Close()
	weekly := func(on bool) func(*policy.Policy) {
		return func(p *policy.Policy) {
			p.Notify.Type, p.Notify.URL, p.Notify.Weekly = "webhook", hook.URL, on
		}
	}
	f := setup(t, weekly(false))
	f.want(403, "GET", "/?id=1'%20OR%20'1'='1", "")
	f.want(200, "GET", "/", "")
	at := func(s string, want int) {
		t.Helper()
		n, _ := time.ParseInLocation("2006-01-02T15:04", s, time.Local)
		if err := f.e.reportIfDue(t.Context(), n); err != nil {
			t.Fatal(err)
		}
		if len(sent) != want {
			t.Fatalf("%s: %d reports, want %d", s, len(sent), want)
		}
	}
	at("2026-12-07T09:00", 0)
	f.apply(weekly(true))
	at("2026-12-09T09:00", 0) // enabled midweek
	at("2026-12-14T07:00", 0)
	at("2026-12-15T09:00", 1) // was down on Monday
	at("2026-12-16T09:00", 1)
	at("2026-12-21T08:01", 2)

	time.Sleep(10 * time.Millisecond)
	text, err := f.e.report(t.Context(), time.Now())
	if err != nil || !strings.Contains(text, "Laporan mingguan") {
		t.Fatal(text, err)
	}
}

func TestTrend(t *testing.T) {
	if trend(150, 100) != " (naik 50%)" || trend(50, 100) != " (turun 50%)" || trend(5, 0) != "" || thousands(1234567) != "1.234.567" || thousands(999) != "999" {
		t.Error("formatting")
	}
}
