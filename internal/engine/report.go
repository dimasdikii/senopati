package engine

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"senopati/internal/events"
	"senopati/internal/policy"
)

const reportKey = "last_report"

var months = [...]string{"Jan", "Feb", "Mar", "Apr", "Mei", "Jun", "Jul", "Agu", "Sep", "Okt", "Nov", "Des"}

// reportWeek returns the Monday 08:00 that most recently passed.
func reportWeek(now time.Time) time.Time {
	day := (int(now.Weekday()) + 6) % 7 // days since Monday
	t := time.Date(now.Year(), now.Month(), now.Day()-day, 8, 0, 0, 0, now.Location())
	if t.After(now) {
		t = time.Date(now.Year(), now.Month(), now.Day()-day-7, 8, 0, 0, 0, now.Location())
	}
	return t
}

// watchReports sends the weekly report. A server that was down on Monday
// morning catches up later; turning reports on does not send one right away.
func (e *Engine) watchReports(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	var retry time.Time
	for {
		if now := time.Now(); now.After(retry) {
			if err := e.reportIfDue(ctx, now); err != nil && ctx.Err() == nil {
				slog.Error("laporan mingguan gagal dikirim", "error", err)
				retry = now.Add(time.Hour)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (e *Engine) reportIfDue(ctx context.Context, now time.Time) error {
	week := reportWeek(now).Format(time.DateOnly)
	last, err := e.events.Meta(ctx, reportKey)
	if err != nil || last == week {
		return err
	}
	if n := e.state.Load().Notify; n.Weekly && n.Type != "" && last != "" {
		if err := e.SendReport(ctx, n, now); err != nil {
			return err
		}
	}
	return e.events.SetMeta(ctx, reportKey, week)
}

// SendReport sends a summary of the seven days before now.
func (e *Engine) SendReport(ctx context.Context, n policy.Notify, now time.Time) error {
	text, err := e.report(ctx, now)
	if err != nil {
		return err
	}
	return e.notify.Send(ctx, n, "weekly_report", text)
}

func (e *Engine) report(ctx context.Context, now time.Time) (string, error) {
	const week = 7 * 24 * time.Hour
	start := now.Add(-week)
	cur, err := e.events.Between(ctx, start, now)
	if err != nil {
		return "", err
	}
	old, err := e.events.Between(ctx, start.Add(-week), start)
	if err != nil {
		return "", err
	}
	o, err := e.events.Overview(ctx, "", week, 7)
	if err != nil {
		return "", err
	}
	date := func(t time.Time) string { return fmt.Sprintf("%d %s", t.Day(), months[t.Month()-1]) }
	var b strings.Builder
	fmt.Fprintf(&b, "Laporan mingguan %s - %s\n\n", date(start), date(now))
	all := func(m map[string]int64) int64 {
		return m[events.Allowed] + m[events.Welcomed] + m[events.Blocked] + m[events.Challenged]
	}
	for _, l := range []struct {
		name     string
		now, was int64
	}{
		{"Total request", all(cur), all(old)},
		{"Diblokir", cur[events.Blocked], old[events.Blocked]},
		{"Dikirimi challenge", cur[events.Challenged], old[events.Challenged]},
	} {
		fmt.Fprintf(&b, "%s: %s%s\n", l.name, thousands(l.now), trend(l.now, l.was))
	}
	if blocked := o.Top["rules"]; len(blocked) > 0 {
		b.WriteString("\nAlasan teratas:\n")
		for _, t := range blocked[:min(len(blocked), 5)] {
			name := t.Label
			if id, err := strconv.Atoi(t.Value); err == nil && policy.Groups[id/1000] != "" {
				name = policy.Groups[id/1000]
			} else if name == "" {
				name = t.Value
			}
			fmt.Fprintf(&b, "- %s: %s\n", name, thousands(t.Count))
		}
		b.WriteString("\nIP teratas:\n")
		for _, t := range o.Top["ips"][:min(len(o.Top["ips"]), 5)] {
			if t.Label != "" {
				t.Value += " (" + t.Label + ")"
			}
			fmt.Fprintf(&b, "- %s: %s\n", t.Value, thousands(t.Count))
		}
	} else {
		b.WriteString("\nTidak ada serangan yang tercatat.\n")
	}
	return strings.TrimSpace(b.String()), nil
}

func trend(now, was int64) string {
	if was == 0 || now == was {
		return ""
	}
	p := (now - was) * 100 / was
	switch {
	case p > 0:
		return fmt.Sprintf(" (naik %s%%)", thousands(p))
	case p < 0:
		return fmt.Sprintf(" (turun %d%%)", -p)
	}
	return ""
}

func thousands(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "." + s[i:]
	}
	return s
}
