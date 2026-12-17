// Package notify delivers alerts to chat services and webhooks.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"senopati/internal/brand"
	"senopati/internal/policy"
)

// cooldown limits each kind of alert, so that an attack does not flood a chat.
const cooldown = 15 * time.Minute

type Notifier struct {
	client   *http.Client
	telegram string // API base, replaced in tests

	mu   sync.Mutex
	last map[string]time.Time
}

func New() *Notifier {
	return &Notifier{client: &http.Client{Timeout: 10 * time.Second}, telegram: "https://api.telegram.org", last: map[string]time.Time{}}
}

// Alert sends text in the background unless the same kind was sent recently.
func (n *Notifier) Alert(cfg policy.Notify, kind, text string) {
	if cfg.Type == "" {
		return
	}
	n.mu.Lock()
	recent := time.Since(n.last[kind]) < cooldown
	if !recent {
		n.last[kind] = time.Now()
	}
	n.mu.Unlock()
	if recent {
		return
	}
	go func() {
		if err := n.Send(context.Background(), cfg, kind, text); err != nil {
			slog.Error("notifikasi gagal dikirim", "type", cfg.Type, "error", err)
		}
	}()
}

// Send delivers text right away.
func (n *Notifier) Send(ctx context.Context, cfg policy.Notify, kind, text string) error {
	target := cfg.URL
	var body any
	full := brand.Name + ": " + text
	switch cfg.Type {
	case "discord":
		body = map[string]any{"content": full, "allowed_mentions": map[string]any{"parse": []string{}}}
	case "slack":
		body = map[string]any{"text": full}
	case "telegram":
		target = n.telegram + "/bot" + cfg.Token + "/sendMessage"
		body = map[string]any{"chat_id": cfg.ChatID, "text": full}
	case "email":
		subject, _, _ := strings.Cut(full, "\n")
		return email(ctx, cfg.SMTP, subject, text)
	case "webhook":
		body = map[string]any{"source": brand.Slug, "event": kind, "message": text, "time": time.Now().UTC().Format(time.RFC3339)}
	default:
		return errors.New("notifikasi belum diatur")
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(b))
	if err != nil {
		return errors.New("URL tidak valid")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", brand.Slug)
	resp, err := n.client.Do(req)
	if err != nil {
		// url.Error quotes the whole URL, which holds the secret.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("tujuan membalas %s", resp.Status)
	}
	return nil
}
