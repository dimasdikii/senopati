package notify

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"senopati/internal/brand"
	"senopati/internal/policy"
)

// email sends a plain text message. Credentials only travel encrypted: port
// 465 is TLS from the start, every other port has to offer STARTTLS.
func email(ctx context.Context, c policy.SMTP, subject, text string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)))
	if err != nil {
		return errors.New("server email tidak bisa dihubungi: " + err.Error())
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	conf := &tls.Config{ServerName: c.Host}
	if c.Port == 465 {
		conn = tls.Client(conn, conf)
	}
	s, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		return err
	}
	defer s.Close()
	local := c.Host == "localhost" || c.Host == "127.0.0.1" || c.Host == "::1"
	if c.Port != 465 {
		if ok, _ := s.Extension("STARTTLS"); ok {
			if err := s.StartTLS(conf); err != nil {
				return err
			}
		} else if !local {
			return errors.New("server email tidak mendukung koneksi terenkripsi (STARTTLS)")
		}
	}
	if c.User != "" {
		if err := s.Auth(smtp.PlainAuth("", c.User, c.Password, c.Host)); err != nil {
			return errors.New("login ke server email ditolak: " + err.Error())
		}
	}
	if err := s.Mail(c.From); err != nil {
		return err
	}
	for _, to := range c.To {
		if err := s.Rcpt(to); err != nil {
			return fmt.Errorf("penerima %s ditolak: %w", to, err)
		}
	}
	w, err := s.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(message(c, subject, text)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return s.Quit()
}

func message(c policy.SMTP, subject, text string) []byte {
	_, domain, _ := strings.Cut(c.From, "@")
	var b strings.Builder
	for _, h := range [][2]string{
		{"From", (&mail.Address{Name: brand.Name, Address: c.From}).String()},
		{"To", strings.Join(c.To, ", ")},
		{"Subject", mime.BEncoding.Encode("utf-8", subject)},
		{"Date", time.Now().Format(time.RFC1123Z)},
		{"Message-ID", "<" + rand.Text() + "@" + domain + ">"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "base64"},
	} {
		b.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	b.WriteString("\r\n")
	body := base64.StdEncoding.EncodeToString([]byte(text))
	for len(body) > 76 {
		b.WriteString(body[:76] + "\r\n")
		body = body[76:]
	}
	b.WriteString(body + "\r\n")
	return []byte(b.String())
}
