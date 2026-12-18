package notify

import (
	"bufio"
	"encoding/base64"
	"mime"
	"net"
	"net/mail"
	"strings"
	"testing"

	"senopati/internal/policy"
)

// mailServer accepts one message on an unencrypted local connection.
func mailServer(t *testing.T) (int, chan string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		say := func(s string) { c.Write([]byte(s + "\r\n")) }
		say("220 tes")
		var log strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			log.WriteString(line)
			switch cmd := strings.ToUpper(line); {
			case strings.HasPrefix(cmd, "EHLO"):
				say("250-tes\r\n250 AUTH PLAIN")
			case strings.HasPrefix(cmd, "AUTH"):
				say("235 ok")
			case strings.HasPrefix(cmd, "DATA"):
				say("354 kirim")
				for line != ".\r\n" {
					line, _ = r.ReadString('\n')
					log.WriteString(line)
				}
				say("250 ok")
			case strings.HasPrefix(cmd, "QUIT"):
				say("221 dah")
				got <- log.String()
				return
			default:
				say("250 ok")
			}
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, got
}

func TestEmail(t *testing.T) {
	port, got := mailServer(t)
	cfg := policy.Notify{Type: "email", SMTP: policy.SMTP{Host: "127.0.0.1", Port: port, User: "u", Password: "p", From: "waf@a.test", To: []string{"x@a.test", "y@a.test"}}}
	text := "Laporan mingguan · 1 Des\r\nBcc: z@a.test\n" + strings.Repeat("panjang ", 40)
	if err := New().Send(t.Context(), cfg, "weekly_report", text); err != nil {
		t.Fatal(err)
	}
	log := <-got
	if !strings.Contains(log, "RCPT TO:<x@a.test>") || !strings.Contains(log, "RCPT TO:<y@a.test>") {
		t.Error("a recipient is missing")
	}
	_, data, _ := strings.Cut(log, "DATA\r\n")
	data, _, _ = strings.Cut(data, "\r\n.\r\n")
	m, err := mail.ReadMessage(strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if m.Header.Get("Bcc") != "" {
		t.Error("text became a header")
	}
	if s, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); !strings.HasPrefix(s, "SENOPATI WAF: Laporan mingguan · 1 Des") {
		t.Errorf("subject %q", s)
	}
	_, body, _ := strings.Cut(data, "\r\n\r\n")
	body = strings.ReplaceAll(body, "\r\n", "")
	if b, err := base64.StdEncoding.DecodeString(body); err != nil || string(b) != text {
		t.Errorf("body %q %v", b, err)
	}
}
