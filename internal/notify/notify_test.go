package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"senopati/internal/policy"
)

func TestSend(t *testing.T) {
	var path string
	var got map[string]any
	calls := make(chan struct{}, 10)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, got = r.URL.Path, nil
		json.NewDecoder(r.Body).Decode(&got)
		calls <- struct{}{}
	}))
	n := New()
	n.telegram = s.URL
	for typ, field := range map[string]string{"discord": "content", "slack": "text", "telegram": "text", "webhook": "message"} {
		cfg := policy.Notify{Type: typ, URL: s.URL + "/hook", Token: "1:secret", ChatID: "42"}
		if err := n.Send(t.Context(), cfg, "attack", "halo"); err != nil {
			t.Fatal(err)
		}
		if m, _ := got[field].(string); !strings.Contains(m, "halo") {
			t.Errorf("%s: %v", typ, got)
		}
		if typ == "telegram" && path != "/bot1:secret/sendMessage" {
			t.Errorf("telegram path %s", path)
		}
		<-calls
	}
	cfg := policy.Notify{Type: "slack", URL: s.URL}
	for range 5 {
		n.Alert(cfg, "attack", "x")
	}
	<-calls
	select {
	case <-calls:
		t.Error("repeated alert was not held back")
	case <-time.After(100 * time.Millisecond):
	}
	s.Close()
	err := n.Send(t.Context(), policy.Notify{Type: "telegram", Token: "1:secret", ChatID: "1"}, "x", "y")
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("error leaks the token: %v", err)
	}
}
