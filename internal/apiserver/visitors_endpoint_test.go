package apiserver

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cfm/internal/visitors"
)

func TestVisitorsEndpoint(t *testing.T) {
	store, h := newSystemStatusTestServer(t)
	prev := visitors.LogPath
	visitors.LogPath = filepath.Join(t.TempDir(), "cfm.clients.log")
	t.Cleanup(func() { visitors.LogPath = prev })
	const url = "/api/v1/system/visitors?"
	get := func(q, token string) (int, map[string]any) {
		t.Helper()
		rr := doSystemStatusReq(h, http.MethodGet, url+q, token, false)
		m := map[string]any{}
		_ = json.Unmarshal(rr.Body.Bytes(), &m)
		return rr.Code, m
	}

	scoped := store.Issue([]string{"mysite.com"}, nil, nil, "viewer", "scoped", time.Hour)
	if code, _ := get("by=ja4&where=host=mysite.com", scoped.Token); code != http.StatusForbidden {
		t.Fatalf("scoped: %d", code)
	}
	if rr := doSystemStatusReq(h, http.MethodPost, url+"by=ja4", "admin-secret", false); rr.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", rr.Code)
	}

	// no ledger is said, never an empty answer
	if code, m := get("by=ja4", "admin-secret"); code != http.StatusOK || m["available"] != false || m["summary"] != nil {
		t.Fatalf("no log: %d %v", code, m)
	}

	// nor is one that nothing was written to (the daemon makes the file at every start)
	if err := os.WriteFile(visitors.LogPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, m := get("by=ja4", "admin-secret"); code != http.StatusOK || m["available"] != false || m["note"] == "" {
		t.Fatalf("empty log: %d %v", code, m)
	}

	now := time.Now().UTC()
	line := func(ago time.Duration, host string) string {
		return `{"ts":"` + now.Add(-ago).Format(time.RFC3339) + `","host":"` + host + `","ip":"203.0.113.5","chal":1,"ja4n":"t13_x","chk":{"rejects":1}}` + "\n"
	}
	if err := os.WriteFile(visitors.LogPath, []byte(line(3*time.Hour, "a.gr")+line(time.Minute, "a.gr")+line(time.Minute, "b.gr")), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		q      string
		visits float64
	}{{"by=ja4", 2}, {"by=ja4&minutes=360", 3}, {"by=ja4&where=host=a.gr", 1}, {"by=ja4&where=host=a.gr&where=label=people", 0}} {
		code, m := get(c.q, "admin-secret")
		s, _ := m["summary"].(map[string]any)
		total, _ := s["total"].(map[string]any)
		if code != http.StatusOK || m["available"] != true || total["visits"] != c.visits {
			t.Errorf("%s: %d %v", c.q, code, m)
		}
	}
	for _, q := range []string{"", "by=nope", "by=ja4&minutes=361", "by=ja4&minutes=x", "by=ja4&minutes=-1", "by=ja4&top=501", "by=ja4&sort=x", "by=ja4&where=host"} {
		if code, m := get(q, "admin-secret"); code != http.StatusBadRequest || m["error"] == "" {
			t.Errorf("%q: %d %v", q, code, m)
		}
	}

	limit := visitorsTimeout
	visitorsTimeout = 0
	code, m := get("by=ja4", "admin-secret")
	visitorsTimeout = limit
	if code != http.StatusGatewayTimeout {
		t.Errorf("too slow: %d %v", code, m)
	}

	visitorsSlot <- struct{}{}
	defer func() { <-visitorsSlot }()
	if code, _ := get("by=ja4", "admin-secret"); code != http.StatusTooManyRequests {
		t.Errorf("busy: %d", code)
	}
}
