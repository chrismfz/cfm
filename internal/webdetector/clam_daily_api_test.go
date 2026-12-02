package webdetector

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cfm/internal/clam"
)

// installDailyFixture installs a package-default daily store loaded from a
// temp file: today a.example (scoped caller's), b.example (another tenant's)
// and the (other) fold; yesterday a.example only.
func installDailyFixture(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clam_daily.json")
	today := time.Now().UTC().Format("2006-01-02")
	yday := time.Now().UTC().AddDate(0, 0, -1).Format("2006-01-02")
	raw, _ := json.Marshal(map[string]any{
		"version": 1,
		"days": map[string]any{
			today: map[string]clam.DayCounts{
				"a.example":         {Scanned: 10, Infected: 1},
				"b.example":         {Scanned: 100, Infected: 5, Ignored: 2},
				clam.DailyOtherHost: {Scanned: 7},
			},
			yday: map[string]clam.DayCounts{
				"a.example": {Scanned: 3, Skipped: 1},
			},
		},
	})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	s := clam.NewDailyStore(path)
	if err := s.Load(); err != nil {
		t.Fatal(err)
	}
	clam.SetDailyStore(s)
	t.Cleanup(func() { clam.SetDailyStore(nil) })
}

func decodeDaily(t *testing.T, body []byte) clamDailyResponse {
	t.Helper()
	var resp clamDailyResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	return resp
}

func TestHandleClamDaily_Scoping(t *testing.T) {
	mux := http.NewServeMux()
	(&Engine{}).RegisterHTTP(mux)

	// No store installed: 200, available=false, no days.
	if rr := get(mux, adminCtx(), "/api/v1/clam/daily"); rr.Code != http.StatusOK {
		t.Fatalf("no store = %d", rr.Code)
	} else if resp := decodeDaily(t, rr.Body.Bytes()); resp.Available || len(resp.Days) != 0 || resp.RetentionDays != 90 {
		t.Fatalf("no store = %+v", resp)
	}

	installDailyFixture(t)

	// Admin: every host, the fold included.
	resp := decodeDaily(t, get(mux, adminCtx(), "/api/v1/clam/daily?days=7&by_host=1").Body.Bytes())
	if !resp.Available || len(resp.Days) != 2 {
		t.Fatalf("admin days = %+v", resp)
	}
	if got := resp.Days[1].Totals; got.Scanned != 117 || got.Infected != 6 || got.Ignored != 2 {
		t.Fatalf("admin today totals = %+v", got)
	}
	if _, ok := resp.Days[1].Hosts[clam.DailyOtherHost]; !ok {
		t.Fatalf("admin lost the fold: %+v", resp.Days[1].Hosts)
	}
	// Admin host filter.
	resp = decodeDaily(t, get(mux, adminCtx(), "/api/v1/clam/daily?host=B.example").Body.Bytes())
	if len(resp.Days) != 1 || resp.Days[0].Totals.Scanned != 100 || resp.Days[0].Hosts != nil {
		t.Fatalf("admin host=b = %+v", resp)
	}
	// days=1: today only.
	if resp = decodeDaily(t, get(mux, adminCtx(), "/api/v1/clam/daily?days=1").Body.Bytes()); len(resp.Days) != 1 {
		t.Fatalf("days=1 = %+v", resp)
	}

	// Scoped: its own vhost's cells only — totals are its own, never the node's.
	resp = decodeDaily(t, get(mux, scopedCtx("a.example"), "/api/v1/clam/daily?by_host=1").Body.Bytes())
	if len(resp.Days) != 2 {
		t.Fatalf("scoped days = %+v", resp)
	}
	if got := resp.Days[1].Totals; got.Scanned != 10 || got.Infected != 1 || got.Ignored != 0 {
		t.Fatalf("scoped today totals = %+v (leaked other hosts)", got)
	}
	for _, d := range resp.Days {
		for h := range d.Hosts {
			if h != "a.example" {
				t.Fatalf("scoped caller saw host %q", h)
			}
		}
	}
	// Scoped: a host outside its scope is refused.
	if rr := get(mux, scopedCtx("a.example"), "/api/v1/clam/daily?host=b.example"); rr.Code != http.StatusForbidden {
		t.Fatalf("scoped out-of-scope host = %d, want 403", rr.Code)
	}
	// Scoped with the fold key as host: refused too (never in a scope).
	if rr := get(mux, scopedCtx("a.example"), "/api/v1/clam/daily?host=(other)"); rr.Code != http.StatusForbidden {
		t.Fatalf("scoped host=(other) = %d, want 403", rr.Code)
	}
	// Scoped with an empty scope: nothing.
	if resp = decodeDaily(t, get(mux, scopedCtxNoVhosts(), "/api/v1/clam/daily").Body.Bytes()); len(resp.Days) != 0 {
		t.Fatalf("empty scope = %+v", resp)
	}
}
