package webdetector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The history a busy node holds: benchWAFEvents WAF events in the last 24 h,
// among as many rows of other types, over benchHosts vhosts.
const (
	benchWAFEvents = 120_000
	benchHosts     = 300
)

func benchHost(i int) string { return fmt.Sprintf("site%03d.example", i%benchHosts) }

// fillWAFHistory writes the rows in one transaction (Append commits each).
func fillWAFHistory(tb testing.TB, hs *HistoryStore, wafEvents int) {
	tb.Helper()
	tx, err := hs.db.Begin()
	if err != nil {
		tb.Fatal(err)
	}
	st, err := tx.Prepare(`INSERT INTO history_events
(ts_unix, event_type, host, ip, mode, reason, score, uniq_ip, rps, status_code, ttl_sec, payload_json)
VALUES (?, ?, ?, ?, ?, ?, 0, 0, 0, ?, 0, ?)`)
	if err != nil {
		tb.Fatal(err)
	}
	reasons := []string{"WAF_SQLI:42", "WAF_XSS:SEG_320", "WAF_TRAVERSAL", "WAF_RCE:7", "WAF_WP_PROBE:x"}
	modes := []string{"block", "logonly", "challenge", "challenge_v2", "block"}
	countries := [][2]string{{"Greece", "GR"}, {"United States", "US"}, {"China", "CN"}, {"", ""}}
	now := time.Now().Unix()
	for i := range wafEvents {
		ts := now - 86_000 + int64(i)*86_000/int64(wafEvents)
		typ, mode, status := "waf_trigger", modes[i%len(modes)], 0
		if i%3 == 0 {
			typ, mode, status = "waf_observe", "", []int{403, 200}[i%2]
		}
		c := countries[i%len(countries)]
		payload, _ := json.Marshal(map[string]any{
			"uri": fmt.Sprintf("/wp-content/plugins/some-plugin/handler.php?id=%d&action=view&ref=homepage", i), "method": "post", "action": mode,
			"asn": 64500 + i%50, "asn_name": "Example Hosting Network Ltd", "country": c[0], "country_iso": c[1], "waf_rule_id": 300 + i%120,
			"ua":      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
			"referer": "https://" + benchHost(i) + "/checkout?step=pay&token=abc", "ct": "application/x-www-form-urlencoded", "fingerprint": "a1b2c3d4",
		})
		if _, err := st.Exec(ts, typ, benchHost(i), fmt.Sprintf("198.51.%d.%d", (i/250)%100, i%250), mode, reasons[i%len(reasons)], status, string(payload)); err != nil {
			tb.Fatal(err)
		}
		if _, err := st.Exec(ts, "challenge_issued", benchHost(i), "203.0.113.9", "", "WEB/RPS", 0, `{"uri":"/","method":"get"}`); err != nil {
			tb.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		tb.Fatal(err)
	}
}

// benchmarkCallers measures one round: each caller asks once, all at once.
func benchmarkCallers(b *testing.B, hs *HistoryStore, path string, ctxs []context.Context) {
	b.ReportAllocs()
	cpu := cpuTime(b)
	b.ResetTimer()
	for range b.N {
		e := &Engine{history: hs} // a new one each round: nothing kept from the last
		var mux http.ServeMux
		e.RegisterHTTP(&mux)
		var wg sync.WaitGroup
		for _, ctx := range ctxs {
			wg.Go(func() {
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx))
				if rr.Code != http.StatusOK {
					b.Errorf("status %d: %s", rr.Code, rr.Body.String())
				}
			})
		}
		wg.Wait()
	}
	b.ReportMetric(float64((cpuTime(b)-cpu).Milliseconds())/float64(b.N), "cpu-ms/op")
}

// cpuTime is what the process has used so far, the garbage collector included.
func cpuTime(tb testing.TB) time.Duration {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		tb.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func adminCallers(n int) (out []context.Context) {
	for range n {
		out = append(out, adminCtx())
	}
	return out
}

// scopedCallers are cPanel users, each with two vhosts of its own.
func scopedCallers(n int) (out []context.Context) {
	for i := range n {
		out = append(out, scopedCtx(benchHost(2*i), benchHost(2*i+1)))
	}
	return out
}

// resellerCaller is one scoped caller that holds pct percent of the vhosts.
func resellerCaller(pct int) []context.Context {
	var hosts []string
	for i := range benchHosts * pct / 100 {
		hosts = append(hosts, benchHost(i))
	}
	return []context.Context{scopedCtx(hosts...)}
}

// go test ./internal/webdetector -run '^$' -bench WAFEngineSummary -benchtime 3x
func BenchmarkWAFEngineSummary(b *testing.B) {
	hs, err := NewHistoryStore(filepath.Join(b.TempDir(), "history.db"), 30, time.Hour, 0)
	if err != nil {
		b.Fatal(err)
	}
	defer hs.Close()
	fillWAFHistory(b, hs, benchWAFEvents)
	const summary = "/api/v1/waf/engine/summary?hours=24&limit=1&top=1"
	for _, bc := range []struct {
		name, path string
		ctxs       []context.Context
	}{
		{"summary/admin-1", summary, adminCallers(1)},
		{"summary/admin-15", summary, adminCallers(15)},
		{"summary/scoped-1", summary, scopedCallers(1)},
		{"summary/scoped-15", summary, scopedCallers(15)},
		{"counts/admin-1", "/api/v1/waf/engine/counts?hours=24", adminCallers(1)},
		{"counts/admin-15", "/api/v1/waf/engine/counts?hours=24", adminCallers(15)},
		{"summary/reseller-95%", summary, resellerCaller(95)},
		{"counts/reseller-95%", "/api/v1/waf/engine/counts?hours=24", resellerCaller(95)},
		{"summary/reseller-60%", summary, resellerCaller(60)},
		{"counts/reseller-60%", "/api/v1/waf/engine/counts?hours=24", resellerCaller(60)},
		{"summary/reseller-20%", summary, resellerCaller(20)},
		{"counts/reseller-20%", "/api/v1/waf/engine/counts?hours=24", resellerCaller(20)},
		{"log-page/admin-1", "/api/v1/waf/engine/summary?hours=24&limit=500&top=50", adminCallers(1)},
	} {
		b.Run(bc.name, func(b *testing.B) { benchmarkCallers(b, hs, bc.path, bc.ctxs) })
	}
}
