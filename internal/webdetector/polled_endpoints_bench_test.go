package webdetector

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// BenchmarkPolledEndpoints: what one request of each endpoint costs that a
// cfm-admin page polls and that reads the live windows, on a busy node: 500
// vhosts and 60,000 addresses in the window. The ones that read the history
// are in BenchmarkWAFEngineSummary.
//
//	go test ./internal/webdetector -run '^$' -bench PolledEndpoints -benchtime 20x
func BenchmarkPolledEndpoints(b *testing.B) {
	e := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: true})
	now := time.Now()
	for i := range 300_000 {
		e.ingest(LogRec{
			TS: float64(now.Unix()) - float64(i%100), IP: fmt.Sprintf("10.%d.%d.%d", i%6, (i/7)%100, i%101), Host: fmt.Sprintf("site%03d.example", (i*i)%500),
			Method: "get", URI: fmt.Sprintf("/p/%d", i%2000), Proto: "http/2.0", UA: fmt.Sprintf("mozilla/5.0 chrome/%d", i%150), Status: []int{200, 200, 200, 404, 301}[i%5], Bytes: 9000, RT: 0.1,
		}, "raw")
	}
	var mux http.ServeMux
	e.RegisterHTTP(&mux)
	scoped := scopedCtx("site001.example", "site004.example")
	for _, bc := range []struct {
		name, path string
		scoped     bool
	}{
		{"top-short", "/api/v1/webdet/top-short?limit=20", false},
		{"top-short/scoped", "/api/v1/webdet/top-short?limit=20", true},
		{"suspicious", "/api/v1/webdet/suspicious?limit=100", false},
		{"suspicious/scoped", "/api/v1/webdet/suspicious?limit=20", true},
		{"long-top/scoped", "/api/v1/webdet/long-top?limit=20", true},
		{"ip-short", "/api/v1/webdet/ip-short?limit=20", false},
		{"hot-ips", "/api/v1/webdet/hot-ips?limit=20", false},
		{"drilldown/scoped", "/api/v1/webdet/drilldown?host=site001.example&top=10", true},
		{"vhosts", "/api/v1/webdet/vhosts", false},
		{"vhosts/scoped", "/api/v1/webdet/vhosts", true},
		{"ua-top", "/api/v1/webdet/ua-top?limit=50", false},
		{"traffic-mix", "/api/v1/webdet/traffic-mix?window=1h&hosts=20&clients=25", false},
		{"challenge-vhosts", "/api/v1/challenge/vhosts?status=active&mode=all&limit=500", false},
		{"challenge-active/scoped", "/api/v1/challenge/vhost/active", true},
		{"site-cache-list/scoped", "/api/v1/site-cache/list", true},
		{"rules/scoped", "/api/v1/webdet/rules", true},
	} {
		ctx := adminCtx()
		if bc.scoped {
			ctx = scoped
		}
		b.Run(bc.name, func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				rr := httptest.NewRecorder()
				mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, bc.path, nil).WithContext(ctx))
				if rr.Code != http.StatusOK {
					b.Fatalf("status %d: %s", rr.Code, rr.Body)
				}
			}
		})
	}
}
