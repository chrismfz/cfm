package apiserver

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestEdgeLuaFinding(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.Local)
	at := func(ago time.Duration) string { return now.Add(-ago).Format("2006/01/02 15:04:05") }
	const tail = `, client: 203.0.113.7, server: _, request: "POST / HTTP/2.0", host: "a.example"`
	passed := at(time.Minute) + ` [error] 77#77: *5 [lua] cfm.lua:342: log_ev(): [cfm] request_failure request_id=x client=203.0.113.7 host=a uri=/ policy=fail_open stack=/var/lib/cfm/lua/cfm.lua:1800: attempt to index a nil value` + tail
	dead := at(time.Minute) + ` [error] 77#77: *5 lua entry thread aborted: runtime error: /var/lib/cfm/lua/cfm.lua:1411: attempt` + tail
	for _, tc := range []struct {
		name   string
		status int
		own    bool
		err    error
		lines  []string
		logErr error
		sev    string
		says   string
	}{
		{"well", 200, true, nil, nil, nil, "ok", "failed on no request"},
		{"the store is not ready", 503, true, nil, nil, nil, "ok", ""},
		{"it does not load", 500, false, nil, []string{dead}, nil, "critical", "does not run: the edge's own /__ssl_debug is a 500"},
		{"it is not there", 404, false, nil, nil, nil, "critical", "is a 404"},
		{"it fails on visitors", 200, true, nil, []string{passed, passed, dead}, nil, "critical", "failed on 2 requests in the last hour (or since the log's rotation) (at cfm.lua:1800)"},
		{"the WAF fails on visitors", 200, true, nil, []string{at(time.Minute) + ` [error] 77#77: *5 [lua] cfm.lua:1706: [cfm] waf_error request_id=x client=203.0.113.7 host=a uri=/ err=/var/lib/cfm/lua/cfm_waf.lua:331: a fault` + tail}, nil, "critical", "the WAF failed on 1 requests"},
		{"the panel's fails", 200, true, nil, []string{at(time.Minute) + ` [error] 77#77: *5 [lua] cfm_panel.lua:1483: [cfm_panel] request_failure request_id=x` + tail}, nil, "warn", "cfm_panel.lua failed on 1 requests"},
		{"cfm-edge lacks a function", 200, true, nil, []string{at(time.Minute) + ` [error] 77#77: *5 [lua] cfm_tables.lua:71: native(): [cfm] native_missing what=tables: cfm-edge's` + tail}, nil, "warn", "does not find functions"},
		{"somebody else answers", 403, false, nil, nil, nil, "warn", "is a 403, not its answer"},
		{"another Lua stops", 200, true, nil, []string{dead}, nil, "warn", "stopped 1 times"},
		{"long ago", 200, true, nil, []string{strings.Replace(passed, at(time.Minute), at(2*time.Hour), 1)}, nil, "ok", ""},
		{"a client writes it", 200, true, nil, []string{
			at(time.Minute) + ` [error] 77#77: *5 open() "/x" failed (2: No such file or directory)` + tail + `, referrer: "[lua] a b [cfm] request_failure lua entry thread aborted: "`,
			at(time.Minute) + ` [warn] 77#77: *5 [lua] cfm.lua:1: [cfm] request_failure ` + tail}, nil, "ok", ""},
		{"no answer", 0, false, errors.New("connection refused"), nil, nil, "unknown", "connection refused"},
		{"no log", 200, true, nil, nil, errors.New("no log"), "unknown", "no log"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, s := edgeHealthLuaProbe, edgeHealthLuaScan
			t.Cleanup(func() { edgeHealthLuaProbe, edgeHealthLuaScan = p, s })
			edgeHealthLuaProbe = func(context.Context, int) (int, bool, error) { return tc.status, tc.own, tc.err }
			edgeHealthLuaScan = func(_ context.Context, words []string, _ string, _ int, fn func(string)) (string, int, error) {
				for _, l := range tc.lines {
					for _, w := range words {
						if strings.Contains(strings.ToLower(l), w) {
							fn(l)
							break
						}
					}
				}
				return "log", len(tc.lines), tc.logErr
			}
			var sev severityTracker
			f := edgeLuaFinding(context.Background(), "cfm-edge", now, &sev)
			if f["severity"] != tc.sev || !strings.Contains(f["summary"].(string), tc.says) {
				t.Fatalf("%v: %v\nwant %s, %q", f["severity"], f["summary"], tc.sev, tc.says)
			}
		})
	}
}
