package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgenative"
	webdet "cfm/internal/webdetector"
)

func TestNativeWAFExcludesFinding(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var (
		trouble error
		unread  bool
		fileErr error
		file    webdet.EdgeWAFExcludes
		st      edgenative.Stats
	)
	oldTrouble, oldFile, oldAsk, oldStart := edgeHealthExcludesTrouble, edgeHealthExcludesFile, edgeHealthGeoAsk, edgeHealthDaemonStart
	edgeHealthDaemonStart = now.Add(-time.Hour)
	t.Cleanup(func() {
		edgeHealthExcludesTrouble, edgeHealthExcludesFile, edgeHealthGeoAsk, edgeHealthDaemonStart = oldTrouble, oldFile, oldAsk, oldStart
	})
	edgeHealthExcludesTrouble = func() (bool, error) { return unread, trouble }
	edgeHealthExcludesFile = func() (webdet.EdgeWAFExcludes, error) { return file, fileErr }
	edgeHealthGeoAsk = func(context.Context, int) (edgenative.Stats, error) { return st, nil }
	set := func(text string) {
		t.Helper()
		st = edgenative.Stats{}
		if err := json.Unmarshal([]byte(text), &st); err != nil {
			t.Fatal(err)
		}
	}
	want := func(name, level, text string) {
		t.Helper()
		f := nativeWAFExcludesFinding(context.Background(), "cfm-edge", now, &severityTracker{})
		if f["severity"] != level || !strings.Contains(f["summary"].(string), text) {
			t.Errorf("%s: %v %q", name, f["severity"], f["summary"])
		}
	}
	at := func(ago int64) int64 { return now.Unix() - ago }
	fresh := webdet.EdgeWAFExcludes{Seq: 7, Written: at(30), Changed: at(3000)}
	file = fresh
	on := fmt.Sprintf(`{"native":{"v":1,"waf_excludes":{"state":"on","loaded":{"seq":7,"written":%d,"at":2,"spare":false,"all":2,"critical":1,"rules":3,"left_out":0},"trouble":null,"panics":0}},"excludes_seen":`, at(30))
	good := on + `{"by":"native","neither":640,"all":3,"rules":4}}`
	set(good)
	want("as it should be", "ok", "6 WAF excludes: 7 requests with something excluded, 640 with nothing")
	set(on + `{"by":"native"}}`)
	want("nobody came yet", "ok", "0 requests with something excluded, 0 with nothing")
	set(on + `{"by":"native","neither":64,"none":101,"none_at":1799999990}}`)
	want("no answer now and then", "warn", "did not say what is excluded for 101 requests")
	set(on + `{"by":"native","none":1,"failed":100,"none_at":1799999990}}`)
	want("never an answer", "critical", "answered none of 101 requests: every WAF rule runs")
	set(on + `{"by":"native","none":101,"none_at":1799990000}}`)
	want("no answers, hours ago", "ok", "6 WAF excludes")
	for _, seen := range []string{`{"since":1,"neither":640,"all":3,"rules":4,"differ":9}}`, `null}`} {
		set(on + seen)
		want("an older Lua", "ok", "an older Lua, which decides by a list of its own")
	}
	set(good)
	file = webdet.EdgeWAFExcludes{Seq: 8, Written: at(1), Changed: at(5)}
	want("a change that is under way", "ok", "")
	file.Changed = at(50) // and the file is new each minute
	want("one that did not arrive", "critical", "cfm-edge has the WAF excludes 7 and the daemon wrote 8: a change did not reach it: what was changed since then does not count")
	file = webdet.EdgeWAFExcludes{Seq: 7, Written: at(600)}
	want("nothing written any more", "critical", "for 10 minutes")
	edgeHealthDaemonStart = now.Add(-5 * time.Second)
	want("a daemon that was away and has just come", "ok", "6 WAF excludes")
	file.Written = at(1)
	set(strings.Replace(good, fmt.Sprint(at(30)), fmt.Sprint(at(600)), 1))
	want("and wrote it before the edge looked", "ok", "6 WAF excludes")
	edgeHealthDaemonStart = now.Add(-time.Hour)
	want("and an hour later", "critical", "has not read the daemon's WAF excludes for 9 minutes")
	set(good)
	file.Written = at(-3600)
	want("a clock that went back", "warn", "time in the future")
	file = webdet.EdgeWAFExcludes{Seq: 7, Written: at(1), Left: 4}
	want("some that are not in it", "warn", "4 WAF excludes do not count")
	file, fileErr = fresh, errors.New("gone")
	want("no file", "critical", "not usable: gone")
	fileErr = nil
	file.Written = at(1)
	set(strings.Replace(good, fmt.Sprint(at(30)), fmt.Sprint(at(9000)), 1))
	want("a list that is not read any more", "critical", "has not read the daemon's WAF excludes for 149 minutes")
	file = fresh
	set(strings.Replace(good, `"trouble":null`, `"trouble":"Permission denied"`, 1))
	want("a file that is refused", "critical", "does not take the daemon's file of WAF excludes: Permission denied")
	set(strings.Replace(good, `"left_out":0`, `"left_out":1`, 1))
	want("a newer daemon's", "warn", "1 WAF excludes do not count: this cfm-edge cannot read them")
	set(strings.Replace(good, `"panics":0`, `"panics":4`, 1))
	want("panics", "warn", "fell over on 4")
	for _, by := range []struct{ seen, level, text string }{
		{`{"by":"native"}`, "critical", ": every WAF rule runs on every site, also where one is excluded"},
		{`{"neither":3}`, "warn", "an older Lua, which decides by a list of its own"},
	} {
		set(`{"native":{"v":1,"waf_excludes":{"state":"on","loaded":null,"trouble":"No such file"}},"excludes_seen":` + by.seen + `}`)
		want("not loaded", by.level, "no list of WAF excludes: No such file")
		want("not loaded", by.level, by.text)
		set(`{"native":{"v":1,"waf_excludes":{"state":"off"}},"excludes_seen":` + by.seen + `}`)
		want("no directive", by.level, "does not have cfm_waf_excludes")
		set(`{"native":{"v":1,"waf_excludes":{"state":"failed"}},"excludes_seen":` + by.seen + `}`)
		want("not started", by.level, "did not start (state failed)")
		set(`{"native":{"v":1},"excludes_seen":` + by.seen + `}`)
		want("an older cfm-edge", by.level, "does not read the WAF's excludes")
	}
	trouble = errors.New("x.json cannot be read")
	unread = true
	want("the daemon's own list", "critical", "x.json cannot be read")
	unread = false
	want("one that is not saved", "warn", "lost if the daemon ends")
}
