package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgenative"
)

func TestNativeWAFExcludesFinding(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var (
		trouble error
		unread  bool
		fileErr error
		seq     = uint64(7)
		written = now.Unix() - 30
		st      edgenative.Stats
	)
	oldTrouble, oldFile, oldAsk := edgeHealthExcludesTrouble, edgeHealthExcludesFile, edgeHealthGeoAsk
	t.Cleanup(func() {
		edgeHealthExcludesTrouble, edgeHealthExcludesFile, edgeHealthGeoAsk = oldTrouble, oldFile, oldAsk
	})
	edgeHealthExcludesTrouble = func() (bool, error) { return unread, trouble }
	edgeHealthExcludesFile = func() (uint64, int64, error) { return seq, written, fileErr }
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
	const on = `{"native":{"v":1,"waf_excludes":{"state":"on","loaded":{"seq":7,"written":1,"at":2,"spare":false,"all":2,"critical":1,"rules":3,"left_out":0},"trouble":null,"panics":0}},"excludes_seen":`
	set(on + `{"since":1,"neither":640,"all":3,"rules":4}}`)
	want("the same", "ok", "6 WAF excludes and says the same as the edge's Lua: 7 requests with something excluded, 640 with nothing")
	set(on + `{"differ":2,"differ_at":1799999000}}`)
	want("they differ", "warn", "differed on 2 requests")
	set(on + `{"differ":2,"differ_at":1799000000}}`)
	want("they did, days ago", "ok", "")
	set(on + `{"none":101,"none_at":1799999990}}`)
	want("no answers", "warn", "said nothing of 101")
	set(on + `null}`)
	want("an older Lua", "ok", "before the comparison")
	seq = 8
	want("a change did not arrive", "warn", "cfm-edge has the WAF excludes 7 and the daemon wrote 8")
	written = now.Unix() - 5
	want("one that is under way", "ok", "")
	written, seq = now.Unix()-600, 7
	want("nothing written any more", "warn", "for 10 minutes")
	fileErr = errors.New("gone")
	want("no file", "warn", "not usable: gone")
	fileErr, written = nil, now.Unix()
	set(strings.Replace(on, `"left_out":0`, `"left_out":1`, 1) + `null}`)
	want("a newer daemon's", "warn", "cannot read 1")
	set(strings.Replace(on, `"panics":0`, `"panics":4`, 1) + `null}`)
	want("panics", "warn", "fell over on 4")
	set(`{"native":{"v":1,"waf_excludes":{"state":"on","loaded":null,"trouble":"No such file"}}}`)
	want("not loaded", "warn", "no list of WAF excludes loaded: No such file")
	set(`{"native":{"v":1,"waf_excludes":{"state":"off"}}}`)
	want("no directive", "warn", "does not have cfm_waf_excludes")
	set(`{"native":{"v":1}}`)
	want("an older cfm-edge", "ok", "the edge's Lua does")
	trouble = errors.New("x.json cannot be read")
	unread = true
	want("the daemon's own list", "critical", "x.json cannot be read")
	unread = false
	want("one that is not saved", "warn", "A restart of the daemon undoes it")
}
