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
	oldTrouble, oldFile, oldAsk := edgeHealthExcludesTrouble, edgeHealthExcludesFile, edgeHealthGeoAsk
	t.Cleanup(func() {
		edgeHealthExcludesTrouble, edgeHealthExcludesFile, edgeHealthGeoAsk = oldTrouble, oldFile, oldAsk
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
	same := on + `{"since":1,"neither":640,"all":3,"rules":4}}`
	set(same)
	want("the same", "ok", "6 WAF excludes and says the same as the edge's Lua: 7 requests with something excluded, 640 with nothing")
	set(on + `{"differ":2,"differ_at":1799999000}}`)
	want("they differ", "warn", "differed on 2 requests")
	set(on + `{"neither":64,"differ":2,"differ_at":1799000000}}`)
	want("they did, days ago", "ok", "the same")
	set(on + `{"none":101,"none_at":1799999990}}`)
	want("no answers", "warn", "said nothing of 101")
	set(on + `{"failed":3}}`)
	want("a comparison that raises", "warn", "raised an error on 3")
	set(on + `{}}`)
	want("nothing yet", "ok", "nothing is compared")
	set(on + `{"behind":6400}}`)
	want("never the same list", "warn", "never had the same list of WAF excludes in 6400")
	set(on + `null}`)
	want("an older Lua", "ok", "before the comparison")
	set(same)
	file = webdet.EdgeWAFExcludes{Seq: 8, Written: at(1), Changed: at(5)}
	want("a change that is under way", "ok", "")
	file.Changed = at(50) // and the file is new each minute
	want("one that did not arrive", "warn", "cfm-edge has the WAF excludes 7 and the daemon wrote 8")
	file = webdet.EdgeWAFExcludes{Seq: 7, Written: at(600)}
	want("nothing written any more", "warn", "for 10 minutes")
	file.Written = at(-3600)
	want("a clock that went back", "warn", "time in the future")
	file = webdet.EdgeWAFExcludes{Seq: 7, Written: at(1), Left: 4}
	want("some that are not in it", "warn", "4 WAF excludes are not in the daemon's file")
	file, fileErr = fresh, errors.New("gone")
	want("no file", "warn", "not usable: gone")
	fileErr = nil
	file.Written = at(1)
	set(strings.Replace(same, fmt.Sprint(at(30)), fmt.Sprint(at(9000)), 1))
	want("a list that is not read any more", "warn", "has not read the daemon's WAF excludes for 149 minutes")
	file = fresh
	set(strings.Replace(same, `"trouble":null`, `"trouble":"Permission denied"`, 1))
	want("a file that is refused", "warn", "does not take the daemon's file of WAF excludes: Permission denied")
	set(strings.Replace(same, `"left_out":0`, `"left_out":1`, 1))
	want("a newer daemon's", "warn", "cannot read 1")
	set(strings.Replace(same, `"panics":0`, `"panics":4`, 1))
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
	want("one that is not saved", "warn", "lost if the daemon ends")
}
