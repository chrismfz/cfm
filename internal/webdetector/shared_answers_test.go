package webdetector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedAnswers(t *testing.T) {
	var c sharedAnswers
	var made atomic.Int32
	gate := make(chan struct{})
	slow := func() ([]byte, error) { made.Add(1); <-gate; return []byte("one"), nil }

	// Fifteen at once: one makes it.
	var wg sync.WaitGroup
	for range 15 {
		wg.Go(func() {
			if b, err := c.get("k", time.Minute, slow); err != nil || string(b) != "one" {
				t.Errorf("%q %v", b, err)
			}
		})
	}
	time.Sleep(50 * time.Millisecond)
	close(gate)
	wg.Wait()
	if n := made.Load(); n != 1 {
		t.Fatalf("made %d times", n)
	}
	// Another key is another answer.
	if b, _ := c.get("k2", time.Minute, func() ([]byte, error) { return []byte("two"), nil }); string(b) != "two" {
		t.Fatalf("k2: %q", b)
	}
	// An error is not kept.
	boom := errors.New("boom")
	if _, err := c.get("e", time.Minute, func() ([]byte, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if b, err := c.get("e", time.Minute, func() ([]byte, error) { return []byte("ok"), nil }); err != nil || string(b) != "ok" {
		t.Fatalf("%q %v", b, err)
	}
	// It expires, and is then not held either.
	if _, err := c.get("s", 20*time.Millisecond, func() ([]byte, error) { return []byte("old"), nil }); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	c.mu.Lock()
	_, held := c.kept["s"]
	c.mu.Unlock()
	if held {
		t.Fatal("an expired answer is still held")
	}
	if b, _ := c.get("s", time.Minute, func() ([]byte, error) { return []byte("new"), nil }); string(b) != "new" {
		t.Fatalf("after its ttl: %q", b)
	}
	// One too big to keep is still given, and the count of bytes stays right.
	c.mu.Lock()
	before := c.bytes
	c.mu.Unlock()
	if b, _ := c.get("big", time.Minute, func() ([]byte, error) { return make([]byte, sharedAnswersMaxBytes), nil }); len(b) != sharedAnswersMaxBytes {
		t.Fatal(len(b))
	}
	if c.bytes != before {
		t.Fatalf("bytes %d, want %d", c.bytes, before)
	}
}

func TestAnswerKeySeparatesScopes(t *testing.T) {
	set := func(hosts ...string) map[string]struct{} {
		m := map[string]struct{}{}
		for _, h := range hosts {
			m[h] = struct{}{}
		}
		return m
	}
	seen := map[string]string{}
	for name, scope := range map[string]map[string]struct{}{
		"admin": nil, "empty": set(), "blank": set(""), "a": set("a"), "b": set("b"), "a,b as two": set("a", "b"), "a,b as one": set("a,b"),
		"quoted": set(`a","b`), "null": set("null"), "nil": set("nil"),
		"byte ff": set("a\xff"), "byte fe": set("a\xfe"), "the replacement": set("a\ufffd"),
	} {
		key := answerKey("k", 0, scope, "q")
		if other, dup := seen[key]; dup {
			t.Errorf("%s and %s share the key %s", name, other, key)
		}
		seen[key] = name
	}
	one := answerKey("k", 0, set("x", "y", "z"), "q")
	for range 20 {
		if two := answerKey("k", 0, set("z", "y", "x"), "q"); one != two {
			t.Fatal("the same scope gives two keys")
		}
	}
}

// Many callers of different scopes ask the same URL at the same moment, again
// and again, of ONE engine: each gets its own vhosts' numbers and no more.
func TestWAFSummarySharedNeverAcrossScopes(t *testing.T) {
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.db"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Close()
	now := time.Now().Unix()
	for i, host := range []string{"a.example", "b.example", "b.example", "c.example", "c.example", "c.example", "c.example"} {
		hs.Append(HistoryEvent{TsUnix: now - int64(i) - 1, Type: "waf_trigger", Host: host, IP: "10.0.0.1", Mode: "block", Reason: "WAF_X",
			Payload: map[string]any{"uri": "/of-" + host, "site_modes": []string{"701:block"}}})
	}
	e := &Engine{history: hs}
	mux := http.NewServeMux()
	e.RegisterHTTP(mux)
	callers := []struct {
		name  string
		ctx   context.Context
		total int
		only  []string
	}{
		{"admin", adminCtx(), 7, []string{"a.example", "b.example", "c.example"}},
		{"a", scopedCtx("a.example"), 1, []string{"a.example"}},
		{"b", scopedCtx("b.example"), 2, []string{"b.example"}},
		{"a+b", scopedCtx("a.example", "b.example"), 3, []string{"a.example", "b.example"}},
		{"every vhost, scoped", scopedCtx("a.example", "b.example", "c.example"), 7, []string{"a.example", "b.example", "c.example"}},
		{"no vhost", scopedCtxNoVhosts(), 0, nil},
	}
	var wg sync.WaitGroup
	for range 20 {
		for _, c := range callers {
			for _, path := range []string{"/api/v1/waf/engine/summary?hours=24", "/api/v1/waf/engine/counts?hours=24"} {
				wg.Go(func() {
					rr := httptest.NewRecorder()
					// A ?vhosts= of the caller's own changes nothing either.
					mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path+"&vhosts=c.example", nil).WithContext(c.ctx))
					var out wafEngineSummary
					if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil || rr.Code != http.StatusOK {
						t.Errorf("%s: %d %v", c.name, rr.Code, err)
					}
					if out.TotalEvents != c.total || out.BlockedEvents != c.total {
						t.Errorf("%s %s: %d/%d events, want %d", c.name, path, out.TotalEvents, out.BlockedEvents, c.total)
					}
					for _, h := range []string{"a.example", "b.example", "c.example"} {
						if strings.Contains(rr.Body.String(), h) && !slices.Contains(c.only, h) {
							t.Errorf("%s %s: %s in its answer", c.name, path, h)
						}
					}
					if c.name != "admin" && strings.Contains(rr.Body.String(), "site_modes") {
						t.Errorf("%s: site_modes in a scoped answer", c.name)
					}
				})
			}
		}
	}
	wg.Wait()

	// Deleted events are gone from the next answer, within the ttl too.
	if _, err := hs.Truncate(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/waf/engine/summary?hours=24", "/api/v1/waf/engine/counts?hours=24"} {
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil).WithContext(adminCtx()))
		if !strings.Contains(rr.Body.String(), `"total_events":0,`) {
			t.Errorf("%s after a truncate: %s", path, rr.Body)
		}
	}
	// Nobody at all.
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/waf/engine/counts", nil))
	if rr.Code != http.StatusForbidden {
		t.Errorf("counts without an identity: %d", rr.Code)
	}
}

// A write goes through while a read is under way, and that read does not see it.
func TestHistoryReadHoldsUpNoWrite(t *testing.T) {
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.db"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Close()
	now := time.Now().Unix()
	ev := HistoryEvent{TsUnix: now - 5, Type: "waf_trigger", Host: "a.example", Mode: "block"}
	for range 3 {
		hs.Append(ev)
	}
	rows, pruned := 0, make(chan error, 1)
	err = hs.scanWAFEvents(now-60, now, nil, func(*wafRow) {
		if rows++; rows != 1 {
			return
		}
		// A prune waits for the read, and holds up no write while it does.
		go func() { _, err := hs.Prune(30); pruned <- err }()
		time.Sleep(50 * time.Millisecond)
		wrote := make(chan bool, 1)
		go func() { wrote <- hs.AppendChecked(ev) }()
		select {
		case ok := <-wrote:
			if !ok {
				t.Error("the write failed")
			}
		case <-time.After(3 * time.Second):
			t.Error("the write waits for the read")
		}
		select {
		case <-pruned:
			t.Error("the prune did not wait for the read")
		default:
		}
	})
	if err != nil || rows != 3 {
		t.Fatalf("%d rows, %v; want the 3 there were when it began", rows, err)
	}
	if err := <-pruned; err != nil {
		t.Fatal(err)
	}
	if n, _ := hs.CountWAFEventsSince(now - 60); n != 4 {
		t.Fatalf("%d events afterwards, want 4", n)
	}
	if _, err := hs.rdb.Exec(`DELETE FROM history_events`); err == nil {
		t.Fatal("the read side can write")
	}
}

// With more host names than the walk looks through, the scope is applied in Go.
func TestWAFScopeBeyondTheHostWalk(t *testing.T) {
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.db"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Close()
	now := time.Now().Unix()
	if _, err := hs.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?)
INSERT INTO history_events (ts_unix, event_type, host, ip, mode, reason, score, uniq_ip, rps, status_code, ttl_sec, payload_json)
SELECT ?, 'waf_trigger', 'r' || i || '.example', '', 'block', 'WAF_X', 0, 0, 0, 0, 0, '' FROM n`, maxScopeHostSpellings+5, now-10); err != nil {
		t.Fatal(err)
	}
	hs.Append(HistoryEvent{TsUnix: now - 5, Type: "waf_observe", Host: "R7.example", Status: 200})
	scope := map[string]struct{}{"r7.example": {}}
	total, blocked, err := hs.WAFEventCounts(now-60, now, scope)
	if err != nil || total != 2 || blocked != 1 {
		t.Fatalf("counts %d/%d %v, want 2/1", total, blocked, err)
	}
	n := 0
	if err := hs.scanWAFEvents(now-60, now, scope, func(r *wafRow) { n++ }); err != nil || n != 2 {
		t.Fatalf("%d rows %v, want 2", n, err)
	}
}

// A scope that has most of the window is read through the type index, a small
// one by host, and both answer what the whole window says of their hosts.
func TestWAFScopeOfMostOfTheNode(t *testing.T) {
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.db"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Close()
	fillWAFHistory(t, hs, 24_000) // as many rows of another type, over benchHosts vhosts
	now := time.Now().Unix()
	from := now - 24*3600
	var all []wafRow
	if err := hs.scanWAFEvents(from, now, nil, func(r *wafRow) { all = append(all, *r) }); err != nil || len(all) != 24_000 {
		t.Fatalf("%d rows, %v", len(all), err)
	}
	for _, c := range []struct {
		vhosts int
		byHost bool
	}{{2, true}, {benchHosts / 5, true}, {benchHosts * 9 / 10, false}, {benchHosts, false}} {
		scope := map[string]struct{}{}
		var hosts []string
		for i := range c.vhosts {
			scope[benchHost(i)] = struct{}{}
			hosts = append(hosts, benchHost(i))
		}
		if by, err := readByHost(hs.rdb, from, now, hosts); err != nil || by != c.byHost {
			t.Errorf("%d vhosts: by host %v (%v), want %v", c.vhosts, by, err, c.byHost)
		}
		var want, got []wafRow
		blocked := 0
		for _, r := range all {
			if vhostAllowed(r.Host, scope) {
				want = append(want, r)
				if wafRowBlocked(r.Mode, r.Status) {
					blocked++
				}
			}
		}
		if err := hs.scanWAFEvents(from, now, scope, func(r *wafRow) { got = append(got, *r) }); err != nil || !slices.Equal(got, want) {
			t.Errorf("%d vhosts: %d rows (%v), want %d, in the same order", c.vhosts, len(got), err, len(want))
		}
		if n, b, err := hs.WAFEventCounts(from, now, scope); err != nil || n != len(want) || b != blocked {
			t.Errorf("%d vhosts: counts %d/%d (%v), want %d/%d", c.vhosts, n, b, err, len(want), blocked)
		}
	}
}
