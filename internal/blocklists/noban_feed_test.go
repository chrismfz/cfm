package blocklists

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cfm/internal/proxyipfilter"
)

func TestParseConfigNoBan(t *testing.T) {
	feeds, warnings, err := ParseConfigReport(strings.NewReader(
		"MYNOBAN|NOBAN|3600|0|https://example.org/ignore.txt\nother|noban|3600|0|https://example.org/x\n"))
	if err != nil || len(warnings) != 0 || len(feeds) != 2 {
		t.Fatalf("feeds %v warnings %q err %v", feeds, warnings, err)
	}
	for _, f := range feeds {
		if f.Type != TypeIgnore || f.Type.String() != "IGNORE" || f.Type.InNFT() {
			t.Errorf("%s: type %v", f.Name, f.Type)
		}
	}
	// IGNORE is the same type; any other word is still refused.
	feeds, warnings, _ = ParseConfigReport(strings.NewReader("X|IGNORE|3600|0|https://example.org/x\nY|SPARE|3600|0|https://example.org/y\n"))
	if len(feeds) != 1 || feeds[0].Type != TypeIgnore || len(warnings) != 1 || !strings.Contains(warnings[0], "IGNORE") {
		t.Errorf("feeds %v warnings %q", feeds, warnings)
	}
}

// noBanServer serves body, or 503 while down.
func noBanServer(t *testing.T, body string) (*httptest.Server, *atomic.Bool) {
	var down atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	return ts, &down
}

func startNoBan(t *testing.T, dir string, applied *atomic.Int32) *Manager {
	m := NewManager(applierFunc(func(context.Context, Feed, *FetchResult) error {
		applied.Add(1)
		return nil
	}))
	m.SetNoBanDir(dir)
	m.Start(context.Background())
	t.Cleanup(m.Stop)
	return m
}

// An IGNORE feed never reaches nft. Its last good copy answers after a restart
// with cfm-web down, only for the same source, and goes with the feed.
func TestNoBanFeedLifecycle(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	ts, down := noBanServer(t, "192.0.2.10\n2001:db8::/32\n")
	dir := t.TempDir()
	var applied atomic.Int32
	feed := Feed{Name: "MYNOBAN", Type: TypeIgnore, URL: ts.URL + "/ignore.txt", Interval: time.Hour}
	listed := func() bool { return proxyipfilter.NoBan("192.0.2.10") != nil }

	m := startNoBan(t, dir, &applied)
	m.Reload([]Feed{feed})
	waitFor(t, func() bool { return listed() && proxyipfilter.NoBan("2001:db8::5") != nil })
	path := noBanPath(dir, feed.Name)
	waitFor(t, func() bool { _, err := os.Stat(path); return err == nil })
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if got := NFTFeedNames([]Feed{feed, {Name: "MYALLOW", Type: TypeAllow}}); !reflect.DeepEqual(got, []string{"MYALLOW"}) {
		t.Errorf("NFTFeedNames = %v", got)
	}
	m.Stop()

	// Restart, cfm-web down.
	down.Store(true)
	proxyipfilter.ResetForTest()
	m2 := startNoBan(t, dir, &applied)
	m2.Reload([]Feed{feed})
	waitFor(t, func() bool { st := m2.Status(); return len(st) == 1 && st[0].LastHTTP == 503 })
	if !listed() {
		t.Fatal("a restart with cfm-web down lost the IGNORE list")
	}
	m2.Stop()

	// The same name from another source does not take the old copy.
	proxyipfilter.ResetForTest()
	other := feed
	other.URL = ts.URL + "/other.txt"
	m3 := startNoBan(t, dir, &applied)
	m3.Reload([]Feed{other})
	waitFor(t, func() bool { st := m3.Status(); return len(st) == 1 && st[0].LastHTTP == 503 })
	if listed() {
		t.Fatal("a copy of another URL was used")
	}

	// Removing the feed removes the copy.
	m3.Reload(nil)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("the removed feed's copy is still there (%v)", err)
	}
	if applied.Load() != 0 {
		t.Fatalf("an IGNORE feed was applied to nft %d times", applied.Load())
	}
}

// A copy that is not JSON is ignored (logged): the fetch replaces it.
func TestNoBanUnreadableCopy(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	ts, _ := noBanServer(t, "192.0.2.10\n")
	dir := t.TempDir()
	if err := os.WriteFile(noBanPath(dir, "N"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	var applied atomic.Int32
	m := startNoBan(t, dir, &applied)
	m.Reload([]Feed{{Name: "N", Type: TypeIgnore, URL: ts.URL, Interval: time.Hour}})
	waitFor(t, func() bool { return proxyipfilter.NoBan("192.0.2.10") != nil })
}

// MYALLOW|ALLOW edited to NOBAN, and back: the runner restarts with the new
// type at once, or the old one would go on writing the allow sets.
func TestReloadRestartsAFeedThatTurnsNoBan(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	ts, _ := noBanServer(t, "192.0.2.10\n")
	var applied atomic.Int32
	m := startNoBan(t, t.TempDir(), &applied)
	at := func(typ ListType) { m.Reload([]Feed{{Name: "L", Type: typ, URL: ts.URL, Interval: time.Hour}}) }

	at(TypeAllow)
	waitFor(t, func() bool { return proxyipfilter.Allows("192.0.2.10") != nil })
	at(TypeIgnore)
	waitFor(t, func() bool { return proxyipfilter.NoBan("192.0.2.10") != nil })
	if proxyipfilter.Allows("192.0.2.10") != nil {
		t.Error("still an allow source")
	}
	at(TypeChallenge)
	waitFor(t, func() bool { return len(proxyipfilter.CheckChallenge("192.0.2.10").Lists) == 1 })
	if proxyipfilter.NoBan("192.0.2.10") != nil {
		t.Error("still an IGNORE source")
	}
	at(TypeAllow)
	waitFor(t, func() bool { return proxyipfilter.Allows("192.0.2.10") != nil })
}

// An answer with no address (a maintenance page) keeps the list and its copy;
// a network wide enough to end every ban is skipped.
func TestNoBanEmptyAnswerAndWideNetworks(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	var body atomic.Value
	body.Store("0.0.0.0/0\n10.0.0.0/7\n192.0.2.10\n")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	t.Cleanup(ts.Close)
	dir := t.TempDir()
	var applied atomic.Int32
	m := startNoBan(t, dir, &applied)
	feed := Feed{Name: "MYNOBAN", Type: TypeIgnore, URL: ts.URL + "/ignore.txt", Interval: 20 * time.Millisecond}
	m.Reload([]Feed{feed})
	waitFor(t, func() bool { return proxyipfilter.NoBan("192.0.2.10") != nil })
	if proxyipfilter.NoBan("8.8.8.8") != nil || proxyipfilter.NoBan("10.1.1.1") != nil {
		t.Fatal("a network wider than /8 was taken")
	}
	body.Store("<html>maintenance</html>")
	waitFor(t, func() bool { st := m.Status(); return len(st) == 1 && strings.Contains(st[0].LastErr, "stay in force") })
	if proxyipfilter.NoBan("192.0.2.10") == nil {
		t.Fatal("an empty answer dropped the list")
	}
	if c, ok := readNoBan(dir, feed); !ok || len(c.V4) != 1 {
		t.Fatalf("the copy: %+v %v", c, ok)
	}
}

// At the start the copies answer before any feed runs, and one whose line was
// removed while the daemon was down is deleted.
func TestPreloadNoBan(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	dir := t.TempDir()
	m := NewManager(nil)
	m.SetNoBanDir(dir)
	kept, gone := Feed{Name: "A", Type: TypeIgnore, URL: "u"}, Feed{Name: "B", Type: TypeIgnore, URL: "u"}
	m.saveNoBanLocked(kept, &FetchResult{V4: []string{"192.0.2.10"}})
	m.saveNoBanLocked(gone, &FetchResult{V4: []string{"192.0.2.11"}})
	PreloadNoBan(dir, []Feed{kept, {Name: "B", Type: TypeAllow, URL: "u"}})
	if proxyipfilter.NoBan("192.0.2.10") == nil || proxyipfilter.NoBan("192.0.2.11") != nil {
		t.Fatal("preload")
	}
	if _, ok := readNoBan(dir, gone); ok {
		t.Fatal("the copy of a feed that is gone is still there")
	}
}

// An ALLOW feed's nft write that ends after the feed became NOBAN is pruned
// again: it had just put the accept back.
func TestLateAllowApplyIsPruned(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	ts, _ := noBanServer(t, "192.0.2.10\n")
	started, release := make(chan struct{}), make(chan struct{})
	m := NewManager(applierFunc(func(context.Context, Feed, *FetchResult) error {
		close(started)
		<-release
		return nil
	}))
	pruned := make(chan []string, 4)
	m.SetLatePrune(func(active []string) error { pruned <- active; return nil })
	m.Start(context.Background())
	t.Cleanup(m.Stop)
	f := Feed{Name: "MYALLOW", Type: TypeAllow, URL: ts.URL, Interval: time.Hour}
	m.Reload([]Feed{f})
	<-started
	f.Type = TypeIgnore
	m.Reload([]Feed{f})
	close(release)
	select {
	case got := <-pruned:
		if len(got) != 0 {
			t.Fatalf("pruned to %v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no prune after the late apply")
	}
}
