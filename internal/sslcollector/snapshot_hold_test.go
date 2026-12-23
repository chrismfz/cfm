package sslcollector

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// holdWorld is a collector over real files, its snapshot in a temp dir, and
// a clock the test moves.
type holdWorld struct {
	t   *testing.T
	dir string
	col *Collector
	now time.Time
	all map[string]*Entry
}

func newHoldWorld(t *testing.T, n int) *holdWorld {
	t.Helper()
	w := &holdWorld{t: t, dir: t.TempDir(), now: time.Now(), all: map[string]*Entry{}}
	oPath, oNow, oHold := snapshotPathForTests, snapshotNow, snapshotHold
	t.Cleanup(func() { snapshotPathForTests, snapshotNow, snapshotHold = oPath, oNow, oHold })
	snapshotPathForTests = filepath.Join(w.dir, "dump.json")
	snapshotNow = func() time.Time { return w.now }
	snapshotHold = snapshotHoldState{}
	w.col = New(Config{CacheDir: w.dir})
	for i := 0; i < n; i++ {
		w.issue(name(i), "g1")
	}
	return w
}

func name(i int) string { return fmt.Sprintf("s%02d.example.gr", i) }

// issue makes (or renews) a site's pair.
func (w *holdWorld) issue(host, gen string) {
	w.t.Helper()
	cert, key := filepath.Join(w.dir, host+".crt"), filepath.Join(w.dir, host+".key")
	pem := func(typ string) []byte {
		return []byte(fmt.Sprintf("-----BEGIN %s-----\n%s\n-----END %s-----\n", typ, pemBody(host+gen), typ))
	}
	for p, b := range map[string][]byte{cert: pem("CERTIFICATE"), key: pem("PRIVATE KEY")} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			w.t.Fatal(err)
		}
	}
	w.all[host] = &Entry{Fingerprint: host + "-" + gen, CertPath: cert, KeyPath: key, NotAfter: w.now.Add(24 * time.Hour)}
}

func pemBody(s string) string {
	const hexd = "0123456789abcdef"
	var b strings.Builder
	for _, c := range []byte(s) {
		b.WriteByte(hexd[c>>4])
		b.WriteByte(hexd[c&15])
	}
	for b.Len()%4 != 0 {
		b.WriteByte('A')
	}
	return b.String()
}

// scan is a Refresh that found sites [from, to): the last n also as wildcards.
func (w *holdWorld) scan(from, to int) {
	w.t.Helper()
	exact := map[string]*Entry{}
	for i := from; i < to; i++ {
		exact[name(i)] = w.all[name(i)]
	}
	w.set(exact, nil)
}

func (w *holdWorld) set(exact, wild map[string]*Entry) {
	w.t.Helper()
	w.col.mu.Lock()
	w.col.exact, w.col.wildSuffix = exact, wild
	w.col.mu.Unlock()
	w.col.forgetStats()
	w.col.WriteSnapshot()
}

type dumpDoc struct {
	Version  string `json:"version"`
	Complete bool   `json:"complete"`
	ExactN   int    `json:"exact_n"`
	WildN    int    `json:"wild_n"`
	Exact    []struct {
		Host, Fingerprint string
		CertPEM           string `json:"cert_pem"`
	}
	Wild []struct{ Suffix, Fingerprint string }
}

func (w *holdWorld) read() (dumpDoc, map[string]string) {
	w.t.Helper()
	b, err := os.ReadFile(snapshotPathForTests)
	if err != nil {
		w.t.Fatal(err)
	}
	var d dumpDoc
	if err := json.Unmarshal(b, &d); err != nil {
		w.t.Fatalf("%v", err)
	}
	if d.ExactN != len(d.Exact) || d.WildN != len(d.Wild) {
		w.t.Fatalf("header counts %d+%d, entries %d+%d", d.ExactN, d.WildN, len(d.Exact), len(d.Wild))
	}
	// the manifest and its blob are bound to this very file, at its version
	f, err := os.Open(snapshotPathForTests)
	if err != nil {
		w.t.Fatal(err)
	}
	defer f.Close()
	if !manifestBound(f, snapshotPathForTests, d.Version) {
		w.t.Fatalf("the manifest is not bound to the file (version %q)", d.Version)
	}
	blob, _ := os.ReadFile(filepath.Join(w.dir, blobName))
	if !strings.Contains(string(blob), d.Version) {
		w.t.Fatalf("the blob does not carry the file's version %q", d.Version)
	}
	got := map[string]string{}
	for _, e := range d.Exact {
		got[e.Host] = e.Fingerprint
	}
	for _, e := range d.Wild {
		got["*."+e.Suffix] = e.Fingerprint
	}
	return d, got
}

// want: the file holds exactly the sites [0, n), held or not.
func (w *holdWorld) want(step string, n int, held bool) {
	w.t.Helper()
	d, got := w.read()
	if len(got) != n {
		w.t.Fatalf("%s: %d names, want %d (%v)", step, len(got), n, got)
	}
	for i := 0; i < n; i++ {
		if got[name(i)] == "" {
			w.t.Fatalf("%s: %s is missing", step, name(i))
		}
	}
	if IsHeldVersion(d.Version) != held || (d.Version == w.col.Stats().Version) == held {
		w.t.Fatalf("%s: version %q (index %q), want held=%v", step, d.Version, w.col.Stats().Version, held)
	}
	if !d.Complete {
		w.t.Fatalf("%s: not complete", step)
	}
}

// A boot after downtime with a mount missing: the file is hours old, which
// must not matter. The lost names stay, and the mount's return ends it.
func TestSnapshotHold_BootWithALostMount(t *testing.T) {
	w := newHoldWorld(t, 10)
	w.scan(0, 10)
	w.want("before", 10, false)
	old := time.Now().Add(-5 * time.Hour)
	if err := os.Chtimes(snapshotPathForTests, old, old); err != nil {
		t.Fatal(err)
	}
	snapshotHold = snapshotHoldState{} // a new daemon
	w.scan(0, 2)
	w.want("boot scan", 10, true)
	w.now = w.now.Add(59 * time.Minute)
	w.scan(0, 2)
	w.want("59 min", 10, true)
	w.scan(0, 10)
	w.want("the mount is back", 10, false)
	if len(snapshotHold.missing) != 0 {
		t.Fatal("the hold did not end")
	}
	// lost again: a whole hour again, not the rest of the first one
	w.now = w.now.Add(2 * time.Minute)
	w.scan(0, 2)
	w.want("lost again", 10, true)
}

// What the guard is for as much as the rest: renewals and new sites reach
// the file while names are held, also when the daemon restarts all the time.
func TestSnapshotHold_RenewalsAndNewSitesGoThrough(t *testing.T) {
	w := newHoldWorld(t, 12)
	w.scan(0, 10)
	w.scan(0, 2)
	for i := 0; i < 4; i++ {
		snapshotHold = snapshotHoldState{} // a restart
		w.now = w.now.Add(50 * time.Minute)
		gen := fmt.Sprintf("g%d", i+2)
		w.issue(name(0), gen)
		w.set(map[string]*Entry{name(0): w.all[name(0)], name(1): w.all[name(1)], name(11): w.all[name(11)]}, nil)
		_, got := w.read()
		if got[name(0)] != name(0)+"-"+gen {
			t.Fatalf("restart %d: the renewal did not reach the file: %q", i, got[name(0)])
		}
		if got[name(11)] == "" || got[name(9)] == "" || len(got) != 11 {
			t.Fatalf("restart %d: names %v", i, got)
		}
	}
}

func TestSnapshotHold_ARealRemovalGoesAfterTheHold(t *testing.T) {
	w := newHoldWorld(t, 10)
	w.scan(0, 10)
	w.scan(0, 4)
	w.want("removed", 10, true)
	// nothing changed: not rebuilt
	before, _ := os.Stat(snapshotPathForTests)
	w.now = w.now.Add(30 * time.Minute)
	w.scan(0, 4)
	if after, _ := os.Stat(snapshotPathForTests); !os.SameFile(before, after) {
		t.Fatal("the same held file was written again")
	}
	w.now = w.now.Add(31 * time.Minute)
	w.scan(0, 4)
	w.want("after an hour", 4, false)
}

// Each name has its own hour: a mount lost in the 59th minute of a real
// removal's hold is not dropped with it.
func TestSnapshotHold_ALaterLossHasItsOwnHour(t *testing.T) {
	w := newHoldWorld(t, 20)
	w.scan(0, 20)
	w.scan(0, 10)
	w.now = w.now.Add(59 * time.Minute)
	w.scan(0, 8) // a loss of under a third joins a running hold too
	w.want("both held", 20, true)
	w.now = w.now.Add(2 * time.Minute)
	w.scan(0, 8)
	w.want("the removal is due, the later loss is not", 10, true)
	w.now = w.now.Add(59 * time.Minute)
	w.scan(0, 8)
	w.want("all due", 8, false)
}

// A mount half back: what is still missing is under a third of the file
// now, and must keep its hour all the same.
func TestSnapshotHold_APartialReturnKeepsTheRest(t *testing.T) {
	w := newHoldWorld(t, 10)
	w.scan(0, 10)
	w.scan(0, 5)
	w.want("lost", 10, true)
	w.now = w.now.Add(10 * time.Minute)
	w.scan(0, 8)
	w.want("half back", 10, true)
	w.now = w.now.Add(51 * time.Minute)
	w.scan(0, 8)
	w.want("the rest is due", 8, false)
}

// A restart while few names are still missing: the file says a hold runs.
func TestSnapshotHold_ARestartKeepsASmallRemainder(t *testing.T) {
	w := newHoldWorld(t, 10)
	w.scan(0, 10)
	w.scan(0, 5)
	w.scan(0, 8)
	snapshotHold = snapshotHoldState{}
	w.now = w.now.Add(5 * time.Minute)
	w.scan(0, 8)
	w.want("restarted", 10, true)
	w.now = w.now.Add(61 * time.Minute)
	w.scan(0, 8)
	w.want("due", 8, false)
}

// Names gained do not hide names lost.
func TestSnapshotHold_CountsNamesLostNotTheTotal(t *testing.T) {
	w := newHoldWorld(t, 20)
	w.scan(0, 10)
	w.scan(10, 20)
	w.want("ten lost, ten gained", 20, true)
}

// A site moved under a wildcard, or whose old pair is expired, is not held:
// the edge looks the exact name up first.
func TestSnapshotHold_NotOverAValidWildcardNorExpired(t *testing.T) {
	w := newHoldWorld(t, 6)
	w.all[name(4)].NotAfter = w.now.Add(time.Minute)
	w.scan(0, 5)
	w.now = w.now.Add(2 * time.Minute)
	star := w.all[name(5)]
	w.set(map[string]*Entry{name(0): w.all[name(0)]}, map[string]*Entry{"example.gr": star})
	if _, got := w.read(); len(got) != 2 {
		t.Fatalf("held under a valid wildcard: %v", got)
	}
	for _, bad := range []func(){func() { star.SelfSigned = true }, func() { star.SelfSigned = false; star.NotAfter = w.now }} {
		star.NotAfter = w.now.Add(time.Hour)
		bad()
		snapshotHold = snapshotHoldState{}
		_ = os.Remove(snapshotPathForTests)
		w.scan(0, 5)
		w.set(map[string]*Entry{name(0): w.all[name(0)]}, map[string]*Entry{"example.gr": star})
		_, got := w.read()
		if len(got) != 5 || got[name(3)] == "" || got[name(4)] != "" {
			t.Fatalf("a wildcard no visitor can use let names go, or an expired pair was held: %v", got)
		}
	}
}

// Only a wildcard that is in the file, and that the edge looks up, covers a
// name.
func TestSnapshotHold_AWildcardThatIsNotInTheFileCoversNothing(t *testing.T) {
	w := newHoldWorld(t, 6)
	star := w.all[name(5)]
	w.scan(0, 5)
	if err := os.Remove(star.KeyPath); err != nil {
		t.Fatal(err)
	}
	w.set(map[string]*Entry{name(0): w.all[name(0)]}, map[string]*Entry{"example.gr": star})
	if _, got := w.read(); len(got) != 5 {
		t.Fatalf("let go for a wildcard whose key does not read: %v", got)
	}

	w = newHoldWorld(t, 3)
	w.set(map[string]*Entry{"a.local": w.all[name(0)], "b.local": w.all[name(1)]}, nil)
	w.set(map[string]*Entry{"c.gr": w.all[name(0)]}, map[string]*Entry{"local": w.all[name(2)]})
	if _, got := w.read(); got["a.local"] == "" || got["b.local"] == "" {
		t.Fatalf("let go for *.local, which the edge never looks up: %v", got)
	}
}

func TestSnapshotHold_SmallLossIsWrittenAtOnce(t *testing.T) {
	w := newHoldWorld(t, 9)
	w.scan(0, 9)
	w.scan(0, 6) // exactly a third
	w.want("a third", 6, false)
	w.scan(0, 3)
	w.want("a half", 6, true)
}

func TestSnapshotHold_WildcardsAndUnreadableFiles(t *testing.T) {
	w := newHoldWorld(t, 6)
	e := func(i int) *Entry { return w.all[name(i)] }
	exact := map[string]*Entry{name(0): e(0), name(1): e(1), name(2): e(2)}
	wild := map[string]*Entry{"w3.example": e(3), "w4.example": e(4), "w5.example": e(5)}
	w.set(exact, wild)
	// the wildcards' files do not read any more, though the scan saw them
	for i := 3; i < 6; i++ {
		if err := os.Remove(w.all[name(i)].KeyPath); err != nil {
			t.Fatal(err)
		}
	}
	e(0).Fingerprint = "changed" // another index version
	w.set(exact, wild)
	d, got := w.read()
	if len(got) != 6 || got["*.w4.example"] == "" || got[name(0)] != "changed" {
		t.Fatalf("got %v", got)
	}
	if d.Complete || !IsHeldVersion(d.Version) {
		t.Fatalf("index names left out make it incomplete: complete=%v version=%q", d.Complete, d.Version)
	}
}

func TestSnapshotHold_FailedWriteKeepsTheClocks(t *testing.T) {
	w := newHoldWorld(t, 10)
	w.scan(0, 10)
	w.scan(0, 2)
	w.now = w.now.Add(61 * time.Minute)
	good, err := os.ReadFile(snapshotPathForTests)
	if err != nil {
		t.Fatal(err)
	}
	// the due write fails: its directory cannot take a temp file
	o := snapshotPathForTests
	hold := snapshotHold
	if err := os.Rename(w.dir, w.dir+".x"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w.scan(0, 2)
	if len(snapshotHold.missing) != len(hold.missing) {
		t.Fatal("a failed write changed the hold")
	}
	_ = os.Remove(w.dir)
	if err := os.Rename(w.dir+".x", w.dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(o); string(b) != string(good) {
		t.Fatal("the file changed")
	}
	w.scan(0, 2)
	w.want("the next one drops them at once", 2, false)
}

func TestSnapshotHold_ForceAndACorruptFile(t *testing.T) {
	w := newHoldWorld(t, 10)
	w.scan(0, 10)
	w.scan(0, 2)
	t.Setenv("CFM_SSLCOLLECTOR_FORCE_SNAPSHOT", "1")
	w.scan(0, 2)
	w.want("forced", 2, false)
	t.Setenv("CFM_SSLCOLLECTOR_FORCE_SNAPSHOT", "")
	w.scan(0, 10)
	// counts readable, entries cut off: nothing to keep from, so written
	b, _ := os.ReadFile(snapshotPathForTests)
	if err := os.WriteFile(snapshotPathForTests, b[:len(b)/2], 0o640); err != nil {
		t.Fatal(err)
	}
	w.scan(0, 2)
	w.want("corrupt", 2, false)
}

// An empty scan never empties the file, nor starts a hold.
func TestSnapshotHold_EmptyScan(t *testing.T) {
	w := newHoldWorld(t, 10)
	w.scan(0, 10)
	before, _ := os.ReadFile(snapshotPathForTests)
	w.set(nil, nil)
	after, _ := os.ReadFile(snapshotPathForTests)
	if string(before) != string(after) || len(snapshotHold.missing) != 0 {
		t.Fatal("an empty scan touched the snapshot or started a hold")
	}
}

// The live /dumpall never streams a held file: its content is not the index's.
func TestSnapshotHold_NotStreamedAsTheIndex(t *testing.T) {
	w := newHoldWorld(t, 10)
	w.scan(0, 10)
	w.scan(0, 2)
	if f, _, ok := openCurrentSnapshot(w.col.Stats().Version); ok {
		_ = f.Close()
		t.Fatal("a held snapshot passed for the index's")
	}
}

// SnapshotReplaced moves with the file's version only.
func TestSnapshotReplaced(t *testing.T) {
	was := struct {
		v  string
		at time.Time
	}{snapshotReplaced.version, snapshotReplaced.at}
	t.Cleanup(func() { snapshotReplaced.version, snapshotReplaced.at = was.v, was.at })
	a, b := time.Unix(1000, 0), time.Unix(2000, 0)
	noteSnapshotReplaced("replaced-test-1", a)
	noteSnapshotReplaced("replaced-test-1", b)
	if !SnapshotReplaced().Equal(a) {
		t.Fatalf("moved without a new version: %v", SnapshotReplaced())
	}
	noteSnapshotReplaced("replaced-test-2", b)
	if !SnapshotReplaced().Equal(b) {
		t.Fatalf("did not move: %v", SnapshotReplaced())
	}
}
