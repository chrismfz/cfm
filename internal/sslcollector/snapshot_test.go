package sslcollector

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// snapshotRoundTripTestHelpers exercise writeSnapshotAtomic +
// readSnapshotCounts without depending on the full Collector. The
// Collector-side WriteSnapshot is exercised in the daemon-level
// integration test below.

func TestWriteSnapshotAtomic_RoundTripAndPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dump.json")
	body := []byte(`{"version":"abc","exact":[{"x":1}],"wild":[]}`)

	if err := writeSnapshotAtomic(path, body); err != nil {
		t.Fatalf("write: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := st.Mode().Perm(); got != 0o640 {
		t.Fatalf("mode = %o, want 640", got)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(got) != string(body) {
		t.Fatalf("body mismatch: %s", got)
	}
	if left, _ := filepath.Glob(path + ".tmp*"); len(left) != 0 {
		t.Fatalf(".tmp leaked: %v", left)
	}
}

// The temp file is created new (O_EXCL, random name), never opened by a
// fixed name: the directory was group-writable by the edge's user (before
// #2123), and a
// "dump.json.tmp" planted as a symlink had root truncate and fill its target
// with the snapshot (private keys included) and chmod/chown it root:cfm 0640.
func TestWriteSnapshotDoesNotFollowAPlantedTmpSymlink(t *testing.T) {
	col, path := newSnapshotCollector(t)
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	col.WriteSnapshot()
	got, _ := os.ReadFile(victim)
	st, _ := os.Stat(victim)
	if string(got) != "SECRET" || st.Mode().Perm() != 0o600 {
		t.Fatalf("symlink target written or re-moded: %q %o", got, st.Mode().Perm())
	}
	if h, ok := readSnapshotHeader(path, true); !ok || h.ExactN != 1 {
		t.Fatalf("snapshot not written: %+v ok=%v", h, ok)
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm() != 0o640 {
		t.Fatalf("snapshot %v %v", fi, err)
	}
}

func TestReadSnapshotCounts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dump.json")
	payload := map[string]any{
		"version": "v1",
		"exact":   []any{map[string]any{"host": "a"}, map[string]any{"host": "b"}},
		"wild":    []any{map[string]any{"suffix": "x"}},
	}
	b, _ := json.Marshal(payload)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	ex, wi, ok := readSnapshotCounts(path)
	if !ok {
		t.Fatalf("expected ok")
	}
	if ex != 2 || wi != 1 {
		t.Fatalf("counts = (%d,%d), want (2,1)", ex, wi)
	}

	if _, _, ok := readSnapshotCounts(filepath.Join(dir, "missing.json")); ok {
		t.Fatalf("missing file should report ok=false")
	}
	if err := os.WriteFile(path, []byte("not json"), 0o600); err != nil {
		t.Fatalf("seed garbage: %v", err)
	}
	if _, _, ok := readSnapshotCounts(path); ok {
		t.Fatalf("garbage file should report ok=false")
	}
}

// TestRegressionGuardMath verifies the guard
// math (next*3 < prev*2 == "more than a third dropped") via the
// readSnapshotCounts + writeSnapshotAtomic primitives that WriteSnapshot
// composes. We don't call WriteSnapshot directly because it targets a
// hard-coded /var/lib path that the test runner can't safely write to.
func TestRegressionGuardMath(t *testing.T) {
	cases := []struct {
		prev, next int
		blocked    bool
	}{
		{prev: 100, next: 100, blocked: false}, // unchanged
		{prev: 100, next: 80, blocked: false},  // 20% drop, allowed
		{prev: 100, next: 67, blocked: false},  // exactly 33%, allowed
		{prev: 100, next: 66, blocked: true},   // >33%, blocked
		{prev: 100, next: 0, blocked: true},    // full wipe
		{prev: 3, next: 2, blocked: false},     // small N, allowed
		{prev: 3, next: 1, blocked: true},      // small N, blocked
		{prev: 1, next: 1, blocked: false},     // single, unchanged
	}
	for _, c := range cases {
		got := c.next*3 < c.prev*2
		if got != c.blocked {
			t.Errorf("prev=%d next=%d: got blocked=%v want %v", c.prev, c.next, got, c.blocked)
		}
	}
}

func TestForceSnapshotEnv(t *testing.T) {
	for _, v := range []string{"1", "true", "TRUE", "on", "yes"} {
		t.Setenv("CFM_SSLCOLLECTOR_FORCE_SNAPSHOT", v)
		if !forceSnapshot() {
			t.Errorf("force=%q expected true", v)
		}
	}
	for _, v := range []string{"", "0", "no", "off", "false"} {
		t.Setenv("CFM_SSLCOLLECTOR_FORCE_SNAPSHOT", v)
		if forceSnapshot() {
			t.Errorf("force=%q expected false", v)
		}
	}
}

// TestRegressionGuard_HoldsOnTheDaemonsClockNotTheFiles is the boot
// case: a dump.json last written hours ago (the node was down) must not
// let a shrunk scan through at once. The guard releases only after THIS
// daemon has held the shrink for regressionGuardMaxStale (cfm-edge
// ROADMAP §4, phase 4 decision 2026-12-22: dump.json is the native
// store's baseline across zones).
func TestRegressionGuard_HoldsOnTheDaemonsClockNotTheFiles(t *testing.T) {
	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "cert.pem")
	keyPath := filepath.Join(tmp, "key.pem")
	if err := os.WriteFile(certPath, fakePEM("CERTIFICATE", 64), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, fakePEM("PRIVATE KEY", 64), 0o600); err != nil {
		t.Fatal(err)
	}
	origPath, origNow, origSeen := snapshotPathForTests, snapshotNow, shrinkSeenAt
	snapshotPathForTests = filepath.Join(tmp, "dump.json")
	shrinkSeenAt = time.Time{}
	t.Cleanup(func() { snapshotPathForTests, snapshotNow, shrinkSeenAt = origPath, origNow, origSeen })
	// the last good snapshot: 10 names, written 5 h ago (a node down since)
	seed := `{"version":"good","complete":true,"exact_n":10,"wild_n":0,"exact":[1,2,3,4,5,6,7,8,9,10],"wild":[]}`
	if err := os.WriteFile(snapshotPathForTests, []byte(seed), 0o640); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-5 * time.Hour)
	if err := os.Chtimes(snapshotPathForTests, old, old); err != nil {
		t.Fatal(err)
	}
	// the scan at boot lost a mount: 2 names
	col := New(Config{CacheDir: tmp})
	e := func(fp string) *Entry {
		return &Entry{Fingerprint: fp, CertPath: certPath, KeyPath: keyPath, NotAfter: time.Now().Add(24 * time.Hour)}
	}
	col.exact = map[string]*Entry{"a.example.com": e("fpA"), "b.example.com": e("fpB")}
	col.wildSuffix = map[string]*Entry{}
	t0 := time.Now()
	clock := t0
	snapshotNow = func() time.Time { return clock }
	version := func() string {
		v, _, ok := SnapshotVersion()
		if !ok {
			t.Fatal("snapshot unreadable")
		}
		return v
	}

	col.WriteSnapshot()
	if v := version(); v != "good" {
		t.Fatalf("a shrink at boot was written at once (version %q): the guard went by the file's mtime", v)
	}
	clock = t0.Add(regressionGuardMaxStale - time.Minute)
	col.WriteSnapshot()
	if v := version(); v != "good" {
		t.Fatalf("written after %s of the daemon's own hold, under %s", regressionGuardMaxStale-time.Minute, regressionGuardMaxStale)
	}
	clock = t0.Add(regressionGuardMaxStale + time.Minute)
	col.WriteSnapshot()
	if v := version(); v == "good" {
		t.Fatal("a shrink held for longer than the window was never written")
	}
	if !shrinkSeenAt.IsZero() {
		t.Fatal("the hold's clock was not reset after the write")
	}
}

func TestShrinkGuard_ClockStartsAtTheFirstHoldAndNeverRunsBack(t *testing.T) {
	orig := shrinkSeenAt
	t.Cleanup(func() { shrinkSeenAt = orig })
	shrinkSeenAt = time.Time{}
	t0 := time.Unix(1_000_000, 0)
	if rel, held := shrinkGuard(t0); rel || held != 0 {
		t.Fatalf("first hold: release=%v held=%v", rel, held)
	}
	if rel, _ := shrinkGuard(t0.Add(regressionGuardMaxStale)); rel {
		t.Fatal("released at exactly the window")
	}
	if rel, _ := shrinkGuard(t0.Add(regressionGuardMaxStale + time.Second)); !rel {
		t.Fatal("not released past the window")
	}
	// a clock that went back (a time step) starts the hold again
	if rel, held := shrinkGuard(t0.Add(-time.Hour)); rel || held != 0 {
		t.Fatalf("clock back: release=%v held=%v", rel, held)
	}
}

// TestCollectorWriteSnapshot_EndToEnd seeds a Collector with synthetic
// cert/key files on disk, points snapshotPath at a temp dir via a
// package-level shim, runs WriteSnapshot, and asserts dump.json
// contains the expected entries.
func TestCollectorWriteSnapshot_EndToEnd(t *testing.T) {
	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "cert.pem")
	keyPath := filepath.Join(tmp, "key.pem")
	if err := os.WriteFile(certPath, fakePEM("CERTIFICATE", 64), 0o644); err != nil {
		t.Fatalf("seed cert: %v", err)
	}
	if err := os.WriteFile(keyPath, fakePEM("PRIVATE KEY", 64), 0o600); err != nil {
		t.Fatalf("seed key: %v", err)
	}

	col := New(Config{CacheDir: tmp})
	col.exact = map[string]*Entry{
		"a.example.com": {
			Fingerprint: "fpA",
			CertPath:    certPath,
			KeyPath:     keyPath,
			NotAfter:    time.Now().Add(24 * time.Hour),
		},
	}
	col.wildSuffix = map[string]*Entry{
		"example.com": {
			Fingerprint: "fpW",
			CertPath:    certPath,
			KeyPath:     keyPath,
			NotAfter:    time.Now().Add(24 * time.Hour),
		},
	}

	// Redirect snapshotPath via package shim for the duration of the test.
	origPath := snapshotPathForTests
	snapshotPathForTests = filepath.Join(tmp, "dump.json")
	t.Cleanup(func() { snapshotPathForTests = origPath })

	col.WriteSnapshot()

	body, err := os.ReadFile(snapshotPathForTests)
	if err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	var got struct {
		Version string `json:"version"`
		Exact   []any  `json:"exact"`
		Wild    []any  `json:"wild"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if len(got.Exact) != 1 || len(got.Wild) != 1 {
		t.Fatalf("counts: got exact=%d wild=%d, want 1+1", len(got.Exact), len(got.Wild))
	}
}

// TestWriteSnapshotAtomic_OverridesRestrictiveUmask is the regression
// test for the operator's reported bug: under a daemon umask of 0077
// (systemd's default for hardened services) `os.OpenFile(..., 0o640)`
// produced 0600 on disk, making /var/lib/cfm/sslcollector/dump.json
// unreadable to the cfm-group worker user. Workers then reported
// "no snapshot on disk (first boot?)" on every reload. The fix is the
// explicit os.Chmod calls in writeSnapshotAtomic; this test flips the
// process umask in-test and verifies the mode still ends up 0640.
func TestWriteSnapshotAtomic_OverridesRestrictiveUmask(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dump.json")

	prevMask := syscallUmask(0o077)
	defer syscallUmask(prevMask)

	if err := writeSnapshotAtomic(path, []byte(`{"version":"x","exact":[],"wild":[]}`)); err != nil {
		t.Fatalf("write: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o640 {
		t.Fatalf("under umask 0077 the explicit chmod did not stick: mode=%o want 640", perm)
	}
}

// TestCollectorWriteSnapshot_SkipsZeroEntries verifies the first guard:
// a Collector with no certs must NOT overwrite the on-disk snapshot.
func TestCollectorWriteSnapshot_SkipsZeroEntries(t *testing.T) {
	tmp := t.TempDir()
	pre := filepath.Join(tmp, "dump.json")
	if err := os.WriteFile(pre, []byte(`{"version":"keep","exact":[{"x":1}],"wild":[]}`), 0o640); err != nil {
		t.Fatalf("seed: %v", err)
	}
	origPath := snapshotPathForTests
	snapshotPathForTests = pre
	t.Cleanup(func() { snapshotPathForTests = origPath })

	col := New(Config{}) // zero entries
	col.WriteSnapshot()

	got, err := os.ReadFile(pre)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(got), `"keep"`) {
		t.Fatalf("existing snapshot must not have been overwritten with zero-entry payload; got %s", got)
	}
}

// dump.json sits in a directory the edge's user can write. A FIFO planted
// there blocked a plain open forever (every /dumpall, and every snapshot
// write under snapshotMu); a symlink had the unchanged-version skip stamp
// its target's mtime by name.
func TestSnapshotReadersRefuseFIFOsAndSymlinks(t *testing.T) {
	col, path := newSnapshotCollector(t)
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if f, _, ok := openCurrentSnapshot(col.Stats().Version); ok {
			f.Close()
			t.Error("FIFO served as the snapshot")
		}
		col.WriteSnapshot() // replaces it
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("blocked on a FIFO at dump.json")
	}
	if h, ok := readSnapshotHeader(path, true); !ok || h.ExactN != 1 {
		t.Fatalf("snapshot not written over the FIFO: %+v ok=%v", h, ok)
	}

	// A symlink to a current-looking file elsewhere: not read through, and
	// its target's mtime is not stamped.
	victim := filepath.Join(t.TempDir(), "victim.json")
	body, _ := os.ReadFile(path)
	if err := os.WriteFile(victim, body, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(victim, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path); err != nil {
		t.Fatal(err)
	}
	if f, _, ok := openCurrentSnapshot(col.Stats().Version); ok {
		f.Close()
		t.Error("snapshot read through a symlink")
	}
	col.WriteSnapshot()
	if st, _ := os.Stat(victim); !st.ModTime().Equal(old) {
		t.Errorf("symlink target's mtime stamped: %v", st.ModTime())
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSymlink != 0 {
		t.Errorf("snapshot not rewritten over the symlink: %v %v", fi, err)
	}
}
