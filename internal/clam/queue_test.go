package clam

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func sized(t *testing.T, dir, name string, size int64) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(p, size); err != nil {
		t.Fatal(err)
	}
	return p
}

// Large files have their own queue and one worker: they never stand in the way of the small ones.
func TestTwoQueues(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(Config{Enabled: true, Network: "unix", Address: "/nonexistent", QueueSize: 2, PendingDir: dir})
	m.started = true // no workers
	for i := range largeQueue {
		if !m.Enqueue(Job{Path: sized(t, dir, fmt.Sprint("upload_l", i), largeFile+1), TempCopy: true}) {
			t.Fatal(i)
		}
	}
	if m.Room(largeFile+1) || m.Enqueue(Job{Path: sized(t, dir, "upload_more", largeFile+1)}) {
		t.Error("room for more large ones")
	}
	for i := range 2 {
		if !m.Room(1) || !m.Enqueue(Job{Path: sized(t, dir, fmt.Sprint("upload_s", i), 1), TempCopy: true}) {
			t.Error("a small one has to wait for the large")
		}
	}
	if m.Room(1) {
		t.Error("room for a third")
	}
	if n, c := m.QueueDepth(); n != largeQueue+2 || c != n {
		t.Errorf("%d of %d", n, c)
	}
	// the sweep leaves what is queued, however old, and takes the rest
	old := time.Now().Add(-time.Hour)
	for _, e := range []string{"upload_l0", "upload_s1", "upload_more"} {
		if err := os.Chtimes(filepath.Join(dir, e), old, old); err != nil {
			t.Fatal(err)
		}
	}
	m.sweep(sweepAge)
	for e, want := range map[string]bool{"upload_l0": true, "upload_s1": true, "upload_more": false} {
		if _, err := os.Stat(filepath.Join(dir, e)); (err == nil) != want {
			t.Errorf("%s: there %v", e, err == nil)
		}
	}
	// a stop leaves neither jobs nor files, and says so
	var mu sync.Mutex
	lines := 0
	oldLog := logf
	logf = func(f string, a ...interface{}) {
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(fmt.Sprintf(f, a...), "result=dropped") {
			lines++
		}
	}
	t.Cleanup(func() { logf = oldLog })
	m.Stop()
	if left, _ := filepath.Glob(dir + "/*"); len(left) != 0 || lines != largeQueue+2 || m.heldLarge != 0 || len(m.held) != 0 {
		t.Errorf("left %v, %d lines, %d bytes held", left, lines, m.heldLarge)
	}
}

func TestLargeFilesShareTheDisk(t *testing.T) {
	dir := t.TempDir()
	m := NewManager(Config{Enabled: true, Network: "unix", Address: "/nonexistent"})
	m.started = true
	n := 0
	for ; m.Room(MaxUpload); n++ {
		if j := (Job{Path: sized(t, dir, fmt.Sprint(n), MaxUpload)}); !m.Enqueue(j) {
			t.Fatal(n)
		}
	}
	if n != maxHeld/MaxUpload {
		t.Errorf("%d files", n)
	}
	m.release(<-m.large)
	if !m.Room(MaxUpload) {
		t.Error("a scanned one still counts")
	}
}

// Inline, a large body that takes too long is an error of its own: the breaker stays closed, the copy for the queue has
// a limit and a name the sweep knows.
func TestInlineLargeBodies(t *testing.T) {
	pending := t.TempDir()
	m := inlineManager(t, fakeClamd(t, "", true), func(c *Config) {
		c.InlineTimeout, c.PendingDir, c.ScanScope = 60*time.Millisecond, pending, ScanScopeAll
	})
	src := t.TempDir()
	big := sized(t, src, "0000000001", 3<<20)
	for range breakerFailThreshold {
		if v := m.ScanUploadSync(Job{Path: big}); v.Block || v.Verdict != "error" {
			t.Errorf("%+v", v)
		}
	}
	if m.health.isOpen() {
		t.Error("a slow file opened the breaker")
	}
	if got, _ := filepath.Glob(pending + "/upload_fb_*"); len(got) != breakerFailThreshold {
		t.Errorf("%v", got)
	}
	m.ScanUploadSync(Job{Path: sized(t, src, "2", MaxUpload+1)})
	if got, _ := filepath.Glob(pending + "/*"); len(got) != breakerFailThreshold {
		t.Errorf("one over the limit was copied: %v", got)
	}
}
