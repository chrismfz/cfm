package clam

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func room(m *Manager, size int64) bool {
	done, ok := m.Reserve(size)
	done()
	return ok
}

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
	m.started.Store(true) // no workers
	for i := range largeQueue {
		if !m.Enqueue(Job{Path: sized(t, dir, fmt.Sprint("upload_l", i), largeFile+1), TempCopy: true}) {
			t.Fatal(i)
		}
	}
	if room(m, largeFile+1) || m.Enqueue(Job{Path: sized(t, dir, "upload_more", largeFile+1)}) {
		t.Error("room for more large ones")
	}
	for i := range 2 {
		if !room(m, 1) || !m.Enqueue(Job{Path: sized(t, dir, fmt.Sprint("upload_s", i), 1), TempCopy: true}) {
			t.Error("a small one has to wait for the large")
		}
	}
	if room(m, 1) {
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
	m.sweep(dir, "upload_", sweepAge)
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
	m.started.Store(true)
	n := 0
	for ; room(m, MaxUpload); n++ {
		if j := (Job{Path: sized(t, dir, fmt.Sprint(n), MaxUpload)}); !m.Enqueue(j) {
			t.Fatal(n)
		}
	}
	if n != maxHeld/MaxUpload {
		t.Errorf("%d files", n)
	}
	m.release(<-m.large)
	if !room(m, MaxUpload) {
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
	over := sized(t, src, "2", MaxUpload+1)
	for range breakerFailThreshold {
		if v := m.ScanUploadSync(Job{Path: over}); v.Verdict != "skipped_size" || v.Block {
			t.Errorf("%+v", v)
		}
	}
	if m.health.isOpen() {
		t.Error("files clamd does not take opened the breaker")
	}
	if got, _ := filepath.Glob(pending + "/*"); len(got) != breakerFailThreshold {
		t.Errorf("one over the limit was copied: %v", got)
	}
}

// What is being copied counts already, a path is queued once, and nothing is after a stop.
func TestReserve(t *testing.T) {
	m := NewManager(Config{Enabled: true, Network: "unix", Address: "/nonexistent"})
	m.started.Store(true)
	var all []func()
	for {
		done, ok := m.Reserve(MaxUpload)
		if !ok {
			break
		}
		all = append(all, done)
	}
	if len(all) != maxHeld/MaxUpload {
		t.Errorf("%d copies at once", len(all))
	}
	for _, done := range all {
		done()
		done() // once
	}
	if m.reserved != 0 || !room(m, MaxUpload) {
		t.Errorf("%d bytes still kept", m.reserved)
	}
	j := Job{Path: sized(t, t.TempDir(), "f", largeFile+1), TempCopy: true}
	if !m.Enqueue(j) || m.Enqueue(j) {
		t.Error("the same file twice")
	}
	m.Stop()
	if m.heldLarge != 0 || m.Enqueue(j) || room(m, 1) {
		t.Error("queued after the stop")
	}
}

func TestStopAgainstEnqueue(t *testing.T) {
	dir := t.TempDir()
	for range 200 {
		m := NewManager(Config{Enabled: true, Network: "unix", Address: "/nonexistent"})
		m.started.Store(true)
		var wg sync.WaitGroup
		for i := range 4 {
			wg.Go(func() { m.Enqueue(Job{Path: filepath.Join(dir, fmt.Sprint(i))}) })
		}
		m.Stop()
		wg.Wait()
		if n, _ := m.QueueDepth(); n != 0 {
			t.Fatalf("%d jobs left behind", n)
		}
	}
}

// clamd that stops at its own limit says OK: not a clean file.
func TestClamdGaveUp(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			fmt.Fprintf(c, "%s: OK\n", strings.TrimPrefix(strings.TrimSpace(line), "SCAN "))
			c.Close()
		}
	}()
	old := clamdStops
	t.Cleanup(func() { clamdStops = old })
	for _, x := range []struct {
		stops time.Duration
		clean uint64
	}{{time.Minute, 1}, {0, 0}} {
		clamdStops = x.stops
		m := NewManager(Config{Enabled: true, Network: "unix", Address: sock, Timeout: 2 * time.Second})
		m.process(Job{Path: sized(t, t.TempDir(), "f", largeFile+1), TempCopy: true})
		if ok, bad := m.health.scannedOK.Load(), m.health.scanErrors.Load(); ok != x.clean || ok+bad != 1 || m.health.isOpen() {
			t.Errorf("clamd stops at %v: %d clean, %d errors", x.stops, ok, bad)
		}
	}
}
