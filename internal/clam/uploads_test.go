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

func uploadsManager(t *testing.T, queue int) (*Manager, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var lines []string
	old := logf
	logf = func(f string, a ...interface{}) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, fmt.Sprintf(f, a...))
	}
	t.Cleanup(func() { logf = old })
	m := NewManager(Config{Enabled: true, Network: "unix", Address: "/nonexistent", QueueSize: queue,
		UploadsDir: filepath.Join(t.TempDir(), "uploads"), UploadsGID: -1, InfectedDir: "/inf"})
	m.started.Store(true) // no workers
	if err := m.uploadsDirs(); err != nil {
		t.Fatal(err)
	}
	return m, func() []string {
		mu.Lock()
		defer mu.Unlock()
		l := lines
		lines = nil
		return l
	}
}

func drop(t *testing.T, m *Manager, n int, size int64, note string) string {
	t.Helper()
	name := fmt.Sprintf("%014d-77-%d", 1700000000000+n, n)
	sized(t, m.cfg.UploadsDir, name+".body", size)
	if err := os.WriteFile(filepath.Join(m.cfg.UploadsDir, name+".note"), []byte(note), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

func left(t *testing.T, dir string) int {
	t.Helper()
	e, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(e)
}

func TestTakeUploads(t *testing.T) {
	m, lines := uploadsManager(t, 4)
	name := drop(t, m, 1, 10, `{"ip":"192.0.2.7","host":"a.test","uri":"/up?q=1","method":"POST","filename":"x.php","reason":"WAF_X","waf":"logonly","waf_rule_id":"605"}`)
	drop(t, m, 2, 10, "not json")
	// a body whose note is not there yet, and names that are none
	sized(t, m.cfg.UploadsDir, "01700000000009-77-9.body", 5)
	sized(t, m.cfg.UploadsDir, "x.note", 5)
	m.takeUploads(time.Now())
	j := <-m.jobs
	want := Job{Path: filepath.Join(m.takenDir(), "upload_"+name), IP: "192.0.2.7", Host: "a.test", URI: "/up?q=1", FileName: "x.php",
		Reason: "UPLOAD:WAF_X:x.php", WAF: NewWAFOutcome("logonly", "605", "WAF_X"), TempCopy: true, InfectedDir: "/inf"}
	if j != want {
		t.Errorf("%+v\nwant %+v", j, want)
	}
	if j := <-m.jobs; j.IP != "" || j.Reason != "UPLOAD" {
		t.Errorf("%+v", j)
	}
	if left(t, m.cfg.UploadsDir) != 2 || left(t, m.takenDir()) != 2 {
		t.Errorf("%d and %d files", left(t, m.cfg.UploadsDir), left(t, m.takenDir()))
	}
	if l := lines(); len(l) != 2 || !strings.HasSuffix(l[0], "via=cfm-edge") {
		t.Errorf("%q", l)
	}
	// what was left without its note goes
	m.sweep(m.cfg.UploadsDir, "", -time.Second)
	if n := left(t, m.cfg.UploadsDir); n != 0 {
		t.Errorf("%d files", n)
	}
	m.sweep(m.takenDir(), "upload_", -time.Second)
	if n := left(t, m.takenDir()); n != 2 {
		t.Errorf("%d of the 2 queued", n)
	}
}

func TestTakeUploadsRefuses(t *testing.T) {
	m, lines := uploadsManager(t, 4)
	drop(t, m, 1, 0, "{}")
	drop(t, m, 2, MaxUpload+1, "{}")
	link := drop(t, m, 3, 1, "{}")
	p := filepath.Join(m.cfg.UploadsDir, link+".body")
	secret := sized(t, t.TempDir(), "secret", 9)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, p); err != nil {
		t.Fatal(err)
	}
	gone := drop(t, m, 4, 1, "{}")
	if err := os.Remove(filepath.Join(m.cfg.UploadsDir, gone+".body")); err != nil {
		t.Fatal(err)
	}
	m.takeUploads(time.Now())
	all := strings.Join(lines(), "\n")
	for _, r := range []string{"skipped ", "skipped_size ", "refused_path ", "error "} {
		if strings.Count(all, "result="+r) != 1 {
			t.Errorf("result=%s in\n%s", r, all)
		}
	}
	if len(m.jobs)+len(m.large) != 0 || left(t, m.cfg.UploadsDir)+left(t, m.takenDir()) != 0 {
		t.Error("something is left")
	}
	if _, err := os.Stat(secret); err != nil {
		t.Error("the link's target is gone")
	}
}

// One without room waits a minute, not longer, and then has its line.
func TestTakeUploadsWaits(t *testing.T) {
	m, lines := uploadsManager(t, 1)
	drop(t, m, 1, 1, "{}")
	drop(t, m, 2, 1, "{}")
	drop(t, m, 3, largeFile+1, "{}") // its queue is another
	m.takeUploads(time.Now())
	if len(m.jobs) != 1 || len(m.large) != 1 || left(t, m.cfg.UploadsDir) != 2 {
		t.Fatalf("%d and %d queued", len(m.jobs), len(m.large))
	}
	m.takeUploads(time.Now().Add(uploadsWait - time.Second))
	if left(t, m.cfg.UploadsDir) != 2 {
		t.Error("given up too early")
	}
	lines()
	m.takeUploads(time.Now().Add(uploadsWait + time.Second))
	if l := strings.Join(lines(), "\n"); left(t, m.cfg.UploadsDir) != 0 || left(t, m.takenDir()) != 2 || !strings.Contains(l, "result=queue_full") {
		t.Errorf("%s", l)
	}
	// a stopped manager takes nothing: it is the next one's
	drop(t, m, 4, 1, "{}")
	m.Stop()
	m.takeUploads(time.Now().Add(time.Hour))
	if left(t, m.cfg.UploadsDir) != 2 {
		t.Error("taken after the stop")
	}
}

// The whole way, with the loop.
func TestUploadsLoop(t *testing.T) {
	m, _ := uploadsManager(t, 4)
	m.started.Store(false)
	m.cfg.Address, m.client.cfg.Address = fakeScanClamd(t), ""
	m = NewManager(m.cfg)
	drop(t, m, 1, 10, "{}")
	m.Start()
	defer m.Stop()
	for range 50 {
		if m.health.scannedOK.Load() == 1 && left(t, m.takenDir()) == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("%+v", m.Health())
}
