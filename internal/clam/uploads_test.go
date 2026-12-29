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
	m.takeUploads(time.Now(), nil)
	j := <-m.jobs
	want := Job{Note: name, Path: filepath.Join(m.takenDir(), "upload_"+name), IP: "192.0.2.7", Host: "a.test", URI: "/up?q=1", FileName: "x.php",
		Reason: "UPLOAD:WAF_X:x.php", WAF: NewWAFOutcome("logonly", "605", "WAF_X"), TempCopy: true, InfectedDir: "/inf"}
	if j != want {
		t.Errorf("%+v\nwant %+v", j, want)
	}
	if j := <-m.jobs; j.IP != "" || j.Reason != "UPLOAD" {
		t.Errorf("%+v", j)
	}
	// (a taken one is its body and its note)
	if left(t, m.cfg.UploadsDir) != 2 || left(t, m.takenDir()) != 4 {
		t.Errorf("%d and %d files", left(t, m.cfg.UploadsDir), left(t, m.takenDir()))
	}
	if l := lines(); len(l) != 2 || !strings.HasSuffix(l[0], "via=cfm-edge") {
		t.Errorf("%q", l)
	}
	// looked at again while they are in hand: nothing
	if m.takeUploads(time.Now(), nil); len(m.jobs) != 0 || len(lines()) != 0 {
		t.Error("taken twice")
	}
	// what was left without its note goes, a directory too; what has one stays
	waiting := drop(t, m, 3, 1, "{}")
	if err := os.MkdirAll(filepath.Join(m.takenDir(), "upload_x", "y"), 0o700); err != nil {
		t.Fatal(err)
	}
	m.sweepUploads(-time.Second)
	if n, k := left(t, m.cfg.UploadsDir), left(t, m.takenDir()); n != 2 || k != 4 {
		t.Errorf("%d and %d files", n, k)
	}
	if _, err := os.Stat(filepath.Join(m.cfg.UploadsDir, waiting+".body")); err != nil {
		t.Error(err)
	}
	m.uploadDone(j)
	if left(t, m.takenDir()) != 2 {
		t.Error("not gone when it is done")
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
	m.takeUploads(time.Now(), nil)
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

// One without room waits, however old it is, and in the end has its line.
func TestTakeUploadsWaits(t *testing.T) {
	m, lines := uploadsManager(t, 1)
	old := time.Now().Add(-uploadsGiveUp / 2)
	for i, size := range []int64{1, 1, largeFile + 1} { // the last one's queue is another
		name := drop(t, m, i, size, "{}")
		if err := os.Chtimes(filepath.Join(m.cfg.UploadsDir, name+".note"), old, old); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	seen := m.takeUploads(now, nil)
	if len(m.jobs) != 1 || len(m.large) != 1 || left(t, m.cfg.UploadsDir) != 2 || len(seen) != 1 {
		t.Fatalf("%d and %d queued, %v", len(m.jobs), len(m.large), seen)
	}
	seen = m.takeUploads(now.Add(uploadsWait-time.Second), seen)
	if left(t, m.cfg.UploadsDir) != 2 {
		t.Error("given up too early")
	}
	lines()
	seen = m.takeUploads(now.Add(uploadsWait), seen)
	if l := strings.Join(lines(), "\n"); left(t, m.cfg.UploadsDir) != 0 || left(t, m.takenDir()) != 4 || len(seen) != 0 || !strings.Contains(l, "result=queue_full") {
		t.Errorf("%s", l)
	}
}

// A manager that stops leaves what it took to the next, but for what is being scanned; so does a daemon that is killed.
func TestTakenUploadsOutliveTheirManager(t *testing.T) {
	m, lines := uploadsManager(t, 4)
	for i := range 3 {
		drop(t, m, i, 1, `{"ip":"192.0.2.7"}`)
	}
	m.takeUploads(time.Now(), nil)
	scanning := <-m.jobs
	m.Stop()
	if m.takeUploads(time.Now(), nil); left(t, m.takenDir()) != 6 {
		t.Errorf("%d files after the stop", left(t, m.takenDir()))
	}
	lines()
	next := NewManager(m.cfg)
	next.started.Store(true)
	next.takeUploads(time.Now(), nil)
	if len(next.jobs) != 2 || len(lines()) != 0 {
		t.Fatalf("%d go on", len(next.jobs))
	}
	if j := <-next.jobs; j.IP != "192.0.2.7" || j.Path == scanning.Path {
		t.Errorf("%+v", j)
	}
	// killed: nothing is in hand
	inHand.Lock()
	inHand.paths = nil
	inHand.Unlock()
	again := NewManager(m.cfg)
	again.started.Store(true)
	again.takeUploads(time.Now(), nil)
	if len(again.jobs) != 3 {
		t.Errorf("%d go on", len(again.jobs))
	}
	inHand.Lock()
	inHand.paths = nil
	inHand.Unlock()
	last := NewManager(m.cfg)
	last.started.Store(true)
	last.takeUploads(time.Now().Add(uploadsGiveUp+time.Second), nil)
	if len(last.jobs) != 0 || left(t, m.takenDir()) != 0 || strings.Count(strings.Join(lines(), "\n"), "result=dropped ip=192.0.2.7") != 3 {
		t.Error("tried for ever")
	}
}

func TestTakenUploadsKeepTheirTime(t *testing.T) {
	m, lines := uploadsManager(t, 4)
	name := drop(t, m, 1, 1, "{}")
	long := time.Now().Add(-2 * uploadsGiveUp)
	if err := os.Chtimes(filepath.Join(m.cfg.UploadsDir, name+".note"), long, long); err != nil {
		t.Fatal(err)
	}
	m.takeUploads(time.Now(), nil)
	m.Stop()
	next := NewManager(m.cfg)
	next.started.Store(true)
	if next.takeUploads(time.Now(), nil); len(next.jobs) != 1 {
		t.Errorf("%q", lines())
	}
	// a scan that is over, and a disk that lets nothing go (a directory with something in it, here): not again
	j := <-next.jobs
	note := filepath.Join(m.takenDir(), name+".note")
	if err := os.Remove(note); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(note, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	next.uploadDone(j)
	if next.takeUploads(time.Now(), nil); len(next.jobs) != 0 || !isInHand(j.Path) {
		t.Error("scanned again")
	}
	setInHand(j.Path, false)
}

// A daemon killed between the two moves.
func TestTakeUploadsFinishesAMove(t *testing.T) {
	m, _ := uploadsManager(t, 4)
	name := drop(t, m, 1, 3, `{"ip":"192.0.2.7"}`)
	if err := os.Rename(filepath.Join(m.cfg.UploadsDir, name+".note"), filepath.Join(m.takenDir(), name+".note")); err != nil {
		t.Fatal(err)
	}
	m.takeUploads(time.Now(), nil)
	if len(m.jobs) != 1 || left(t, m.cfg.UploadsDir) != 0 || left(t, m.takenDir()) != 2 {
		t.Errorf("%d queued", len(m.jobs))
	}
	<-m.jobs
}

func TestDiscardUploads(t *testing.T) {
	m, lines := uploadsManager(t, 4)
	drop(t, m, 1, 1, "{}")
	drop(t, m, 2, 1, "{}")
	m.takeUploads(time.Now(), nil)
	scanning := <-m.jobs
	m.Stop()
	drop(t, m, 3, 1, "{}")
	lines()
	DiscardUploads(m.cfg.UploadsDir)
	if l := lines(); left(t, m.cfg.UploadsDir) != 0 || left(t, m.takenDir()) != 2 || len(l) != 1 || !strings.Contains(l[0], " 2 uploads ") {
		t.Errorf("%q", l)
	}
	m.uploadDone(scanning)
	if left(t, m.takenDir()) != 0 {
		t.Error("the one that was scanned stays")
	}
}

// What only a worker that is no longer cfm-edge's would do.
func TestTakeUploadsHostile(t *testing.T) {
	m, lines := uploadsManager(t, 4)
	name := drop(t, m, 1, 5, "{}")
	m.takeUploads(time.Now(), nil)
	drop(t, m, 1, 7, "{}") // the same name again
	dir := drop(t, m, 2, 1, "{}")
	p := filepath.Join(m.cfg.UploadsDir, dir+".body")
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(p, "in"), 0o700); err != nil {
		t.Fatal(err)
	}
	big := drop(t, m, 3, 1, fmt.Sprintf(`{"size":"%d"}`, MaxUpload+1)) // not hostile: its body stayed with cfm-edge
	if err := os.Remove(filepath.Join(m.cfg.UploadsDir, big+".body")); err != nil {
		t.Fatal(err)
	}
	m.takeUploads(time.Now(), nil)
	if fi, err := os.Stat(m.bodyOf(name)); err != nil || fi.Size() != 5 || len(m.jobs) != 1 {
		t.Errorf("the queued one: %v %v", fi, err)
	}
	if left(t, m.cfg.UploadsDir) != 0 || left(t, m.takenDir()) != 2 {
		t.Errorf("%d and %d files", left(t, m.cfg.UploadsDir), left(t, m.takenDir()))
	}
	if l := strings.Join(lines(), "\n"); strings.Count(l, "result=refused_path") != 2 || strings.Count(l, "result=skipped_size") != 1 {
		t.Errorf("%s", l)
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
