package webdetector

import (
	"cfm/internal/clam"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The edge's spool (already_copied) is accepted only as a regular file
// directly in pending, by the path given: root removes it after the scan,
// and pending is writable by the edge's user. Resolving symlinks let
// pending/x -> /etc/shadow be deleted as root; a subdir could be swapped for
// a symlink after the check.
func TestValidateUploadSourcePathAlreadyCopiedIsADirectRegularChild(t *testing.T) {
	pending := filepath.Join(t.TempDir(), "pending")
	if err := os.MkdirAll(filepath.Join(pending, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(victim, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	inPending := filepath.Join(pending, "upload_1")
	if err := os.WriteFile(inPending, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(pending, "sub", "upload_2")
	if err := os.WriteFile(nested, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(pending, "upload_3")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	// A symlink inside pending pointing back into pending is refused too.
	loop := filepath.Join(pending, "upload_4")
	if err := os.Symlink(inPending, loop); err != nil {
		t.Fatal(err)
	}
	if p, ok := validateUploadSourcePath(inPending, true, pending); !ok || p != inPending {
		t.Fatalf("direct spool: %q %v", p, ok)
	}
	for _, p := range []string{nested, link, loop, pending} {
		if got, ok := validateUploadSourcePath(p, true, pending); ok {
			t.Errorf("%s accepted (as %s)", p, got)
		}
	}
	if _, ok := validateUploadSourcePath(inPending, true, ""); ok {
		t.Error("accepted with no pending dir")
	}
}

// SetClamManager runs every 15 s: it set pending/infected's mode and group
// by name, so a symlink at either had root chmod 0770 / chown root:cfm its
// target. Now a symlinked dir is left alone and disables what uses it.
func TestSetClamManagerRefusesSymlinkedDirs(t *testing.T) {
	if os.Geteuid() != 0 { // root:root needs root (the CI runner is not)
		orig := clamInfectedGID
		clamInfectedGID = -1
		t.Cleanup(func() { clamInfectedGID = orig })
	}
	root := t.TempDir()
	victim := filepath.Join(root, "etc")
	if err := os.Mkdir(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	pending := filepath.Join(root, "pending")
	if err := os.Symlink(victim, pending); err != nil {
		t.Fatal(err)
	}
	infected := filepath.Join(root, "infected")
	if err := os.Symlink(victim, infected); err != nil {
		t.Fatal(err)
	}
	b := &NginxBridge{}
	fake := &fakeSyncScanner{pending: pending}
	b.SetClamManager(fake, pending, infected)
	if st, _ := os.Stat(victim); st.Mode().Perm() != 0o700 {
		t.Fatalf("symlink target re-moded to %o", st.Mode().Perm())
	}
	if cw := b.clamWired(); cw.mgr != nil || cw.pending != "" || cw.infected != "" {
		t.Fatalf("symlinked dirs still wired: %+v", cw)
	}
	if b.clamDirWarn == "" {
		t.Error("refusal not recorded for the log")
	}

	// Plain dirs: pending 0770, infected 0700, wired.
	p2, i2 := filepath.Join(root, "p2"), filepath.Join(root, "i2")
	b.SetClamManager(fake, p2, i2)
	if cw := b.clamWired(); cw.mgr == nil || cw.pending != p2 || cw.infected != i2 {
		t.Fatalf("plain dirs not wired: %+v", cw)
	}
	if st, _ := os.Stat(p2); st.Mode().Perm() != 0o770 {
		t.Errorf("pending mode %o", st.Mode().Perm())
	}
	if st, _ := os.Stat(i2); st.Mode().Perm() != 0o700 {
		t.Errorf("infected mode %o", st.Mode().Perm())
	}
	if b.clamDirWarn != "" {
		t.Errorf("stale warning %q", b.clamDirWarn)
	}
	if os.Geteuid() == 0 {
		if st, _ := os.Stat(i2); st.Sys().(*syscall.Stat_t).Gid != 0 {
			t.Errorf("infected group %d, want root", st.Sys().(*syscall.Stat_t).Gid)
		}
	}
}

// A path with a control character is refused, spool or nginx body temp:
// the path (or a copy named after it) goes to clamd in a newline-terminated
// SCAN command.
func TestValidateUploadSourcePathRefusesControlChars(t *testing.T) {
	pending := t.TempDir()
	p := filepath.Join(pending, "upload_x\nSHUTDOWN")
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := validateUploadSourcePath(p, true, pending); ok {
		t.Error("control character accepted in a spool name")
	}
	tmp := filepath.Join(os.TempDir(), "x\nSHUTDOWN")
	if _, ok := validateUploadSourcePath(tmp, false, pending); ok {
		t.Error("control character accepted in a body temp path")
	}
}

// A spool hard-linked to another file (fs.protected_hardlinks off) is not
// the edge's own.
func TestValidateUploadSourcePathRefusesHardLinks(t *testing.T) {
	pending := t.TempDir()
	victim := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(victim, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	hl := filepath.Join(pending, "upload_hl")
	if err := os.Link(victim, hl); err != nil {
		t.Skipf("link: %v", err)
	}
	if _, ok := validateUploadSourcePath(hl, true, pending); ok {
		t.Error("hard-linked spool accepted")
	}
}

// An upload the edge spooled to disk (over its 1 MB buffer) is scanned: the directory
// its config names is one the daemon takes a path from.
func TestEdgeBodyDirIsTheConfigs(t *testing.T) {
	conf, err := os.ReadFile("../../configs/cfm-edge.conf")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*client_body_temp_path\s+([^\s;]+)`).FindAllStringSubmatch(string(conf), -1)
	if len(m) != 1 || m[0][1] != edgeBodyDir || !slices.Contains(nginxUploadAllowedDirs, edgeBodyDir) {
		t.Errorf("the config's %v, the daemon's %s in %v", m, edgeBodyDir, nginxUploadAllowedDirs)
	}
}

type queueScanner struct {
	fakeSyncScanner
	jobs []clam.Job
}

func (q *queueScanner) Enqueue(j clam.Job) bool { q.jobs = append(q.jobs, j); return true }

func TestHandleUploadOfASpooledBody(t *testing.T) {
	spool, pending := t.TempDir(), t.TempDir()
	old := nginxUploadAllowedDirs
	nginxUploadAllowedDirs = []string{spool}
	t.Cleanup(func() { nginxUploadAllowedDirs = old })
	q := &queueScanner{fakeSyncScanner: fakeSyncScanner{pending: pending}}
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	b.clam.Store(&clamWiring{mgr: q, pending: pending})
	send := func(path string) {
		t.Helper()
		body, _ := json.Marshal(nginxUploadMsg{IP: "192.0.2.1", Host: "a.test", BodyFile: path})
		req := httptest.NewRequest(http.MethodPost, "/nginx/upload", strings.NewReader(string(body)))
		req.Header.Set("X-CFM-Token", "tok")
		rec := httptest.NewRecorder()
		if b.handleUpload(rec, req); rec.Code != http.StatusOK {
			t.Fatalf("%d", rec.Code)
		}
	}
	file := func(name string) string {
		p := filepath.Join(spool, name)
		if err := os.WriteFile(p, []byte("the body"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := file("0000000001")
	send(p)
	if len(q.jobs) != 1 || filepath.Dir(q.jobs[0].Path) != pending || !q.jobs[0].TempCopy {
		t.Fatalf("%+v", q.jobs)
	}
	if got, _ := os.ReadFile(q.jobs[0].Path); string(got) != "the body" {
		t.Errorf("a copy of %q", got)
	}
	if _, err := os.Stat(p); err != nil {
		t.Error("the edge's own file is gone")
	}
	// none of these: a link, a second name of a file, too large, elsewhere, not there
	link, hard, big := filepath.Join(spool, "l"), filepath.Join(spool, "h"), file("big")
	if err := os.Symlink(filepath.Join(pending, "x"), link); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file("two"), hard); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(big, clam.MaxUpload+1); err != nil {
		t.Fatal(err)
	}
	below := filepath.Join(spool, "sub", "f")
	if err := os.Mkdir(filepath.Dir(below), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(below, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	down := filepath.Join(spool, "down") // a link in it to a file further down
	if err := os.Symlink(below, down); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, hard, big, below, down, "/etc/passwd", filepath.Join(spool, "gone")} {
		if send(p); len(q.jobs) != 1 {
			t.Fatalf("%s was taken", p)
		}
	}
}
