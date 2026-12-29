package clam

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"cfm/internal/safefs"
)

// Uploads that cfm-edge hands over itself (its cfm_uploads, `cfm_upload_v1`): in Config.UploadsDir, which its
// workers write, <name>.body (the request's body: nginx's own file under a second name, or one it wrote) and
// then <name>.note, whose it is. The daemon looks every second, and takes each body into UploadsDir + ".taken",
// where only root is: from there on nobody can put another file in its place. Nothing in the edge waits for it, and what
// comes while the daemon restarts is there when it is back.
const (
	uploadsLook = time.Second
	// One that finds no room waits for it this long, while no more than maxHeld wait.
	uploadsWait = time.Minute
	noteMax     = 64 << 10
)

var noteName = regexp.MustCompile(`^(\d{14}-\d{1,10}-\d{1,10})\.note$`)

// uploadNote is what cfm-edge says of an upload: the keys of the bridge's /nginx/upload.
type uploadNote struct {
	IP        string `json:"ip"`
	Host      string `json:"host"`
	URI       string `json:"uri"`
	Filename  string `json:"filename"`
	Reason    string `json:"reason"`
	WAF       string `json:"waf"`
	WAFRuleID string `json:"waf_rule_id"`
}

// UploadLabel is a job's reason: what the report calls it.
func UploadLabel(reason, filename string) string {
	label := "UPLOAD"
	if reason != "" {
		label += ":" + reason
	}
	if filename != "" {
		label += ":" + filename
	}
	return label
}

func (m *Manager) takenDir() string { return m.cfg.UploadsDir + ".taken" }

// uploadsLoop takes what cfm-edge handed over, while this manager runs.
func (m *Manager) uploadsLoop() {
	t := time.NewTicker(uploadsLook)
	defer t.Stop()
	said := ""
	for {
		select {
		case <-m.stopCh:
			return
		case <-t.C:
		}
		if err := m.uploadsDirs(); err != nil {
			if err.Error() != said {
				said = err.Error()
				logf("[clam] uploads of cfm-edge are not taken: %v", err)
			}
			continue
		}
		said = ""
		m.takeUploads(time.Now())
	}
}

// uploadsDirs makes the two directories, once cfm-edge's own is there.
func (m *Manager) uploadsDirs() error {
	if _, err := os.Stat(filepath.Dir(m.cfg.UploadsDir)); err != nil {
		return err
	}
	if err := safefs.SecureDir(m.takenDir(), 0o700, -1); err != nil {
		return err
	}
	return safefs.SecureDir(m.cfg.UploadsDir, 0o770, m.cfg.UploadsGID)
}

func (m *Manager) hasRoom(size int64) bool {
	m.heldMu.Lock()
	defer m.heldMu.Unlock()
	return m.roomLocked(size)
}

func (m *Manager) takeUploads(now time.Time) {
	entries, err := os.ReadDir(m.cfg.UploadsDir) // by name: the oldest first
	if err != nil {
		return
	}
	var waiting int64
	for _, e := range entries {
		if !m.started.Load() {
			return // the next manager's
		}
		name := noteName.FindStringSubmatch(e.Name())
		if name == nil {
			continue
		}
		note, err := e.Info()
		if err != nil {
			continue
		}
		var size int64
		if fi, err := os.Lstat(filepath.Join(m.cfg.UploadsDir, name[1]+".body")); err == nil {
			size = fi.Size()
		}
		if size <= MaxUpload && !m.hasRoom(size) && now.Sub(note.ModTime()) < uploadsWait && waiting+size <= maxHeld {
			waiting += size
			continue
		}
		m.takeUpload(name[1], note)
	}
}

func (m *Manager) takeUpload(name string, note os.FileInfo) {
	from := filepath.Join(m.cfg.UploadsDir, name)
	var n uploadNote
	if f, err := safefs.OpenRegular(from + ".note"); err == nil {
		b, _ := io.ReadAll(io.LimitReader(f, noteMax))
		_ = f.Close()
		_ = json.Unmarshal(b, &n) // not readable: scanned all the same, of nobody known
	}
	_ = os.Remove(from + ".note")

	waf := NewWAFOutcome(n.WAF, n.WAFRuleID, n.Reason)
	logf("[upload] ip=%s host=%s uri=%s filename=%q reason=%s waf=%s via=cfm-edge",
		n.IP, n.Host, n.URI, n.Filename, n.Reason, waf.Token())
	path := filepath.Join(m.takenDir(), "upload_"+name)
	notScanned := func(result, why string) {
		_ = os.Remove(path)
		logf("[clam_scan] result=%s ip=%s host=%s uri=%s src=%q why=%q", result, n.IP, n.Host, n.URI, name, why)
	}
	if err := os.Rename(from+".body", path); err != nil {
		_ = os.Remove(from + ".body")
		notScanned("error", err.Error())
		return
	}
	// Whatever name the edge's user gave it, here it is what it is.
	fi, err := os.Lstat(path)
	switch {
	case err != nil:
		notScanned("error", err.Error())
		return
	case !fi.Mode().IsRegular() || !sameOwner(fi, note):
		notScanned("refused_path", "not a file the edge may hand over")
		return
	case fi.Size() == 0:
		notScanned("skipped", "empty")
		return
	case fi.Size() > MaxUpload:
		notScanned("skipped_size", fmt.Sprintf("%d bytes", fi.Size()))
		return
	}
	if !m.Enqueue(Job{
		Path: path, IP: n.IP, Host: n.Host, URI: n.URI, FileName: n.Filename,
		Reason: UploadLabel(n.Reason, n.Filename), WAF: waf, TempCopy: true, InfectedDir: m.cfg.InfectedDir,
	}) {
		_ = os.Remove(path) // Enqueue said why
	}
}

// sameOwner: the body is the file of the one that wrote the note, not a second name of somebody else's.
func sameOwner(a, b os.FileInfo) bool {
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok && ok2 && x.Uid == y.Uid
}
