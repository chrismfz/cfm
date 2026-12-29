package clam

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"cfm/internal/safefs"
)

// Uploads that cfm-edge hands over itself (its cfm_uploads, `cfm_upload_v1`): in Config.UploadsDir, which its
// workers write, <name>.body (the request's body: nginx's own file under a second name, or one it wrote) and
// then <name>.note, whose it is. The daemon looks every second, and takes both into UploadsDir + ".taken",
// where only root is: from there on nobody can put another file in its place. They stay there until the
// scan is done, so a daemon that ended, however it did, goes on with them. Nothing in the edge waits for it.
const (
	uploadsLook = time.Second
	// One that finds no room in the queue waits for it this long. (cfm-edge puts no more there than 1000 of them and 2 GB.)
	uploadsWait = 5 * time.Minute
	// One taken this long ago has met more than one daemon's end: it is not tried for ever.
	uploadsGiveUp = 6 * time.Hour
	noteMax       = 64 << 10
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
	Size      string `json:"size"` // the body's
}

// inHand holds the taken bodies that a manager of this process has in its queue or scans: the next manager's
// (after a changed cfm.conf) may not take those again.
var inHand struct {
	sync.Mutex
	paths map[string]bool
}

func setInHand(path string, on bool) {
	inHand.Lock()
	defer inHand.Unlock()
	if !on {
		delete(inHand.paths, path)
		return
	}
	if inHand.paths == nil {
		inHand.paths = map[string]bool{}
	}
	inHand.paths[path] = true
}

func isInHand(path string) bool {
	inHand.Lock()
	defer inHand.Unlock()
	return inHand.paths[path]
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
	var seen map[string]time.Time
	swept := time.Now()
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
		seen = m.takeUploads(time.Now(), seen)
		if time.Since(swept) >= sweepEvery { // here, for it may not run while one is being moved
			swept = time.Now()
			m.sweepUploads(sweepAge)
		}
	}
}

// uploadsDirs makes the two directories, once cfm-edge's own is there.
func (m *Manager) uploadsDirs() error {
	if _, err := os.Stat(filepath.Dir(m.cfg.UploadsDir)); err != nil {
		return err
	}
	for _, d := range []struct {
		path string
		mode os.FileMode
		gid  int
	}{{m.takenDir(), 0o700, -1}, {m.cfg.UploadsDir, 0o770, m.cfg.UploadsGID}} {
		if fi, err := os.Lstat(d.path); err == nil && fi.IsDir() && fi.Mode().Perm() == d.mode {
			if st, ok := fi.Sys().(*syscall.Stat_t); d.gid < 0 || ok && st.Uid == 0 && int(st.Gid) == d.gid {
				continue
			}
		}
		if err := safefs.SecureDir(d.path, d.mode, d.gid); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) hasRoom(size int64) bool {
	m.heldMu.Lock()
	defer m.heldMu.Unlock()
	return m.roomLocked(size)
}

func (m *Manager) bodyOf(name string) string {
	return filepath.Join(m.takenDir(), "upload_"+name)
}

// takeUploads is one look. seen says since when each that waits has waited; the next look's is returned.
func (m *Manager) takeUploads(now time.Time, seen map[string]time.Time) map[string]time.Time {
	still := map[string]time.Time{}
	waits := func(name, body string) bool {
		fi, err := os.Lstat(body)
		if err != nil || fi.Size() > MaxUpload || m.hasRoom(fi.Size()) {
			return false
		}
		since, ok := seen[name]
		if !ok {
			since = now
		}
		if now.Sub(since) >= uploadsWait {
			return false
		}
		still[name] = since
		return true
	}
	each := func(dir string, f func(name string, note os.FileInfo)) {
		entries, _ := os.ReadDir(dir) // by name: the oldest first
		for _, e := range entries {
			if !m.started.Load() {
				return // the next manager's
			}
			if name := noteName.FindStringSubmatch(e.Name()); name != nil {
				if note, err := e.Info(); err == nil {
					f(name[1], note)
				}
			}
		}
	}
	each(m.takenDir(), func(name string, note os.FileInfo) {
		body := m.bodyOf(name)
		if isInHand(body) {
			return
		}
		if _, err := os.Lstat(body); errors.Is(err, os.ErrNotExist) {
			_ = os.Rename(filepath.Join(m.cfg.UploadsDir, name+".body"), body)
		}
		// one that was done with meanwhile has no note any more
		if _, err := os.Lstat(filepath.Join(m.takenDir(), note.Name())); err != nil || waits(name, body) {
			return
		}
		m.queueUpload(name, note, now.Sub(note.ModTime()) > uploadsGiveUp)
	})
	each(m.cfg.UploadsDir, func(name string, note os.FileInfo) {
		if !waits(name, filepath.Join(m.cfg.UploadsDir, name+".body")) {
			m.takeUpload(name, now)
		}
	})
	return still
}

// takeUpload moves one into root's directory, and queues it.
func (m *Manager) takeUpload(name string, now time.Time) {
	from, note, body := filepath.Join(m.cfg.UploadsDir, name), filepath.Join(m.takenDir(), name+".note"), m.bodyOf(name)
	for _, p := range []string{note, body} {
		if _, err := os.Lstat(p); err == nil { // cfm-edge gives no name twice
			logf("[clam_scan] result=refused_path src=%q why=%q", name, "a name that is taken")
			_ = os.RemoveAll(from + ".note")
			_ = os.RemoveAll(from + ".body")
			return
		}
	}
	// The note first: with it here, the next look finishes what a daemon that was killed in between began.
	if err := os.Rename(from+".note", note); err != nil {
		logf("[clam_scan] result=error src=%q why=%q", name, err.Error())
		_ = os.RemoveAll(from + ".note")
		return
	}
	_ = os.Rename(from+".body", body) // queueUpload says so when it is not there
	fi, err := os.Lstat(note)
	if err == nil && fi.Mode().IsRegular() {
		_ = os.Chtimes(note, now, now) // since when it is here: uploadsGiveUp
	}
	if err != nil {
		return
	}
	n := readNote(note)
	logf("[upload] ip=%s host=%s uri=%s filename=%q reason=%s waf=%s via=cfm-edge",
		n.IP, n.Host, n.URI, n.Filename, n.Reason, NewWAFOutcome(n.WAF, n.WAFRuleID, n.Reason).Token())
	m.queueUpload(name, fi, false)
}

func readNote(path string) (n uploadNote) {
	if f, err := safefs.OpenRegular(path); err == nil {
		b, _ := io.ReadAll(io.LimitReader(f, noteMax))
		_ = f.Close()
		_ = json.Unmarshal(b, &n) // not readable: scanned all the same, of nobody known
	}
	return n
}

// uploadNotScanned says why, and takes the files away.
func (m *Manager) uploadNotScanned(name string, n uploadNote, result, why string) {
	_ = os.RemoveAll(m.bodyOf(name))
	_ = os.RemoveAll(filepath.Join(m.takenDir(), name+".note"))
	logf("[clam_scan] result=%s ip=%s host=%s uri=%s src=%q why=%q", result, n.IP, n.Host, n.URI, name, why)
}

// queueUpload queues one of root's directory.
func (m *Manager) queueUpload(name string, note os.FileInfo, old bool) {
	path := m.bodyOf(name)
	n := readNote(filepath.Join(m.takenDir(), name+".note"))
	// Whatever name the edge's user gave it, here it is what it is.
	fi, err := os.Lstat(path)
	switch {
	case old:
		m.uploadNotScanned(name, n, "dropped", "it was taken "+uploadsGiveUp.String()+" ago")
		return
	case err != nil:
		if size, _ := strconv.ParseInt(n.Size, 10, 64); size > MaxUpload { // cfm-edge sent the note alone
			m.uploadNotScanned(name, n, "skipped_size", fmt.Sprintf("%d bytes", size))
			return
		}
		m.uploadNotScanned(name, n, "error", err.Error())
		return
	case !fi.Mode().IsRegular() || !sameOwner(fi, note):
		m.uploadNotScanned(name, n, "refused_path", "not a file the edge may hand over")
		return
	case fi.Size() == 0:
		m.uploadNotScanned(name, n, "skipped", "empty")
		return
	case fi.Size() > MaxUpload:
		m.uploadNotScanned(name, n, "skipped_size", fmt.Sprintf("%d bytes", fi.Size()))
		return
	}
	setInHand(path, true)
	switch m.enqueue(Job{
		Path: path, IP: n.IP, Host: n.Host, URI: n.URI, FileName: n.Filename, Reason: UploadLabel(n.Reason, n.Filename),
		WAF: NewWAFOutcome(n.WAF, n.WAFRuleID, n.Reason), TempCopy: true, InfectedDir: m.cfg.InfectedDir, Note: strings.TrimSuffix(note.Name(), ".note"),
	}) {
	case queued:
	case stopped:
		setInHand(path, false) // the next manager's
	case noRoom:
		setInHand(path, false)
		m.health.queueDrops.Add(1)
		m.uploadNotScanned(name, n, "queue_full", "it waited for "+uploadsWait.String())
	}
}

// uploadDone: the scan of one of them is over, whatever came of it. One whose note cannot be removed (a disk that is
// read-only) stays in hand, or it would be scanned again every second.
func (m *Manager) uploadDone(job Job) {
	if err := os.Remove(filepath.Join(filepath.Dir(job.Path), job.Note+".note")); err != nil && !errors.Is(err, os.ErrNotExist) {
		logf("[clam] an upload that was scanned cannot be removed: %v", err)
		return
	}
	_ = os.Remove(job.Path)
	setInHand(job.Path, false)
}

// DiscardUploads removes what cfm-edge handed over (dir: Config.UploadsDir) while the scanner is off: nobody will take it.
func DiscardUploads(dir string) {
	n := 0
	for _, d := range []string{dir, dir + ".taken"} {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			if name := noteName.FindStringSubmatch(e.Name()); name != nil && isInHand(filepath.Join(d, "upload_"+name[1])) ||
				isInHand(filepath.Join(d, e.Name())) {
				continue // its scan is not over
			}
			if os.RemoveAll(filepath.Join(d, e.Name())) == nil && strings.HasSuffix(e.Name(), ".note") {
				n++
			}
		}
	}
	if n > 0 {
		logf("[clam] %d uploads were waiting for a scan, and the scanner is off: removed", n)
	}
}

// sweepUploads removes what has no note, and will have none.
func (m *Manager) sweepUploads(maxAge time.Duration) {
	for _, dir := range []string{m.cfg.UploadsDir, m.takenDir()} {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			base := strings.TrimPrefix(strings.TrimSuffix(e.Name(), filepath.Ext(e.Name())), "upload_")
			if _, err := os.Lstat(filepath.Join(dir, base+".note")); err == nil && noteName.MatchString(base+".note") {
				continue
			}
			if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > maxAge && !isInHand(filepath.Join(dir, e.Name())) {
				logf("[clam] sweep removed %s, which has no note", filepath.Join(dir, e.Name()))
				_ = os.RemoveAll(filepath.Join(dir, e.Name()))
			}
		}
	}
}

// sameOwner: the body is the file of the one that wrote the note, not a second name of somebody else's.
func sameOwner(a, b os.FileInfo) bool {
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok && ok2 && x.Uid == y.Uid
}
