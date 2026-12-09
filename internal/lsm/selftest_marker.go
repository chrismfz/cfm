//go:build linux

package lsm

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"time"

	"cfm/internal/logging"
)

// The daemon side of `cfm lsm selftest` (selftest.go).
//
// The selftest makes every policy fire once, on purpose, and checks that
// the event came through the whole chain: BPF program → ringbuf → the
// daemon's drain → lsm.log. Those events must not mail anyone, and only
// the daemon decides that, so the CLI tells it which events are its own
// through a marker file in the daemon's RuntimeDirectory (/run/cfm, 0700
// root):
//
//   - lsm-selftest.ready: written by the drain goroutine while it runs. The
//     CLI refuses to start without it, so a daemon that predates the
//     selftest (and would mail every event) or is not draining is never
//     tested;
//   - lsm-selftest.json: the marker. It names the CLI's pid, an expiry
//     (at most selftestMaxTTL ahead) and the inode keys the CLI put into
//     cfm_watched_inodes / cfm_kernel_knob_inodes for its own temp files.
//     The daemon honours it only when it is a regular file owned by root
//     and writable by root alone;
//   - lsm-selftest.events: one JSON line per selftest event, appended by
//     the daemon; the CLI reads its verdicts from it.
//
// An event is the selftest's when the caller's tgid or its parent's tgid
// is a pid the marker names: the CLI itself, or a helper it started. The
// parent is read in the kernel (real_parent), so no other process can
// claim it. Such an event is logged to lsm.log with its nonce and is never
// mailed, never sent to kmsg, never filtered by an allowlist and never
// counted against a rate bucket.

// selftestRunDir is the daemon's RuntimeDirectory; selftestFileOwner the
// owner a marker / ready file must have. Tests point both at their own.
var (
	selftestRunDir    = "/run/cfm"
	selftestFileOwner = uint32(0)
)

func selftestMarkerPath() string { return filepath.Join(selftestRunDir, "lsm-selftest.json") }
func selftestReadyPath() string  { return filepath.Join(selftestRunDir, "lsm-selftest.ready") }
func selftestEventsPath() string { return filepath.Join(selftestRunDir, "lsm-selftest.events") }
func selftestLockPath() string   { return filepath.Join(selftestRunDir, "lsm-selftest.lock") }

const (
	// selftestMaxTTL bounds a marker's expiry: one that claims a later
	// expiry is refused, so a leftover marker stops mattering soon.
	selftestMaxTTL = 3 * time.Minute
	// selftestRecheck is how stale the daemon's view of the marker may be.
	// The CLI waits selftestSettle (longer) after writing it before the
	// first trigger, so every selftest event is processed against a
	// marker read after the write.
	selftestRecheck = 200 * time.Millisecond
	selftestSettle  = time.Second
	// selftestMaxEvents caps what one nonce can write to lsm.log and the
	// events file (a run makes a few dozen).
	selftestMaxEvents = 500
	selftestMaxMarker = 64 << 10
)

var selftestNonceRE = regexp.MustCompile(`^[0-9a-f]{16,64}$`)

type selftestMarker struct {
	Nonce         string     `json:"nonce"`
	Pids          []uint32   `json:"pids"`
	Expires       int64      `json:"expires"` // unix seconds
	WatchedInodes []inodeKey `json:"watched_inodes,omitempty"`
	KnobInodes    []inodeKey `json:"knob_inodes,omitempty"`
}

func newSelftestNonce() (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// rootOnlyRegular reports whether fi is a regular file owned by root
// (selftestFileOwner) that no one but root can write.
func rootOnlyRegular(fi os.FileInfo) error {
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("no owner information")
	}
	if st.Uid != selftestFileOwner {
		return fmt.Errorf("owned by uid %d, not root", st.Uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("mode %#o is group or world writable", fi.Mode().Perm())
	}
	return nil
}

// readSelftestMarker returns the marker in force at now, nil when there is
// none (absent, expired). A marker that fails a check is an error and is
// not honoured.
func readSelftestMarker(now time.Time) (*selftestMarker, error) {
	f, err := os.OpenFile(selftestMarkerPath(), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if err := rootOnlyRegular(fi); err != nil {
		return nil, fmt.Errorf("selftest marker: %w", err)
	}
	b, err := io.ReadAll(io.LimitReader(f, selftestMaxMarker+1))
	if err != nil {
		return nil, err
	}
	if len(b) > selftestMaxMarker {
		return nil, fmt.Errorf("selftest marker: larger than %d bytes", selftestMaxMarker)
	}
	var m selftestMarker
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("selftest marker: %w", err)
	}
	if !selftestNonceRE.MatchString(m.Nonce) {
		return nil, fmt.Errorf("selftest marker: bad nonce")
	}
	if len(m.Pids) == 0 {
		return nil, fmt.Errorf("selftest marker: no pid")
	}
	for _, p := range m.Pids {
		if p <= 1 {
			return nil, fmt.Errorf("selftest marker: bad pid %d", p)
		}
	}
	exp := time.Unix(m.Expires, 0)
	if !now.Before(exp) {
		return nil, nil
	}
	if exp.Sub(now) > selftestMaxTTL {
		return nil, fmt.Errorf("selftest marker: expiry more than %s ahead", selftestMaxTTL)
	}
	return &m, nil
}

// writeSelftestMarker writes m atomically (temp file + rename), 0600.
func writeSelftestMarker(m *selftestMarker) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(selftestRunDir, ".lsm-selftest-*.json")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, selftestMarkerPath())
}

// selftestRegistry is the drain goroutine's cached view of the marker.
type selftestRegistry struct {
	mu      sync.Mutex
	checked time.Time
	m       *selftestMarker
	errLog  string
	logged  map[string]int // events logged per nonce
}

var selftestReg = &selftestRegistry{logged: map[string]int{}}

func (r *selftestRegistry) current(now time.Time) *selftestMarker {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.checked.IsZero() || now.Sub(r.checked) >= selftestRecheck || now.Before(r.checked) {
		r.checked = now
		m, err := readSelftestMarker(now)
		if err != nil {
			// Logged once per distinct error, never per event.
			if msg := err.Error(); msg != r.errLog {
				r.errLog = msg
				logging.LogfLSM("[lsm] selftest marker ignored: %v", err)
			}
			m = nil
		} else {
			r.errLog = ""
		}
		r.m = m
	}
	if r.m != nil && now.Unix() >= r.m.Expires {
		return nil
	}
	return r.m
}

// match reports the nonce of the selftest ev belongs to.
func (r *selftestRegistry) match(ev Event, now time.Time) (string, bool) {
	m := r.current(now)
	if m == nil {
		return "", false
	}
	for _, p := range m.Pids {
		if ev.TGID == p || ev.PPid == p {
			return m.Nonce, true
		}
	}
	return "", false
}

// admit counts one event for nonce; false once the nonce is over its cap
// (the first refusal is logged).
func (r *selftestRegistry) admit(nonce string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.logged) > 64 {
		r.logged = map[string]int{} // old nonces; a run lasts seconds
	}
	r.logged[nonce]++
	n := r.logged[nonce]
	if n == selftestMaxEvents+1 {
		logging.LogfLSM("[lsm] selftest nonce=%s: more than %d events, the rest are not logged", nonce, selftestMaxEvents)
	}
	return n <= selftestMaxEvents
}

// selftestEventRecord is one line of the events file.
type selftestEventRecord struct {
	Nonce  string   `json:"nonce"`
	Policy PolicyID `json:"policy"`
	PID    uint32   `json:"pid"`
	TGID   uint32   `json:"tgid"`
	PPid   uint32   `json:"ppid"`
	UID    uint32   `json:"uid"`
	Comm   string   `json:"comm"`
	File   string   `json:"file"`
	Flags  uint8    `json:"flags"`
	Op     uint8    `json:"op"`
}

// selftestEventFor reports whether ev is a selftest's and, if so, logs it
// in place of every other sink. Called by the drain loop before the
// allowlist filter and emitNotify.
func selftestEventFor(ev Event) bool {
	nonce, ok := selftestReg.match(ev, time.Now())
	if !ok {
		return false
	}
	if !selftestReg.admit(nonce) {
		return true
	}
	logging.LogfLSM("[lsm] selftest nonce=%s %s pid=%d tgid=%d ppid=%d uid=%d comm=%q file=%q flags=0x%02x op=%d (selftest: logged, never notified)",
		nonce, ev.PolicyID, ev.PID, ev.TGID, ev.PPid, ev.UID, ev.Comm, ev.Filename, ev.Flags, uint8(ev.Op))
	rec := selftestEventRecord{
		Nonce: nonce, Policy: ev.PolicyID, PID: ev.PID, TGID: ev.TGID, PPid: ev.PPid,
		UID: ev.UID, Comm: ev.Comm, File: ev.Filename, Flags: ev.Flags, Op: uint8(ev.Op),
	}
	if err := appendSelftestEvent(rec); err != nil {
		logging.LogfLSM("[lsm] selftest nonce=%s: events file: %v", nonce, err)
	}
	return true
}

func appendSelftestEvent(rec selftestEventRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(selftestEventsPath(), os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// readSelftestEvents returns the events file's records for nonce.
func readSelftestEvents(nonce string) ([]selftestEventRecord, error) {
	b, err := os.ReadFile(selftestEventsPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []selftestEventRecord
	for _, line := range splitLines(b) {
		var r selftestEventRecord
		if json.Unmarshal(line, &r) == nil && r.Nonce == nonce {
			out = append(out, r)
		}
	}
	return out, nil
}

func splitLines(b []byte) [][]byte {
	var out [][]byte
	start := 0
	for i, c := range b {
		if c == '\n' {
			if i > start {
				out = append(out, b[start:i])
			}
			start = i + 1
		}
	}
	if start < len(b) {
		out = append(out, b[start:])
	}
	return out
}

// selftestInjectedKeys returns the inode keys an in-force marker asks to
// keep in the two maps. The 60 s inode-map re-sync adds them to what it
// keeps, so it never deletes them under a running selftest, and drops them
// once the marker is gone or expired (a selftest killed before its cleanup
// leaves no stale key behind for long). Read fresh, never from the cache.
var selftestInjectedKeys = func() (watched, knob []inodeKey) {
	m, err := readSelftestMarker(time.Now())
	if err != nil || m == nil {
		return nil, nil
	}
	return m.WatchedInodes, m.KnobInodes
}

// selftestReadyToken is what this drain wrote to the ready file, so it
// removes only its own.
var selftestReadyToken string

type selftestReady struct {
	PID   int    `json:"pid"`
	Token string `json:"token"`
}

// writeSelftestReady announces a running drain that knows the selftest.
// No RuntimeDirectory (a dev run) is not an error: no selftest then.
func writeSelftestReady() {
	if fi, err := os.Stat(selftestRunDir); err != nil || !fi.IsDir() {
		return
	}
	tok, err := newSelftestNonce()
	if err != nil {
		return
	}
	b, _ := json.Marshal(selftestReady{PID: os.Getpid(), Token: tok})
	tmp := selftestReadyPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		logging.LogfLSM("[lsm] selftest ready file: %v", err)
		return
	}
	if err := os.Rename(tmp, selftestReadyPath()); err != nil {
		os.Remove(tmp)
		logging.LogfLSM("[lsm] selftest ready file: %v", err)
		return
	}
	selftestReadyToken = tok
}

// removeSelftestReady removes the ready file if it is still this drain's.
func removeSelftestReady() {
	if selftestReadyToken == "" {
		return
	}
	b, err := os.ReadFile(selftestReadyPath())
	if err == nil {
		var r selftestReady
		if json.Unmarshal(b, &r) == nil && r.Token == selftestReadyToken {
			os.Remove(selftestReadyPath())
		}
	}
	selftestReadyToken = ""
}

// checkSelftestReady is the CLI's check that a drain that knows the
// selftest is running: the ready file is root's and names a live process.
func checkSelftestReady() (int, error) {
	f, err := os.OpenFile(selftestReadyPath(), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if err := rootOnlyRegular(fi); err != nil {
		return 0, err
	}
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return 0, err
	}
	var r selftestReady
	if err := json.Unmarshal(b, &r); err != nil {
		return 0, err
	}
	if r.PID <= 1 {
		return 0, fmt.Errorf("bad pid %d", r.PID)
	}
	if err := syscall.Kill(r.PID, 0); err != nil && !errors.Is(err, syscall.EPERM) {
		return 0, fmt.Errorf("daemon pid %d is not running", r.PID)
	}
	if _, err := os.Stat("/proc/" + strconv.Itoa(r.PID)); err != nil {
		return 0, fmt.Errorf("daemon pid %d is not running", r.PID)
	}
	return r.PID, nil
}
