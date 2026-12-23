package sslcollector

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"cfm/internal/logging"
)

func forceSnapshot() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("CFM_SSLCOLLECTOR_FORCE_SNAPSHOT")))
	return v == "1" || v == "true" || v == "on" || v == "yes"
}

// snapshotPathForTests is the on-disk JSON used by the cfm-edge
// workers' load_from_snapshot() to seed their in-memory cert store at
// init_worker time. The daemon is the sole writer; workers are readers
// only. This eliminates the race where a worker calling /dumpall mid-
// Refresh would overwrite a previously-good snapshot with a partial
// payload.
//
// Exposed as a var rather than a const so tests can point it at a
// tempdir; production code must not mutate it.
var snapshotPathForTests = "/var/lib/cfm/sslcollector/dump.json"

func snapshotPath() string { return snapshotPathForTests }

// snapshotMu serializes concurrent snapshot writes. Refresh() can be
// invoked from the watcher goroutine, the discovery ticker, the stat
// ticker, and the /refresh socket handler. The OS atomic-rename below
// keeps readers safe, but we still need to keep the regression-guard
// read+compare under a lock so two concurrent writers do not both see
// "no existing snapshot" and race to create one.
var snapshotMu sync.Mutex

// WriteSnapshot serializes the collector's current cert index and writes
// it to /var/lib/cfm/sslcollector/dump.json. Best-effort: errors are
// logged but never returned to callers, because a missing snapshot only
// degrades the next boot's recovery — it never breaks the running
// daemon.
//
// Two guard rails:
//
//   - Refuse to overwrite with an empty payload. If Refresh runs before
//     any cert source is populated (e.g. cPanel install in progress),
//     we keep whatever snapshot was already on disk rather than letting
//     the workers boot with zero certs.
//   - Never drop a large part of the existing snapshot at once: the names
//     a scan lost keep their previous pairs for a while, next to
//     everything the scan did find (snapshot_hold.go). Catches the
//     partial-overwrite hazard the operator hit on reboot, a transient
//     scan that returned fewer pairs than the previous good state.
func (c *Collector) WriteSnapshot() {
	snapshotMu.Lock()
	defer snapshotMu.Unlock()

	// Unchanged index (the hourly discovery Refresh, a stat-tick Refresh of
	// a touched-but-identical file, the watcher and the stat tick both
	// firing for one change): the file on disk is already this version, so
	// skip the rebuild — on a 7 800-host node it re-read every PEM and
	// wrote ~110 MB, taking ~18 s.
	//
	// The skip re-stamps the file's mtime, so it says when the daemon last
	// confirmed the file current. Only a Complete one is skipped. A held
	// file (snapshot_hold.go) made from this same index, with no name due
	// to go, is skipped too.
	path := snapshotPath()
	if f, err := openSnapshotFile(path); err == nil {
		h, ok := readSnapshotHeaderFrom(f, false)
		// The manifest must be bound to this file and its blob there
		// (snapshot_manifest.go): the first write after an upgrade, or after
		// a crash between the renames, makes all three.
		index := c.Stats().Version
		bound := func() bool { return manifestBound(f, path, h.Version) || !manifestVersionOK(h.Version) }
		if ok && h.Complete && !forceSnapshot() &&
			snapshotHold.current(h.Version, index, snapshotNow()) && bound() {
			_ = f.Close()
			return
		}
		if ok && h.Complete && h.Version != "" && h.Version == index && !forceSnapshot() && bound() {
			// the file is the index: no name is missing any more
			snapshotHold = snapshotHoldState{}
			// On the open file: by name, a symlink swapped in meanwhile
			// would have root stamp its target.
			now := time.Now()
			ts := []syscall.Timeval{syscall.NsecToTimeval(now.UnixNano()), syscall.NsecToTimeval(now.UnixNano())}
			_ = syscall.Futimes(int(f.Fd()), ts)
			_ = f.Close()
			return
		}
		_ = f.Close()
	}

	c.mu.RLock()
	empty := len(c.exact)+len(c.wildSuffix) == 0
	c.mu.RUnlock()
	if empty {
		logging.Logf("[sslcollector] snapshot: skip write (zero entries; keeping existing on-disk snapshot if any)")
		return
	}

	// Written straight to the temp file (the payload is never whole in
	// memory), with the names a large loss would drop held (buildSnapshot).
	tmp, blob, res, keep, err := c.buildSnapshot(path)
	if err != nil {
		logging.Logf("[sslcollector] snapshot: write failed: %v", err)
		return
	}
	exactN, wildN := res.ExactN, res.WildN
	if exactN+wildN == res.Held {
		discardSnapshotTmp(tmp)
		logging.Logf("[sslcollector] snapshot: skip write (zero entries; keeping existing on-disk snapshot if any)")
		return
	}

	// dump.blob, then dump.manifest naming this temp file, then the JSON
	// (cfm-edge ROADMAP.md §4, phase 3c); the directory synced last.
	manNote := writeManifestFor(tmp, path, blob, res.Version, res.Complete)
	if err := commitSnapshotTmp(tmp, path); err != nil {
		logging.Logf("[sslcollector] snapshot: write failed: %v", err)
		return
	}
	syncDir(filepath.Dir(path))
	noteSnapshotReplaced(res.Version, time.Now())
	// only now: a failed write leaves the clocks as they were
	snapshotHold = snapshotHoldState{}
	if keep != nil && keep.holding {
		if res.Held > 0 {
			snapshotHold = snapshotHoldState{missing: keep.missing, file: res.Version, index: res.index, until: keep.until()}
		}
		if res.Held > 0 {
			logging.Logf("[sslcollector] snapshot: shrink guard: %d of the %d names written are missing from the scan and kept from the previous snapshot (each until it has been missing for %s); %d let go (that long, expired, or under a valid wildcard). CFM_SSLCOLLECTOR_FORCE_SNAPSHOT=1 drops them all at once.",
				res.Held, exactN+wildN, snapshotHoldFor, keep.dropped)
		} else {
			logging.Logf("[sslcollector] snapshot: shrink guard: no name is held any more (%d let go now)", keep.dropped)
		}
	}
	if res.Changed > 0 {
		logging.Logf("[sslcollector] snapshot: wrote %d exact + %d wild entries to %s (not complete: %d pair(s) changed since the scan, left out until the rescan; %s)",
			exactN, wildN, path, res.Changed, manNote)
		return
	}
	logging.Logf("[sslcollector] snapshot: wrote %d exact + %d wild entries to %s (%s)",
		exactN, wildN, path, manNote)
}

// readSnapshotCounts returns (exactN, wildN, ok). ok=false when the file
// is missing, unreadable, or not valid JSON — in which case the shrink
// guard treats the new write as unconditionally safe (better to have a
// fresh snapshot than to keep a corrupted one).
func readSnapshotCounts(path string) (int, int, bool) {
	h, ok := readSnapshotHeader(path, true)
	return h.ExactN, h.WildN, ok
}

// snapshotHeader is the front of a snapshot: its version and entry counts.
type snapshotHeader struct {
	Version      string
	ExactN       int
	WildN        int
	Complete     bool // every indexed name is in it (absent in an older file: false)
	countsInHead bool
}

// readSnapshotHeader reads the version (and, with needCounts, the entry
// counts) off the front of a snapshot without decoding its entries: a
// snapshot written since 2026-10-10 carries exact_n / wild_n ahead of the
// entries. An older one has no counts there, so with needCounts its entries
// are counted one by one as a stream (each decoded and dropped). ok=false
// for a missing, unreadable or malformed file, or one with no version.
func readSnapshotHeader(path string, needCounts bool) (snapshotHeader, bool) {
	f, err := openSnapshotFile(path)
	if err != nil {
		return snapshotHeader{}, false
	}
	defer f.Close()
	return readSnapshotHeaderFrom(f, needCounts)
}

// snapshotReplaced is when this process last put another version on disk.
var snapshotReplaced struct {
	sync.Mutex
	version string
	at      time.Time
}

func noteSnapshotReplaced(version string, now time.Time) {
	r := &snapshotReplaced
	r.Lock()
	defer r.Unlock()
	if version != r.version {
		r.version, r.at = version, now
	}
}

// SnapshotReplaced is when this process last wrote a snapshot of another
// version than its write before (or its first one); zero when it wrote none.
// Unlike SnapshotWritten it does not move when a scan finds the file current.
func SnapshotReplaced() time.Time {
	snapshotReplaced.Lock()
	defer snapshotReplaced.Unlock()
	return snapshotReplaced.at
}

// SnapshotWritten is when the on-disk snapshot was last written (a write
// that finds it current stamps it too); zero when it cannot be told.
func SnapshotWritten() time.Time {
	st, err := os.Lstat(snapshotPath())
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}

// SnapshotVersion is the version and completeness the on-disk snapshot
// (dump.json, what cfm-edge's native store loads) says, from its header
// only. ok=false for a missing, unreadable or malformed file.
func SnapshotVersion() (version string, complete bool, ok bool) {
	h, ok := readSnapshotHeader(snapshotPath(), false)
	return h.Version, h.Complete, ok
}

func readSnapshotHeaderFrom(r io.Reader, needCounts bool) (snapshotHeader, bool) {
	var h snapshotHeader
	dec := json.NewDecoder(bufio.NewReaderSize(r, 4096))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return h, false
	}
	var haveExact, haveWild, haveVersion bool
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return h, false
		}
		key, _ := t.(string)
		switch key {
		case "version":
			if err := dec.Decode(&h.Version); err != nil {
				return h, false
			}
			haveVersion = true
		case "exact_n":
			if err := dec.Decode(&h.ExactN); err != nil {
				return h, false
			}
			haveExact, h.countsInHead = true, true
		case "wild_n":
			if err := dec.Decode(&h.WildN); err != nil {
				return h, false
			}
			haveWild = true
		case "complete":
			if err := dec.Decode(&h.Complete); err != nil {
				return h, false
			}
		case "exact", "wild":
			if haveExact && haveWild {
				return h, haveVersion
			}
			if !needCounts {
				// An older snapshot (no counts ahead): its version is all a
				// caller without needCounts wants, and it is not Complete.
				return h, haveVersion && h.Version != ""
			}
			n, ok := countArray(dec)
			if !ok {
				return h, false
			}
			if key == "exact" {
				h.ExactN, haveExact = n, true
			} else {
				h.WildN, haveWild = n, true
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return h, false
			}
		}
	}
	if _, err := dec.Token(); err != nil { // the closing brace: a whole object
		return h, false
	}
	return h, haveVersion && haveExact && haveWild
}

// countArray counts the elements of the array the decoder is at, decoding
// and dropping one at a time.
func countArray(dec *json.Decoder) (int, bool) {
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return 0, false
	}
	n := 0
	for dec.More() {
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return 0, false
		}
		n++
	}
	if _, err := dec.Token(); err != nil {
		return 0, false
	}
	return n, true
}

// openCurrentSnapshot opens the on-disk snapshot when it is Complete and holds
// version, for
// /dumpall to stream. The version is read off the open file itself, so a
// snapshot renamed in between is either the old file (still open, still
// whole) or rejected. ok=false: build the payload instead.
func openCurrentSnapshot(version string) (*os.File, int64, bool) {
	if version == "" {
		return nil, 0, false
	}
	f, err := openSnapshotFile(snapshotPath())
	if err != nil {
		return nil, 0, false
	}
	h, ok := readSnapshotHeaderFrom(f, false)
	st, serr := f.Stat()
	if !ok || !h.Complete || h.Version != version || serr != nil {
		_ = f.Close()
		return nil, 0, false
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return nil, 0, false
	}
	return f, st.Size(), true
}

// openSnapshotFile opens the snapshot for reading: not through a symlink,
// and only a regular file. The directory was writable by the edge's user
// before #2123 (0750 root:cfm at every start since), and a FIFO planted at
// dump.json blocked a plain open forever — every
// /dumpall and every snapshot write (under snapshotMu) with it.
func openSnapshotFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	return f, nil
}

// writeSnapshotAtomic writes body to path via a sibling .tmp file +
// rename (openSnapshotTmp + commitSnapshotTmp).
func writeSnapshotAtomic(path string, body []byte) error {
	f, err := openSnapshotTmp(path)
	if err != nil {
		return err
	}
	if _, werr := f.Write(body); werr != nil {
		discardSnapshotTmp(f)
		return fmt.Errorf("write %s: %w", f.Name(), werr)
	}
	return commitSnapshotTmp(f, path)
}

// openSnapshotTmp creates the temp file a snapshot is written to before
// commitSnapshotTmp renames it over path: a new file with a random name
// (O_EXCL), never a fixed one — the directory was group-writable by the
// edge's user before #2123, and a fixed "dump.json.tmp" planted as a
// symlink had root truncate, fill and chmod/chown the link's target. The
// daemon makes the directory 0750 root:cfm at start (cmd/cfm/main.go), and
// cfm-edge's native store refuses a directory others can write (its loader,
// 2026-12-18). Should it be removed while the daemon runs, this recreates it
// 0750 at most (the unit's UMask=0077 makes that 0700, root's): unreadable
// by the edge until the next start fixes it, never writable by it.
func openSnapshotTmp(path string) (*os.File, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", dir, err)
	}
	// Temp files left by a crash: the fixed name an older daemon used, and
	// an hour-old random one (writes are serialised; Remove does not follow
	// a symlink).
	_ = os.Remove(path + ".tmp")
	if old, _ := filepath.Glob(path + ".tmp-*"); len(old) > 0 {
		for _, o := range old {
			if st, err := os.Lstat(o); err == nil && time.Since(st.ModTime()) > time.Hour {
				_ = os.Remove(o)
			}
		}
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return nil, fmt.Errorf("create temp in %s: %w", dir, err)
	}
	return f, nil
}

// discardSnapshotTmp closes and removes a .tmp file that is not committed.
func discardSnapshotTmp(f *os.File) {
	_ = f.Close()
	_ = os.Remove(f.Name())
}

// commitSnapshotTmp sets the temp file's mode and group, fsyncs, closes and
// renames it over path. The explicit Chmod makes the snapshot 0640 whatever
// the daemon's umask (often 0077 from systemd) or CreateTemp's 0600, so the
// cfm-edge workers (cfm group) can read it: without it they silently
// fell through to the fallback cert path on every reload.
func commitSnapshotTmp(f *os.File, path string) error {
	tmp := f.Name()
	// Force the on-disk mode independently of the process umask (CreateTemp
	// makes 0600). On the open file, not the name: see openSnapshotTmp.
	if cerr := f.Chmod(0o640); cerr != nil {
		logging.Logf("[sslcollector] snapshot: WARNING chmod tmp %s: %v", tmp, cerr)
	}
	if gid := CfmGroupID(); gid > 0 {
		if cerr := f.Chown(0, gid); cerr != nil {
			logging.Logf("[sslcollector] snapshot: WARNING chown tmp %s to root:%d: %v", tmp, gid, cerr)
		}
	}
	if serr := f.Sync(); serr != nil {
		discardSnapshotTmp(f)
		return fmt.Errorf("fsync %s: %w", tmp, serr)
	}
	if cerr := f.Close(); cerr != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close %s: %w", tmp, cerr)
	}
	if rerr := os.Rename(tmp, path); rerr != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename %s -> %s: %w", tmp, path, rerr)
	}
	// No chmod/chown by name after the rename: the rename keeps the inode
	// set up above, and a name in this directory can be a planted symlink.
	return nil
}
