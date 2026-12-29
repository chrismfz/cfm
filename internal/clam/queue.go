package clam

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Two queues. A file over largeFile may take clamd minutes (a 10 MB zip of a site's plugins took 70 s on a
// busy node, 2026-12-29), so those wait in a queue of their own with one worker: however many come, the
// small uploads go on. What is queued is held: the sweep of the pending directory leaves it alone, and
// together the large files take at most maxHeld of the disk.
const (
	largeFile  = 1 << 20
	largeQueue = 64
	maxHeld    = 2 << 30

	// MaxUpload: a larger file is not queued. It is CFM's MaxFileSize for clamd, which answers OK for what is
	// over it without a look: "clean" would be untrue.
	MaxUpload = 100 << 20

	sweepEvery = 5 * time.Minute
	sweepAge   = 10 * time.Minute
)

// clamd itself stops at 120 s (its MaxScanTime) and says OK; that is no "clean" either. (Vars for tests.)
var (
	largeScanTime = 130 * time.Second
	clamdStops    = 119 * time.Second
)

// scanTime is how long to wait for the scan of a queued file of this size.
func (m *Manager) scanTime(size int64) time.Duration {
	if size > largeFile {
		return max(m.cfg.Timeout, largeScanTime)
	}
	return m.cfg.Timeout
}

// Reserve says whether a file of this size would be queued now, before it is copied for that, and keeps
// its bytes until done is called: right before Enqueue, or when nothing comes of it. No is counted as a dropped upload.
func (m *Manager) Reserve(size int64) (done func(), ok bool) {
	if m == nil {
		return func() {}, false
	}
	m.heldMu.Lock()
	defer m.heldMu.Unlock()
	if !m.started.Load() || !m.roomLocked(size) {
		m.health.queueDrops.Add(1)
		return func() {}, false
	}
	if size <= largeFile {
		return func() {}, true
	}
	m.reserved += size
	return sync.OnceFunc(func() {
		m.heldMu.Lock()
		m.reserved -= size
		m.heldMu.Unlock()
	}), true
}

func (m *Manager) roomLocked(size int64) bool {
	if size > largeFile {
		return len(m.large) < cap(m.large) && m.heldLarge+m.reserved+size <= maxHeld
	}
	return len(m.jobs) < cap(m.jobs)
}

type enqueued int

const (
	queued enqueued = iota
	noRoom
	stopped
)

// enqueue puts a job into its queue and holds its file.
func (m *Manager) enqueue(job Job) enqueued {
	var size int64
	if fi, err := os.Lstat(job.Path); err == nil && fi.Mode().IsRegular() {
		size = fi.Size()
	}
	m.heldMu.Lock()
	defer m.heldMu.Unlock()
	if !m.started.Load() {
		return stopped
	}
	if _, twice := m.held[job.Path]; twice || !m.roomLocked(size) {
		return noRoom
	}
	to := m.jobs
	if size > largeFile {
		to = m.large
	}
	select {
	case to <- job:
	default:
		return noRoom
	}
	m.held[job.Path] = size
	if size > largeFile {
		m.heldLarge += size
	}
	return queued
}

// release ends the hold of a job's file, once it is done with.
func (m *Manager) release(job Job) {
	m.heldMu.Lock()
	defer m.heldMu.Unlock()
	if size, ok := m.held[job.Path]; ok {
		delete(m.held, job.Path)
		if size > largeFile {
			m.heldLarge -= size
		}
	}
}

// dropQueued empties the queues of a manager that stops (a changed cfm.conf makes a new one): each upload has its line,
// and its copy goes.
func (m *Manager) dropQueued() {
	for {
		var job Job
		select {
		case job = <-m.jobs:
		case job = <-m.large:
		default:
			return
		}
		logf("[clam_scan] result=dropped ip=%s host=%s uri=%s reason=%s why=%q",
			job.IP, job.Host, job.URI, job.Reason, "the scanner was restarted")
		if job.TempCopy {
			_ = os.Remove(job.Path)
		}
		m.release(job)
	}
}

// sweepLoop removes what a daemon that ended left in the pending directory, and in cfm-edge's two.
func (m *Manager) sweepLoop() {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-t.C:
			m.sweep(m.cfg.PendingDir, "upload_", sweepAge)
			if m.cfg.UploadsDir != "" {
				m.sweep(m.takenDir(), "upload_", sweepAge)
				m.sweep(m.cfg.UploadsDir, "", sweepAge) // a worker that ended before it wrote the note
			}
		}
	}
}

// sweep removes from dir the files with this prefix that are older than maxAge and in no queue.
func (m *Manager) sweep(dir, prefix string, maxAge time.Duration) {
	// Not through a symlink at dir (one planted before scanner became
	// 0750): it would remove upload_* files wherever it points.
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-maxAge)
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.ModTime().Before(cutoff) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		m.heldMu.Lock()
		_, held := m.held[path]
		m.heldMu.Unlock()
		if held {
			continue
		}
		logf("[clam] sweep removed stale temp path=%s age=%s", path, time.Since(info.ModTime()).Round(time.Second))
		_ = os.Remove(path)
	}
}
