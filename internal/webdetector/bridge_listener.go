package webdetector

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"cfm/internal/logging"
	"cfm/internal/sslcollector"
)

// ── The bridge's unix listener, owned outside the Engine ──────────────────────
//
// Every detectors reload builds a new Engine and with it a new NginxBridge.
// The bridge used to own its socket: ServeDecisions removed the file, listened,
// and removed it again when its ctx ended. Between the old bridge's teardown
// and the new one's listen the socket did not exist, and every edge call in
// that gap failed with `connect() to unix:/var/run/cfm/cfm_nginx.sock failed
// (2: No such file or directory)` (virgo and orion, 2026-12-21: an operator
// touched detectors.d).
//
// Now one listener per socket path lives for the daemon: created by the first
// bridge that serves on the path, kept across reloads, closed only by
// RetainEdgeSockets (a reload that no longer runs a bridge there, or the
// daemon's stop). Each request is handed to the CURRENT bridge's handler,
// read from an atomic pointer per request: a bridge that starts serving swaps
// itself in, a retired one stays current until its successor does (its state
// is the last one CFM had; the edge gets an answer, not a refused connect),
// and a request already running on the old bridge finishes there. The socket
// file is never removed while the listener is up.

// bridgeListener is the daemon-lifetime listener on one socket path.
type bridgeListener struct {
	path string
	ln   *net.UnixListener
	srv  *http.Server
	// ino / dev identify the socket file this listener bound, so a file
	// replaced under it is noticed (acquire) and close never unlinks a
	// file it did not create.
	ino, dev uint64

	// cur is the handler of the bridge that serves now; nil only before the
	// first attach (never seen by a request: attach runs before Serve).
	cur atomic.Pointer[bridgeServing]

	done chan struct{} // closed when Serve has returned
}

// bridgeServing is one bridge's handler, as installed on the listener.
type bridgeServing struct {
	b *NginxBridge
	h http.Handler
}

// errBridgeRetired: the bridge's ctx ended before it could attach.
var errBridgeRetired = errors.New("nginx_bridge: retired before it attached")

var (
	bridgeListenersMu sync.Mutex
	bridgeListeners   = map[string]*bridgeListener{}
)

// ServeHTTP hands the request to the current bridge.
func (l *bridgeListener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s := l.cur.Load()
	if s == nil {
		http.Error(w, "bridge not ready", http.StatusServiceUnavailable)
		return
	}
	s.h.ServeHTTP(w, r)
}

// alive reports whether the listener still serves and its socket file is
// the one it bound.
func (l *bridgeListener) alive() bool {
	select {
	case <-l.done:
		return false
	default:
	}
	ino, dev, ok := socketID(l.path)
	return ok && ino == l.ino && dev == l.dev
}

// socketID returns the inode and device of the socket file at path.
func socketID(path string) (ino, dev uint64, ok bool) {
	st, err := os.Lstat(path)
	if err != nil || st.Mode()&os.ModeSocket == 0 {
		return 0, 0, false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return uint64(sys.Ino), uint64(sys.Dev), true
}

// attachBridge makes h, b's handler, the one that serves sockPath, creating
// the listener when the path has none (or its socket file is gone or was
// replaced). The handler is installed before the listener serves, so no
// request ever meets a listener without one.
//
// A bridge whose ctx already ended attaches nothing (errBridgeRetired): a
// goroutine of a retired generation that ran late must never take the socket
// back from its successor.
func attachBridge(ctx context.Context, sockPath string, b *NginxBridge, h http.Handler) error {
	var lost *bridgeListener
	defer func() {
		// Closed outside the lock: Shutdown may wait 2 s, and the manager
		// (RetainBridgeListeners, under its own lock) must not wait on it.
		if lost != nil {
			lost.close()
		}
	}()
	bridgeListenersMu.Lock()
	defer bridgeListenersMu.Unlock()

	if ctx.Err() != nil {
		return errBridgeRetired
	}
	if l := bridgeListeners[sockPath]; l != nil {
		if l.alive() {
			if old := l.cur.Swap(&bridgeServing{b: b, h: h}); old != nil && old.b != b {
				old.b.retire() // no new request reaches it any more
			}
			return nil
		}
		// Its file was removed or replaced, or Serve died: the edge cannot
		// reach it any more, so a new listener costs nothing it still had.
		// The inode check keeps its close from unlinking the new file.
		logging.Logf("[nginx_bridge] socket %s lost its listener (file removed or replaced, or the server exited); listening again", sockPath)
		lost = l
		delete(bridgeListeners, sockPath)
	}

	l, err := listenBridge(sockPath)
	if err != nil {
		return err
	}
	l.cur.Store(&bridgeServing{b: b, h: h})
	bridgeListeners[sockPath] = l
	go func() {
		defer close(l.done)
		if err := l.srv.Serve(l.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logging.Logf("[nginx_bridge] decision server on unix:%s exited: %v", sockPath, err)
		}
	}()
	logging.Logf("[nginx_bridge] decision server listening on unix:%s", sockPath)
	return nil
}

// listenBridge creates the socket: its directory (root:cfm 0750), a stale
// file a crashed daemon left removed, then root:cfm 0660 so edge workers (the
// cfm group) can connect.
func listenBridge(sockPath string) (*bridgeListener, error) {
	if dir := filepath.Dir(sockPath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
		if gid := sslcollector.CfmGroupID(); gid > 0 {
			_ = os.Chown(dir, 0, gid)
		}
	}
	// A leftover file (a crashed or killed daemon's): nothing in this process
	// listens on it, or bridgeListeners would hold it.
	_ = os.Remove(sockPath)

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("nginx_bridge listen %s: %w", sockPath, err)
	}
	// close removes the file itself, and only when it is still this one.
	ln.SetUnlinkOnClose(false)
	_ = os.Chmod(sockPath, 0o660)
	if gid := sslcollector.CfmGroupID(); gid > 0 {
		_ = os.Chown(sockPath, 0, gid)
	}
	l := &bridgeListener{path: sockPath, ln: ln, done: make(chan struct{})}
	l.ino, l.dev, _ = socketID(sockPath)
	l.srv = newBridgeHTTPServer(l)
	return l, nil
}

// close stops the listener, lets requests in flight finish (2 s, as the
// bridge's own shutdown did), and removes the socket file if it is still the
// one this listener bound.
func (l *bridgeListener) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = l.srv.Shutdown(ctx)
	_ = l.ln.Close() // Serve never started (or already closed it): harmless
	if s := l.cur.Load(); s != nil {
		s.b.retire() // its handlers are done (Shutdown) or cut off
	}
	if ino, dev, ok := socketID(l.path); ok && ino == l.ino && dev == l.dev {
		_ = os.Remove(l.path)
	}
}

// RetainEdgeSockets closes every edge socket listener (the bridge's,
// bridge_listener.go, and the log ingest's, ingest_listener.go) whose path is
// not in keep, and removes its socket file. The detectors manager calls it
// after each (re)start with the sockets of the web detector it started, if
// any (a reload that turns the web detector off, or moves EDGE_SOCK, drops
// the old socket as a restart would), and with nothing at the daemon's stop.
func RetainEdgeSockets(keep ...string) {
	want := make(map[string]bool, len(keep))
	for _, p := range keep {
		if p != "" {
			want[p] = true
		}
	}
	bridgeListenersMu.Lock()
	var drop []*bridgeListener
	for p, l := range bridgeListeners {
		if !want[p] {
			drop = append(drop, l)
			delete(bridgeListeners, p)
		}
	}
	bridgeListenersMu.Unlock()
	sort.Slice(drop, func(i, j int) bool { return drop[i].path < drop[j].path })
	for _, l := range drop {
		l.close()
		logging.Logf("[nginx_bridge] decision server on unix:%s closed", l.path)
	}
	for _, p := range retainIngestListeners(want) {
		logging.Logf("[webdetector] ingest socket on unix:%s closed", p)
	}
}

// servingBridge returns the bridge that currently answers on sockPath (tests),
// or nil.
func servingBridge(sockPath string) *NginxBridge {
	bridgeListenersMu.Lock()
	l := bridgeListeners[sockPath]
	bridgeListenersMu.Unlock()
	if l == nil {
		return nil
	}
	if s := l.cur.Load(); s != nil {
		return s.b
	}
	return nil
}

// SockPath is the unix socket the bridge serves on.
func (b *NginxBridge) SockPath() string {
	if b == nil {
		return ""
	}
	return b.cfg.SockPath
}

// Enabled reports whether the bridge serves at all (a socket path is set).
func (b *NginxBridge) Enabled() bool {
	return b != nil && b.cfg.Enabled
}
