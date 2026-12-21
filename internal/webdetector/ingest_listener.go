package webdetector

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/logging"
	"cfm/internal/sslcollector"
)

// ── The ingest socket's listener, owned outside the Engine ────────────────────
//
// The same gap as the bridge's (bridge_listener.go): every detectors reload
// built a new IngestSocket that removed /run/cfm/ingest.sock, listened, and
// removed it again on stop, so log-cfm.lua's connects failed in between (and
// nginx logged a [crit] for each), and a late Remove of the old generation
// could even unlink the new one's file. Worse, each connection was bound to
// the Engine that accepted it and closed when that Engine stopped, while the
// edge pools these connections.
//
// Now one accept loop per path lives for the daemon, created by the first
// IngestSocket that serves there and closed only by RetainEdgeSockets. Each
// LINE goes to the IngestSocket and Engine current when it is read, so a
// pooled connection carries on across a reload and feeds the new Engine. A
// retired pair stays current until its successor attaches.

type ingestListener struct {
	path     string
	ln       *net.UnixListener
	ino, dev uint64
	maxConns int

	cur atomic.Pointer[ingestServing]

	ctx    context.Context // the listener's life: its connections end with it
	cancel context.CancelFunc
	done   chan struct{} // closed when the accept loop has returned

	// conns are the accepted connections, closed by close: a connection
	// blocked in a read would otherwise outlive the listener for up to its
	// 60 s read budget and hand one more line to a retired Engine.
	connsMu sync.Mutex
	conns   map[net.Conn]struct{}
	closed  bool
}

// track adds c to the connections close ends; false once the listener closed.
func (l *ingestListener) track(c net.Conn) bool {
	l.connsMu.Lock()
	defer l.connsMu.Unlock()
	if l.closed {
		return false
	}
	l.conns[c] = struct{}{}
	return true
}

func (l *ingestListener) untrack(c net.Conn) {
	l.connsMu.Lock()
	delete(l.conns, c)
	l.connsMu.Unlock()
}

type ingestServing struct {
	s *IngestSocket
	e *Engine
}

var (
	ingestListenersMu sync.Mutex
	ingestListeners   = map[string]*ingestListener{}
)

func (l *ingestListener) current() (*IngestSocket, *Engine) {
	if c := l.cur.Load(); c != nil {
		return c.s, c.e
	}
	return nil, nil
}

func (l *ingestListener) alive() bool {
	select {
	case <-l.done:
		return false
	default:
	}
	ino, dev, ok := socketID(l.path)
	return ok && ino == l.ino && dev == l.dev
}

// attachIngest makes (s, e) the pair that receives the lines on s's path,
// creating the listener when the path has none (or its file is gone or was
// replaced). A pair whose ctx already ended attaches nothing.
func attachIngest(ctx context.Context, s *IngestSocket, e *Engine) error {
	var lost *ingestListener
	defer func() {
		if lost != nil {
			lost.close() // outside the lock, as attachBridge
		}
	}()
	ingestListenersMu.Lock()
	defer ingestListenersMu.Unlock()

	if ctx.Err() != nil {
		return errBridgeRetired
	}
	path := s.sockPath
	if l := ingestListeners[path]; l != nil {
		if l.alive() {
			l.cur.Store(&ingestServing{s: s, e: e})
			return nil
		}
		logging.Logf("[webdetector] ingest socket %s lost its listener (file removed or replaced, or the accept loop exited); listening again", path)
		lost = l
		delete(ingestListeners, path)
	}

	l, err := listenIngest(path, s.maxConnsOrDefault())
	if err != nil {
		return err
	}
	l.cur.Store(&ingestServing{s: s, e: e})
	ingestListeners[path] = l
	go l.acceptLoop()
	logging.Logf("[webdetector] ingest socket listening on unix:%s", path)
	return nil
}

// listenIngest creates the socket, root:cfm 0660 like the bridge's.
func listenIngest(path string, maxConns int) (*ingestListener, error) {
	// Ensure the parent directory exists (tmpfs under systemd is wiped on
	// boot). 0750 root:cfm — workers (cfm group) traverse in to reach the
	// socket. main.go normally does the Chmod+Chown at daemon start; this is a
	// defensive fallback. Only for the socket's own default directory: a socket
	// elsewhere (a test's temp dir) must neither create nor re-own the live
	// /run/cfm, and chowning some other parent (say /tmp) would be worse.
	if runDir := filepath.Dir(DefaultIngestSockPath); filepath.Dir(path) == runDir {
		_ = os.MkdirAll(runDir, 0o750)
		if gid := sslcollector.CfmGroupID(); gid > 0 {
			_ = os.Chown(runDir, 0, gid)
		}
	}
	// A crashed daemon's leftover: nothing in this process listens on it.
	_ = os.Remove(path)

	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("ingest_socket listen %s: %w", path, err)
	}
	ln.SetUnlinkOnClose(false)
	_ = os.Chmod(path, 0o660)
	if gid := sslcollector.CfmGroupID(); gid > 0 {
		_ = os.Chown(path, 0, gid)
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &ingestListener{path: path, ln: ln, maxConns: maxConns, ctx: ctx, cancel: cancel, done: make(chan struct{}), conns: map[net.Conn]struct{}{}}
	l.ino, l.dev, _ = socketID(path)
	return l, nil
}

// acceptLoop accepts until the listener closes. Concurrent connections are
// bounded (audit F52): a slot is taken before serveConn starts and released
// when it ends; a connection over the cap is closed (refused).
func (l *ingestListener) acceptLoop() {
	defer close(l.done)
	sem := make(chan struct{}, l.maxConns)
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			if l.ctx.Err() != nil {
				return
			}
			logging.Logf("[webdetector] ingest accept: %v", err)
			// Avoid a tight error loop if the listener goes unhealthy.
			time.Sleep(250 * time.Millisecond)
			continue
		}
		select {
		case sem <- struct{}{}:
			if !l.track(conn) {
				<-sem
				_ = conn.Close()
				continue
			}
			go func() {
				defer func() { l.untrack(conn); <-sem }()
				serveIngestConn(l.ctx, conn, l.current)
			}()
		default:
			// At the cap: refuse rather than pin another goroutine + 256 KB
			// buffer (see defaultMaxIngestConns). Throttled log.
			if s, _ := l.current(); s != nil {
				s.noteConnRefused(l.maxConns)
			}
			_ = conn.Close()
		}
	}
}

// close stops accepting, closes the accepted connections and removes the
// socket file if it is still the one this listener bound.
func (l *ingestListener) close() {
	l.cancel()
	_ = l.ln.Close()
	l.connsMu.Lock()
	l.closed = true
	for c := range l.conns {
		_ = c.Close()
	}
	l.connsMu.Unlock()
	select {
	case <-l.done:
	case <-time.After(2 * time.Second):
	}
	if ino, dev, ok := socketID(l.path); ok && ino == l.ino && dev == l.dev {
		_ = os.Remove(l.path)
	}
}

// retainIngestListeners closes every ingest listener whose path is not in want.
func retainIngestListeners(want map[string]bool) []string {
	ingestListenersMu.Lock()
	var drop []*ingestListener
	for p, l := range ingestListeners {
		if !want[p] {
			drop = append(drop, l)
			delete(ingestListeners, p)
		}
	}
	ingestListenersMu.Unlock()
	var closed []string
	for _, l := range drop {
		l.close()
		closed = append(closed, l.path)
	}
	return closed
}

// ingestPathAlive reports whether path has a listener whose socket file is
// still the one it bound (Listening: a removed file is not "listening").
func ingestPathAlive(path string) bool {
	ingestListenersMu.Lock()
	l := ingestListeners[path]
	ingestListenersMu.Unlock()
	return l != nil && l.alive()
}

// servingIngest returns the IngestSocket that currently receives on path.
func servingIngest(path string) *IngestSocket {
	ingestListenersMu.Lock()
	l := ingestListeners[path]
	ingestListenersMu.Unlock()
	if l == nil {
		return nil
	}
	s, _ := l.current()
	return s
}
