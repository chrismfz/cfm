package webdetector

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// closeIngestListenerForTest closes only path's ingest listener.
func closeIngestListenerForTest(path string) {
	ingestListenersMu.Lock()
	l := ingestListeners[path]
	delete(ingestListeners, path)
	ingestListenersMu.Unlock()
	if l != nil {
		l.close()
	}
}

// shortIngestPath is a short socket path whose listener is closed at cleanup.
func shortIngestPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "cfmin")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "i.sock")
	t.Cleanup(func() {
		closeIngestListenerForTest(p)
		_ = os.RemoveAll(dir)
	})
	return p
}

// ingestGeneration is one reload's IngestSocket + Engine, recording the lines
// that reach its Engine.
type ingestGeneration struct {
	s    *IngestSocket
	e    *Engine
	rec  *recordingAdapter
	stop func()
}

func startIngestGeneration(t *testing.T, sock string) *ingestGeneration {
	t.Helper()
	g := &ingestGeneration{
		s:   &IngestSocket{sockPath: sock, maxConns: defaultMaxIngestConns},
		e:   NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute}),
		rec: &recordingAdapter{},
	}
	g.e.adapter = g.rec
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.s.Serve(ctx, g.e) }()
	waitUntil(t, 5*time.Second, func() bool { return servingIngest(sock) == g.s }, "the generation to attach")
	if !g.s.Listening() {
		waitUntil(t, time.Second, g.s.Listening, "Listening")
	}
	g.stop = func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	}
	return g
}

// A detectors reload builds a new Engine and IngestSocket after the old ones
// stopped. Senders dialing the whole time, and a watcher stat'ing the file,
// must see no dial failure and no moment without the socket; a connection the
// edge keeps pooled across the reloads must keep working and feed the NEWEST
// Engine.
func TestIngestEngineRebuildKeepsTheSocket(t *testing.T) {
	sock := shortIngestPath(t)
	g := startIngestGeneration(t, sock)

	pooled, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer pooled.Close()

	var (
		quit                        = make(chan struct{})
		wg                          sync.WaitGroup
		sends, dialFails, sendFails atomic.Int64
		stats, statFail             atomic.Int64
		firstErr                    atomic.Value
	)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for n := 0; ; n++ {
				select {
				case <-quit:
					return
				default:
				}
				c, err := net.DialTimeout("unix", sock, time.Second)
				sends.Add(1)
				if err != nil {
					dialFails.Add(1)
					firstErr.CompareAndSwap(nil, err.Error())
					continue
				}
				_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, err := fmt.Fprintf(c, "fresh-%d-%d\n", i, n); err != nil {
					sendFails.Add(1)
					firstErr.CompareAndSwap(nil, err.Error())
				}
				_ = c.Close()
				// Paced: a tight loop of 4 dialers outruns the accept loop
				// under -race and fills the listen backlog (EAGAIN), which
				// says nothing about a reload.
				time.Sleep(200 * time.Microsecond)
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-quit:
				return
			default:
			}
			if _, _, ok := socketID(sock); !ok {
				statFail.Add(1)
			}
			stats.Add(1)
		}
	}()

	gens := 20
	if testing.Short() {
		gens = 5
	}
	for i := 0; i < gens; i++ {
		time.Sleep(5 * time.Millisecond)
		g.stop()
		g = startIngestGeneration(t, sock)
	}
	time.Sleep(5 * time.Millisecond)
	close(quit)
	wg.Wait()
	defer g.stop()

	if dialFails.Load()+sendFails.Load()+statFail.Load() != 0 {
		t.Fatalf("over %d rebuilds: %d sends, %d dial failures, %d send failures; socket missing at %d of %d stats; first error: %v",
			gens, sends.Load(), dialFails.Load(), sendFails.Load(), statFail.Load(), stats.Load(), firstErr.Load())
	}

	// The pooled connection, accepted by the first generation, feeds the last.
	if _, err := fmt.Fprintf(pooled, "pooled-line\n"); err != nil {
		t.Fatalf("pooled connection after %d rebuilds: %v", gens, err)
	}
	waitUntil(t, 2*time.Second, func() bool {
		for _, l := range g.rec.snapshot() {
			if l == "pooled-line" {
				return true
			}
		}
		return false
	}, "the pooled connection's line to reach the newest Engine")
	t.Logf("%d rebuilds, %d sends, %d stats: no failure", gens, sends.Load(), stats.Load())
}

// A pair cancelled before it attached never takes the socket; closing the
// listener (RetainEdgeSockets) removes the file; a file removed under a live
// listener is noticed at the next attach.
func TestIngestListenerLateAttachCloseAndLostFile(t *testing.T) {
	sock := shortIngestPath(t)
	g := startIngestGeneration(t, sock)
	st, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o660 {
		t.Errorf("socket mode %v, want 0660", st.Mode().Perm())
	}

	late := &IngestSocket{sockPath: sock}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := late.Serve(ctx, NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute})); err != nil {
		t.Fatalf("a cancelled pair: %v", err)
	}
	if servingIngest(sock) != g.s {
		t.Fatal("a pair cancelled before it attached took the socket")
	}
	g.stop()

	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	g = startIngestGeneration(t, sock)
	g.stop()
	if c, err := net.Dial("unix", sock); err != nil {
		t.Fatalf("after the file was removed: %v, want a new listener", err)
	} else {
		_ = c.Close()
	}

	RetainEdgeSockets(otherEdgeSocks(sock)...)
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Errorf("socket after the listener closed: %v, want it removed", err)
	}
	if c, err := net.Dial("unix", sock); err == nil {
		_ = c.Close()
		t.Error("dial after the listener closed succeeded")
	}
}

// otherEdgeSocks is every bridge and ingest listener's path but p, so a
// RetainEdgeSockets in a test closes only p.
func otherEdgeSocks(p string) []string {
	keep := otherBridgeSocks(p)
	ingestListenersMu.Lock()
	defer ingestListenersMu.Unlock()
	for k := range ingestListeners {
		if k != p {
			keep = append(keep, k)
		}
	}
	return keep
}

// Closing the listener (the web detector turned off, the daemon's stop) ends
// the connections it accepted, not only the accept loop: a pooled one held
// open would otherwise feed a retired Engine for up to its read budget.
func TestIngestListenerCloseEndsHeldConnections(t *testing.T) {
	sock := shortIngestPath(t)
	g := startIngestGeneration(t, sock)
	g.stop()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitUntil(t, 2*time.Second, func() bool {
		ingestListenersMu.Lock()
		defer ingestListenersMu.Unlock()
		l := ingestListeners[sock]
		if l == nil {
			return false
		}
		l.connsMu.Lock()
		defer l.connsMu.Unlock()
		return len(l.conns) == 1
	}, "the connection to be accepted")

	closeIngestListenerForTest(sock)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("held connection after close: read %v, want EOF", err)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// A socket file removed under the listener is not "listening": an unknown
// must never read as OK.
func TestIngestListeningFalseWhenTheFileIsGone(t *testing.T) {
	sock := shortIngestPath(t)
	g := startIngestGeneration(t, sock)
	defer g.stop()
	if !g.s.Listening() {
		t.Fatal("Listening false while serving")
	}
	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	if g.s.Listening() {
		t.Fatal("Listening true with the socket file removed")
	}
}
