package webdetector

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// shortSockPath returns a socket path short enough for sun_path (108 bytes;
// t.TempDir can exceed it). At cleanup it closes the listener on it and waits
// for the hook queues of the bridges serveGeneration started there (retire
// stops them in the background), so nothing of them outlives the test.
func shortSockPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "cfmbr")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "b.sock")
	t.Cleanup(func() {
		closeBridgeListenerForTest(p)
		servedBridgesMu.Lock()
		served := servedBridges[p]
		delete(servedBridges, p)
		servedBridgesMu.Unlock()
		for _, b := range served {
			select {
			case <-b.hookDone:
			case <-time.After(5 * time.Second):
				t.Error("a bridge's hook queue still runs after its listener closed")
			}
		}
		_ = os.RemoveAll(dir)
	})
	return p
}

// servedBridges is the bridges serveGeneration started, by socket path.
var (
	servedBridgesMu sync.Mutex
	servedBridges   = map[string][]*NginxBridge{}
)

// closeBridgeListenerForTest closes only path's listener (RetainEdgeSockets
// with no argument would close every test's).
func closeBridgeListenerForTest(path string) {
	bridgeListenersMu.Lock()
	l := bridgeListeners[path]
	delete(bridgeListeners, path)
	bridgeListenersMu.Unlock()
	if l != nil {
		l.close()
		<-l.done
	}
}

// bridgeGet dials sock afresh (the edge's cosocket connect), sends one GET
// with token and returns the status. A dial error is returned as dialErr.
func bridgeGet(sock, path, token string) (status int, dialErr, err error) {
	c, dialErr := net.DialTimeout("unix", sock, time.Second)
	if dialErr != nil {
		return 0, dialErr, nil
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: cfm\r\nX-CFM-Token: %s\r\nConnection: close\r\n\r\n", path, token); err != nil {
		return 0, nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0, nil, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil, nil
}

// serveGeneration starts e's bridge and waits until it answers on sock. The
// returned stop cancels it and waits for ServeDecisions to return, as the
// manager's stopAll waits for the wrapper's srvWG.
func serveGeneration(t *testing.T, b *NginxBridge, sock string) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.ServeDecisions(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for servingBridge(sock) != b {
		select {
		case err := <-done:
			cancel()
			t.Fatalf("ServeDecisions returned before attaching: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("bridge never attached")
		}
		time.Sleep(time.Millisecond)
	}
	servedBridgesMu.Lock()
	servedBridges[sock] = append(servedBridges[sock], b)
	servedBridgesMu.Unlock()
	return func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("ServeDecisions: %v", err)
		}
	}
}

// ServeDecisions returns only when every writer of cfm-edge's files has: each
// is held here in a pass of its loop, and the last one let go ends the call.
// One that is not waited for shows only if it is let go last, so the source is
// looked at too.
func TestServeDecisionsWaitsForItsFileWriters(t *testing.T) {
	sock := shortSockPath(t)
	t.Cleanup(SetDefaultDirsForTest(t.TempDir()))
	SetClamScanPolicy(false, false, false) // known, or the uploads' writer does not get as far
	t.Cleanup(func() { clamPolicyKnown.Store(false) })

	const writers = 6
	in, letGo := make(chan struct{}, writers), make(chan struct{})
	var ended atomic.Bool // later passes, while the others are still on their way, count for nothing
	wanted := edgeTablesWanted
	edgeTablesWanted = func() bool {
		if !ended.Load() {
			in <- struct{}{}
			<-letGo
		}
		return false
	}
	t.Cleanup(func() { edgeTablesWanted = wanted })

	b := NewNginxBridge(sock, "t", 0, 0)
	b.ListCachePolicy = func() []CachePolicyRow { return nil }
	b.ListWAFExcludes = func() []excludeEntry { return nil }
	b.ListHTTP3Hosts = func() []string { return nil }
	stop := serveGeneration(t, b, sock)
	for i := range writers {
		select {
		case <-in:
		case <-time.After(10 * time.Second):
			ended.Store(true)
			close(letGo)
			stop()
			t.Fatalf("%d of %d writers run", i, writers)
		}
	}
	ended.Store(true)
	returned := make(chan struct{})
	go func() { defer close(returned); stop() }()
	for i := range writers {
		select {
		case <-returned:
			t.Errorf("ServeDecisions returned with %d writers still running", writers-i)
			close(letGo)
			return
		case <-time.After(50 * time.Millisecond):
		}
		letGo <- struct{}{}
	}
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("ServeDecisions did not return after its writers had")
	}

	src, err := os.ReadFile("nginx_bridge.go")
	if err != nil {
		t.Fatal(err)
	}
	waited := strings.Count(string(src), "\n\tfiles.Go(func() { b.runEdge")
	if all := strings.Count(string(src), "b.runEdge"); waited != writers || all != writers {
		t.Errorf("%d of %d writers are waited for; this test knows %d", waited, all, writers)
	}
}

// A detectors reload builds a new Engine (and bridge) after the old one has
// stopped. Clients dialing the socket the whole time, a fresh connection per
// request as the edge's cosockets do, and a watcher stat'ing the file, must
// see no dial failure, no failed request and no moment without the socket.
func TestBridgeEngineRebuildNeverRefusesAConnection(t *testing.T) {
	sock := shortSockPath(t)
	const token = "tok"
	newEngine := func() *Engine {
		return NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute, OpenRestySock: sock, OpenRestyToken: token})
	}

	e := newEngine()
	stop := serveGeneration(t, e.NginxBridge(), sock)

	var (
		quit                       = make(chan struct{})
		wg                         sync.WaitGroup
		reqs, dialFails, reqFails  atomic.Int64
		badStatus, stats, statFail atomic.Int64
		firstErr                   atomic.Value
	)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-quit:
					return
				default:
				}
				st, dialErr, err := bridgeGet(sock, "/nginx/status", token)
				reqs.Add(1)
				switch {
				case dialErr != nil:
					dialFails.Add(1)
					firstErr.CompareAndSwap(nil, dialErr.Error())
				case err != nil:
					reqFails.Add(1)
					firstErr.CompareAndSwap(nil, err.Error())
				case st != http.StatusOK:
					badStatus.Add(1)
					firstErr.CompareAndSwap(nil, fmt.Sprintf("status %d", st))
				}
			}
		}()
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

	gens := 30
	if testing.Short() {
		gens = 8
	}
	for i := 0; i < gens; i++ {
		time.Sleep(5 * time.Millisecond)
		stop() // the old Engine's bridge is down before the new one exists
		e = newEngine()
		stop = serveGeneration(t, e.NginxBridge(), sock)
	}
	time.Sleep(5 * time.Millisecond)
	close(quit)
	wg.Wait()
	stop()

	if reqs.Load() < int64(gens) || stats.Load() == 0 {
		t.Fatalf("too little traffic to mean anything: %d requests, %d stats", reqs.Load(), stats.Load())
	}
	if dialFails.Load()+reqFails.Load()+badStatus.Load()+statFail.Load() != 0 {
		t.Fatalf("over %d rebuilds: %d requests, %d dial failures, %d failed requests, %d non-200; socket missing at %d of %d stats; first error: %v",
			gens, reqs.Load(), dialFails.Load(), reqFails.Load(), badStatus.Load(), statFail.Load(), stats.Load(), firstErr.Load())
	}
	t.Logf("%d rebuilds, %d requests, %d stats: no failure", gens, reqs.Load(), stats.Load())
}

// A retired bridge answers until its successor attaches; then the successor
// answers every new request (here told apart by token). The socket is root:cfm
// (group when it exists) 0660, and closing the listener removes it.
func TestBridgeListenerHandsOverToTheNewestBridge(t *testing.T) {
	sock := shortSockPath(t)

	a := NewNginxBridge(sock, "a", 0, 0)
	stopA := serveGeneration(t, a, sock)
	st, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o660 {
		t.Errorf("socket mode %v, want 0660", st.Mode().Perm())
	}
	stopA()
	if code, dialErr, err := bridgeGet(sock, "/nginx/status", "a"); dialErr != nil || err != nil || code != http.StatusOK {
		t.Fatalf("retired bridge with no successor: status %d dial %v err %v, want 200", code, dialErr, err)
	}

	b := NewNginxBridge(sock, "b", 0, 0)
	stopB := serveGeneration(t, b, sock)
	defer stopB()
	if code, _, _ := bridgeGet(sock, "/nginx/status", "b"); code != http.StatusOK {
		t.Errorf("new bridge's token: status %d, want 200", code)
	}
	if code, _, _ := bridgeGet(sock, "/nginx/status", "a"); code != http.StatusForbidden {
		t.Errorf("old bridge's token after the handover: status %d, want 403 (the new bridge answers)", code)
	}

	RetainEdgeSockets(otherEdgeSocks(sock)...)
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Errorf("socket after the listener closed: %v, want it removed", err)
	}
	if _, dialErr, _ := bridgeGet(sock, "/nginx/status", "b"); dialErr == nil {
		t.Error("dial after the listener closed succeeded")
	}
}

// otherBridgeSocks is every bridge listener's path but p (otherEdgeSocks adds
// the ingest listeners').
func otherBridgeSocks(p string) []string {
	bridgeListenersMu.Lock()
	defer bridgeListenersMu.Unlock()
	var keep []string
	for k := range bridgeListeners {
		if k != p {
			keep = append(keep, k)
		}
	}
	return keep
}

// A crashed daemon's leftover socket file is replaced at first start, and a
// socket file removed or replaced under a live listener is noticed by the
// next attach, which listens again (the edge could not reach the old one).
func TestBridgeListenerStaleAndLostSocket(t *testing.T) {
	sock := shortSockPath(t)

	// The leftover: a socket file nothing listens on.
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	_ = ln.Close()
	if _, dialErr, _ := bridgeGet(sock, "/nginx/status", "t"); dialErr == nil {
		t.Fatal("the leftover socket accepted a connection; the test needs a dead one")
	}

	stop := serveGeneration(t, NewNginxBridge(sock, "t", 0, 0), sock)
	if code, dialErr, _ := bridgeGet(sock, "/nginx/status", "t"); dialErr != nil || code != http.StatusOK {
		t.Fatalf("after a stale file: status %d dial %v", code, dialErr)
	}
	stop()

	// Someone removes the file under the running listener.
	if err := os.Remove(sock); err != nil {
		t.Fatal(err)
	}
	stop = serveGeneration(t, NewNginxBridge(sock, "t2", 0, 0), sock)
	defer stop()
	if code, dialErr, _ := bridgeGet(sock, "/nginx/status", "t2"); dialErr != nil || code != http.StatusOK {
		t.Fatalf("after the file was removed: status %d dial %v, want a new listener", code, dialErr)
	}
}

// A retired bridge still answers, so its handlers can dispatch hooks while
// (or after) its queue stops: never a send on a closed channel.
func TestBridgeHookDispatchRacesStop(t *testing.T) {
	for i := 0; i < 50; i++ {
		b := NewNginxBridge("", "", 0, 0)
		done := b.startHookDispatcher()
		var ran atomic.Int64
		var wg sync.WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for k := 0; k < 200; k++ {
					b.dispatchHook(func() { ran.Add(1) })
				}
			}()
		}
		b.stopHooks(done)
		b.stopHooks(done) // idempotent
		wg.Wait()
		if got := ran.Load() + b.HookDroppedCount(); got != 800 {
			t.Fatalf("hooks run %d + dropped %d != 800", ran.Load(), b.HookDroppedCount())
		}
	}
}

// A bridge whose ctx ended before it attached (a late goroutine of a retired
// generation) never takes the socket back from the one that serves.
func TestBridgeRetiredBeforeAttachDoesNotServe(t *testing.T) {
	sock := shortSockPath(t)
	cur := NewNginxBridge(sock, "cur", 0, 0)
	stop := serveGeneration(t, cur, sock)
	defer stop()

	late := NewNginxBridge(sock, "late", 0, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := late.ServeDecisions(ctx); err != nil {
		t.Fatalf("a cancelled bridge: %v, want nil", err)
	}
	if got := servingBridge(sock); got != cur {
		t.Fatal("a bridge cancelled before it attached took the socket")
	}
}

// The wrapper clears a retired bridge's hooks while the bridge may still
// answer: a handler reads each hook once and calls what it read (run with
// -race; a nil call would panic the inline hook).
func TestBridgeHookClearedWhileServing(t *testing.T) {
	b := NewNginxBridge("/unused.sock", "t", 0, 0)
	b.stopHooks(b.startHookDispatcher()) // retired: hooks run inline
	var wg sync.WaitGroup
	stopCh := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			b.SetObserveHook(func(string, string, string, string, int, string, int, string) {})
			b.SetObserveHook(nil)
		}
	}()
	for i := 0; i < 300; i++ {
		req := httptest.NewRequest(http.MethodPost, "/nginx/observe",
			strings.NewReader(`{"ip":"203.0.113.7","host":"example.com","uri":"/x","method":"GET","status":403,"reason":"waf"}`))
		req.Header.Set("X-CFM-Token", "t")
		rr := httptest.NewRecorder()
		b.handleObserve(rr, req)
		if rr.Code >= 500 {
			t.Fatalf("observe: status %d", rr.Code)
		}
	}
	close(stopCh)
	wg.Wait()
}

// A retired bridge keeps its hook queue until the listener lets it go: a WAF
// trigger in the reload window must not run its hook (geo, log, SQLite)
// inline on the edge's request path. Its successor's attach stops it.
func TestBridgeRetiredKeepsItsHookQueueUntilReplaced(t *testing.T) {
	sock := shortSockPath(t)
	a := NewNginxBridge(sock, "a", 0, 0)
	stopA := serveGeneration(t, a, sock)
	stopA() // retired, no successor yet

	if a.hookStopped.Load() {
		t.Fatal("the retired bridge's hook queue stopped before a successor took over: its hooks would run inline")
	}
	ran := make(chan struct{})
	a.dispatchHook(func() { close(ran) }) // queued: the drainer runs it
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("a hook queued on the retired bridge never ran")
	}

	b := NewNginxBridge(sock, "b", 0, 0)
	stopB := serveGeneration(t, b, sock)
	defer stopB()
	waitUntil(t, 2*time.Second, a.hookStopped.Load, "the replaced bridge's hook queue to stop")
	if b.hookStopped.Load() {
		t.Fatal("the serving bridge's hook queue stopped")
	}
}
