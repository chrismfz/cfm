package webdetector

import (
	"context"
	"testing"
	"time"
)

func TestTheIngestSocketWaitsForThePolicies(t *testing.T) {
	fpPolicies.mu.Lock()
	enabled, set, start := fpPolicies.enabled, fpPolicies.lastSet, processStart
	fpPolicies.enabled, fpPolicies.lastSet = true, time.Time{}
	fpPolicies.mu.Unlock()
	t.Cleanup(func() {
		fpPolicies.mu.Lock()
		fpPolicies.enabled, fpPolicies.lastSet = enabled, set
		fpPolicies.mu.Unlock()
		processStart = start
	})
	waits := func(ctx context.Context, started, most time.Duration) time.Duration {
		processStart = time.Now().Add(-started)
		at := time.Now()
		WaitForClientPolicies(ctx, most)
		return time.Since(at)
	}
	if d := waits(context.Background(), 0, 300*time.Millisecond); d < 250*time.Millisecond || d > 5*time.Second {
		t.Errorf("no list: %s, want 0.3 s", d)
	}
	if d := waits(context.Background(), time.Minute, 10*time.Second); d > time.Second {
		t.Errorf("a reload: %s, want none", d)
	}
	over, cancel := context.WithCancel(context.Background())
	cancel()
	if d := waits(over, 0, 10*time.Second); d > time.Second {
		t.Errorf("stopped: %s, want none", d)
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		fpPolicies.mu.Lock()
		fpPolicies.lastSet = time.Now()
		fpPolicies.mu.Unlock()
	}()
	if d := waits(context.Background(), 0, 10*time.Second); d < 150*time.Millisecond || d > 5*time.Second {
		t.Errorf("a list after 0.2 s: %s", d)
	}
}

// What edge_health asks: a reload's new socket has received nothing, and the daemon is not deaf for it.
func TestLastIngestOutlivesTheSocket(t *testing.T) {
	old := ingestAlive.Load()
	t.Cleanup(func() { ingestAlive.Store(old) })
	ingestAlive.Store(0)
	if !LastIngest().IsZero() {
		t.Fatal("nothing listened yet")
	}
	s := &IngestSocket{sockPath: t.TempDir() + "/in.sock"}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = s.Serve(ctx, NewEngine(Config{Every: time.Second, Window: time.Minute}))
	}()
	for i := 0; i < 100 && LastIngest().IsZero(); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	RetainEdgeSockets()
	if time.Since(LastIngest()) > time.Minute || !s.LastReceived().IsZero() {
		t.Fatalf("a socket that began to listen: %s, last line %s", LastIngest(), s.LastReceived())
	}
}
