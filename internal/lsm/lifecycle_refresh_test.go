//go:build linux

package lsm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// quietKmsg keeps a test's state lines out of the host's /dev/kmsg.
func quietKmsg(t *testing.T) {
	t.Helper()
	ConfigureKmsg(KmsgConf{})
	t.Cleanup(func() { ConfigureKmsg(DefaultKmsgConf()) })
}

// enabledConf points ConfPath at an lsm.conf with one policy on.
func enabledConf(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lsm.conf")
	if err := os.WriteFile(path, []byte("enabled = true\n[policy \"CFML-EXEC-001\"]\nmode = monitor\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prev := ConfPath
	ConfPath = path
	t.Cleanup(func() { ConfPath = prev })
}

// ApplyConfig runs on the daemon's main tick loop. An activation blocked in
// the kernel (qualityweb, 2026-12-18: 5 min 35 s) must not block it, and a
// second tick must not start a second activation next to the first.
func TestApplyConfig_ActivationNeverBlocksTheCaller(t *testing.T) {
	quietKmsg(t)
	enabledConf(t)
	release := make(chan struct{})
	var calls atomic.Int32
	prev := lsmOpenLoader
	lsmOpenLoader = func(l *Lifecycle, ctx context.Context, conf *Conf) (*Loader, bool, error) {
		calls.Add(1)
		<-release
		return nil, false, errRefreshDeferred
	}
	t.Cleanup(func() { lsmOpenLoader = prev })

	lc := NewLifecycle(BuildMarker{Version: "test"})
	start := time.Now()
	lc.ApplyConfig(context.Background())
	lc.ApplyConfig(context.Background())
	if took := time.Since(start); took > time.Second {
		t.Fatalf("ApplyConfig blocked for %s behind an activation", took)
	}
	waitFor(t, func() bool { return calls.Load() == 1 })
	time.Sleep(20 * time.Millisecond)
	if n := calls.Load(); n != 1 {
		t.Fatalf("a second tick started another activation: %d", n)
	}

	lc.mu.Lock()
	done := lc.activationDone
	lc.mu.Unlock()
	close(release)
	<-done
	lc.mu.Lock()
	activating, started := lc.activating, lc.started
	lc.mu.Unlock()
	if activating || started {
		t.Fatalf("after a deferred activation: activating=%v started=%v", activating, started)
	}
	// The next tick tries again.
	lc.ApplyConfig(context.Background())
	waitFor(t, func() bool { return calls.Load() == 2 })
	lc.mu.Lock()
	done = lc.activationDone
	lc.mu.Unlock()
	<-done
}

// Stop does not hang on an activation blocked in the kernel, and cancels
// the activation's context (a paced teardown stops between two links).
func TestStop_DoesNotWaitOnABlockedActivation(t *testing.T) {
	quietKmsg(t)
	enabledConf(t)
	prevWait := stopActivationWait
	stopActivationWait = 50 * time.Millisecond
	t.Cleanup(func() { stopActivationWait = prevWait })

	release := make(chan struct{})
	var sawCancel atomic.Bool
	prev := lsmOpenLoader
	lsmOpenLoader = func(l *Lifecycle, ctx context.Context, conf *Conf) (*Loader, bool, error) {
		<-ctx.Done()
		sawCancel.Store(true)
		<-release
		return nil, false, errors.New("stopped")
	}
	t.Cleanup(func() { lsmOpenLoader = prev })

	lc := NewLifecycle(BuildMarker{Version: "test"})
	lc.ApplyConfig(context.Background())
	start := time.Now()
	lc.Stop()
	if took := time.Since(start); took > time.Second {
		t.Fatalf("Stop waited %s on a blocked activation", took)
	}
	waitFor(t, sawCancel.Load)
	close(release)
}

// refreshStalePins resumes across attempts: a stalled release defers the
// refresh (old pins stay, nothing more is removed), the retry gate holds
// until refreshRetryAfter, and the attempt after the release finishes.
func TestRefreshStalePins_StallsThenResumes(t *testing.T) {
	quietKmsg(t)
	k := newFakeKernel(t, map[string]uint32{"cfm_a": 1, "cfm_b": 2, "cfm_c": 3},
		map[string]time.Duration{"cfm_a": time.Second, "cfm_b": 3 * time.Minute, "cfm_c": time.Second})
	withFakeUnpinClock(t, k)
	prevClock := lsmActivationClock
	lsmActivationClock = k.now
	t.Cleanup(func() { lsmActivationClock = prevClock })

	lc := NewLifecycle(BuildMarker{Version: "test"})
	lc.pinOps = k
	ctx := context.Background()

	if err := lc.refreshStalePins(ctx, k.pinDir); !errors.Is(err, errRefreshDeferred) {
		t.Fatalf("stalled refresh: err=%v", err)
	}
	if lc.refreshPending != 2 || len(k.removes) != 2 {
		t.Fatalf("pending=%d removes=%v", lc.refreshPending, k.removes)
	}
	// Before the retry time: no kernel work at all.
	if err := lc.refreshStalePins(ctx, k.pinDir); !errors.Is(err, errRefreshDeferred) || len(k.removes) != 2 {
		t.Fatalf("gated retry did work: err=%v removes=%v", err, k.removes)
	}
	k.sleep(refreshRetryAfter + time.Minute)
	if err := lc.refreshStalePins(ctx, k.pinDir); err != nil {
		t.Fatalf("resumed refresh: %v (removes=%v)", err, k.removes)
	}
	if lc.refreshPending != 0 || len(k.removes) != 3 || k.maxPending != 1 {
		t.Fatalf("after resume: pending=%d removes=%v maxPending=%d", lc.refreshPending, k.removes, k.maxPending)
	}
	if _, err := os.Stat(k.pinDir); !os.IsNotExist(err) {
		t.Fatalf("pin dir left: %v", err)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
