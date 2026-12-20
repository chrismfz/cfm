//go:build linux

package lsm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeKernel stands in for bpffs and the bpf syscall: each pin's program
// is released releaseAfter[name] after its pin is removed, on a fake clock
// that only sleep advances. It records the most releases ever outstanding
// at once, the property the pacing exists for.
type fakeKernel struct {
	t            *testing.T
	pinDir       string
	clock        time.Time
	progOf       map[string]uint32 // pin name -> program id (0 = unreadable)
	releaseAfter map[string]time.Duration
	removedAt    map[uint32]time.Time
	nameOf       map[uint32]string
	aliveErr     error
	removeErr    map[string]error
	maxPending   int
	removes      []string
}

func newFakeKernel(t *testing.T, pins map[string]uint32, releaseAfter map[string]time.Duration) *fakeKernel {
	t.Helper()
	dir := t.TempDir()
	links := filepath.Join(dir, pinSubdirLinks)
	maps := filepath.Join(dir, pinSubdirMaps)
	for _, d := range []string{links, maps} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(maps, pinFileMap), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	k := &fakeKernel{t: t, pinDir: dir, clock: time.Unix(1_700_000_000, 0), progOf: pins,
		releaseAfter: releaseAfter, removedAt: map[uint32]time.Time{}, nameOf: map[uint32]string{},
		removeErr: map[string]error{}}
	for name, id := range pins {
		if err := os.WriteFile(filepath.Join(links, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if id != 0 {
			k.nameOf[id] = name
		}
	}
	return k
}

func (k *fakeKernel) now() time.Time        { return k.clock }
func (k *fakeKernel) sleep(d time.Duration) { k.clock = k.clock.Add(d) }

func (k *fakeKernel) released(id uint32) bool {
	at, ok := k.removedAt[id]
	return ok && !k.clock.Before(at.Add(k.releaseAfter[k.nameOf[id]]))
}

func (k *fakeKernel) pending() int {
	n := 0
	for id := range k.removedAt {
		if !k.released(id) {
			n++
		}
	}
	return n
}

func (k *fakeKernel) LinkPins(pinDir string) ([]string, error) {
	return kernelLinkPinOps{}.LinkPins(pinDir)
}

func (k *fakeKernel) ProgID(path string) (uint32, error) {
	id := k.progOf[filepath.Base(path)]
	if id == 0 {
		return 0, errors.New("link info unreadable")
	}
	return id, nil
}

func (k *fakeKernel) Remove(path string) error {
	name := filepath.Base(path)
	if err := k.removeErr[name]; err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	k.removes = append(k.removes, name)
	if id := k.progOf[name]; id != 0 {
		if _, dup := k.removedAt[id]; !dup {
			k.removedAt[id] = k.clock
		}
	}
	if p := k.pending(); p > k.maxPending {
		k.maxPending = p
	}
	return nil
}

func (k *fakeKernel) ProgAlive(id uint32) (bool, error) {
	if k.aliveErr != nil {
		return true, k.aliveErr
	}
	return !k.released(id), nil
}

func (k *fakeKernel) run(p unpinPacing, pending uint32, pendingName string) pacedUnpinResult {
	return pacedUnpinLinks(context.Background(), k.pinDir, k, p, pending, pendingName, k.sleep, k.now, nil)
}

var testPacing = unpinPacing{ReleaseWait: 60 * time.Second, Poll: 50 * time.Millisecond, BlindGap: 2 * time.Second}

// Under a 15 s grace period per release (titan, 2026-12-20) the paced
// teardown still finishes, never has more than one release outstanding, and
// so never queues a second waiter behind the first.
func TestPacedUnpin_OneReleaseAtATime(t *testing.T) {
	pins := map[string]uint32{}
	delay := map[string]time.Duration{}
	for i, name := range []string{"cfm_a", "cfm_b", "cfm_c", "cfm_d", "cfm_e"} {
		pins[name] = uint32(100 + i)
		delay[name] = 15 * time.Second
	}
	k := newFakeKernel(t, pins, delay)
	res := k.run(testPacing, 0, "")
	if !res.Done() {
		t.Fatalf("teardown not done: %+v", res)
	}
	if res.Released != 5 || res.Remaining != 0 {
		t.Fatalf("released=%d remaining=%d, want 5/0", res.Released, res.Remaining)
	}
	if k.maxPending != 1 {
		t.Fatalf("at most one release may be outstanding; saw %d", k.maxPending)
	}
	if res.Slowest < 15*time.Second {
		t.Fatalf("slowest release %s, want >= 15s", res.Slowest)
	}
}

// The behaviour that took titan down, for contrast: removing every pin
// first leaves them all outstanding at once.
func TestPacedUnpin_UnpacedRemovalQueuesEveryRelease(t *testing.T) {
	pins := map[string]uint32{"cfm_a": 1, "cfm_b": 2, "cfm_c": 3}
	k := newFakeKernel(t, pins, map[string]time.Duration{"cfm_a": time.Second, "cfm_b": time.Second, "cfm_c": time.Second})
	paths, _ := k.LinkPins(k.pinDir)
	for _, p := range paths {
		if err := k.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if k.maxPending != 3 {
		t.Fatalf("unpaced removal: want 3 outstanding, saw %d", k.maxPending)
	}
}

// A release slower than ReleaseWait stops the teardown: no further pin is
// removed (nothing queues behind the stalled one), the rest stay pinned,
// and the stalled program is reported as pending.
func TestPacedUnpin_SlowReleaseStopsAndLeavesTheRest(t *testing.T) {
	pins := map[string]uint32{"cfm_a": 1, "cfm_b": 2, "cfm_c": 3}
	k := newFakeKernel(t, pins, map[string]time.Duration{"cfm_a": time.Second, "cfm_b": 5 * time.Minute, "cfm_c": time.Second})
	res := k.run(testPacing, 0, "")
	if res.Done() {
		t.Fatal("a stalled release must not report done")
	}
	if res.Pending != 2 || res.PendingName != "cfm_b" {
		t.Fatalf("pending=%d/%q, want 2/cfm_b", res.Pending, res.PendingName)
	}
	if res.Remaining != 1 || strings.Join(k.removes, ",") != "cfm_a,cfm_b" {
		t.Fatalf("remaining=%d removes=%v, want 1 and cfm_a,cfm_b", res.Remaining, k.removes)
	}
	if k.maxPending != 1 {
		t.Fatalf("saw %d outstanding releases", k.maxPending)
	}

	// Resumed later: still pending → nothing new removed.
	res = k.run(testPacing, res.Pending, res.PendingName)
	if res.Pending != 2 || len(k.removes) != 2 {
		t.Fatalf("resume while pending must remove nothing: pending=%d removes=%v", res.Pending, k.removes)
	}
	// Once it is released, the resume finishes the rest.
	k.sleep(5 * time.Minute)
	res = k.run(testPacing, res.Pending, res.PendingName)
	if !res.Done() || len(k.removes) != 3 {
		t.Fatalf("resume after release: %+v removes=%v", res, k.removes)
	}
}

// A program ID that cannot be read, or that two pins share, cannot signal a
// release: those pins are waited out with the blind gap, never skipped.
func TestPacedUnpin_UnobservableReleasesWaitTheBlindGap(t *testing.T) {
	pins := map[string]uint32{"cfm_a": 0, "cfm_b": 7, "cfm_c": 7}
	k := newFakeKernel(t, pins, map[string]time.Duration{})
	start := k.now()
	var blind []string
	res := pacedUnpinLinks(context.Background(), k.pinDir, k, testPacing, 0, "", k.sleep, k.now,
		func(name string, _ time.Duration, b bool) {
			if b {
				blind = append(blind, name)
			}
		})
	if !res.Done() {
		t.Fatalf("not done: %+v", res)
	}
	if strings.Join(blind, ",") != "cfm_a,cfm_b,cfm_c" {
		t.Fatalf("blind releases = %v", blind)
	}
	if got := k.now().Sub(start); got < 3*testPacing.BlindGap {
		t.Fatalf("blind gaps not waited: %s", got)
	}
}

// A failing liveness check is an unknown, never a release: the teardown
// stalls instead of removing the next pin.
func TestPacedUnpin_AliveCheckErrorIsNotARelease(t *testing.T) {
	k := newFakeKernel(t, map[string]uint32{"cfm_a": 1, "cfm_b": 2}, map[string]time.Duration{})
	k.aliveErr = errors.New("EPERM")
	res := k.run(testPacing, 0, "")
	if res.Done() || res.Pending != 1 || len(k.removes) != 1 {
		t.Fatalf("alive error must stall after the first pin: %+v removes=%v", res, k.removes)
	}
}

// A pin that cannot be removed stops the teardown with the error.
func TestPacedUnpin_RemoveErrorStops(t *testing.T) {
	k := newFakeKernel(t, map[string]uint32{"cfm_a": 1, "cfm_b": 2}, map[string]time.Duration{})
	k.removeErr["cfm_a"] = errors.New("EBUSY")
	res := k.run(testPacing, 0, "")
	if res.Err == nil || res.Done() || len(k.removes) != 0 || res.Remaining != 2 {
		t.Fatalf("remove error: %+v removes=%v", res, k.removes)
	}
}

// A cancelled context (daemon stop) ends the teardown between two links.
func TestPacedUnpin_ContextCancelStopsBetweenLinks(t *testing.T) {
	k := newFakeKernel(t, map[string]uint32{"cfm_a": 1, "cfm_b": 2}, map[string]time.Duration{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := pacedUnpinLinks(ctx, k.pinDir, k, testPacing, 0, "", k.sleep, k.now, nil)
	if res.Done() || len(k.removes) != 0 {
		t.Fatalf("cancelled teardown removed %v", k.removes)
	}
}

// pacedUnpinAll removes the maps and the directories only once every link
// is released.
func TestPacedUnpinAll_MapsGoLast(t *testing.T) {
	k := newFakeKernel(t, map[string]uint32{"cfm_a": 1, "cfm_b": 2}, map[string]time.Duration{"cfm_b": 5 * time.Minute})
	withFakeUnpinClock(t, k)
	res := pacedUnpinAll(context.Background(), k.pinDir, k, testPacing, 0, "", nil)
	if res.Done() {
		t.Fatal("stalled teardown reported done")
	}
	if _, err := os.Stat(filepath.Join(k.pinDir, pinSubdirMaps, pinFileMap)); err != nil {
		t.Fatalf("map removed while a release is pending: %v", err)
	}
	k.sleep(5 * time.Minute)
	res = pacedUnpinAll(context.Background(), k.pinDir, k, testPacing, res.Pending, res.PendingName, nil)
	if !res.Done() {
		t.Fatalf("resume: %+v", res)
	}
	if _, err := os.Stat(k.pinDir); !os.IsNotExist(err) {
		t.Fatalf("pin dir left after a complete teardown: %v", err)
	}
}

func withFakeUnpinClock(t *testing.T, k *fakeKernel) {
	t.Helper()
	prevSleep, prevNow := unpinSleep, unpinNow
	unpinSleep, unpinNow = k.sleep, k.now
	t.Cleanup(func() { unpinSleep, unpinNow = prevSleep, prevNow })
}

// The daemon's pacing must stay well under the kernel's 120 s hung-task
// timeout, or waiting out one release could let a second queue up behind a
// task the kernel is about to report.
func TestUnpinPacing_UnderHungTaskTimeout(t *testing.T) {
	for name, p := range map[string]unpinPacing{"daemon": daemonUnpinPacing, "cli": cliUnpinPacing} {
		if p.ReleaseWait <= 0 || p.ReleaseWait > 100*time.Second {
			t.Errorf("%s ReleaseWait = %s, want (0, 100s]", name, p.ReleaseWait)
		}
		if p.BlindGap <= 0 || p.Poll <= 0 {
			t.Errorf("%s pacing has a zero gap/poll: %+v", name, p)
		}
	}
}
