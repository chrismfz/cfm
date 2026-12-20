//go:build linux

package lsm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// Paced teardown of the pinned cfm-lsm links.
//
// Removing a pinned LSM / fentry link frees it from a kworker
// (bpf_link_put_deferred → bpf_tracing_link_release →
// bpf_trampoline_unlink_prog). When that empties the hook's trampoline, an
// EL9/EL10 kernel unregisters its ftrace direct call, and ftrace_shutdown
// waits for an RCU-tasks grace period (synchronize_rcu_tasks) while holding
// ftrace's direct_mutex. One link costs one grace period, and the releases
// run one after another under that mutex.
//
// Removing all 28 pins at once queues 28 such releases. A grace period
// normally takes about 0.25 s, which is why the refresh took 5-7 s on the EL9
// nodes and under 2 s on EL8, whose kernel does no such wait. Under load a
// grace period took 10-60 s. The queued kworkers, and the daemon's next BPF
// load or attach (bpf_trampoline_get waits on the same locks), then sat in D
// state for minutes. qualityweb logged "task cfm blocked for more than 122
// seconds" after the cfm upgrades of 2026-12-01 and 2026-12-18 (5 min 35 s
// for the refresh). titan, with kernel.hung_task_panic = 1, rebooted after
// the upgrade of 2026-12-20.
//
// pacedUnpinLinks removes one link at a time. It waits until the kernel has
// released that link (its program ID is gone) before it removes the next.
// That leaves at most one release waiting on the kernel's locks, so no task
// is blocked for longer than about one grace period. When a release takes
// longer than the release wait, it stops adding work and leaves the
// remaining pins in place. A later call resumes from there.

// linkPinOps is the kernel surface pacedUnpinLinks uses (faked in tests).
type linkPinOps interface {
	// LinkPins lists the pinned link files under pinDir, sorted.
	LinkPins(pinDir string) ([]string, error)
	// ProgID returns the ID of the program the pinned link at path runs.
	// It opens and closes the link: never the last reference, the pin
	// still holds one.
	ProgID(path string) (uint32, error)
	// Remove unlinks the pin at path. The kernel then releases the link.
	Remove(path string) error
	// ProgAlive reports whether a program with this ID still exists.
	ProgAlive(id uint32) (bool, error)
}

// unpinPacing sets how pacedUnpinLinks waits.
type unpinPacing struct {
	// ReleaseWait is how long it waits for one release before it stops
	// and leaves the remaining pins in place. Keep it well under the
	// kernel's hung-task timeout (120 s): past it, removing more pins
	// would queue a second waiter behind a stalled one.
	ReleaseWait time.Duration
	// Poll is the interval between two checks of a release.
	Poll time.Duration
	// BlindGap is the pause after removing a pin whose program ID could
	// not be read (or is shared with another pin), so its release cannot
	// be seen; never zero.
	BlindGap time.Duration
}

// daemonUnpinPacing is the daemon's refresh pacing; cliUnpinPacing is
// `cfm lsm disable`'s, which an operator is watching.
var (
	daemonUnpinPacing = unpinPacing{ReleaseWait: 60 * time.Second, Poll: 50 * time.Millisecond, BlindGap: 2 * time.Second}
	cliUnpinPacing    = unpinPacing{ReleaseWait: 90 * time.Second, Poll: 50 * time.Millisecond, BlindGap: 2 * time.Second}
)

// pacedUnpinResult reports what a pacedUnpinLinks call did.
type pacedUnpinResult struct {
	Released    int           // pins removed whose release was seen (or waited out blind)
	Remaining   int           // link pins still in place when it returned
	Pending     uint32        // program of a removed pin whose release was not seen yet; 0 = none
	PendingName string        // that pin's file name
	Slowest     time.Duration // the longest release seen
	SlowestName string
	Total       time.Duration
	Err         error // a pin that could not be listed or removed
}

// Done reports whether every link pin is gone and released.
func (r pacedUnpinResult) Done() bool {
	return r.Err == nil && r.Remaining == 0 && r.Pending == 0
}

// pacedUnpinLinks removes the link pins under pinDir one at a time, waiting
// for each release (see the file comment). pending is a release a previous
// call started and did not see finish: it is waited for first. sleep and now
// are the clock (tests fake both). progress, when set, is told about each
// release.
func pacedUnpinLinks(ctx context.Context, pinDir string, ops linkPinOps, p unpinPacing,
	pending uint32, pendingName string, sleep func(time.Duration), now func() time.Time,
	progress func(name string, took time.Duration, blind bool)) pacedUnpinResult {

	start := now()
	var res pacedUnpinResult
	finish := func() pacedUnpinResult {
		res.Total = now().Sub(start)
		if pins, err := ops.LinkPins(pinDir); err == nil {
			res.Remaining = len(pins)
		}
		return res
	}
	if p.BlindGap <= 0 {
		p.BlindGap = time.Second
	}
	if p.Poll <= 0 {
		p.Poll = 50 * time.Millisecond
	}

	// waitGone polls until program id is gone, the wait runs out, or ctx
	// ends. An error from the check counts as "not gone": an unknown must
	// never read as released.
	waitGone := func(id uint32) (time.Duration, bool) {
		t0 := now()
		for {
			if alive, err := ops.ProgAlive(id); err == nil && !alive {
				return now().Sub(t0), true
			}
			if now().Sub(t0) >= p.ReleaseWait || ctx.Err() != nil {
				return now().Sub(t0), false
			}
			sleep(p.Poll)
		}
	}
	note := func(name string, took time.Duration, blind bool) {
		res.Released++
		if took > res.Slowest {
			res.Slowest, res.SlowestName = took, name
		}
		if progress != nil {
			progress(name, took, blind)
		}
	}

	if pending != 0 {
		took, gone := waitGone(pending)
		if !gone {
			res.Pending, res.PendingName = pending, pendingName
			return finish()
		}
		note(pendingName, took, false)
	}

	pins, err := ops.LinkPins(pinDir)
	if err != nil {
		res.Err = err
		return finish()
	}
	// Read every pin's program first: a program two pins share cannot
	// signal either release, so those pins are waited out blind.
	ids := make([]uint32, len(pins))
	seen := map[uint32]int{}
	for i, path := range pins {
		if id, err := ops.ProgID(path); err == nil && id != 0 {
			ids[i] = id
			seen[id]++
		}
	}

	for i, path := range pins {
		if ctx.Err() != nil {
			break
		}
		name := filepath.Base(path)
		if err := ops.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			res.Err = fmt.Errorf("remove %s: %w", path, err)
			break
		}
		id := ids[i]
		if id == 0 || seen[id] > 1 {
			t0 := now()
			sleep(p.BlindGap)
			note(name, now().Sub(t0), true)
			continue
		}
		took, gone := waitGone(id)
		if !gone {
			res.Pending, res.PendingName = id, name
			break
		}
		note(name, took, false)
	}
	return finish()
}

// kernelLinkPinOps is linkPinOps against bpffs and the bpf syscall.
type kernelLinkPinOps struct{}

func (kernelLinkPinOps) LinkPins(pinDir string) ([]string, error) {
	dir := filepath.Join(pinDir, pinSubdirLinks)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, filepath.Join(dir, e.Name()))
	}
	sort.Strings(out)
	return out, nil
}

func (kernelLinkPinOps) ProgID(path string) (uint32, error) {
	lk, err := link.LoadPinnedLink(path, nil)
	if err != nil {
		return 0, err
	}
	defer lk.Close()
	info, err := lk.Info()
	if err != nil {
		return 0, err
	}
	return uint32(info.Program), nil
}

func (kernelLinkPinOps) Remove(path string) error { return os.Remove(path) }

func (kernelLinkPinOps) ProgAlive(id uint32) (bool, error) {
	prog, err := ebpf.NewProgramFromID(ebpf.ProgramID(id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return true, err
	}
	_ = prog.Close()
	return true, nil
}

// unpinSleep / unpinNow are the paced teardown's clock (tests fake them).
var (
	unpinSleep = time.Sleep
	unpinNow   = time.Now
)

// PacedUnpinAll is UnpinAll with the links removed one release at a time
// (pacedUnpinLinks). The maps and directories go only once every link is
// released: a map removal costs no grace period, but the fresh load that
// follows must not start while a release still holds the trampoline locks
// (the daemon's bpf_prog_load waited in bpf_trampoline_get on qualityweb).
func PacedUnpinAll(ctx context.Context, pinDir string, p unpinPacing,
	progress func(name string, took time.Duration, blind bool)) pacedUnpinResult {
	return pacedUnpinAll(ctx, pinDir, kernelLinkPinOps{}, p, 0, "", progress)
}

// pacedUnpinAll is PacedUnpinAll with its kernel surface and a pending
// release from an earlier call (the daemon's resumed refresh).
func pacedUnpinAll(ctx context.Context, pinDir string, ops linkPinOps, p unpinPacing,
	pending uint32, pendingName string,
	progress func(name string, took time.Duration, blind bool)) pacedUnpinResult {
	if _, err := os.Stat(pinDir); err != nil {
		if os.IsNotExist(err) && pending == 0 {
			return pacedUnpinResult{}
		}
		if !os.IsNotExist(err) {
			return pacedUnpinResult{Err: err}
		}
	}
	res := pacedUnpinLinks(ctx, pinDir, ops, p, pending, pendingName, unpinSleep, unpinNow, progress)
	if res.Done() {
		res.Err = unpinFiles(pinDir)
	}
	return res
}
