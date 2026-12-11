//go:build linux

package lsm

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// DefaultPinDir is the canonical bpffs location for cfm-lsm pinned
// state. Override per-instance via LoaderOptions.PinDir (used in
// tests; production should keep this default).
const DefaultPinDir = "/sys/fs/bpf/cfm"

// Layout under the pin directory:
//
//	<pinDir>/maps/cfm_events            — the shared ringbuf map
//	<pinDir>/maps/cfm_watched_uids      — FS-005 watched uids hash
//	<pinDir>/maps/cfm_watched_inodes    — FS-005 watched filesystem+inode hash
//	<pinDir>/maps/cfm_setuid_inodes     — CRED-002 setuid filesystem+inode hash
//	<pinDir>/links/cfm_memfd_exec       — CFML-EXEC-001 attached link
//	<pinDir>/links/cfm_revshell         — CFML-EXEC-003 attached link
//	<pinDir>/links/cfm_interp_net_stdio — CFML-EXEC-005 attached link
//	<pinDir>/links/cfm_deleted_file_exec — CFML-EXEC-004 attached link
//	<pinDir>/links/cfm_ephemeral_exec    — CFML-EXEC-006 attached link
//	<pinDir>/links/cfm_fs005_*          — CFML-FS-005 attached links (9)
//	<pinDir>/links/cfm_cred002          — CFML-CRED-002 attached link
//
// Each pinned object exists for as long as the bpffs file exists;
// the kernel only detaches when the last reference is dropped.
// Removing the bpffs file is enough to trigger detach.
//
// The three FS-005 / CRED-002 hash maps are pinned alongside the
// ringbuf so the daemon's AdoptPinned path can refresh their contents
// on every start (pick up new cPanel/DA accounts, newly-installed
// setuid binaries) — without the pins, AdoptPinned would observe the
// in-kernel maps but have no fd to mutate.
const (
	pinSubdirMaps  = "maps"
	pinSubdirLinks = "links"

	pinFileMap                    = "cfm_events"
	pinFileMapWatchedUids         = "cfm_watched_uids"
	pinFileMapWatchedInodes       = "cfm_watched_inodes"
	pinFileMapSetuidInodes        = "cfm_setuid_inodes"
	pinFileMapKernelKnobInodes    = "cfm_kernel_knob_inodes"
	pinFileMapWatchedInodeGens    = "cfm_watched_inode_gens"
	pinFileLinkMemfd              = "cfm_memfd_exec"
	pinFileLinkRevshell           = "cfm_revshell"
	pinFileLinkInterpNetStdio     = "cfm_interp_net_stdio"
	pinFileLinkDeletedFileExec    = "cfm_deleted_file_exec"
	pinFileLinkFs005Setattr       = "cfm_fs005_setattr"
	pinFileLinkFs005Create        = "cfm_fs005_create"
	pinFileLinkFs005Unlink        = "cfm_fs005_unlink"
	pinFileLinkFs005Link          = "cfm_fs005_link"
	pinFileLinkFs005Rename        = "cfm_fs005_rename"
	pinFileLinkFs005Setxattr      = "cfm_fs005_setxattr"
	pinFileLinkFs005MarkExec      = "cfm_fs005_mark_exec"
	pinFileLinkFs005MarkSetuid    = "cfm_fs005_mark_setuid"
	pinFileLinkFs005MarkTaskAlloc = "cfm_fs005_mark_task_alloc"
	pinFileLinkCred002            = "cfm_cred002"
	pinFileLinkCred003            = "cfm_cred003"
	pinFileLinkBpf001             = "cfm_bpf001"
	pinFileLinkFs006              = "cfm_fs006"
	pinFileLinkEphemeralExec      = "cfm_ephemeral_exec"
	pinFileLinkFs007Setattr       = "cfm_fs007_setattr"
	pinFileLinkFs007Setxattr      = "cfm_fs007_setxattr"
	pinFileLinkExec007Init        = "cfm_exec007_init"
	pinFileLinkExec007Finit       = "cfm_exec007_finit"
	pinFileLinkFs008              = "cfm_fs008"
	pinFileLinkExec008Kexec       = "cfm_exec008_kexec"
	pinFileLinkExec008KexecFile   = "cfm_exec008_kexec_file"
	pinFileLinkObs004             = "cfm_obs004"
	pinFileLinkNet002             = "cfm_net002"
	pinFileLinkCred004            = "cfm_cred004"
)

// ErrBPFLSMUnavailable is returned by NewLoader when the running
// kernel cannot accept the BPF LSM programs cfm-lsm needs. The
// preflight checks (see preflight.go) are the cheap pre-load probe
// that explains *why*; this error is what NewLoader returns when an
// actual load attempt fails.
var ErrBPFLSMUnavailable = errors.New("BPF LSM unavailable on this kernel")

// AttachResult records what NewLoader actually managed to attach.
//
// Partial mode is a first-class outcome: a kernel may accept
// CFML-EXEC-001 (whose verifier surface is trivial) but reject
// CFML-EXEC-003 (whose fd-walk hits a complexity ceiling on older
// kernels per docs/cfm-lsm.md). When that happens we prefer
// "one policy live and reported" over "nothing loaded because
// something failed."
type AttachResult struct {
	// Attached is the set of policies whose BPF program is now
	// attached to its LSM hook. Iteration order is stable
	// (matches AllPolicies()).
	Attached []PolicyID

	// Failed maps a policy whose attach attempt failed to the
	// underlying error. A non-empty Failed map combined with a
	// non-empty Attached slice means partial mode.
	Failed map[PolicyID]error
}

// Loader owns the lifecycle of cfm-lsm's BPF programs: load, attach
// to LSM hooks, drain the ring buffer, detach on Close.
//
// The Loader does not block. Events flow from a goroutine started by
// Start into a buffered channel returned by Events. Callers consume
// the channel and forward into the wider CFM event bus.
//
// Lifetime model — three modes:
//
//   - Unpinned (default): NewLoader with PinDir="". Programs attached
//     for the loader's lifetime; Close() detaches and frees everything.
//     This is the probe-style "verify it works then exit" mode.
//
//   - Pinned-load: NewLoader with PinDir set. Programs attached AND
//     pinned to bpffs. Close() releases the userspace fds but the
//     kernel keeps the pinned programs running. UnpinAll(pinDir)
//     is required to actually detach.
//
//   - Pinned-adopt: AdoptPinned(pinDir). Opens previously-pinned
//     programs and a previously-pinned ringbuf map without
//     reattaching anything. Used by the cfm daemon to read events
//     from programs the operator already enabled via CLI.
type Loader struct {
	objs cfmlsmObjects
	// links is one slice of attached links per policy. Most policies
	// have a single link; CFML-FS-005 has nine (six inode hooks plus origin markers in
	// the inode_setattr / create / unlink / link / rename / setxattr
	// family). Iteration order matches programsFor(id).
	links  map[PolicyID][]link.Link
	reader *ringbuf.Reader

	// driftPicks records which BPF program variant was selected for each
	// drifting LSM hook (currently inode_setattr / inode_setxattr — see
	// btfprobe.go for the kernel-version map). Keyed by kernel hook name
	// (e.g. "bpf_lsm_inode_setattr"), value is the chosen program name in
	// the spec (e.g. "cfm_fs005_setattr_idmap"). nil in AdoptPinned mode
	// — kernel-side selection already happened at enable time.
	driftPicks map[string]string

	// credCapShape records the detected layout of struct cred's
	// cap_ambient field in the live kernel's BTF. One of "modern"
	// (6.3+ u64 val), "legacy" (pre-6.3 u32 cap[2]), "unknown" (third
	// shape — cfm_cred004 was neutralised), "no-program" (cfm_cred004
	// not embedded in the .o), or "probe-failed" (BTF lookup failed —
	// load proceeds, cfm_cred004 may still fail). Empty in AdoptPinned
	// mode.
	credCapShape string

	// taskStorageShape records whether the task-local storage map loaded
	// natively or was downgraded. One of "native" (kernel supports
	// BPF_MAP_TYPE_TASK_STORAGE), "downgraded" (kernel lacks it — the
	// cfm_cred_transition_tasks map was rewritten to a HASH placeholder
	// and CFML-CRED-002 / CFML-CRED-003 neutralised + not attached), or
	// "" in AdoptPinned mode. See selectTaskStorageVariant.
	taskStorageShape string

	// pinned is true when the loader is in pinned-load or
	// pinned-adopt mode. Close() then skips link/map detach so the
	// kernel-side state survives the loader's lifetime.
	pinned bool

	attach  AttachResult
	events  chan Event
	errors  chan error
	stopOne sync.Once
	wg      sync.WaitGroup
}

// LoaderOptions configures NewLoader.
type LoaderOptions struct {
	// EventBufferSize is the depth of the Go-side channel that
	// receives parsed events. A slow consumer just causes the
	// channel to fill and the BPF ringbuf to back up; the program
	// then drops events at submit time and increments its internal
	// drop counter (visible via the ringbuf's Read.Lost field).
	// Zero defaults to 256.
	EventBufferSize int

	// Policies optionally restricts which policies to attach. Empty
	// or nil means "attach every policy in AllPolicies()." Unknown
	// IDs are ignored. Use this to load only a subset (e.g. for
	// per-policy testing).
	Policies []PolicyID

	// Modes maps a policy ID to its enforcement mode. Rewritten into
	// the BPF programs' `volatile const __u8 cfm_enforce_*` globals
	// at load time via spec.RewriteConstants. Policies not present
	// in this map default to monitor (0). Enforce mode (1) makes
	// the BPF program return -EPERM on a match, blocking the exec.
	//
	// Once loaded, the mode is baked into the program's instruction
	// stream — there is no runtime cost beyond a single byte compare.
	// To change a policy's mode the operator must `cfm lsm disable`
	// and re-enable so the constants are rewritten.
	Modes map[PolicyID]Mode

	// FS005WebOriginMonitor enables CFML-FS-005 web-origin tracking.
	// The BPF side uses this only for monitor-only origin matches;
	// current-uid matches keep the normal per-policy mode semantics.
	FS005WebOriginMonitor bool

	// PinDir, when non-empty, asks NewLoader to pin the ringbuf map
	// and every successfully-attached link to <PinDir>/maps/ and
	// <PinDir>/links/ respectively. The pin operation is part of
	// NewLoader's atomic-or-fail contract: if any pin fails, every
	// already-pinned entry is removed and the loader rolls back.
	//
	// When PinDir is set, Loader.Close() does NOT remove the pins.
	// It only releases userspace fds; the kernel keeps the pinned
	// programs and map attached. Use UnpinAll(pinDir) to detach.
	PinDir string
}

// NewLoader loads the embedded BPF objects, attaches the requested
// policy programs to their LSM hooks, and opens the ringbuf reader.
// Call Start to begin draining events; Close to detach + free.
//
// Returns ErrBPFLSMUnavailable wrapped with the underlying cause if
// the kernel refuses to load *any* program — that is the "host cannot
// run cfm-lsm at all" case. If at least one policy attaches, NewLoader
// succeeds and exposes the per-policy outcome via Attach(); callers
// can inspect Attach().Failed to surface partial-mode warnings.
func NewLoader(opts LoaderOptions) (*Loader, error) {
	if opts.EventBufferSize <= 0 {
		opts.EventBufferSize = 256
	}

	// Remove the historical memlock cap. On kernels < 5.11 BPF maps
	// charge RLIMIT_MEMLOCK; on >=5.11 the charge is unified into
	// cgroup memory and this call is a cheap no-op. Either way it
	// must run before the first map load attempt.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("%w: rlimit.RemoveMemlock: %v", ErrBPFLSMUnavailable, err)
	}

	l := &Loader{
		links:  make(map[PolicyID][]link.Link, 2),
		events: make(chan Event, opts.EventBufferSize),
		errors: make(chan error, 1),
		attach: AttachResult{Failed: make(map[PolicyID]error)},
	}

	wanted := opts.Policies
	if len(wanted) == 0 {
		for _, p := range AllPolicies() {
			wanted = append(wanted, p.ID)
		}
	}

	// Load the spec, rewrite per-policy enforce constants, then
	// commit. We deliberately load every program embedded in the
	// .o, even ones the operator disabled in lsm.conf, because the
	// bpf2go-generated cfmlsmObjects struct has a field for each
	// program and cilium/ebpf's LoadAndAssign fails the whole load
	// if any field has no matching entry in the spec. The attach
	// loop below is what enforces the operator's policy selection:
	// only programs in `wanted` are hooked to LSM/fentry targets.
	// Disabled programs occupy a few KB of kernel memory but have
	// zero runtime cost (nothing dispatches to them).
	spec, err := loadCfmlsm()
	if err != nil {
		return nil, fmt.Errorf("%w: load BPF spec: %v", ErrBPFLSMUnavailable, err)
	}
	if err := rewriteConstants(spec, opts.Modes, opts.FS005WebOriginMonitor); err != nil {
		return nil, fmt.Errorf("%w: rewrite BPF constants: %v", ErrBPFLSMUnavailable, err)
	}
	// BTF-probe the kernel for drifting LSM hook signatures (inode_setattr /
	// inode_setxattr gained mnt_userns / mnt_idmap upstream; EL9 kept the
	// pre-5.12 shape). Neutralises the wrong-arity variant to a no-op before
	// LoadAndAssign so the verifier doesn't reject the whole load with
	// "doesn't have N-th argument".
	picks, err := selectLsmDriftVariants(spec)
	if err != nil {
		return nil, fmt.Errorf("%w: probe LSM hook signatures: %v", ErrBPFLSMUnavailable, err)
	}
	l.driftPicks = picks
	// BTF-probe struct cred's cap_ambient layout. The BPF program for
	// CFML-CRED-004 handles both known shapes (pre-6.3 u32[2] and 6.3+
	// u64) via bpf_core_field_exists; this call neutralises the program
	// only if the kernel exposes a third unknown shape, in which case
	// the whole LoadAndAssign would otherwise fail with "invalid func
	// unknown#NNN" from a poisoned CO-RE relocation. If the BTF probe
	// itself fails (kernel BTF unavailable on some minimal builds), we
	// also neutralise: a kernel without BTF cannot satisfy CO-RE
	// relocations regardless, and pre-emptively dropping cred004
	// preserves the other thirteen policies. The full-load error path
	// at LoadAndAssign would otherwise take the whole LSM down for an
	// unrelated reason.
	if shape, err := selectCredCapVariant(spec); err == nil {
		l.credCapShape = shape
	} else {
		l.credCapShape = "probe-failed"
		if nerr := neutraliseProgramSpec(spec, "cfm_cred004"); nerr != nil &&
			!errors.Is(nerr, errProgramNotInSpec) {
			return nil, fmt.Errorf("%w: neutralise cfm_cred004 after BTF probe failure: %v",
				ErrBPFLSMUnavailable, nerr)
		}
	}
	// Probe task-local storage support. On kernels that backport BPF LSM
	// programs but not BPF_MAP_TYPE_TASK_STORAGE (upstream 5.11) — e.g.
	// CloudLinux 8 lve 4.18 — the shared object embeds one task-storage
	// map (cfm_cred_transition_tasks) whose creation fails the WHOLE
	// LoadAndAssign with "map create: invalid argument". This downgrades
	// that map to a HASH placeholder and neutralises its two users
	// (cfm_cred002/003) so the remaining policies still load. The
	// probe/downgrade never errors on an unsupported kernel; a hard error
	// here means the spec surgery itself failed, which is fatal.
	shape, terr := selectTaskStorageVariant(spec)
	if terr != nil {
		return nil, fmt.Errorf("%w: prepare task-storage variant: %v", ErrBPFLSMUnavailable, terr)
	}
	l.taskStorageShape = shape
	if err := spec.LoadAndAssign(&l.objs, nil); err != nil {
		return nil, fmt.Errorf("%w: load BPF objects: %v", ErrBPFLSMUnavailable, err)
	}

	// Tracepoint links on a kernel without BPF perf links cannot be
	// pinned (perflink_probe.go); attaching them would fail pinAll and
	// take every other policy down with it. Same belt-and-suspenders
	// role as the task-storage guard below: the enable paths already
	// drop these via PolicyAvailability.
	skipTracepoints := opts.PinDir != "" && perfLinkUnsupported()
	for _, id := range wanted {
		if skipTracepoints && isTracepointPolicy(id) {
			l.attach.Failed[id] = errors.New("unavailable: " + perfLinkUnavailableReason)
			continue
		}
		// On a task-storage-downgraded load, CFML-CRED-002/003 were
		// neutralised to no-ops (their map is a HASH placeholder), so
		// attaching them would hook dead programs. Record them as
		// unavailable and skip. Belt-and-suspenders: the daemon and CLI
		// enable paths normally drop them from `wanted` via
		// PolicyAvailability (which reads the same memoized task-storage
		// probe this loader used, so the two agree), leaving this guard
		// to catch a direct NewLoader caller — or the rare case where
		// preflight saw an inconclusive probe (assumed available) that
		// later resolved to unsupported.
		if l.taskStorageShape == "downgraded" && (id == PolicyCredEscal || id == PolicyDirectCredInstall) {
			l.attach.Failed[id] = errors.New("unavailable: kernel lacks task-local storage maps (BPF_MAP_TYPE_TASK_STORAGE, upstream 5.11); loaded task-storage-free subset")
			continue
		}
		entries := l.programsFor(id)
		if len(entries) == 0 {
			// Unknown ID or programs absent from this build. Treat
			// as a per-policy failure, not a fatal error. Source-only
			// policy additions deliberately omit regenerated bytecode in
			// review; enabling them before `make bpf` should tell the
			// operator exactly what is missing.
			if id == PolicyUnexpectedBPF || id == PolicyInterpreterNetStdio || id == PolicyFdCredMismatch || id == PolicyEphemeralExec || id == PolicyPrivInstall || id == PolicyKernelModuleLoad || id == PolicyKernelKnobWrite || id == PolicyKexecLoad || id == PolicyPtraceAccess || id == PolicyRawSocket || id == PolicyCapRaise {
				l.attach.Failed[id] = fmt.Errorf("no BPF program for policy %s — run `make bpf` to regenerate local BPF bindings/objects", id)
			} else {
				l.attach.Failed[id] = fmt.Errorf("no BPF program for policy %s", id)
			}
			continue
		}
		// Attach every sub-program. FS-005 has 9 (six inode hooks plus origin markers);
		// the others have 1 each. If ANY sub-program fails to attach,
		// roll back the ones already attached for this policy so the
		// kernel state stays consistent.
		attached := make([]link.Link, 0, len(entries))
		var attachErr error
		for _, e := range entries {
			lk, err := e.attach()
			if err != nil {
				attachErr = fmt.Errorf("attach %s %s: %w", e.kind, e.pinName, err)
				break
			}
			attached = append(attached, lk)
		}
		if attachErr != nil {
			for _, lk := range attached {
				_ = lk.Close()
			}
			l.attach.Failed[id] = attachErr
			continue
		}
		l.links[id] = attached
		l.attach.Attached = append(l.attach.Attached, id)
	}

	if len(l.attach.Attached) == 0 {
		// Nothing attached — close objects and surface the first
		// failure so the caller has a concrete reason.
		var firstErr error
		for _, e := range l.attach.Failed {
			firstErr = e
			break
		}
		l.objs.Close()
		if firstErr == nil {
			firstErr = errors.New("no policies attached")
		}
		return nil, fmt.Errorf("%w: %v", ErrBPFLSMUnavailable, firstErr)
	}

	reader, err := ringbuf.NewReader(l.objs.cfmlsmMaps.CfmEvents)
	if err != nil {
		for _, links := range l.links {
			for _, lk := range links {
				_ = lk.Close()
			}
		}
		l.objs.Close()
		return nil, fmt.Errorf("%w: open ringbuf: %v", ErrBPFLSMUnavailable, err)
	}
	l.reader = reader

	// Pinning happens last, after every attach + ringbuf open
	// succeeded. If any individual pin fails, every entry written so
	// far is rolled back and the loader is torn down.
	if opts.PinDir != "" {
		if err := l.pinAll(opts.PinDir); err != nil {
			// Roll back: remove anything we managed to pin, then
			// close userspace fds so the kernel detaches.
			_ = unpinFiles(opts.PinDir)
			_ = reader.Close()
			for _, links := range l.links {
				for _, lk := range links {
					_ = lk.Close()
				}
			}
			l.objs.Close()
			// Do NOT wrap with ErrBPFLSMUnavailable — pin failures
			// are typically a transient race with a concurrent
			// `cfm lsm enable`, a bpffs perms issue, or `no space
			// left on device`. The kernel's BPF-LSM support is
			// fine; the misleading "BPF LSM unavailable on this
			// kernel" prefix on a pin-race line would have an
			// operator chasing kernel config when the root cause
			// is "two enablers ran concurrently, retry will fix
			// it." The daemon's drift-detect adopts on the next
			// tick once one of the racers wins; UnpinAll above
			// clears the rollback state so the next try is clean.
			return nil, fmt.Errorf("pin BPF state to %s: %w", opts.PinDir, err)
		}
		l.pinned = true
	}

	return l, nil
}

// pinAll writes the loader's links and ringbuf map to bpffs under
// pinDir. Called only from NewLoader when LoaderOptions.PinDir is
// set; expects the loader's fields to be fully populated.
func (l *Loader) pinAll(pinDir string) error {
	mapsDir := filepath.Join(pinDir, pinSubdirMaps)
	linksDir := filepath.Join(pinDir, pinSubdirLinks)
	for _, d := range []string{pinDir, mapsDir, linksDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("mkdir %s: %w", d, err)
		}
	}
	// Pin the ringbuf first so a partial-fail rollback removes
	// every map regardless of which Pin call returned the error.
	mapPath := filepath.Join(mapsDir, pinFileMap)
	if err := l.objs.cfmlsmMaps.CfmEvents.Pin(mapPath); err != nil {
		return fmt.Errorf("pin map %s: %w", mapPath, err)
	}
	// FS-005 / CRED-002 hash maps — pinned so the daemon's
	// AdoptPinned path can refresh their contents on every start
	// (new cPanel/DA accounts, replaced watched files and allow_exe
	// binaries; the daemon also re-syncs the inode maps every 60 s).
	// Without these pins PopulateMaps would hit nil-map on every
	// daemon adopt and the "refresh on every start" contract from
	// docs/cfm-lsm.md would be dead.
	for _, p := range []struct {
		m    *ebpf.Map
		name string
	}{
		{l.objs.cfmlsmMaps.CfmWatchedUids, pinFileMapWatchedUids},
		{l.objs.cfmlsmMaps.CfmWatchedInodes, pinFileMapWatchedInodes},
		{l.objs.cfmlsmMaps.CfmSetuidInodes, pinFileMapSetuidInodes},
		{l.objs.cfmlsmMaps.CfmKernelKnobInodes, pinFileMapKernelKnobInodes},
		{l.objs.cfmlsmMaps.CfmWatchedInodeGens, pinFileMapWatchedInodeGens},
	} {
		path := filepath.Join(mapsDir, p.name)
		if err := p.m.Pin(path); err != nil {
			return fmt.Errorf("pin map %s: %w", path, err)
		}
	}
	// Each policy has one or more sub-programs; iterate both the
	// link slice we accumulated at attach time AND the matching
	// programEntry slice so we know each link's pin name.
	for id, links := range l.links {
		entries := l.programsFor(id)
		if len(entries) != len(links) {
			return fmt.Errorf("internal: policy %s has %d links but %d entries", id, len(links), len(entries))
		}
		var pinned []string
		for i, lk := range links {
			path := filepath.Join(linksDir, entries[i].pinName)
			if err := lk.Pin(path); err != nil {
				if !errors.Is(err, link.ErrNotSupported) {
					return fmt.Errorf("pin link %s: %w", path, err)
				}
				// The kernel cannot pin this link kind (a legacy
				// perf-event ioctl tracepoint attach on a kernel without
				// BPF perf links). Normally the perf-link probe already
				// kept the policy out; if it was inconclusive, drop just
				// this policy rather than every other one with it.
				for _, p := range pinned {
					_ = os.Remove(p)
				}
				for _, other := range links {
					_ = other.Close()
				}
				delete(l.links, id)
				l.dropAttached(id)
				reason := "this kernel cannot pin the link kind"
				if isTracepointPolicy(id) {
					reason = perfLinkUnavailableReason
				}
				l.attach.Failed[id] = fmt.Errorf("unavailable: pin link %s: %w (%s)", path, err, reason)
				break
			}
			pinned = append(pinned, path)
		}
	}
	if len(l.attach.Attached) == 0 {
		return errors.New("no policy link could be pinned")
	}
	return nil
}

// dropAttached removes id from the attach result's Attached list.
func (l *Loader) dropAttached(id PolicyID) {
	out := l.attach.Attached[:0]
	for _, a := range l.attach.Attached {
		if a != id {
			out = append(out, a)
		}
	}
	l.attach.Attached = out
}

// pinLinkFile returns the bpffs filename to use for a given
// policy's pinned link. Returns "" for unknown policy IDs.
// rewriteEnforceConstants updates the BPF spec's `volatile const __u8
// cfm_enforce_*` globals to the per-policy mode the operator asked for.
// Called before LoadAndAssign so the values are baked into the
// program at load time. Policies absent from modes default to monitor
// (the spec's default value of 0).
//
// The constant names must match the C-side declarations in
// cfmlsm.bpf.c. If a name drifts, the rewrite fails loudly rather
// than silently falling back to monitor.
func rewriteConstants(spec *ebpf.CollectionSpec, modes map[PolicyID]Mode, fs005WebOriginMonitor bool) error {
	// Required enforcement constants must exist in every embedded object.
	// Keep this ordered so missing-variable diagnostics are deterministic.
	for _, r := range []struct {
		name string
		val  uint8
	}{
		{"cfm_enforce_memfd_exec", enforceByte(modes[PolicyMemfdExec])},
		{"cfm_enforce_revshell", enforceByte(modes[PolicyReverseShell])},
		{"cfm_enforce_sensitive_write", enforceByte(modes[PolicySensitiveWrite])},
		// CFML-CRED-002 is monitor-only by design (returning -EPERM
		// from the cred-install path can deadlock systemd helpers
		// and pkexec). No enforce constant in cfmlsm.bpf.c —
		// intentionally absent here too. enable.go warns and
		// downgrades when an operator sets mode=enforce on CRED-002.
	} {
		vs, ok := spec.Variables[r.name]
		if !ok {
			return fmt.Errorf("BPF spec missing variable %q — C/Go const names out of sync", r.name)
		}
		if err := vs.Set(r.val); err != nil {
			return fmt.Errorf("set %s=%d: %w", r.name, r.val, err)
		}
	}

	// CFML-EXEC-004 is intentionally source-only in this PR: operators
	// regenerate the embedded .o locally with `make bpf`. Keep old embedded
	// objects usable for disabled-policy tests, but fail loudly if someone
	// tries to enable EXEC-004 before regenerating.
	if vs, ok := spec.Variables["cfm_enforce_deleted_file_exec"]; ok {
		if err := vs.Set(enforceByte(modes[PolicyDeletedFileExec])); err != nil {
			return fmt.Errorf("set cfm_enforce_deleted_file_exec=%d: %w", enforceByte(modes[PolicyDeletedFileExec]), err)
		}
	} else if modes[PolicyDeletedFileExec] != ModeDisabled {
		return fmt.Errorf("BPF spec missing variable %q — run `make bpf` before enabling %s", "cfm_enforce_deleted_file_exec", PolicyDeletedFileExec)
	}

	// CFML-EXEC-006 — same source-only pattern as EXEC-004: operators
	// run `make bpf` locally to add cfm_enforce_ephemeral_exec to the
	// embedded object. Until then, keep disabled-policy loads working
	// and refuse to silently load an EXEC-006 with no enforce knob.
	if vs, ok := spec.Variables["cfm_enforce_ephemeral_exec"]; ok {
		if err := vs.Set(enforceByte(modes[PolicyEphemeralExec])); err != nil {
			return fmt.Errorf("set cfm_enforce_ephemeral_exec=%d: %w", enforceByte(modes[PolicyEphemeralExec]), err)
		}
	} else if modes[PolicyEphemeralExec] != ModeDisabled {
		return fmt.Errorf("BPF spec missing variable %q — run `make bpf` before enabling %s", "cfm_enforce_ephemeral_exec", PolicyEphemeralExec)
	}

	// CFML-FS-007 — same source-only pattern. The constant ships in
	// the embedded .o produced by `make bpf` against the FS-007
	// additions; older .o builds tolerate a disabled FS-007 but refuse
	// to silently load the policy without an enforce knob.
	if vs, ok := spec.Variables["cfm_enforce_priv_install"]; ok {
		if err := vs.Set(enforceByte(modes[PolicyPrivInstall])); err != nil {
			return fmt.Errorf("set cfm_enforce_priv_install=%d: %w", enforceByte(modes[PolicyPrivInstall]), err)
		}
	} else if modes[PolicyPrivInstall] != ModeDisabled {
		return fmt.Errorf("BPF spec missing variable %q — run `make bpf` before enabling %s", "cfm_enforce_priv_install", PolicyPrivInstall)
	}

	// CFML-FS-008 — same pattern.
	if vs, ok := spec.Variables["cfm_enforce_kernel_knob_write"]; ok {
		if err := vs.Set(enforceByte(modes[PolicyKernelKnobWrite])); err != nil {
			return fmt.Errorf("set cfm_enforce_kernel_knob_write=%d: %w", enforceByte(modes[PolicyKernelKnobWrite]), err)
		}
	} else if modes[PolicyKernelKnobWrite] != ModeDisabled {
		return fmt.Errorf("BPF spec missing variable %q — run `make bpf` before enabling %s", "cfm_enforce_kernel_knob_write", PolicyKernelKnobWrite)
	}

	// CFML-NET-002 — same pattern.
	if vs, ok := spec.Variables["cfm_enforce_raw_socket"]; ok {
		if err := vs.Set(enforceByte(modes[PolicyRawSocket])); err != nil {
			return fmt.Errorf("set cfm_enforce_raw_socket=%d: %w", enforceByte(modes[PolicyRawSocket]), err)
		}
	} else if modes[PolicyRawSocket] != ModeDisabled {
		return fmt.Errorf("BPF spec missing variable %q — run `make bpf` before enabling %s", "cfm_enforce_raw_socket", PolicyRawSocket)
	}

	originMonitor := uint8(0)
	if fs005WebOriginMonitor {
		originMonitor = 1
	}
	if vs, ok := spec.Variables["cfm_fs005_web_origin_monitor"]; ok {
		if err := vs.Set(originMonitor); err != nil {
			return fmt.Errorf("set cfm_fs005_web_origin_monitor=%d: %w", originMonitor, err)
		}
	}
	return nil
}

// enforceByte maps a Mode to the byte the BPF program checks. Only
// ModeEnforce maps to 1; ModeMonitor and ModeDisabled both map to 0
// (a disabled policy still has its program linked but never matches
// because the operator omitted it from LoaderOptions.Policies; the
// enforce flag is irrelevant in that path).

func rewriteEnforceConstants(spec *ebpf.CollectionSpec, modes map[PolicyID]Mode) error {
	return rewriteConstants(spec, modes, false)
}

func enforceByte(m Mode) uint8 {
	if m == ModeEnforce {
		return 1
	}
	return 0
}

// pinLinkFile returns the primary bpffs filename for a policy's
// pinned links. For policies with a single program (EXEC-001 /
// EXEC-003 / CRED-002) this is THE pin file; for FS-005 it is the
// first of six. Used as a convenience by tests and by anywhere
// the code only needs ONE canonical filename per policy.
//
// Most production paths should use pinLinkFiles (plural) instead.
func pinLinkFile(id PolicyID) string {
	names := pinLinkFiles(id)
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

// pinLinkFiles returns every bpffs filename a policy's pinned links
// occupy. Empty for unknown policies. Used by InspectPinned to
// recognise a policy's presence (any one file is enough to imply
// the policy is enabled) and by UnpinAll to find the files to
// remove. The names match programsFor's pinName values.
func pinLinkFiles(id PolicyID) []string {
	switch id {
	case PolicyMemfdExec:
		return []string{pinFileLinkMemfd}
	case PolicyReverseShell:
		return []string{pinFileLinkRevshell}
	case PolicyDeletedFileExec:
		return []string{pinFileLinkDeletedFileExec}
	case PolicyInterpreterNetStdio:
		return []string{pinFileLinkInterpNetStdio}
	case PolicySensitiveWrite:
		return []string{
			pinFileLinkFs005Setattr,
			pinFileLinkFs005Create,
			pinFileLinkFs005Unlink,
			pinFileLinkFs005Link,
			pinFileLinkFs005Rename,
			pinFileLinkFs005Setxattr,
			pinFileLinkFs005MarkExec,
			pinFileLinkFs005MarkSetuid,
			pinFileLinkFs005MarkTaskAlloc,
		}
	case PolicyCredEscal:
		return []string{pinFileLinkCred002}
	case PolicyDirectCredInstall:
		return []string{pinFileLinkCred003}
	case PolicyUnexpectedBPF:
		return []string{pinFileLinkBpf001}
	case PolicyFdCredMismatch:
		return []string{pinFileLinkFs006}
	case PolicyEphemeralExec:
		return []string{pinFileLinkEphemeralExec}
	case PolicyPrivInstall:
		return []string{
			pinFileLinkFs007Setattr,
			pinFileLinkFs007Setxattr,
		}
	case PolicyKernelModuleLoad:
		return []string{
			pinFileLinkExec007Init,
			pinFileLinkExec007Finit,
		}
	case PolicyKernelKnobWrite:
		return []string{pinFileLinkFs008}
	case PolicyKexecLoad:
		return []string{
			pinFileLinkExec008Kexec,
			pinFileLinkExec008KexecFile,
		}
	case PolicyPtraceAccess:
		return []string{pinFileLinkObs004}
	case PolicyRawSocket:
		return []string{pinFileLinkNet002}
	case PolicyCapRaise:
		return []string{pinFileLinkCred004}
	}
	return nil
}

// pinPartialAdoptable reports whether AdoptPinned should tolerate one or
// more of a policy's listed pin files being absent. The default contract
// is all-or-nothing (matching the enable-time rollback). EXEC-008 is the
// exception: its two tracepoints come from independently CONFIG-gated
// syscalls, so a kernel that exposes only one of them produces a
// single-pin "live" state that AdoptPinned should accept.
func pinPartialAdoptable(id PolicyID) bool {
	return id == PolicyKexecLoad
}

// AdoptPinned opens previously-pinned cfm-lsm state at pinDir and
// returns a Loader whose Start/Events/Errors/Close work the same
// as an unpinned Loader, except that Close does not detach — the
// kernel-side programs and map remain attached and pinned. Use
// UnpinAll(pinDir) when you want to actually detach.
//
// Intended for the cfm daemon's startup path: the operator runs
// `cfm lsm enable` ahead of time (which pins the state), and the
// daemon then adopts that state to read events.
//
// Returns ErrBPFLSMUnavailable wrapped with the underlying cause
// when the pinned state is absent, malformed, or the kernel has
// since dropped it.
func AdoptPinned(pinDir string, opts LoaderOptions) (*Loader, error) {
	if opts.EventBufferSize <= 0 {
		opts.EventBufferSize = 256
	}
	mapsDir := filepath.Join(pinDir, pinSubdirMaps)
	mapPath := filepath.Join(mapsDir, pinFileMap)
	m, err := ebpf.LoadPinnedMap(mapPath, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: open pinned map %s: %v", ErrBPFLSMUnavailable, mapPath, err)
	}
	l := &Loader{
		links:  make(map[PolicyID][]link.Link, 2),
		events: make(chan Event, opts.EventBufferSize),
		errors: make(chan error, 1),
		attach: AttachResult{Failed: make(map[PolicyID]error)},
		pinned: true,
	}
	l.objs.cfmlsmMaps.CfmEvents = m

	// FS-005 / CRED-002 hash maps. Missing pins are tolerated for
	// forward-compat with hosts that ran an older `cfm lsm enable`
	// (pre-pinning): PopulateMaps will then surface the nil map via
	// its existing partial-population path. The maps may also be
	// genuinely absent on a kernel that rejected the policies'
	// programs at enable time. Failures to *load* an existing pin
	// are fatal (corruption or wrong-fs-type), but ENOENT is fine.
	for _, p := range []struct {
		name   string
		assign func(*ebpf.Map)
	}{
		{pinFileMapWatchedUids, func(mp *ebpf.Map) { l.objs.cfmlsmMaps.CfmWatchedUids = mp }},
		{pinFileMapWatchedInodes, func(mp *ebpf.Map) { l.objs.cfmlsmMaps.CfmWatchedInodes = mp }},
		{pinFileMapSetuidInodes, func(mp *ebpf.Map) { l.objs.cfmlsmMaps.CfmSetuidInodes = mp }},
		{pinFileMapKernelKnobInodes, func(mp *ebpf.Map) { l.objs.cfmlsmMaps.CfmKernelKnobInodes = mp }},
		{pinFileMapWatchedInodeGens, func(mp *ebpf.Map) { l.objs.cfmlsmMaps.CfmWatchedInodeGens = mp }},
	} {
		path := filepath.Join(mapsDir, p.name)
		if _, statErr := os.Stat(path); statErr != nil {
			if os.IsNotExist(statErr) {
				continue
			}
			_ = m.Close()
			return nil, fmt.Errorf("%w: stat pinned map %s: %v", ErrBPFLSMUnavailable, path, statErr)
		}
		mp, err := ebpf.LoadPinnedMap(path, nil)
		if err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("%w: open pinned map %s: %v", ErrBPFLSMUnavailable, path, err)
		}
		p.assign(mp)
	}

	// Walk each known policy's pinned links. Missing links are not
	// fatal — they just mean that policy wasn't enabled at pin time.
	// A policy with MULTIPLE sub-links (FS-005) is treated as
	// attached if ALL of its sub-links open successfully; partial-pin
	// state would mean an interrupted enable or a manual rm — we
	// surface that as a Failed entry rather than half-adopting.
	linksDir := filepath.Join(pinDir, pinSubdirLinks)
	for _, p := range AllPolicies() {
		names := pinLinkFiles(p.ID)
		if len(names) == 0 {
			continue
		}
		// First pass: do any of this policy's links exist? If none,
		// the policy was simply not enabled.
		anyExists := false
		for _, name := range names {
			if _, err := os.Stat(filepath.Join(linksDir, name)); err == nil {
				anyExists = true
				break
			}
		}
		if !anyExists {
			continue
		}
		// Second pass: open each link. Track them in a temp slice so
		// we can roll back if any one fails.
		//
		// Policies whose sub-programs can be independently CONFIG-gated
		// out (currently only CFML-EXEC-008 — kexec_load vs
		// kexec_file_load) may legitimately have only some of their
		// pin files present. Skip a missing pin in that case rather
		// than failing the whole adoption; the anyExists gate above
		// guarantees we still adopted at least one sub-link.
		tolerateMissing := pinPartialAdoptable(p.ID)
		adopted := make([]link.Link, 0, len(names))
		var adoptErr error
		for _, name := range names {
			path := filepath.Join(linksDir, name)
			if tolerateMissing {
				if _, err := os.Stat(path); err != nil {
					if os.IsNotExist(err) {
						continue
					}
					adoptErr = fmt.Errorf("stat pinned link %s: %w", path, err)
					break
				}
			}
			lk, err := link.LoadPinnedLink(path, nil)
			if err != nil {
				adoptErr = fmt.Errorf("open pinned link %s: %w", path, err)
				break
			}
			adopted = append(adopted, lk)
		}
		if adoptErr != nil {
			for _, lk := range adopted {
				_ = lk.Close()
			}
			l.attach.Failed[p.ID] = adoptErr
			continue
		}
		l.links[p.ID] = adopted
		l.attach.Attached = append(l.attach.Attached, p.ID)
	}
	if len(l.attach.Attached) == 0 {
		_ = m.Close()
		return nil, fmt.Errorf("%w: no pinned links found under %s", ErrBPFLSMUnavailable, linksDir)
	}
	reader, err := ringbuf.NewReader(m)
	if err != nil {
		for _, links := range l.links {
			for _, lk := range links {
				_ = lk.Close()
			}
		}
		_ = m.Close()
		return nil, fmt.Errorf("%w: open ringbuf on pinned map: %v", ErrBPFLSMUnavailable, err)
	}
	l.reader = reader
	return l, nil
}

// UnpinAll removes every pinned cfm-lsm entry under pinDir. The
// kernel detaches programs and frees maps once the last reference
// is dropped, which on bpffs means once the file is unlinked. Safe
// to call when pinDir does not exist; returns nil in that case.
func UnpinAll(pinDir string) error {
	if _, err := os.Stat(pinDir); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	return unpinFiles(pinDir)
}

func unpinFiles(pinDir string) error {
	var first error
	for _, sub := range []string{pinSubdirLinks, pinSubdirMaps} {
		dir := filepath.Join(pinDir, sub)
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			if first == nil {
				first = err
			}
			continue
		}
		for _, e := range entries {
			path := filepath.Join(dir, e.Name())
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				if first == nil {
					first = err
				}
			}
		}
		if err := os.Remove(dir); err != nil && !os.IsNotExist(err) {
			if first == nil {
				first = err
			}
		}
	}
	if err := os.Remove(pinDir); err != nil && !os.IsNotExist(err) {
		if first == nil {
			first = err
		}
	}
	return first
}

// PinnedState describes what currently exists under pinDir without
// actually opening anything. Useful for `cfm lsm status` so it can
// report the live attach state without hitting the kernel.
type PinnedState struct {
	// PinDir is the directory inspected. Always set.
	PinDir string

	// Exists is true when pinDir is present on disk. False when
	// cfm-lsm has not been enabled (or was disabled and cleaned up).
	Exists bool

	// MapPresent indicates the shared ringbuf map is pinned.
	MapPresent bool

	// Links lists which policy links are currently pinned.
	Links []PolicyID
}

// InspectPinned returns the structured pin state without opening
// any BPF objects. Safe to call without CAP_BPF — it only stats
// files under pinDir.
func InspectPinned(pinDir string) PinnedState {
	st := PinnedState{PinDir: pinDir}
	if _, err := os.Stat(pinDir); err != nil {
		return st
	}
	st.Exists = true
	if _, err := os.Stat(filepath.Join(pinDir, pinSubdirMaps, pinFileMap)); err == nil {
		st.MapPresent = true
	}
	for _, p := range AllPolicies() {
		names := pinLinkFiles(p.ID)
		if len(names) == 0 {
			continue
		}
		// A policy is considered "pinned" when at least one of its
		// sub-link files exists. For FS-005 a partial pin set means
		// a previous enable was interrupted; the policy still shows
		// up here so the operator sees something to clean up.
		for _, name := range names {
			if _, err := os.Stat(filepath.Join(pinDir, pinSubdirLinks, name)); err == nil {
				st.Links = append(st.Links, p.ID)
				break
			}
		}
	}
	return st
}

// programEntry pairs a BPF program with its bpffs pin filename. One
// policy maps to one entry for the simple cases (EXEC-001 / EXEC-003
// / CRED-002) and to nine entries for CFML-FS-005 (six inode hooks
// plus bprm/task hooks for web-origin tracking).
type programEntry struct {
	prog    *ebpf.Program
	pinName string
	kind    string
	attach  func() (link.Link, error)
}

// programsFor returns every BPF program a policy attaches to,
// alongside the bpffs filename each one pins to. Empty for unknown
// policies. Iteration order is stable so pin layout is deterministic.
func lsmProgramEntry(prog *ebpf.Program, pinName string) programEntry {
	if prog == nil {
		return programEntry{}
	}
	return programEntry{
		prog:    prog,
		pinName: pinName,
		kind:    "lsm",
		attach: func() (link.Link, error) {
			return link.AttachLSM(link.LSMOptions{Program: prog})
		},
	}
}

func fentryProgramEntry(prog *ebpf.Program, pinName, symbol string) programEntry {
	if prog == nil {
		return programEntry{}
	}
	return programEntry{
		prog:    prog,
		pinName: pinName,
		kind:    "fentry/" + symbol,
		attach: func() (link.Link, error) {
			return link.AttachTracing(link.TracingOptions{Program: prog})
		},
	}
}

func tracepointProgramEntry(prog *ebpf.Program, pinName, category, name string) programEntry {
	if prog == nil {
		return programEntry{}
	}
	return programEntry{
		prog:    prog,
		pinName: pinName,
		kind:    "tracepoint/" + category + "/" + name,
		attach: func() (link.Link, error) {
			return link.Tracepoint(category, name, prog, nil)
		},
	}
}

// tracepointProgramEntryIfAvailable is the tracepoint variant for syscall
// tracepoints that can be CONFIG-gated out independently of other tracepoints
// in the same policy. CFML-EXEC-008 attaches two tracepoints
// (sys_enter_kexec_load, sys_enter_kexec_file_load) but RHEL 10 ships with
// CONFIG_KEXEC=n and CONFIG_KEXEC_FILE=y, so only kexec_file_load is
// exposed in tracefs. Returning an empty programEntry when the tracepoint
// is absent makes compact() drop it; the rest of the policy still attaches.
// If none of a policy's tracepoints are available the per-policy attach
// loop in NewLoader fails the policy with a clear "no programs" error.
func tracepointProgramEntryIfAvailable(prog *ebpf.Program, pinName, category, name string) programEntry {
	if !tracepointAvailable(category, name) {
		return programEntry{}
	}
	return tracepointProgramEntry(prog, pinName, category, name)
}

// tracefsTracepointEventDirs is the search list for tracefs's per-tracepoint
// metadata directory. The kernel exposes the same directory under both paths
// depending on how tracefs is mounted; we accept whichever is present.
// Declared as a var so tests can redirect to a fixture under t.TempDir().
var tracefsTracepointEventDirs = []string{
	"/sys/kernel/tracing/events",
	"/sys/kernel/debug/tracing/events",
}

// tracepointAvailable reports whether the given syscall tracepoint exists on
// the running kernel. Probed via the tracefs `id` file, which is present
// only when the tracepoint was compiled in. See
// tracepointProgramEntryIfAvailable for why this matters.
func tracepointAvailable(category, name string) bool {
	for _, base := range tracefsTracepointEventDirs {
		if _, err := os.Stat(filepath.Join(base, category, name, "id")); err == nil {
			return true
		}
	}
	return false
}

// DriftPicks returns a snapshot of the BPF program variant chosen for
// each drifting LSM hook (currently inode_setattr / inode_setxattr).
// Keyed by kernel BTF symbol (e.g. "bpf_lsm_inode_setattr"), value is
// the program name actually loaded. Empty when no drifting hook is in
// scope on this kernel, and nil for loaders constructed by AdoptPinned
// (the kernel-side selection happened at enable time so the running
// loader has no record of which variant the pin references).
//
// Used by `cfm lsm probe --verbose` to show operators which kernel
// signature the loader resolved to.
func (l *Loader) DriftPicks() map[string]string {
	if l.driftPicks == nil {
		return nil
	}
	out := make(map[string]string, len(l.driftPicks))
	for k, v := range l.driftPicks {
		out[k] = v
	}
	return out
}

// CredCapShape returns the detected layout of struct cred's
// cap_ambient field — "modern", "legacy", "unknown", "no-program",
// "probe-failed", or "" (AdoptPinned mode). See loader.go field doc.
func (l *Loader) CredCapShape() string {
	return l.credCapShape
}

// TaskStorageShape returns whether the task-local storage map loaded
// natively or was downgraded — "native", "downgraded", or ""
// (AdoptPinned mode). See the loader.go field doc.
func (l *Loader) TaskStorageShape() string {
	return l.taskStorageShape
}

// pickedDriftProgram returns the *ebpf.Program for the variant of a
// drifting LSM hook that the BTF probe selected (see btfprobe.go).
// Returns nil if the probe didn't run (AdoptPinned path) or if neither
// variant is in the generated bindings — programsFor's compact() then
// drops the entry, surfacing as a per-policy failure rather than a nil
// deref at attach time.
func (l *Loader) pickedDriftProgram(hook string) *ebpf.Program {
	if l.driftPicks == nil {
		return nil
	}
	name, ok := l.driftPicks[hook]
	if !ok {
		return nil
	}
	return generatedProgramByName(&l.objs.cfmlsmPrograms, name)
}

// generatedProgramByName fetches a BPF program by its ebpf tag without taking a
// compile-time dependency on regenerated bpf2go fields. That keeps source-only
// policy additions buildable when the PR intentionally does not ship updated
// .o bytecode; after operators run `make bpf`, bpf2go adds the tagged field and
// this helper starts returning it.
func generatedProgramByName(programs *cfmlsmPrograms, name string) *ebpf.Program {
	v := reflect.ValueOf(programs)
	if v.Kind() != reflect.Pointer || v.IsNil() {
		return nil
	}
	v = v.Elem()
	t := v.Type()
	for i := 0; i < v.NumField(); i++ {
		if t.Field(i).Tag.Get("ebpf") != name {
			continue
		}
		if prog, ok := v.Field(i).Interface().(*ebpf.Program); ok {
			return prog
		}
	}
	return nil
}

// programsFor returns every BPF program a policy attaches to,
// alongside the bpffs filename each one pins to. Empty for unknown
// policies. Iteration order is stable so pin layout is deterministic.
func (l *Loader) programsFor(id PolicyID) []programEntry {
	compact := func(entries ...programEntry) []programEntry {
		out := make([]programEntry, 0, len(entries))
		for _, e := range entries {
			if e.prog != nil {
				out = append(out, e)
			}
		}
		return out
	}

	progs := l.objs.cfmlsmPrograms
	switch id {
	case PolicyMemfdExec:
		return compact(lsmProgramEntry(progs.CfmMemfdExec, pinFileLinkMemfd))
	case PolicyReverseShell:
		return compact(lsmProgramEntry(progs.CfmRevshell, pinFileLinkRevshell))
	case PolicyDeletedFileExec:
		return compact(lsmProgramEntry(progs.CfmDeletedFileExec, pinFileLinkDeletedFileExec))
	case PolicyInterpreterNetStdio:
		return compact(lsmProgramEntry(generatedProgramByName(&progs, "cfm_interp_net_stdio"), pinFileLinkInterpNetStdio))
	case PolicySensitiveWrite:
		return compact(
			lsmProgramEntry(l.pickedDriftProgram("bpf_lsm_inode_setattr"), pinFileLinkFs005Setattr),
			lsmProgramEntry(progs.CfmFs005Create, pinFileLinkFs005Create),
			lsmProgramEntry(progs.CfmFs005Unlink, pinFileLinkFs005Unlink),
			lsmProgramEntry(progs.CfmFs005Link, pinFileLinkFs005Link),
			lsmProgramEntry(progs.CfmFs005Rename, pinFileLinkFs005Rename),
			lsmProgramEntry(l.pickedDriftProgram("bpf_lsm_inode_setxattr"), pinFileLinkFs005Setxattr),
			lsmProgramEntry(progs.CfmFs005MarkExec, pinFileLinkFs005MarkExec),
			lsmProgramEntry(progs.CfmFs005MarkSetuid, pinFileLinkFs005MarkSetuid),
			lsmProgramEntry(progs.CfmFs005MarkTaskAlloc, pinFileLinkFs005MarkTaskAlloc),
		)
	case PolicyCredEscal:
		return compact(lsmProgramEntry(progs.CfmCred002, pinFileLinkCred002))
	case PolicyDirectCredInstall:
		return compact(fentryProgramEntry(progs.CfmCred003, pinFileLinkCred003, "commit_creds"))
	case PolicyUnexpectedBPF:
		return compact(tracepointProgramEntry(generatedProgramByName(&progs, "cfm_bpf001"), pinFileLinkBpf001, "syscalls", "sys_enter_bpf"))
	case PolicyFdCredMismatch:
		return compact(lsmProgramEntry(generatedProgramByName(&progs, "cfm_fs006"), pinFileLinkFs006))
	case PolicyEphemeralExec:
		return compact(lsmProgramEntry(generatedProgramByName(&progs, "cfm_ephemeral_exec"), pinFileLinkEphemeralExec))
	case PolicyPrivInstall:
		return compact(
			lsmProgramEntry(l.pickedDriftProgram("bpf_lsm_inode_setattr_fs007"), pinFileLinkFs007Setattr),
			lsmProgramEntry(l.pickedDriftProgram("bpf_lsm_inode_setxattr_fs007"), pinFileLinkFs007Setxattr),
		)
	case PolicyKernelModuleLoad:
		return compact(
			tracepointProgramEntry(generatedProgramByName(&progs, "cfm_exec007_init"), pinFileLinkExec007Init, "syscalls", "sys_enter_init_module"),
			tracepointProgramEntry(generatedProgramByName(&progs, "cfm_exec007_finit"), pinFileLinkExec007Finit, "syscalls", "sys_enter_finit_module"),
		)
	case PolicyKernelKnobWrite:
		return compact(lsmProgramEntry(generatedProgramByName(&progs, "cfm_fs008"), pinFileLinkFs008))
	case PolicyKexecLoad:
		// CONFIG_KEXEC (legacy kexec_load) and CONFIG_KEXEC_FILE
		// (kexec_file_load) are independent kernel knobs — RHEL 10
		// ships CONFIG_KEXEC=n, CONFIG_KEXEC_FILE=y. Use the
		// availability-aware helper so a missing tracepoint drops the
		// individual sub-program instead of failing the whole policy.
		return compact(
			tracepointProgramEntryIfAvailable(generatedProgramByName(&progs, "cfm_exec008_kexec"), pinFileLinkExec008Kexec, "syscalls", "sys_enter_kexec_load"),
			tracepointProgramEntryIfAvailable(generatedProgramByName(&progs, "cfm_exec008_kexec_file"), pinFileLinkExec008KexecFile, "syscalls", "sys_enter_kexec_file_load"),
		)
	case PolicyPtraceAccess:
		return compact(lsmProgramEntry(generatedProgramByName(&progs, "cfm_obs004"), pinFileLinkObs004))
	case PolicyRawSocket:
		return compact(lsmProgramEntry(generatedProgramByName(&progs, "cfm_net002"), pinFileLinkNet002))
	case PolicyCapRaise:
		return compact(fentryProgramEntry(generatedProgramByName(&progs, "cfm_cred004"), pinFileLinkCred004, "commit_creds"))
	}
	return nil
}

// WatchedUidsMap returns the BPF hash map that CFML-FS-005 consults
// to decide whether the calling task's uid is "watched" (a web-class
// user / panel-managed account / etc.). The map's keys are uid
// (__u32); presence-of-key means watched. Populated by the daemon
// (see internal/lsm/maps.go) at adoption time.
func (l *Loader) WatchedUidsMap() *ebpf.Map {
	return l.objs.cfmlsmMaps.CfmWatchedUids
}

// WatchedInodesMap returns the BPF hash map that CFML-FS-005 consults
// for sensitive-file filesystem+inode identities. Keys are cfm_inode_key
// (dev + ino). Populated by the daemon from the operator-configurable
// sensitive-paths list at adoption time.
func (l *Loader) WatchedInodesMap() *ebpf.Map {
	return l.objs.cfmlsmMaps.CfmWatchedInodes
}

// WatchedInodeGensMap returns cfm_watched_inode_gens: the inode generation
// of each watched key whose filesystem gives one, so a reused inode number
// does not match (inode_maps_sync.go). Nil on pins from a build before it.
func (l *Loader) WatchedInodeGensMap() *ebpf.Map {
	return l.objs.cfmlsmMaps.CfmWatchedInodeGens
}

// SetuidInodesMap returns the BPF hash map that CFML-CRED-002 consults
// after its live S_ISUID check: the allow_exe binaries that reach euid 0
// without a suid bit. Keys are cfm_inode_key values (dev + ino); presence
// means "uid 0 transition through this binary is expected." Populated at
// adoption and re-synced every 60 s (inode_maps_sync.go).
func (l *Loader) SetuidInodesMap() *ebpf.Map {
	return l.objs.cfmlsmMaps.CfmSetuidInodes
}

// KernelKnobInodesMap returns the BPF hash map that CFML-FS-008 consults
// for the small set of sensitive /proc/sys and /sys nodes (core_pattern,
// modprobe_path, sysrq-trigger, uevent_helper, binfmt_misc/register).
// Keys are cfm_inode_key (dev + ino); presence means "writes here are
// post-exploit fingerprints unless the writer is in the trusted set."
// Populated by the daemon stat()ing each shipped path at adoption time.
func (l *Loader) KernelKnobInodesMap() *ebpf.Map {
	return l.objs.cfmlsmMaps.CfmKernelKnobInodes
}

// Attach returns a snapshot of which policies are currently attached
// and which failed to attach. Safe to call any time after NewLoader
// returns; the underlying state is set once at NewLoader time and
// never mutated thereafter.
func (l *Loader) Attach() AttachResult {
	return l.attach
}

// Start begins draining the ring buffer in a goroutine. The provided
// context cancels the drain loop; Close is the orderly path that
// also detaches the programs.
func (l *Loader) Start(ctx context.Context) {
	l.wg.Add(1)
	go l.drain(ctx)
}

// Events returns the channel that receives parsed Event records.
// The channel is closed by Close after the drain goroutine exits;
// callers should range over it.
func (l *Loader) Events() <-chan Event {
	return l.events
}

// Errors returns the channel that receives unrecoverable errors from
// the drain loop. Has capacity 1 — only the first failure is
// surfaced. Closed by Close.
func (l *Loader) Errors() <-chan error {
	return l.errors
}

// Close releases the loader's userspace fds.
//
// In unpinned mode this detaches every BPF program (closing the
// last fd on a link is what triggers kernel detach). In pinned mode
// the pinned bpffs entries keep their own kernel references, so
// closing the userspace fds here does NOT detach — the programs
// remain attached until UnpinAll(pinDir).
//
// Safe to call multiple times; the actual teardown runs once.
func (l *Loader) Close() error {
	var first error
	l.stopOne.Do(func() {
		if l.reader != nil {
			if err := l.reader.Close(); err != nil && first == nil {
				first = err
			}
		}
		l.wg.Wait()
		for _, links := range l.links {
			for _, lk := range links {
				if err := lk.Close(); err != nil && first == nil {
					first = err
				}
			}
		}
		if l.pinned {
			// objs holds program + map fds we got from
			// loadCfmlsmObjects (unpinned path) or from
			// LoadPinnedMap (pinned-adopt path). Closing those just
			// drops userspace refs; the bpffs entries keep the
			// kernel-side state alive. AdoptPinned populates only
			// the map field, so this Close is still correct.
		}
		if err := l.objs.Close(); err != nil && first == nil {
			first = err
		}
		close(l.events)
		close(l.errors)
	})
	return first
}

func (l *Loader) drain(ctx context.Context) {
	defer l.wg.Done()
	for {
		// Cheap context check between blocking reads. The reader is
		// unblocked by Close calling reader.Close(), which makes
		// Read return ringbuf.ErrClosed.
		select {
		case <-ctx.Done():
			return
		default:
		}

		rec, err := l.reader.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return
			}
			// Surface and exit. The Loader stays alive (programs are
			// still attached) but no further events will appear —
			// caller decides whether to Close + reload.
			select {
			case l.errors <- err:
			default:
			}
			return
		}

		ev, err := parseEvent(rec.RawSample)
		if err != nil {
			// Malformed record. Discard; do not kill the drain loop
			// over a single bad event.
			continue
		}
		select {
		case l.events <- ev:
		case <-ctx.Done():
			return
		}
	}
}
