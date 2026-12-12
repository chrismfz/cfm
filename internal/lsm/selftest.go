//go:build linux

package lsm

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

// `cfm lsm selftest`: make every attached policy fire once, harmlessly, and
// check that the event reached the daemon's log.
//
// Why: a detector that never fires is indistinguishable from one that is
// broken (a verifier change, a hook a kernel stopped calling, a drain that
// stopped). D3a (docs/challenge.md) asks for proof that a signal emits
// before it is judged, and enforce needs the same proof first. The PoC
// harness under tests/lsm-poc/ proves the threat models on a scratch VM;
// this runs on a production node, so every trigger is a primitive that
// changes nothing:
//
//   - every helper runs as an unprivileged test user (default "nobody"),
//     never root, from a temp directory it owns, with no supplementary
//     groups;
//   - the privileged syscalls (raw socket, module and kexec load, bpf) are
//     refused by the kernel for that user; the BPF program sees the
//     attempt at syscall entry or in the LSM hook first;
//   - the file policies (FS-005, FS-006, FS-008) act on the selftest's own
//     temp files, whose inode keys the CLI puts into the BPF maps for the
//     run (FS-005's as monitor-only, so even an enforcing FS-005 refuses
//     nothing). No real sensitive path or kernel knob is touched;
//   - the exec policies run a copy of /bin/true; the suid bit FS-007 sets
//     is on a non-executable temp file; the ptrace attach is to the
//     helper's own `sleep` child; CRED-002's euid 0 is reached by one
//     thread of a helper that then exits.
//
// The daemon logs these events with the run's nonce and never mails them
// (selftest_marker.go). CRED-003 has no userland trigger (only a kernel
// exploit installs creds without task_fix_setuid) and is reported N/A.

// SelftestOptions are the `cfm lsm selftest` flags.
type SelftestOptions struct {
	User     string     // test user; default "nobody"
	Policies []PolicyID // empty = all
	JSON     bool
	Wait     time.Duration // how long to wait for events after the last trigger
}

// selftestScenario is one trigger.
type selftestScenario struct {
	Policy PolicyID
	Name   string // helper argument
	// Watched: the policy gates on cfm_watched_uids, so the test user
	// must be in it.
	Watched bool
	// Exec: the trigger execs a file from the work directory.
	Exec bool
	// Ambient: capability the helper starts with (CRED-002 / CRED-004).
	Ambient []uintptr
	// AtStart: the event fires while the helper process starts, before
	// it renames itself, so it carries the comm "cfm". Every other
	// trigger runs after the rename and must carry selftestComm: the
	// helper is the cfm binary, whose own start-up can trip a policy
	// (a BPF feature probe reaches BPF-001), and that event must never
	// stand in for the trigger.
	AtStart bool
	What    string // one line for the report
}

const (
	capSetuid         = 7  // CAP_SETUID
	capNetBindService = 10 // CAP_NET_BIND_SERVICE
)

// selftestScenarios is the run order. Every policy in AllPolicies() has a
// row (TestSelftestCoversEveryPolicy); CRED-003's is N/A.
var selftestScenarios = []selftestScenario{
	{Policy: PolicyMemfdExec, Name: "exec001", What: "exec a copy of true from a memfd"},
	{Policy: PolicyReverseShell, Name: "exec003", What: "exec true with fds 0-2 on a loopback TCP connection"},
	{Policy: PolicyInterpreterNetStdio, Name: "exec005", What: "exec sh -c : with stdin on a loopback TCP connection"},
	{Policy: PolicyDeletedFileExec, Name: "exec004", Watched: true, Exec: true, What: "exec a copy of true through an fd after unlinking it"},
	{Policy: PolicyEphemeralExec, Name: "exec006", Watched: true, Exec: true, What: "exec a copy of true from the temp work directory"},
	{Policy: PolicySensitiveWrite, Name: "fs005", Watched: true, What: "create a file in a temp directory watched for the run (monitor-only)"},
	{Policy: PolicyFdCredMismatch, Name: "fs006", What: "read a watched temp file through an fd root opened"},
	{Policy: PolicyPrivInstall, Name: "fs007", Watched: true, What: "set the suid bit on a non-executable temp file"},
	{Policy: PolicyKernelKnobWrite, Name: "fs008", What: "write a temp file watched as a kernel knob for the run"},
	{Policy: PolicyCredEscal, Name: "cred002", Ambient: []uintptr{capSetuid}, What: "one thread: setresuid(-1, 0, -1) with CAP_SETUID, no suid exe"},
	{Policy: PolicyDirectCredInstall, Name: "", What: "no userland trigger (a kernel exploit's commit_creds)"},
	{Policy: PolicyCapRaise, Name: "cred004", Watched: true, Ambient: []uintptr{capNetBindService}, AtStart: true, What: "start with ambient CAP_NET_BIND_SERVICE"},
	{Policy: PolicyKernelModuleLoad, Name: "exec007", What: "finit_module(/dev/null), refused"},
	{Policy: PolicyKexecLoad, Name: "exec008", What: "kexec_file_load(/dev/null), refused"},
	{Policy: PolicyUnexpectedBPF, Name: "bpf001", What: "bpf(BPF_MAP_CREATE) of a one-entry array"},
	{Policy: PolicyPtraceAccess, Name: "obs004", Watched: true, What: "PTRACE_ATTACH to the helper's own sleep child (a READ of its /proc environ where the kernel refuses the attach first)"},
	{Policy: PolicyRawSocket, Name: "net002", Watched: true, What: "socket(AF_INET, SOCK_RAW, ICMP), refused"},
}

// selftestEventMatches reports whether a logged selftest event is the
// trigger of the helper with pid: the policy, the helper's own process
// and, unless the trigger fires at the helper's start, the helper's
// renamed comm.
func selftestEventMatches(e selftestEventRecord, policy PolicyID, pid int, atStart bool) bool {
	if e.Policy != policy || int(e.TGID) != pid {
		return false
	}
	return atStart || e.Comm == selftestComm
}

// selftestResult is one row of the report.
type selftestResult struct {
	Policy PolicyID `json:"policy"`
	Mode   string   `json:"mode"`
	Status string   `json:"status"` // PASS | FAIL | SKIP | N/A
	Detail string   `json:"detail"`
	Events int      `json:"events,omitempty"`
}

type selftestReport struct {
	Nonce   string           `json:"nonce"`
	User    string           `json:"user"`
	UID     int              `json:"uid"`
	Watched bool             `json:"user_watched"`
	WorkDir string           `json:"work_dir"`
	Results []selftestResult `json:"results"`
}

// selftestEnv is what a run prepared; cleanup undoes it in reverse.
type selftestEnv struct {
	uid, gid    int
	work        string
	execOK      bool
	execNote    string
	watchedDir  string
	fs006       *os.File // opened by root before the dir was handed over
	watchedMap  *ebpf.Map
	gensMap     *ebpf.Map // cfm_watched_inode_gens; nil on older pins
	knobMap     *ebpf.Map
	injWatched  []inodeKey
	injKnob     []inodeKey
	mu          sync.Mutex
	closed      bool
	markerWrote bool
	cleanOnce   sync.Once
}

// selftestBases are the work directory candidates: each is an ephemeral
// root EXEC-006 watches, so its exec trigger fires from the work dir.
var selftestBases = []string{"/var/tmp", "/tmp", "/dev/shm"}

// RunSelftest runs the selftest and prints the report. 0 when nothing
// failed, 1 when a policy failed or the run could not start.
func RunSelftest(w io.Writer, opts SelftestOptions) int {
	if !requireRoot(w, "selftest") {
		return 1
	}
	if opts.User == "" {
		opts.User = "nobody"
	}
	if opts.Wait <= 0 {
		opts.Wait = 5 * time.Second
	}
	if opts.Wait > selftestMaxWait {
		opts.Wait = selftestMaxWait
	}
	conf, err := loadStatusConf()
	if err != nil || conf == nil {
		fmt.Fprintf(w, "lsm selftest: cannot read lsm.conf: %v\n", err)
		return 1
	}
	pinned := InspectPinned(DefaultPinDir)
	if !pinned.Exists || !pinned.MapPresent {
		fmt.Fprintln(w, "lsm selftest: cfm-lsm is not attached (no pins under "+DefaultPinDir+"); see `cfm lsm status`")
		return 1
	}
	if _, err := checkSelftestReady(); err != nil {
		fmt.Fprintf(w, "lsm selftest: the cfm daemon is not draining cfm-lsm events, or predates the selftest (%v).\n"+
			"Refusing to run: an older daemon would mail every test event. Check `systemctl status cfm` and `cfm lsm status`.\n", err)
		return 1
	}
	lock, err := os.OpenFile(selftestLockPath(), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		fmt.Fprintf(w, "lsm selftest: lock: %v\n", err)
		return 1
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		fmt.Fprintln(w, "lsm selftest: another selftest is running")
		return 1
	}

	u, err := user.Lookup(opts.User)
	if err != nil {
		fmt.Fprintf(w, "lsm selftest: test user %q: %v\n", opts.User, err)
		return 1
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if uid == 0 || gid == 0 {
		fmt.Fprintf(w, "lsm selftest: test user %q is root or in group root; pick an unprivileged user (--user)\n", opts.User)
		return 1
	}
	watched, werr := selftestUIDWatched(uint32(uid))

	want := map[PolicyID]bool{}
	for _, p := range opts.Policies {
		want[p] = true
	}

	nonce, err := newSelftestNonce()
	if err != nil {
		fmt.Fprintf(w, "lsm selftest: nonce: %v\n", err)
		return 1
	}
	env := &selftestEnv{uid: uid, gid: gid}
	defer env.cleanup()
	// Ctrl-C or a kill still cleans up (the marker's expiry and the
	// daemon's re-sync are the net for a SIGKILL).
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	go func() {
		if _, ok := <-sigs; ok {
			env.cleanup()
			os.Exit(130)
		}
	}()
	if err := env.prepare(); err != nil {
		fmt.Fprintf(w, "lsm selftest: prepare: %v\n", err)
		return 1
	}
	_ = os.Remove(selftestEventsPath())
	m := &selftestMarker{
		Nonce:         nonce,
		Pids:          []uint32{uint32(os.Getpid())},
		Expires:       time.Now().Add(selftestMaxTTL - 30*time.Second).Unix(),
		WatchedInodes: env.injWatched,
		KnobInodes:    env.injKnob,
	}
	// The marker goes first: from now on the daemon's re-sync keeps the
	// keys put below, and a selftest event is never mailed.
	if err := env.writeMarker(m); err != nil {
		fmt.Fprintf(w, "lsm selftest: marker: %v\n", err)
		return 1
	}
	env.inject()
	time.Sleep(selftestSettle)

	rep := selftestReport{Nonce: nonce, User: opts.User, UID: uid, Watched: watched, WorkDir: env.work}
	type ran struct {
		idx     int
		pid     int
		note    string
		atStart bool
	}
	var running []ran
	for _, sc := range selftestScenarios {
		if len(want) > 0 && !want[sc.Policy] {
			continue
		}
		res := selftestResult{Policy: sc.Policy, Mode: conf.ModeFor(sc.Policy).String()}
		if skip := env.precheck(sc, pinned, conf, watched, werr); skip != "" {
			res.Status, res.Detail = "SKIP", skip
			if sc.Policy == PolicyDirectCredInstall && pinnedHas(pinned, sc.Policy) {
				res.Status = "N/A"
			}
			rep.Results = append(rep.Results, res)
			continue
		}
		// Keep the marker's expiry ahead of every trigger, however long
		// the helpers before it took.
		m.Expires = time.Now().Add(selftestMaxTTL - 30*time.Second).Unix()
		if err := env.writeMarker(m); err != nil {
			res.Status, res.Detail = "FAIL", "marker: "+err.Error()
			rep.Results = append(rep.Results, res)
			break
		}
		pid, note, err := env.runHelper(sc)
		if err != nil {
			res.Status, res.Detail = "FAIL", "helper: "+err.Error()
			rep.Results = append(rep.Results, res)
			continue
		}
		if strings.HasPrefix(note, "skip ") {
			res.Status, res.Detail = "SKIP", strings.TrimPrefix(note, "skip ")
			rep.Results = append(rep.Results, res)
			continue
		}
		rep.Results = append(rep.Results, res)
		running = append(running, ran{idx: len(rep.Results) - 1, pid: pid, note: note, atStart: sc.AtStart})
	}

	// Wait for the daemon to log each trigger's event, with the marker
	// still in force for the whole wait (opts.Wait is capped below its TTL).
	m.Expires = time.Now().Add(selftestMaxTTL - 30*time.Second).Unix()
	_ = env.writeMarker(m)
	deadline := time.Now().Add(opts.Wait)
	for {
		evs, _ := readSelftestEvents(nonce)
		pending := 0
		for _, r := range running {
			res := &rep.Results[r.idx]
			n := 0
			for _, e := range evs {
				if selftestEventMatches(e, res.Policy, r.pid, r.atStart) {
					n++
				}
			}
			res.Events = n
			if n == 0 {
				pending++
			}
		}
		if pending == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, r := range running {
		res := &rep.Results[r.idx]
		if res.Events > 0 {
			res.Status = "PASS"
			res.Detail = selftestWhat(res.Policy)
			if r.note != "" {
				res.Detail += " (" + r.note + ")"
			}
		} else {
			res.Status = "FAIL"
			res.Detail = fmt.Sprintf("no event within %s: %s", opts.Wait, selftestWhat(res.Policy))
			if r.note != "" {
				res.Detail += " (" + r.note + ")"
			}
		}
	}

	if opts.JSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		printSelftestReport(w, rep)
	}
	for _, r := range rep.Results {
		if r.Status == "FAIL" {
			return 1
		}
	}
	return 0
}

func selftestWhat(id PolicyID) string {
	for _, sc := range selftestScenarios {
		if sc.Policy == id {
			return sc.What
		}
	}
	return ""
}

func pinnedHas(p PinnedState, id PolicyID) bool {
	for _, l := range p.Links {
		if l == id {
			return true
		}
	}
	return false
}

// precheck returns why sc cannot run here, "" when it can.
func (e *selftestEnv) precheck(sc selftestScenario, pinned PinnedState, conf *Conf, watched bool, werr error) string {
	if !pinnedHas(pinned, sc.Policy) {
		if conf.ModeFor(sc.Policy) == ModeDisabled {
			return "policy disabled in lsm.conf"
		}
		return "not attached on this kernel (see `cfm lsm status`)"
	}
	if sc.Name == "" {
		return sc.What
	}
	if sc.Watched && !watched {
		if werr != nil {
			return "cannot read cfm_watched_uids: " + werr.Error()
		}
		return fmt.Sprintf("test user uid %d is not in cfm_watched_uids (pick one with --user)", e.uid)
	}
	if sc.Exec && !e.execOK {
		return e.execNote
	}
	switch sc.Policy {
	case PolicySensitiveWrite, PolicyFdCredMismatch:
		if e.watchedMap == nil {
			return "cfm_watched_inodes is not pinned"
		}
	case PolicyKernelKnobWrite:
		if e.knobMap == nil {
			return "cfm_kernel_knob_inodes is not pinned"
		}
	}
	return ""
}

// selftestUIDWatched reads the pinned cfm_watched_uids for uid.
func selftestUIDWatched(uid uint32) (bool, error) {
	m, err := ebpf.LoadPinnedMap(filepath.Join(DefaultPinDir, pinSubdirMaps, pinFileMapWatchedUids), nil)
	if err != nil {
		return false, err
	}
	defer m.Close()
	var v uint8
	if err := m.Lookup(uid, &v); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// prepare makes the work directory and the temp files the file policies
// act on, and stats their keys.
func (e *selftestEnv) prepare() error {
	base := ""
	for _, b := range selftestBases {
		var st unix.Statfs_t
		if err := unix.Statfs(b, &st); err != nil {
			continue
		}
		if st.Flags&unix.ST_NOEXEC == 0 {
			base = b
			e.execOK = true
			break
		}
	}
	if base == "" {
		base = "/var/tmp"
		e.execNote = "/var/tmp, /tmp and /dev/shm are all mounted noexec"
	}
	// Everything root creates, stats or opens here happens while the work
	// directory is still root's (MkdirTemp: 0700 root). Only then is it
	// handed to the test user: from that moment the user (nobody is the
	// web server's user on some hosts) can plant a symlink in it, and a
	// root write, stat or open through a name there could reach any file.
	// The FS-006 file is therefore opened now and read only through that fd.
	dir, err := os.MkdirTemp(base, "cfm-lsm-selftest-")
	if err != nil {
		return err
	}
	e.work = dir
	// FS-005: a directory the test user owns, watched for the run.
	e.watchedDir = filepath.Join(dir, "watched")
	if err := os.Mkdir(e.watchedDir, 0o700); err != nil {
		return err
	}
	// FS-006: a root-owned file the helper reads through the fd root opened.
	fs006Path := filepath.Join(dir, "fs006")
	if err := createExcl(fs006Path, []byte("cfm-lsm-selftest\n")); err != nil {
		return err
	}
	f, err := os.OpenFile(fs006Path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	e.fs006 = f
	// FS-008: a file the test user may write, watched as a knob for the run.
	knobPath := filepath.Join(dir, "knob")
	if err := createExcl(knobPath, nil); err != nil {
		return err
	}

	if m, err := ebpf.LoadPinnedMap(filepath.Join(DefaultPinDir, pinSubdirMaps, pinFileMapWatchedInodes), nil); err == nil {
		e.watchedMap = m
		for _, p := range []string{e.watchedDir, fs006Path} {
			k, ok := lstatInodeKey(p)
			if !ok {
				return fmt.Errorf("stat %s", p)
			}
			e.injWatched = append(e.injWatched, k)
		}
		if g, err := ebpf.LoadPinnedMap(filepath.Join(DefaultPinDir, pinSubdirMaps, pinFileMapWatchedInodeGens), nil); err == nil {
			e.gensMap = g
		}
	}
	if m, err := ebpf.LoadPinnedMap(filepath.Join(DefaultPinDir, pinSubdirMaps, pinFileMapKernelKnobInodes), nil); err == nil {
		e.knobMap = m
		k, ok := lstatInodeKey(knobPath)
		if !ok {
			return fmt.Errorf("stat %s", knobPath)
		}
		e.injKnob = append(e.injKnob, k)
	}

	// Hand over: the two entries the user writes, then the directory.
	for _, p := range []string{e.watchedDir, knobPath, dir} {
		if err := os.Lchown(p, e.uid, e.gid); err != nil {
			return err
		}
	}
	return nil
}

// createExcl creates path with data, 0600, failing if anything is there.
func createExcl(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// lstatInodeKey is statInodeKey without following a symlink.
func lstatInodeKey(path string) (inodeKey, bool) {
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		return inodeKey{}, false
	}
	return inodeKey{Dev: uint64(st.Dev), Ino: uint64(st.Ino)}, true
}

// inject puts the run's keys into the maps. A failed put leaves that
// map's scenarios without their key: they report FAIL, which is right
// (the run could not prove the policy).
func (e *selftestEnv) inject() {
	if e.watchedMap != nil {
		v := fs005WatchMonitorOnly
		for _, k := range e.injWatched {
			_ = e.watchedMap.Update(k, &v, ebpf.UpdateNoExist)
		}
	}
	if e.gensMap != nil {
		forgetInjectedGens(ebpfInodeKeyStore[uint32]{m: e.gensMap}, e.injWatched)
	}
	if e.knobMap != nil {
		v := knobTrustValue
		for _, k := range e.injKnob {
			_ = e.knobMap.Update(k, &v, ebpf.UpdateNoExist)
		}
	}
}

// forgetInjectedGens drops any generation recorded for the run's watched
// keys. A temp file can get the inode number a watched file freed by a
// rename less than a sync ago; its key is then the stale watched key, and
// the stale key's generation (the old file's) would make FS-005/FS-006
// skip the trigger. Without an entry the key matches on (dev, ino) alone.
// The re-sync never writes one back: it reads generations from the
// watched paths only, and none of them resolves to the temp file.
func forgetInjectedGens(store inodeKeyStore[uint32], keys []inodeKey) {
	for _, k := range keys {
		_ = store.del(k)
	}
}

// cleanup removes the marker FIRST (so a re-sync no longer keeps the keys),
// then the keys, then the files: a key never outlives its file, whose inode
// number the filesystem could give to an unrelated file.
func (e *selftestEnv) cleanup() { e.cleanOnce.Do(e.doCleanup) }

func (e *selftestEnv) doCleanup() {
	e.mu.Lock()
	e.closed = true
	wrote := e.markerWrote
	e.mu.Unlock()
	if wrote {
		_ = os.Remove(selftestMarkerPath())
	}
	if e.fs006 != nil {
		e.fs006.Close()
	}
	if e.watchedMap != nil {
		for _, k := range e.injWatched {
			_ = e.watchedMap.Delete(k)
		}
		e.watchedMap.Close()
	}
	if e.gensMap != nil {
		e.gensMap.Close()
	}
	if e.knobMap != nil {
		for _, k := range e.injKnob {
			_ = e.knobMap.Delete(k)
		}
		e.knobMap.Close()
	}
	if e.work != "" {
		_ = os.RemoveAll(e.work)
	}
	if wrote {
		_ = os.Remove(selftestEventsPath())
	}
}

// writeMarker writes m unless the cleanup has started: a marker written
// after it (a signal mid-run) would make the daemon's re-sync put the
// run's keys back after their files are gone.
func (e *selftestEnv) writeMarker(m *selftestMarker) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return errors.New("selftest is shutting down")
	}
	if err := writeSelftestMarker(m); err != nil {
		return err
	}
	e.markerWrote = true
	return nil
}

const selftestHelperTimeout = 15 * time.Second

// selftestMaxWait caps --wait well inside the marker's lifetime, so no
// late event is judged against an expired marker (and mailed).
const selftestMaxWait = time.Minute

// runHelper starts `cfm lsm __selftest-run <name> <work>` as the test user
// and waits for it. It returns the helper's pid (the tgid its events carry)
// and the note it wrote to its status pipe.
func (e *selftestEnv) runHelper(sc selftestScenario) (int, string, error) {
	self, err := os.Executable()
	if err != nil {
		return 0, "", err
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return 0, "", err
	}
	defer pr.Close()
	cmd := exec.Command(self, "lsm", SelftestHelperArg, sc.Name, e.work)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", selftestHelperEnv + "=1"}
	cmd.ExtraFiles = []*os.File{pw}
	if sc.Policy == PolicyFdCredMismatch {
		cmd.ExtraFiles = append(cmd.ExtraFiles, e.fs006) // f_cred euid 0
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{Uid: uint32(e.uid), Gid: uint32(e.gid), Groups: []uint32{}},
		Pdeathsig:  syscall.SIGKILL,
		Setpgid:    true,
	}
	if len(sc.Ambient) > 0 {
		cmd.SysProcAttr.AmbientCaps = sc.Ambient
	}
	if err := cmd.Start(); err != nil {
		pw.Close()
		return 0, "", err
	}
	pw.Close()
	pid := cmd.Process.Pid
	noteCh := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(io.LimitReader(pr, 4096))
		noteCh <- strings.TrimSpace(string(b))
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(selftestHelperTimeout):
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		<-done
		return pid, "", fmt.Errorf("timed out after %s", selftestHelperTimeout)
	}
	var note string
	select {
	case note = <-noteCh:
	case <-time.After(2 * time.Second):
	}
	// A helper that reports an error is a failed trigger, not a missing
	// event: say so.
	if strings.HasPrefix(note, "error ") {
		return pid, "", errors.New(strings.TrimPrefix(note, "error "))
	}
	return pid, note, nil
}

func printSelftestReport(w io.Writer, rep selftestReport) {
	fmt.Fprintln(w, "===== CFM lsm SELFTEST =====")
	fmt.Fprintf(w, "nonce %s · test user %s (uid %d, watched: %t) · work dir %s\n", rep.Nonce, rep.User, rep.UID, rep.Watched, rep.WorkDir)
	fmt.Fprintln(w, "Each event below is in lsm.log as `selftest nonce=…`; none is mailed.")
	fmt.Fprintln(w)
	rows := append([]selftestResult(nil), rep.Results...)
	sort.SliceStable(rows, func(i, j int) bool { return selftestRank(rows[i].Status) < selftestRank(rows[j].Status) })
	counts := map[string]int{}
	for _, r := range rows {
		counts[r.Status]++
		fmt.Fprintf(w, "  %-4s  %-14s %-8s %s\n", r.Status, r.Policy, r.Mode, r.Detail)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "PASS %d · FAIL %d · SKIP %d · N/A %d\n", counts["PASS"], counts["FAIL"], counts["SKIP"], counts["N/A"])
}

func selftestRank(s string) int {
	switch s {
	case "FAIL":
		return 0
	case "PASS":
		return 1
	case "SKIP":
		return 2
	}
	return 3
}
