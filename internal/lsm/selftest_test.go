//go:build linux

package lsm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// useSelftestDir points the selftest's runtime files at a temp dir owned by
// the test's uid (CI does not run as root).
func useSelftestDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	oldDir, oldOwner := selftestRunDir, selftestFileOwner
	selftestRunDir, selftestFileOwner = dir, uint32(os.Getuid())
	oldReg := selftestReg
	selftestReg = &selftestRegistry{logged: map[string]int{}}
	t.Cleanup(func() {
		selftestRunDir, selftestFileOwner = oldDir, oldOwner
		selftestReg = oldReg
	})
	return dir
}

func writeRawMarker(t *testing.T, m selftestMarker, mode os.FileMode) {
	t.Helper()
	b, _ := json.Marshal(m)
	if err := os.WriteFile(selftestMarkerPath(), b, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(selftestMarkerPath(), mode); err != nil {
		t.Fatal(err)
	}
}

const testNonce = "0123456789abcdef01234567"

func TestSelftestMarkerValidation(t *testing.T) {
	useSelftestDir(t)
	now := time.Now()
	if m, err := readSelftestMarker(now); m != nil || err != nil {
		t.Fatalf("absent marker: got %v, %v", m, err)
	}
	good := selftestMarker{Nonce: testNonce, Pids: []uint32{4242}, Expires: now.Add(time.Minute).Unix()}

	writeRawMarker(t, good, 0o600)
	if m, err := readSelftestMarker(now); err != nil || m == nil || m.Nonce != testNonce {
		t.Fatalf("good marker: got %+v, %v", m, err)
	}

	for name, tc := range map[string]struct {
		m    selftestMarker
		mode os.FileMode
	}{
		"world writable": {good, 0o602},
		"group writable": {good, 0o620},
		"bad nonce":      {selftestMarker{Nonce: "NOT-HEX", Pids: good.Pids, Expires: good.Expires}, 0o600},
		"no pid":         {selftestMarker{Nonce: testNonce, Expires: good.Expires}, 0o600},
		"pid 1":          {selftestMarker{Nonce: testNonce, Pids: []uint32{1}, Expires: good.Expires}, 0o600},
		"expiry too far": {selftestMarker{Nonce: testNonce, Pids: good.Pids, Expires: now.Add(selftestMaxTTL + time.Minute).Unix()}, 0o600},
	} {
		writeRawMarker(t, tc.m, tc.mode)
		if m, err := readSelftestMarker(now); err == nil || m != nil {
			t.Errorf("%s: honoured (%+v, %v), want refused", name, m, err)
		}
	}

	writeRawMarker(t, selftestMarker{Nonce: testNonce, Pids: good.Pids, Expires: now.Add(-time.Second).Unix()}, 0o600)
	if m, err := readSelftestMarker(now); m != nil || err != nil {
		t.Errorf("expired marker: got %+v, %v, want none", m, err)
	}

	// A symlink is never followed.
	os.Remove(selftestMarkerPath())
	target := filepath.Join(t.TempDir(), "m.json")
	b, _ := json.Marshal(good)
	os.WriteFile(target, b, 0o600)
	if err := os.Symlink(target, selftestMarkerPath()); err != nil {
		t.Fatal(err)
	}
	if m, _ := readSelftestMarker(now); m != nil {
		t.Error("marker read through a symlink")
	}
}

// Only the CLI's own process and its direct children are the selftest's:
// a process can choose its comm, never its parent.
func TestSelftestRegistryMatch(t *testing.T) {
	useSelftestDir(t)
	now := time.Now()
	if err := writeSelftestMarker(&selftestMarker{Nonce: testNonce, Pids: []uint32{4242}, Expires: now.Add(time.Minute).Unix()}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ev   Event
		want bool
	}{
		{Event{TGID: 4242, PPid: 1}, true},
		{Event{TGID: 5000, PPid: 4242}, true},
		{Event{TGID: 5000, PPid: 4999, Comm: "cfm-selftest"}, false},
		{Event{TGID: 4243, PPid: 4241}, false},
	} {
		if _, got := selftestReg.match(tc.ev, now); got != tc.want {
			t.Errorf("match(tgid=%d ppid=%d comm=%q) = %v, want %v", tc.ev.TGID, tc.ev.PPid, tc.ev.Comm, got, tc.want)
		}
	}
	// Past its expiry the cached marker stops matching at once.
	if _, ok := selftestReg.match(Event{TGID: 4242}, now.Add(2*time.Minute)); ok {
		t.Error("expired marker still matches")
	}
}

// The daemon may hold a marker view up to selftestRecheck old; the CLI's
// settle time must exceed it, or the first trigger could be judged against
// a view from before the marker existed (and be mailed).
func TestSelftestRecheckWindow(t *testing.T) {
	if selftestSettle <= selftestRecheck {
		t.Fatalf("selftestSettle %s must exceed selftestRecheck %s", selftestSettle, selftestRecheck)
	}
	useSelftestDir(t)
	t0 := time.Now()
	if _, ok := selftestReg.match(Event{TGID: 4242}, t0); ok {
		t.Fatal("matched with no marker")
	}
	if err := writeSelftestMarker(&selftestMarker{Nonce: testNonce, Pids: []uint32{4242}, Expires: t0.Add(time.Minute).Unix()}); err != nil {
		t.Fatal(err)
	}
	if _, ok := selftestReg.match(Event{TGID: 4242}, t0.Add(selftestSettle)); !ok {
		t.Error("marker written before the settle time is not seen after it")
	}
}

// The marker the CLI keeps rewriting must outlive the longest wait, or a
// late event would be judged against an expired marker and mailed.
func TestSelftestWaitFitsTheMarker(t *testing.T) {
	if selftestMaxWait >= selftestMaxTTL-30*time.Second {
		t.Fatalf("selftestMaxWait %s must stay below the marker lifetime %s", selftestMaxWait, selftestMaxTTL-30*time.Second)
	}
}

func TestSelftestEventForLogsAndRecords(t *testing.T) {
	useSelftestDir(t)
	now := time.Now()
	if err := writeSelftestMarker(&selftestMarker{Nonce: testNonce, Pids: []uint32{4242}, Expires: now.Add(time.Minute).Unix()}); err != nil {
		t.Fatal(err)
	}
	if selftestEventFor(Event{PolicyID: PolicyRawSocket, TGID: 7, PPid: 8}) {
		t.Error("a foreign event was taken as the selftest's")
	}
	if !selftestEventFor(Event{PolicyID: PolicyRawSocket, PID: 5000, TGID: 5000, PPid: 4242, UID: 65534, Comm: "cfm-selftest", Filename: "proto=1"}) {
		t.Fatal("selftest event not taken")
	}
	evs, err := readSelftestEvents(testNonce)
	if err != nil || len(evs) != 1 {
		t.Fatalf("events: %+v, %v", evs, err)
	}
	if evs[0].Policy != PolicyRawSocket || evs[0].TGID != 5000 || evs[0].UID != 65534 {
		t.Errorf("record: %+v", evs[0])
	}
	if other, _ := readSelftestEvents("ffffffffffffffffffffffff"); len(other) != 0 {
		t.Errorf("another nonce's read returned %d records", len(other))
	}
	// The per-nonce cap stops the writes, not the claim: an event past it is
	// still never mailed.
	for i := 0; i < selftestMaxEvents+5; i++ {
		if !selftestEventFor(Event{PolicyID: PolicyRawSocket, TGID: 4242}) {
			t.Fatal("event past the cap was released to the notify path")
		}
	}
	evs, _ = readSelftestEvents(testNonce)
	if len(evs) != selftestMaxEvents {
		t.Errorf("records = %d, want the cap %d", len(evs), selftestMaxEvents)
	}
}

// The drain hands an event to the selftest BEFORE the allowlist filter and
// emitNotify: an allowlist must not hide a selftest, and a selftest event
// must never reach a notify path.
func TestDrainRoutesSelftestFirst(t *testing.T) {
	body := funcBody(t, "lifecycle.go", "func (l *Lifecycle) run(")
	st := strings.Index(body, "selftestEventFor(ev)")
	sup := strings.Index(body, "shouldSuppressEvent(ev)")
	emit := strings.Index(body, "emitNotify(ev)")
	if st < 0 || sup < 0 || emit < 0 || !(st < sup && sup < emit) {
		t.Fatalf("run(): want selftestEventFor < shouldSuppressEvent < emitNotify, got %d %d %d", st, sup, emit)
	}
	if !strings.Contains(body, "writeSelftestReady()") || !strings.Contains(body, "defer removeSelftestReady()") {
		t.Error("run() must announce itself to the selftest and withdraw on exit")
	}
	if !strings.Contains(body, "refreshKnobInodes(") {
		t.Error("run() must re-sync cfm_kernel_knob_inodes (a selftest's key must not outlive it)")
	}
}

// funcBody returns the source of the function whose declaration starts
// with sig, up to the next top-level declaration.
func funcBody(t *testing.T, file, sig string) string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, sig)
	if i < 0 {
		t.Fatalf("%s: %q not found", file, sig)
	}
	rest := s[i:]
	if j := strings.Index(rest, "\n}\n"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

func TestSelftestKeysJoinTheResync(t *testing.T) {
	core := inodeKey{Dev: 1, Ino: 10}
	mine := inodeKey{Dev: 1, Ino: 99}
	want := map[inodeKey]uint8{core: fs005WatchEnforceable}
	addSelftestKeys(want, []inodeKey{core, mine}, fs005WatchMonitorOnly)
	if want[core] != fs005WatchEnforceable {
		t.Error("a selftest key changed how a real path is watched")
	}
	if want[mine] != fs005WatchMonitorOnly {
		t.Error("the selftest's own key is not kept, as monitor-only")
	}

	// The re-sync keeps a running selftest's keys and deletes them once its
	// marker is gone.
	store := &fakeInodeStore{m: map[inodeKey]uint8{core: knobTrustValue, mine: knobTrustValue}}
	withKeys := desiredKnobInodes(func(string) (inodeKey, bool) { return core, true }, []string{"/proc/sys/kernel/core_pattern"})
	addSelftestKeys(withKeys, []inodeKey{mine}, knobTrustValue)
	if _, err := syncInodeMap(store, withKeys); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.m[mine]; !ok {
		t.Error("re-sync deleted a running selftest's key")
	}
	if _, err := syncInodeMap(store, desiredKnobInodes(func(string) (inodeKey, bool) { return core, true }, []string{"x"})); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.m[mine]; ok {
		t.Error("re-sync kept a key after its selftest ended")
	}
	if _, ok := store.m[core]; !ok {
		t.Error("re-sync lost a real knob")
	}
}

func TestSelftestReadyFile(t *testing.T) {
	useSelftestDir(t)
	if _, err := checkSelftestReady(); err == nil {
		t.Fatal("no ready file, but the check passed")
	}
	writeSelftestReady()
	defer removeSelftestReady()
	pid, err := checkSelftestReady()
	if err != nil || pid != os.Getpid() {
		t.Fatalf("ready: pid %d, %v", pid, err)
	}
	// Another drain's file is not removed by this one.
	b, _ := json.Marshal(selftestReady{PID: os.Getpid(), Token: "someone-else"})
	os.WriteFile(selftestReadyPath(), b, 0o600)
	removeSelftestReady()
	if _, err := os.Stat(selftestReadyPath()); err != nil {
		t.Error("removed another drain's ready file")
	}
	// A dead daemon's file does not pass.
	b, _ = json.Marshal(selftestReady{PID: 0x3ffffff0, Token: "x"})
	os.WriteFile(selftestReadyPath(), b, 0o600)
	if _, err := checkSelftestReady(); err == nil {
		t.Error("a ready file naming a dead pid passed")
	}
}

// Every policy has exactly one selftest row, so a new policy cannot ship
// without a trigger (or an explicit N/A).
func TestSelftestCoversEveryPolicy(t *testing.T) {
	seen := map[PolicyID]int{}
	names := map[string]bool{}
	for _, sc := range selftestScenarios {
		seen[sc.Policy]++
		if sc.Name != "" {
			if names[sc.Name] {
				t.Errorf("scenario name %q used twice", sc.Name)
			}
			names[sc.Name] = true
		}
		if sc.What == "" {
			t.Errorf("%s: no description", sc.Policy)
		}
	}
	for _, p := range AllPolicies() {
		if seen[p.ID] != 1 {
			t.Errorf("%s: %d selftest rows, want 1", p.ID, seen[p.ID])
		}
	}
	if len(seen) != len(AllPolicies()) {
		t.Errorf("selftest rows name %d policies, AllPolicies has %d", len(seen), len(AllPolicies()))
	}
	// Every named scenario is one the helper knows. The helper refuses
	// to run here (no env marker), so probe the dispatcher directly with
	// a scenario that cannot exist.
	if _, err := runSelftestScenario("no-such-scenario", t.TempDir()); err == nil {
		t.Error("unknown scenario accepted")
	}
}

func TestSelftestHelperRefusesStrayRuns(t *testing.T) {
	t.Setenv(selftestHelperEnv, "")
	if rc := RunSelftestHelper([]string{"net002", t.TempDir()}); rc != 2 {
		t.Errorf("without the env marker: rc=%d, want 2", rc)
	}
	t.Setenv(selftestHelperEnv, "1")
	if rc := RunSelftestHelper([]string{"net002"}); rc != 2 {
		t.Errorf("wrong arg count: rc=%d, want 2", rc)
	}
	if os.Getuid() == 0 {
		if rc := RunSelftestHelper([]string{"net002", t.TempDir()}); rc != 2 {
			t.Errorf("as root: rc=%d, want 2", rc)
		}
	}
}

func TestParseSelftestPolicies(t *testing.T) {
	got, err := parseSelftestPolicies("FS-005, cfml-net-002,exec-001")
	if err != nil {
		t.Fatal(err)
	}
	want := []PolicyID{PolicySensitiveWrite, PolicyRawSocket, PolicyMemfdExec}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("[%d] = %s, want %s", i, got[i], want[i])
		}
	}
	if _, err := parseSelftestPolicies("FS-999"); err == nil {
		t.Error("unknown policy accepted")
	}
	if ids, err := parseSelftestPolicies(" "); err != nil || ids != nil {
		t.Errorf("empty: %v, %v", ids, err)
	}
}

// An event counts for a trigger only when it is the helper's own and,
// unless the trigger fires at the helper's start, carries the renamed
// comm: the cfm binary's own start-up (qualityweb, 2026-12-09: a
// BPF_MAP_CREATE per helper under the comm "cfm") must never pass a
// policy whose trigger did not fire.
func TestSelftestEventMatches(t *testing.T) {
	cases := []struct {
		name    string
		e       selftestEventRecord
		policy  PolicyID
		atStart bool
		want    bool
	}{
		{"renamed helper", selftestEventRecord{Policy: PolicyUnexpectedBPF, TGID: 42, Comm: selftestComm}, PolicyUnexpectedBPF, false, true},
		{"start-up probe before the rename", selftestEventRecord{Policy: PolicyUnexpectedBPF, TGID: 42, Comm: "cfm"}, PolicyUnexpectedBPF, false, false},
		{"another process", selftestEventRecord{Policy: PolicyUnexpectedBPF, TGID: 43, Comm: selftestComm}, PolicyUnexpectedBPF, false, false},
		{"another policy", selftestEventRecord{Policy: PolicyRawSocket, TGID: 42, Comm: selftestComm}, PolicyUnexpectedBPF, false, false},
		{"start trigger keeps the comm cfm", selftestEventRecord{Policy: PolicyCapRaise, TGID: 42, Comm: "cfm"}, PolicyCapRaise, true, true},
		{"start trigger, another process", selftestEventRecord{Policy: PolicyCapRaise, TGID: 43, Comm: "cfm"}, PolicyCapRaise, true, false},
	}
	for _, c := range cases {
		if got := selftestEventMatches(c.e, c.policy, 42, c.atStart); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// Only CRED-004's trigger is the helper's start (its ambient capability
// is raised by the exec that starts it, before the rename).
func TestSelftestOnlyCapRaiseFiresAtStart(t *testing.T) {
	for _, sc := range selftestScenarios {
		if want := sc.Policy == PolicyCapRaise; sc.AtStart != want {
			t.Errorf("%s: AtStart = %v, want %v", sc.Policy, sc.AtStart, want)
		}
	}
}

// OBS-004 is never skipped for Yama: where the kernel refuses the attach
// first (ptrace_scope=2, CloudLinux kernel.user_ptrace=0), the helper
// proves the hook with a READ, which neither refuses.
func TestSelftestOBS004NotSkippedForYama(t *testing.T) {
	for _, sc := range selftestScenarios {
		if sc.Policy != PolicyPtraceAccess {
			continue
		}
		e := &selftestEnv{execOK: true}
		pinned := PinnedState{Links: []PolicyID{PolicyPtraceAccess}}
		if note := e.precheck(sc, pinned, nil, true, nil); note != "" {
			t.Errorf("OBS-004 precheck skips: %q", note)
		}
	}
}

// A knob re-sync that swaps keys one for one is procfs renumbering its
// inodes, not news: logKnobMapRefresh stays quiet for it.
func TestKnobRefreshLogsOnlyAChange(t *testing.T) {
	cases := []struct {
		res  syncResult
		err  error
		want bool
	}{
		{syncResult{added: 1, removed: 1}, nil, false},
		{syncResult{}, nil, false},
		{syncResult{added: 1}, nil, true},
		{syncResult{removed: 2, added: 1}, nil, true},
		{syncResult{added: 1, removed: 1}, os.ErrPermission, true},
	}
	for _, c := range cases {
		if got := knobRefreshWorthLogging(c.res, c.err); got != c.want {
			t.Errorf("%+v err=%v: logged=%v, want %v", c.res, c.err, got, c.want)
		}
	}
}

type fakeGenStore struct{ m map[inodeKey]uint32 }

func (f *fakeGenStore) keys() ([]inodeKey, error) {
	var out []inodeKey
	for k := range f.m {
		out = append(out, k)
	}
	return out, nil
}
func (f *fakeGenStore) put(k inodeKey, v uint32) error { f.m[k] = v; return nil }
func (f *fakeGenStore) del(k inodeKey) error           { delete(f.m, k); return nil }

// A selftest temp file that reuses a freed watched number shares the stale
// key; the old file's generation must not hide the trigger.
func TestSelftestForgetsGensOfItsKeys(t *testing.T) {
	stale := inodeKey{Dev: 2049, Ino: 1234}
	other := inodeKey{Dev: 2049, Ino: 99}
	st := &fakeGenStore{m: map[inodeKey]uint32{stale: 7, other: 8}}
	forgetInjectedGens(st, []inodeKey{stale, {Dev: 2049, Ino: 5}})
	if _, ok := st.m[stale]; ok {
		t.Fatal("the injected key kept the stale generation")
	}
	if st.m[other] != 8 {
		t.Fatal("a real watched key lost its generation")
	}
}
