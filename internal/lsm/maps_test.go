//go:build linux

package lsm

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"unsafe"
)

func TestInodeMapsUseCompoundKeys(t *testing.T) {
	if got, want := unsafe.Sizeof(inodeKey{}), uintptr(16); got != want {
		t.Fatalf("unsafe.Sizeof(inodeKey{}) = %d, want %d", got, want)
	}

	src, err := os.ReadFile("bpf/cfmlsm.bpf.c")
	if err != nil {
		t.Fatalf("read BPF source: %v", err)
	}
	out := string(src)

	for _, name := range []string{"cfm_watched_inodes", "cfm_setuid_inodes", "cfm_kernel_knob_inodes", "cfm_watched_inode_gens"} {
		idx := strings.Index(out, "} "+name+" SEC(\".maps\");")
		if idx < 0 {
			t.Fatalf("BPF source missing map %q", name)
		}
		start := strings.LastIndex(out[:idx], "struct {")
		if start < 0 {
			t.Fatalf("BPF source missing struct literal for map %q", name)
		}
		block := out[start:idx]
		if !strings.Contains(block, "__type(key, struct cfm_inode_key);") {
			t.Errorf("%s key type should be struct cfm_inode_key; block:\n%s", name, block)
		}
	}
}

func TestStatInodeKeyIncludesDeviceAndInode(t *testing.T) {
	path := t.TempDir() + "/watched"
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	key, ok := statInodeKey(path)
	if !ok {
		t.Fatalf("statInodeKey(%q) returned !ok", path)
	}
	if key.Dev == 0 {
		t.Fatal("statInodeKey returned zero Dev")
	}
	if key.Ino == 0 {
		t.Fatal("statInodeKey returned zero Ino")
	}
}

func TestFS005PersistencePathsSeparateFromCore(t *testing.T) {
	core := map[string]struct{}{}
	for _, p := range DefaultCoreSensitivePaths {
		core[p] = struct{}{}
	}
	for _, p := range []string{"/etc/passwd", "/etc/shadow", "/etc/sudoers"} {
		if _, ok := core[p]; !ok {
			t.Fatalf("DefaultCoreSensitivePaths missing stable core path %s", p)
		}
	}
	for _, p := range []string{"/etc/systemd/system", "/etc/cron.d", "/etc/sudoers.d", "/etc/pam.d", "/root/.ssh"} {
		if _, ok := core[p]; ok {
			t.Fatalf("%s should be monitor-only persistence, not enforceable core", p)
		}
	}

	persistence := strings.Join(DefaultPersistencePaths, "\n")
	for _, p := range []string{
		"/etc/systemd/system",
		"/etc/cron.d",
		"/etc/sudoers.d",
		"/etc/pam.d",
		"/root/.ssh",
		"/usr/local/cpanel/hooks",
		"/var/cpanel/hooks",
		"/usr/local/directadmin/scripts/custom",
	} {
		if !strings.Contains(persistence, p) {
			t.Fatalf("DefaultPersistencePaths missing %s", p)
		}
	}
}

// FS-007 must skip a directory target before it emits: S_ISGID on a
// directory is group inheritance, not a privilege primitive, and every
// FS-007 event in the 2026-11/12 fleet read was one (uploads/YYYY/MM,
// lscache/0-f, TYPO3 cache dirs). The program itself cannot be loaded in
// CI, so this pins the order in the source.
func TestFS007SetattrSkipsDirectoriesBeforeEmit(t *testing.T) {
	src, err := os.ReadFile("bpf/cfmlsm.bpf.c")
	if err != nil {
		t.Fatalf("read BPF source: %v", err)
	}
	out := string(src)
	start := strings.Index(out, "static __always_inline int cfm_fs007_check_setattr(")
	if start < 0 {
		t.Fatal("cfm_fs007_check_setattr not found")
	}
	body := out[start:]
	if end := strings.Index(body, "\n}\n"); end > 0 {
		body = body[:end]
	}
	dir := strings.Index(body, "(target_mode & S_IFMT) == S_IFDIR")
	emit := strings.Index(body, "cfm_fs007_emit(")
	if dir < 0 || emit < 0 || dir > emit {
		t.Fatalf("FS-007 setattr must return on a directory before cfm_fs007_emit (dir check at %d, emit at %d)", dir, emit)
	}
}

// cfm_setuid_inodes holds allow_exe only (desiredSetuidInodes): a suid-bit
// binary gets no key because CRED-002 reads the exe's live mode and returns
// before the map lookup. Pin that order, or dropping the suid walk would
// turn every sudo / su call into a CRED-002 event.
func TestCRED002LiveSuidCheckPrecedesSetuidMap(t *testing.T) {
	src, err := os.ReadFile("bpf/cfmlsm.bpf.c")
	if err != nil {
		t.Fatalf("read BPF source: %v", err)
	}
	out := string(src)
	// Any spelling of the live mode test (04000 or S_ISUID, any spacing or
	// variable name) must come before the map lookup.
	liveRe := regexp.MustCompile(`if\s*\(\s*\w+\s*&\s*(04000|S_ISUID)\s*\)`)
	loc := liveRe.FindStringIndex(out)
	live := -1
	if loc != nil {
		live = loc[0]
	}
	lookup := strings.Index(out, "bpf_map_lookup_elem(&cfm_setuid_inodes")
	if live < 0 || lookup < 0 || live > lookup {
		t.Fatalf("the live S_ISUID return must precede the cfm_setuid_inodes lookup (live at %d, lookup at %d)", live, lookup)
	}
}

// CRED-002 skips a task that already held root (real or saved uid 0),
// after marking the transition for CRED-003's dedupe (or CRED-003 would
// report the same regain as a direct install) and before the exe checks.
func TestCRED002HeldRootReturnOrder(t *testing.T) {
	body := bpfFuncBody(t, `int BPF_PROG(cfm_cred002,`)
	mark := strings.Index(body, "cfm_mark_task_fix_setuid_cred(task, new)")
	held := regexp.MustCompile(`old_ruid\s*==\s*0\s*\|\|\s*old_suid\s*==\s*0`).FindStringIndex(body)
	exe := strings.Index(body, "BPF_CORE_READ(task, mm)")
	if mark < 0 || held == nil || exe < 0 || !(mark < held[0] && held[0] < exe) {
		t.Fatalf("want mark < held-root return < exe checks (mark=%d held=%v exe=%d)", mark, held, exe)
	}
}

// Web origin is the REAL uid only: a root daemon's temporary euid/fsuid
// switch must not tag it (that tagged cPanel's root maintenance as
// origin=web FS-005 events).
func TestWebOriginKeysOnRealUidOnly(t *testing.T) {
	body := bpfFuncBody(t, "static __always_inline bool cfm_cred_has_watched_uid(")
	if !strings.Contains(body, "BPF_CORE_READ(cred, uid.val)") {
		t.Fatal("cfm_cred_has_watched_uid must read the real uid")
	}
	for _, f := range []string{"euid.val", "fsuid.val", "suid.val"} {
		if strings.Contains(body, f) {
			t.Fatalf("cfm_cred_has_watched_uid must not read %s", f)
		}
	}
}

// bpfFuncBody returns the source of the function starting at sig, up to
// its closing brace at column 0.
func bpfFuncBody(t *testing.T, sig string) string {
	t.Helper()
	src, err := os.ReadFile("bpf/cfmlsm.bpf.c")
	if err != nil {
		t.Fatalf("read BPF source: %v", err)
	}
	out := string(src)
	i := strings.Index(out, sig)
	if i < 0 {
		t.Fatalf("%q not found in the BPF source", sig)
	}
	body := out[i:]
	if j := strings.Index(body, "\n}\n"); j > 0 {
		body = body[:j]
	}
	return body
}

// Every lookup of cfm_watched_inodes goes through the generation check
// (FS-005's watch mode and FS-006), the generation map holds a __u32, and
// the loader pins and adopts it like the other inode maps.
func TestWatchedInodeGensWiring(t *testing.T) {
	src, err := os.ReadFile("bpf/cfmlsm.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	out := string(src)
	idx := strings.Index(out, "} cfm_watched_inode_gens SEC(\".maps\");")
	if idx < 0 || !strings.Contains(out[strings.LastIndex(out[:idx], "struct {"):idx], "__type(value, __u32);") {
		t.Fatal("cfm_watched_inode_gens must be a map of __u32 generations")
	}
	lookups := strings.Count(out, "bpf_map_lookup_elem(&cfm_watched_inodes,")
	checks := strings.Count(out, "cfm_watched_gen_ok(")
	if lookups != 2 || checks != 3 { // two call sites + the definition
		t.Fatalf("cfm_watched_inodes lookups=%d, cfm_watched_gen_ok mentions=%d: every lookup needs the generation check", lookups, checks)
	}
	ld, err := os.ReadFile("loader.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(ld), "pinFileMapWatchedInodeGens"); n != 3 { // const, pin, adopt
		t.Fatalf("pinFileMapWatchedInodeGens appears %d times in loader.go, want 3 (const, pin, adopt)", n)
	}
}

// A syscalls/sys_enter_<name> context is struct syscall_trace_enter, not
// trace_event_raw_sys_enter (raw_syscalls/sys_enter's). On RHEL 9 the
// two put the first argument 8 bytes apart, and BPF-001 read bpf()'s
// uattr pointer as its command (2026-12-11). No program may read an
// argument through trace_event_raw_sys_enter outside the fallback.
func TestSysEnterArgsReadThroughSyscallTraceEnter(t *testing.T) {
	src, err := os.ReadFile("bpf/cfmlsm.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	out := string(src)
	if n := strings.Count(out, "->args["); n != 1 {
		t.Fatalf("%d ->args[ reads in cfmlsm.bpf.c, want 1 (cfm_sys_enter_arg0's)", n)
	}
	body := out[strings.Index(out, "static __always_inline unsigned long cfm_sys_enter_arg0"):]
	body = body[:strings.Index(body, "\n}\n")]
	if !strings.Contains(body, "return ((struct syscall_trace_enter *)ctx)->args[0];") {
		t.Fatal("cfm_sys_enter_arg0 must read args[0] through struct syscall_trace_enter")
	}
	// A bpf_core_type_exists() fallback let clang merge both loads into
	// ctx + (exists ? 8 : 16): pointer arithmetic on the ctx, refused by
	// every verifier, and the whole object failed to load (2026-12-13).
	if strings.Contains(body, "bpf_core_") || strings.Contains(body, "?") || strings.Contains(body, "if ") {
		t.Fatal("cfm_sys_enter_arg0 must be one unconditional load: a choice of offsets becomes ctx arithmetic the verifier refuses")
	}
	if !strings.Contains(out, "__u32 cmd = (__u32)cfm_sys_enter_arg0(ctx);") {
		t.Fatal("BPF-001 must take its command from cfm_sys_enter_arg0")
	}
}

// BPF-001 drops only root that did not start under a site account: root's
// BPF use was ~3 000 mails a week, every one a legitimate agent (2026-12).
// An unwatched system account and a site process that became root report.
func TestBPF001SkipsOnlyPlainRoot(t *testing.T) {
	src, err := os.ReadFile("bpf/cfmlsm.bpf.c")
	if err != nil {
		t.Fatal(err)
	}
	body := string(src)
	body = body[strings.Index(body, "int cfm_bpf001("):]
	body = body[:strings.Index(body, "\n}\n")]
	origin := strings.Index(body, "web = cfm_task_is_web_origin(bpf_get_current_task_btf());")
	gate := strings.Index(body, "if (uid == 0 && !web)\n        return 0;")
	emit := strings.Index(body, "cfm_bpf001_emit(op, web ? CFM_LSM_F_WEB_ORIGIN : 0);")
	if origin < 0 || gate < origin || emit < gate {
		t.Fatalf("cfm_bpf001 must skip only uid 0 without the web-origin tag:\n%s", body)
	}
	if n := strings.Count(body, "return 0;"); n != 3 { // other commands, plain root, the end
		t.Fatalf("cfm_bpf001 has %d returns, want 3: a new gate drops callers\n%s", n, body)
	}
	if strings.Contains(string(src), "trusted_bpf_agent") {
		t.Fatal("BPF-001 has no comm trust list: a site user's comm is its own to choose")
	}
}
