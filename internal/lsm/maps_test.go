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

	for _, name := range []string{"cfm_watched_inodes", "cfm_setuid_inodes", "cfm_kernel_knob_inodes"} {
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
