//go:build linux

package lsm

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
)

type fakeInodeStore struct {
	m       map[inodeKey]uint8
	keysErr error
	putErr  error
}

func (f *fakeInodeStore) keys() ([]inodeKey, error) {
	var out []inodeKey
	for k := range f.m {
		out = append(out, k)
	}
	return out, f.keysErr
}

func (f *fakeInodeStore) put(k inodeKey, v uint8) error {
	if f.putErr != nil {
		return f.putErr
	}
	f.m[k] = v
	return nil
}

func (f *fakeInodeStore) del(k inodeKey) error { delete(f.m, k); return nil }

// The fleet case: /etc/passwd replaced by rename. The map must drop the
// old inode (or a file reusing it is reported) and take the new one (or
// the new passwd goes unwatched).
func TestSyncWatchedInodesReplacesARenamedFile(t *testing.T) {
	oldPasswd := inodeKey{Dev: 2430, Ino: 100}
	newPasswd := inodeKey{Dev: 2430, Ino: 200}
	cron := inodeKey{Dev: 2430, Ino: 300}
	store := &fakeInodeStore{m: map[inodeKey]uint8{
		oldPasswd: fs005WatchEnforceable,
		cron:      fs005WatchMonitorOnly,
	}}
	want := map[inodeKey]uint8{newPasswd: fs005WatchEnforceable, cron: fs005WatchMonitorOnly}

	res, err := syncInodeMap(store, want)
	if err != nil {
		t.Fatal(err)
	}
	if res.added != 1 || res.removed != 1 || res.written != 2 {
		t.Fatalf("res=%+v, want written 2, added 1, removed 1", res)
	}
	if _, ok := store.m[oldPasswd]; ok {
		t.Fatal("the replaced file's old inode is still watched")
	}
	if store.m[newPasswd] != fs005WatchEnforceable || store.m[cron] != fs005WatchMonitorOnly {
		t.Fatalf("map = %v", store.m)
	}

	// A second run with nothing changed is quiet.
	if res, err := syncInodeMap(store, want); err != nil || res.added != 0 || res.removed != 0 {
		t.Fatalf("idempotent sync: %+v err=%v", res, err)
	}
}

// An unreadable map must never read as "nothing stale": the puts still
// land, the deletes are skipped, and the error is reported.
func TestSyncWatchedInodesKeysErrorSkipsDeletesOnly(t *testing.T) {
	stale := inodeKey{Dev: 1, Ino: 1}
	fresh := inodeKey{Dev: 1, Ino: 2}
	store := &fakeInodeStore{m: map[inodeKey]uint8{stale: 1}, keysErr: errors.New("iterate: boom")}
	res, err := syncInodeMap(store, map[inodeKey]uint8{fresh: 1})
	if err == nil {
		t.Fatal("a failed key read must be reported")
	}
	if res.removed != 0 {
		t.Fatalf("removed=%d with an unreadable map", res.removed)
	}
	if _, ok := store.m[fresh]; !ok {
		t.Fatal("the current key was not put")
	}
}

func TestSyncWatchedInodesPutErrorReported(t *testing.T) {
	store := &fakeInodeStore{m: map[inodeKey]uint8{}, putErr: errors.New("E2BIG")}
	res, err := syncInodeMap(store, map[inodeKey]uint8{{Dev: 1, Ino: 1}: 1})
	if err == nil {
		t.Fatal("a failed put must be reported")
	}
	if res.written != 0 {
		t.Fatalf("a failed put counted as written: %+v", res)
	}
}

// Real files: a rename gives the path a new inode and desired follows it.
// An operator persistence_path naming a core file keeps the old
// last-wins value (monitor-only), and a missing path is skipped.
func TestDesiredWatchedInodesFollowsRenameAndClassOrder(t *testing.T) {
	dir := t.TempDir()
	core := filepath.Join(dir, "passwd")
	if err := os.WriteFile(core, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := desiredWatchedInodes(statInodeKey, []string{core, filepath.Join(dir, "absent")}, nil, nil)
	if len(before) != 1 {
		t.Fatalf("want 1 key (missing path skipped), got %v", before)
	}
	tmp := core + ".new"
	if err := os.WriteFile(tmp, []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, core); err != nil {
		t.Fatal(err)
	}
	after := desiredWatchedInodes(statInodeKey, []string{core}, nil, nil)
	for k := range before {
		if _, ok := after[k]; ok {
			t.Fatal("desired still holds the pre-rename inode")
		}
	}
	both := desiredWatchedInodes(statInodeKey, []string{core}, nil, []string{core})
	for _, v := range both {
		if v != fs005WatchMonitorOnly {
			t.Fatalf("an operator persistence_path on a core file must stay monitor-only, got %d", v)
		}
	}
}

// The real store on a real BPF hash map of the watched-inodes shape:
// iterate, put and delete (a missing key is not an error). Skips where
// the process cannot create BPF maps (CI's unprivileged runner).
func TestEBPFInodeKeyStoreOnARealMap(t *testing.T) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 16, ValueSize: 1, MaxEntries: 8})
	if err != nil {
		t.Skipf("cannot create a BPF map here: %v", err)
	}
	defer m.Close()
	store := ebpfInodeKeyStore[uint8]{m: m}
	stale := inodeKey{Dev: 9, Ino: 1}
	if err := store.put(stale, 1); err != nil {
		t.Fatal(err)
	}
	fresh := inodeKey{Dev: 9, Ino: 2}
	res, err := syncInodeMap(store, map[inodeKey]uint8{fresh: 2})
	if err != nil || res.added != 1 || res.removed != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	keys, err := store.keys()
	if err != nil || len(keys) != 1 || keys[0] != fresh {
		t.Fatalf("keys=%v err=%v", keys, err)
	}
	if err := store.del(stale); err != nil {
		t.Fatalf("deleting an absent key must not fail: %v", err)
	}
}

// cfm_setuid_inodes holds allow_exe only: a suid-bit file is recognised
// live in BPF and gets no key (a key could only ever match it after it
// lost the bit, i.e. a stale, reused inode). An allow_exe binary replaced
// by rename (a panel update) follows to its new inode.
func TestDesiredSetuidInodesAllowExeOnly(t *testing.T) {
	dir := t.TempDir()
	suid := filepath.Join(dir, "sudo")
	panel := filepath.Join(dir, "directadmin")
	for _, p := range []string{suid, panel} {
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(suid, 0o4755); err != nil {
		t.Fatal(err)
	}
	want := desiredSetuidInodes(statInodeKey, []string{panel, filepath.Join(dir, "absent")})
	if len(want) != 1 {
		t.Fatalf("want only the allow_exe key, got %v", want)
	}
	suidKey, _ := statInodeKey(suid)
	if _, ok := want[suidKey]; ok {
		t.Fatal("a suid-bit file must not be keyed: BPF reads its live mode")
	}
	old, _ := statInodeKey(panel)
	tmp := panel + ".new"
	if err := os.WriteFile(tmp, []byte("y"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, panel); err != nil {
		t.Fatal(err)
	}
	after := desiredSetuidInodes(statInodeKey, []string{panel})
	if _, ok := after[old]; ok {
		t.Fatal("the upgraded binary's old inode is still trusted")
	}
	for _, v := range after {
		if v != setuidTrustValue {
			t.Fatalf("value %d, want %d", v, setuidTrustValue)
		}
	}
}

// The upgrade case on a store: keys left from the old suid walk and from
// the pre-upgrade panel binary are removed, the new binary is trusted.
func TestSyncSetuidInodesDropsWalkAndStaleKeys(t *testing.T) {
	walked := inodeKey{Dev: 2430, Ino: 10}   // an old suid-walk key
	oldPanel := inodeKey{Dev: 2430, Ino: 20} // directadmin before its update
	newPanel := inodeKey{Dev: 2430, Ino: 30}
	store := &fakeInodeStore{m: map[inodeKey]uint8{walked: 1, oldPanel: 1}}
	res, err := syncInodeMap(store, map[inodeKey]uint8{newPanel: setuidTrustValue})
	if err != nil {
		t.Fatal(err)
	}
	if res.added != 1 || res.removed != 2 || len(store.m) != 1 {
		t.Fatalf("res=%+v map=%v", res, store.m)
	}
	if _, ok := store.m[newPanel]; !ok {
		t.Fatal("the updated binary is not trusted")
	}
}

// The generation is read for watched keys only, from the fd whose fstat
// gives the key, and a path whose filesystem has none gets no entry (its
// key keeps matching on (dev, ino) alone).
func TestDesiredWatchedGens(t *testing.T) {
	shadow := inodeKey{Dev: 1, Ino: 10}
	cron := inodeKey{Dev: 1, Ino: 20}
	tmpfs := inodeKey{Dev: 2, Ino: 30}
	selftestKey := inodeKey{Dev: 1, Ino: 99}
	want := map[inodeKey]uint8{shadow: fs005WatchEnforceable, cron: fs005WatchMonitorOnly, tmpfs: fs005WatchMonitorOnly, selftestKey: fs005WatchMonitorOnly}
	genFn := func(p string) (inodeKey, uint32, bool) {
		switch p {
		case "/etc/shadow":
			return shadow, 0xabc, true
		case "/etc/cron.d":
			return cron, 0, true // a zero generation is a generation
		case "/run/tmpfs-file":
			return tmpfs, 0, false // no FS_IOC_GETVERSION
		case "/etc/replaced":
			// renamed over between the stat and the open: the fd's key
			// is the new file's, which want does not hold
			return inodeKey{Dev: 1, Ino: 77}, 5, true
		}
		return inodeKey{}, 0, false
	}
	got := desiredWatchedGens(genFn, want, []string{"/etc/shadow", "/etc/replaced"}, []string{"/etc/cron.d", "/run/tmpfs-file", "/missing"})
	if len(got) != 2 || got[shadow] != 0xabc {
		t.Fatalf("gens = %v", got)
	}
	if g, ok := got[cron]; !ok || g != 0 {
		t.Errorf("cron.d: %v %v, want a zero generation kept", g, ok)
	}
	for _, k := range []inodeKey{tmpfs, selftestKey, {Dev: 1, Ino: 77}} {
		if _, ok := got[k]; ok {
			t.Errorf("%v must have no generation", k)
		}
	}
}

// FS_IOC_GETVERSION is _IOR('v', 1, long) on the fleet's 64-bit arches.
func TestFsIocGetVersionNumber(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 && fsIocGetVersion != 0x80087601 {
		t.Fatalf("fsIocGetVersion = %#x, want 0x80087601", fsIocGetVersion)
	}
}

// On a filesystem with generations (ext4, xfs) inodeGen's key is
// statInodeKey's, and a freed inode number handed to a new file comes back
// with another generation: the case cfm_watched_inode_gens exists for
// (earth's .ZendSem lock taking /etc/shadow's old number).
func TestInodeGenTellsAReusedNumberApart(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "shadow")
	if err := os.WriteFile(first, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	k, gen, ok := inodeGen(first)
	if !ok {
		t.Skip("no FS_IOC_GETVERSION on this filesystem")
	}
	if sk, _ := statInodeKey(first); sk != k {
		t.Fatalf("inodeGen key %v, statInodeKey %v", k, sk)
	}
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		p := filepath.Join(dir, "zendsem")
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		k2, gen2, ok := inodeGen(p)
		if ok && k2 == k {
			if gen2 == gen {
				t.Fatalf("reused inode %v kept generation %#x", k, gen)
			}
			return
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	t.Skip("the filesystem did not reuse the inode number within 200 tries")
}

func TestEBPFInodeGenStoreOnARealMap(t *testing.T) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 16, ValueSize: 4, MaxEntries: 8})
	if err != nil {
		t.Skipf("cannot create a BPF map here: %v", err)
	}
	defer m.Close()
	store := ebpfInodeKeyStore[uint32]{m: m}
	k := inodeKey{Dev: 9, Ino: 1}
	if _, err := syncInodeMap(store, map[inodeKey]uint32{k: 0xdeadbeef}); err != nil {
		t.Fatal(err)
	}
	var v uint32
	if err := m.Lookup(k, &v); err != nil || v != 0xdeadbeef {
		t.Fatalf("lookup: %#x %v", v, err)
	}
	if res, err := syncInodeMap(store, map[inodeKey]uint32{}); err != nil || res.removed != 1 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}
