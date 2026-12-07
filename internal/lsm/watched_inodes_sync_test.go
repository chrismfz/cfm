//go:build linux

package lsm

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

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

	res, err := syncWatchedInodes(store, want)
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
	if res, err := syncWatchedInodes(store, want); err != nil || res.added != 0 || res.removed != 0 {
		t.Fatalf("idempotent sync: %+v err=%v", res, err)
	}
}

// An unreadable map must never read as "nothing stale": the puts still
// land, the deletes are skipped, and the error is reported.
func TestSyncWatchedInodesKeysErrorSkipsDeletesOnly(t *testing.T) {
	stale := inodeKey{Dev: 1, Ino: 1}
	fresh := inodeKey{Dev: 1, Ino: 2}
	store := &fakeInodeStore{m: map[inodeKey]uint8{stale: 1}, keysErr: errors.New("iterate: boom")}
	res, err := syncWatchedInodes(store, map[inodeKey]uint8{fresh: 1})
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
	res, err := syncWatchedInodes(store, map[inodeKey]uint8{{Dev: 1, Ino: 1}: 1})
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
	store := ebpfInodeKeyStore{m: m}
	stale := inodeKey{Dev: 9, Ino: 1}
	if err := store.put(stale, 1); err != nil {
		t.Fatal(err)
	}
	fresh := inodeKey{Dev: 9, Ino: 2}
	res, err := syncWatchedInodes(store, map[inodeKey]uint8{fresh: 2})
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
