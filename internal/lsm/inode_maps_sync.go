//go:build linux

package lsm

import (
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
)

// Keeping the inode-keyed BPF maps current.
//
// cfm_watched_inodes (FS-005 / FS-006) and cfm_setuid_inodes (CRED-002's
// allow_exe trust list) hold (dev, ino) keys of files stat()ed by the
// daemon. Those files are replaced by rename, never rewritten: cPanel's
// account changes rewrite /etc/passwd, /etc/shadow, /etc/group and
// /etc/gshadow that way, and a package update renames a new directadmin,
// cpanel or lvestats binary into place. A map written once at activation
// then holds the OLD inode number and has nothing for the new file:
//
//   - cfm_watched_inodes: the new file went unwatched until a restart, and
//     the next file to reuse the old inode number (an OPcache .ZendSem
//     lock, a WordPress temp file, an nginx cache entry, a PHP session)
//     was reported as a "sensitive-file modification" (earth: ~50 a day,
//     2026-11/12);
//   - cfm_setuid_inodes: the new panel binary lost its trust (CRED-002 false
//     positives until a restart), and the old inode number stayed TRUSTED,
//     so a dropper that got that number from the filesystem would gain root
//     through setresuid(0,…) with no CRED-002 event.
//
// syncInodeMap re-stats the paths and makes a map equal to the result:
// every current key put, every key no path resolves to deleted. The
// lifecycle runs it for both maps on a ticker (inodeMapsRefreshEvery), and
// for cfm_kernel_knob_inodes, whose /proc and /sys keys never go stale but
// which a running `cfm lsm selftest` adds a key to.
//
// cfm_watched_inode_gens closes the window between a rename and the next
// sync: it holds each watched key's i_generation (FS_IOC_GETVERSION), and
// FS-005/FS-006 skip a (dev, ino) match whose live generation differs, so
// a file that reuses a freed number (earth, 2026-12-10: a CageFS user's
// OPcache .ZendSem lock on /etc/shadow's old number) is not a watched
// file. A key without a generation entry matches on (dev, ino) alone.

// inodeMapsRefreshEvery is how often the drain goroutine re-syncs the maps.
// A recycled inode can only be misattributed between a rename and the next
// sync, so this bounds the false positives, the window in which a replaced
// /etc/passwd is unwatched, and the window in which a replaced panel
// binary's old inode is still trusted. A few hundred stat calls a minute.
const inodeMapsRefreshEvery = 60 * time.Second

// inodeKeyStore is the part of a BPF hash map syncInodeMap needs.
// Tests substitute a plain map.
// V is the map's value type: uint8 for the key sets, uint32 for
// cfm_watched_inode_gens.
type inodeKeyStore[V any] interface {
	keys() ([]inodeKey, error)
	put(k inodeKey, v V) error
	del(k inodeKey) error
}

type ebpfInodeKeyStore[V any] struct{ m *ebpf.Map }

func (s ebpfInodeKeyStore[V]) keys() ([]inodeKey, error) {
	var (
		out []inodeKey
		k   inodeKey
		v   V
	)
	it := s.m.Iterate()
	for it.Next(&k, &v) {
		out = append(out, k)
	}
	if err := it.Err(); err != nil {
		return out, err
	}
	return out, nil
}

func (s ebpfInodeKeyStore[V]) put(k inodeKey, v V) error { return s.m.Put(k, v) }

func (s ebpfInodeKeyStore[V]) del(k inodeKey) error {
	if err := s.m.Delete(k); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return err
	}
	return nil
}

// desiredWatchedInodes stats every path and returns key → watch value.
// Classes apply in the old put order (core, persistence, operator extras)
// and a later class overwrites an earlier one for the same key, so an
// operator persistence_path naming a core file still makes it
// monitor-only, exactly as before. statFn is statInodeKey outside tests.
func desiredWatchedInodes(statFn func(string) (inodeKey, bool), corePaths, persistencePaths, extraPersistencePaths []string) map[inodeKey]uint8 {
	want := map[inodeKey]uint8{}
	add := func(paths []string, v uint8) {
		for _, p := range paths {
			k, ok := statFn(p)
			if !ok {
				continue
			}
			want[k] = v
		}
	}
	add(corePaths, fs005WatchEnforceable)
	add(persistencePaths, fs005WatchMonitorOnly)
	add(extraPersistencePaths, fs005WatchMonitorOnly)
	return want
}

// syncResult counts what one sync did: keys written (every successful put),
// of them added (absent before), and stale keys removed.
type syncResult struct {
	written, added, removed int
}

// syncInodeMap makes store hold exactly want: it puts every wanted key
// (Put is an upsert, so an unchanged key costs one syscall and no change)
// and deletes every key in the store that want does not hold. A failed key
// read skips the deletions, never the puts: an unknown map content must not
// read as "nothing stale", and a put is always safe.
func syncInodeMap[V any](store inodeKeyStore[V], want map[inodeKey]V) (res syncResult, err error) {
	have, kerr := store.keys()
	present := make(map[inodeKey]struct{}, len(have))
	for _, k := range have {
		present[k] = struct{}{}
	}
	var errs []error
	for k, v := range want {
		if perr := store.put(k, v); perr != nil {
			errs = append(errs, fmt.Errorf("put %d:%d: %w", k.Dev, k.Ino, perr))
			continue
		}
		res.written++
		if _, ok := present[k]; !ok {
			res.added++
		}
	}
	if kerr != nil {
		errs = append(errs, fmt.Errorf("read keys: %w", kerr))
		return res, errors.Join(errs...)
	}
	for _, k := range have {
		if _, ok := want[k]; ok {
			continue
		}
		if derr := store.del(k); derr != nil {
			errs = append(errs, fmt.Errorf("delete %d:%d: %w", k.Dev, k.Ino, derr))
			continue
		}
		res.removed++
	}
	return res, errors.Join(errs...)
}

// refreshWatchedInodes re-syncs a loader's cfm_watched_inodes from the
// FS-005 paths, then cfm_watched_inode_gens from the same paths. A nil
// watched map is a no-op; a nil gens map (pins from a build before it)
// leaves every key matching on (dev, ino) alone. The result counts the
// watched keys only; an error of either sync is returned.
func refreshWatchedInodes(m, gens *ebpf.Map, extraPersistencePaths []string) (syncResult, error) {
	if m == nil {
		return syncResult{}, nil
	}
	want := desiredWatchedInodes(statInodeKey, DefaultCoreSensitivePaths, DefaultPersistencePaths, extraPersistencePaths)
	watched, _ := selftestInjectedKeys()
	addSelftestKeys(want, watched, fs005WatchMonitorOnly)
	return syncWatchedInodes(m, gens, want, DefaultCoreSensitivePaths, DefaultPersistencePaths, extraPersistencePaths)
}

// syncWatchedInodes makes cfm_watched_inodes hold want, then
// cfm_watched_inode_gens the generations of want's keys read from
// pathSets (the paths want was stat()ed from). The watched keys go in
// first: a key whose generation is not written yet matches on (dev, ino)
// alone, as before, never the other way round.
func syncWatchedInodes(m, gens *ebpf.Map, want map[inodeKey]uint8, pathSets ...[]string) (syncResult, error) {
	res, err := syncInodeMap[uint8](ebpfInodeKeyStore[uint8]{m: m}, want)
	if gens != nil {
		wantGens := desiredWatchedGens(inodeGen, want, pathSets...)
		if _, gerr := syncInodeMap[uint32](ebpfInodeKeyStore[uint32]{m: gens}, wantGens); gerr != nil {
			err = errors.Join(err, fmt.Errorf("generations: %w", gerr))
		}
	}
	return res, err
}

// desiredWatchedGens reads the inode generation of every watched path and
// returns it for the keys want holds (cfm_watched_inode_gens; the BPF side
// says why). A path whose filesystem has no generation (tmpfs, procfs:
// FS_IOC_GETVERSION fails) gets no entry, and its key matches on (dev, ino)
// alone, as before. The generation is read through an open fd and keyed by
// that fd's fstat, so a file replaced between the stat and the open never
// lends its generation to the other inode: the new inode's key is not in
// want, and the old key goes without an entry until the next sync. A
// selftest's keys are never read here (their files are the test user's).
// genFn is inodeGen outside tests.
func desiredWatchedGens(genFn func(string) (inodeKey, uint32, bool), want map[inodeKey]uint8, pathSets ...[]string) map[inodeKey]uint32 {
	gens := map[inodeKey]uint32{}
	for _, paths := range pathSets {
		for _, p := range paths {
			k, g, ok := genFn(p)
			if !ok {
				continue
			}
			if _, watched := want[k]; watched {
				gens[k] = g
			}
		}
	}
	return gens
}

// addSelftestKeys adds the keys a running `cfm lsm selftest` put into a map
// for its own temp files (selftest_marker.go), so the re-sync keeps them
// while the selftest runs and deletes them after. A key that is already
// wanted keeps its value: a selftest never changes how a real path is
// watched.
func addSelftestKeys(want map[inodeKey]uint8, keys []inodeKey, v uint8) {
	for _, k := range keys {
		if _, ok := want[k]; !ok {
			want[k] = v
		}
	}
}

// knobTrustValue is the value every cfm_kernel_knob_inodes key carries (the
// BPF program tests presence only).
const knobTrustValue uint8 = 1

// desiredKnobInodes stats CFML-FS-008's kernel knobs. /proc and /sys nodes
// are never replaced by rename, so the re-sync only matters for the keys a
// selftest adds and must not leave behind.
func desiredKnobInodes(statFn func(string) (inodeKey, bool), paths []string) map[inodeKey]uint8 {
	want := map[inodeKey]uint8{}
	for _, p := range paths {
		if k, ok := statFn(p); ok {
			want[k] = knobTrustValue
		}
	}
	return want
}

// refreshKnobInodes re-syncs a loader's cfm_kernel_knob_inodes from
// DefaultKernelKnobPaths plus a running selftest's keys. A nil map is a
// no-op.
func refreshKnobInodes(m *ebpf.Map) (syncResult, error) {
	if m == nil {
		return syncResult{}, nil
	}
	want := desiredKnobInodes(statInodeKey, DefaultKernelKnobPaths)
	_, knob := selftestInjectedKeys()
	addSelftestKeys(want, knob, knobTrustValue)
	return syncInodeMap(ebpfInodeKeyStore[uint8]{m: m}, want)
}

// setuidTrustValue is the value every cfm_setuid_inodes key carries (the
// BPF program tests presence only).
const setuidTrustValue uint8 = 1

// desiredSetuidInodes stats CRED-002's allow_exe paths: the binaries that
// legitimately reach euid 0 WITHOUT a suid bit on disk (directadmin,
// cpanel, lvestats-server.rust, plus whatever the operator's lsm.conf
// adds). A missing path is skipped.
//
// This map used to also hold every suid-bit file under /usr/bin, /usr/sbin,
// /usr/libexec, /bin and /sbin, walked at activation. The BPF program
// stopped needing them when it learned to read the exe's live mode: a
// binary whose suid bit is set returns before the map lookup, so a walked
// key could only ever match an inode that no longer carries the bit, which
// is a stale key of an upgraded sudo / su / exim, reused by another file.
// Trusting that is the false negative this sync exists to close, so the
// walk is gone and only allow_exe remains.
func desiredSetuidInodes(statFn func(string) (inodeKey, bool), allowExe []string) map[inodeKey]uint8 {
	want := map[inodeKey]uint8{}
	for _, p := range allowExe {
		if k, ok := statFn(p); ok {
			want[k] = setuidTrustValue
		}
	}
	return want
}

// refreshSetuidInodes re-syncs a loader's cfm_setuid_inodes from
// CRED-002's allow_exe paths. A nil map is a no-op.
func refreshSetuidInodes(m *ebpf.Map, allowExe []string) (syncResult, error) {
	if m == nil {
		return syncResult{}, nil
	}
	return syncInodeMap(ebpfInodeKeyStore[uint8]{m: m}, desiredSetuidInodes(statInodeKey, allowExe))
}
