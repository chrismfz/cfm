//go:build linux

package lsm

import (
	"errors"
	"fmt"
	"time"

	"github.com/cilium/ebpf"
)

// Keeping cfm_watched_inodes current.
//
// The map holds the (dev, ino) key of every FS-005 path, stat()ed when the
// daemon activates. Most of those files are replaced by rename, never
// rewritten: cPanel's account changes rewrite /etc/passwd, /etc/shadow,
// /etc/group and /etc/gshadow that way, as do useradd, package managers
// and editors. After a rename the map still holds the OLD inode number and
// has nothing for the new file. Two consequences, both measured on the
// fleet in 2026-11/12:
//
//   - the freed inode number is reused by the next file created on that
//     filesystem (an OPcache .ZendSem lock, a WordPress temp file, an
//     nginx cache entry, a PHP session), and FS-005 reported ordinary
//     writes to it as a "sensitive-file modification" (earth: ~50 a day);
//   - the new /etc/passwd was not watched at all until the next restart.
//
// syncWatchedInodes re-stats the paths and makes the map equal to the
// result: every current key put, every key no path resolves to deleted.
// The lifecycle runs it on a ticker (watchedInodesRefreshEvery).

// watchedInodesRefreshEvery is how often the drain goroutine re-syncs the
// map. A recycled inode can only be misattributed between a rename and the
// next sync, so this bounds both the false positives and the window in
// which a replaced /etc/passwd is unwatched. ~45 stat calls a minute.
const watchedInodesRefreshEvery = 60 * time.Second

// inodeKeyStore is the part of a BPF hash map syncWatchedInodes needs.
// Tests substitute a plain map.
type inodeKeyStore interface {
	keys() ([]inodeKey, error)
	put(k inodeKey, v uint8) error
	del(k inodeKey) error
}

type ebpfInodeKeyStore struct{ m *ebpf.Map }

func (s ebpfInodeKeyStore) keys() ([]inodeKey, error) {
	var (
		out []inodeKey
		k   inodeKey
		v   uint8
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

func (s ebpfInodeKeyStore) put(k inodeKey, v uint8) error { return s.m.Put(k, v) }

func (s ebpfInodeKeyStore) del(k inodeKey) error {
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

// syncWatchedInodes makes store hold exactly want: it puts every wanted key
// (Put is an upsert, so an unchanged key costs one syscall and no change)
// and deletes every key in the store that want does not hold. A failed key
// read skips the deletions, never the puts: an unknown map content must not
// read as "nothing stale", and a put is always safe.
func syncWatchedInodes(store inodeKeyStore, want map[inodeKey]uint8) (res syncResult, err error) {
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
// FS-005 paths. A nil map (FS-005 not loaded) is a no-op.
func refreshWatchedInodes(m *ebpf.Map, extraPersistencePaths []string) (syncResult, error) {
	if m == nil {
		return syncResult{}, nil
	}
	want := desiredWatchedInodes(statInodeKey, DefaultCoreSensitivePaths, DefaultPersistencePaths, extraPersistencePaths)
	return syncWatchedInodes(ebpfInodeKeyStore{m: m}, want)
}
