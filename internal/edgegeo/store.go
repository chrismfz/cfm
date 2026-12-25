package edgegeo

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"cfm/internal/enrich"
	"cfm/internal/logging"
)

// Path is the table (a var for tests); StatusPath tells what the last build
// did.
var Path = "/var/lib/cfm/edge-geo.bin"

// StatusPath is next to the table.
func StatusPath() string { return Path + ".status.json" }

// EdgeBin is the only reader's binary: a node without it gets no table.
var EdgeBin = "/usr/sbin/cfm-edge"

// Status is the last build's outcome. A refused build leaves the table as it
// was, so Error can stand next to a good, older table.
type Status struct {
	At        time.Time `json:"at"`
	Error     string    `json:"error,omitempty"`
	Country   string    `json:"country_db,omitempty"`
	ASN       string    `json:"asn_db,omitempty"`
	Seconds   float64   `json:"seconds"`     // of the clock
	CPU       float64   `json:"cpu_seconds"` // of the building thread
	Bytes     int       `json:"bytes,omitempty"`
	Counts    Counts    `json:"counts"`
	Divided64 int       `json:"divided_64s"`
	// Odd records were no country or ASN, and are "not known" in the table.
	Odd int `json:"odd_records,omitempty"`
	// Kept is the last good table's account, which a failed build keeps.
	Kept *Kept `json:"kept,omitempty"`
}

// Load reads and checks the table at Path.
func Load() (*Table, error) {
	b, err := os.ReadFile(Path)
	if err != nil {
		return nil, err
	}
	t, err := Decode(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", Path, err)
	}
	return t, nil
}

// LoadStatus reads the last build's outcome.
func LoadStatus() (Status, error) {
	var s Status
	b, err := os.ReadFile(StatusPath())
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

// Update writes a new table when the databases in dirs are not the ones Path
// was built from, or lim.Rebuild says so. wrote says whether it did; an error leaves Path as it is
// and is in the status.
func Update(dirs []string, lim Limits) (wrote bool, st Status, err error) {
	st.At = time.Now().UTC().Truncate(time.Second)
	current, before := false, stamp(Path)
	old, oldErr := LoadStatus()
	if oldErr == nil {
		st.Kept = old.Kept
	}
	err = guarded(func() (err error) {
		current, err = update(dirs, lim, &st)
		return err
	})
	var p panicked
	if errors.As(err, &p) {
		logging.Logf("[edge-geo] %v\n%s", p, p.stack)
	}
	if err != nil {
		st.Error = err.Error()
	}
	if current {
		// a refusal of other databases is over once these are back; and a
		// status from before there was a Kept gets one
		if oldErr != nil || old.Error != "" || old.Kept == nil {
			if fi, err := os.Stat(Path); err == nil {
				st.At, st.Bytes = fi.ModTime().UTC().Truncate(time.Second), int(fi.Size())
			}
			if oldErr == nil && old.Error == "" {
				st.Seconds, st.CPU, st.Odd = old.Seconds, old.CPU, old.Odd
			}
			st.Counts, st.Divided64 = st.Kept.Counts, st.Kept.Divided64
			saveStatus(st)
		}
		return false, st, nil
	}
	// a refusal says nothing of a table somebody else wrote meanwhile
	// (cfm edge geo build --accept-shrink next to the daemon's retry)
	if err == nil || stamp(Path) == before {
		saveStatus(st)
	}
	return err == nil, st, err
}

// update is Update's work; current = there was nothing to do.
func update(dirs []string, lim Limits, st *Status) (current bool, err error) {
	if st.Country, err = enrich.FindGeoFile(dirs, enrich.CountryFileName); err != nil {
		return false, err
	}
	if st.ASN, err = enrich.FindGeoFile(dirs, enrich.ASNFileName); err != nil {
		return false, err
	}
	src, err := OpenSources(st.Country, st.ASN)
	if err != nil {
		return false, err
	}
	defer src.Close()

	usable := false
	old, err := os.ReadFile(Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		// not "no table": there would be nothing to compare the new one with
		return false, err
	default:
		// a damaged or a missing table is still measured against what the
		// status says it was
		if last, err := Decode(old); err != nil {
			logging.Logf("[edge-geo] the table there is not usable and is built again: %v", err)
		} else {
			usable, st.Kept = true, last.kept()
			if last.MadeFrom(src) && !lim.Rebuild && readable(Path) {
				return true, nil
			}
		}
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t0, cpu0 := time.Now(), threadCPU()
	b, t, err := makeTable(src, st.Kept, lim)
	st.Seconds, st.CPU = time.Since(t0).Seconds(), (threadCPU() - cpu0).Seconds()
	if t != nil {
		st.Counts, st.Divided64, st.Odd = t.Counts(), t.Divided64, t.Odd
	}
	if err != nil {
		if !usable {
			err = fmt.Errorf("%w; there is no usable table", err)
		}
		return false, err
	}
	if err := writeAtomic(Path, b); err != nil {
		return false, err
	}
	st.Bytes, st.Kept = len(b), t.kept()
	return false, nil
}

// readable says that the edge takes the file at path: the daemon's own, and
// readable by a worker (writeAtomic's mode).
func readable(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o644 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return !ok || int(st.Uid) == os.Geteuid()
}

// behindGrace is how long new databases may wait for their table: a look every
// 5 minutes, and a build of seconds.
const behindGrace = 15 * time.Minute

// arrived is when p came to be there: a copy can keep an old mtime.
func arrived(p string) (time.Time, bool) {
	fi, err := os.Stat(p)
	if err != nil {
		return time.Time{}, false
	}
	at := fi.ModTime()
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if c := time.Unix(st.Ctim.Unix()); c.After(at) {
			at = c
		}
	}
	return at, true
}

// Behind says why t, the table at Path, is not made from the databases in dirs,
// "" when it is, or when they are too new to tell. The daemon's own lookups
// follow the databases whatever becomes of the table, so a table that is
// behind answers other than the daemon.
func Behind(t *Table, dirs []string, now time.Time) (why string) {
	err := guarded(func() error {
		country, err := enrich.FindGeoFile(dirs, enrich.CountryFileName)
		if err != nil {
			return err
		}
		asn, err := enrich.FindGeoFile(dirs, enrich.ASNFileName)
		if err != nil {
			return err
		}
		src, err := OpenSources(country, asn)
		if err != nil {
			return err
		}
		defer src.Close()
		// not MadeFrom: a new builder's first minute is not "behind"
		if t.Country == dbOf(src.Country) && t.ASN == dbOf(src.ASN) {
			return nil
		}
		for _, p := range []string{country, asn} {
			if at, ok := arrived(p); ok && now.Sub(at) < behindGrace {
				return nil
			}
		}
		return errors.New("it was not made from the databases on disk")
	})
	if err != nil {
		return err.Error()
	}
	return ""
}

// buildTable is Build (a var for tests).
var buildTable = Build

// makeTable builds, checks and encodes; the table comes back with an error
// too, for its counts.
func makeTable(src *Sources, last *Kept, lim Limits) ([]byte, *Table, error) {
	t, err := buildTable(src)
	if err != nil {
		return nil, nil, err
	}
	if err := t.refuse(last, lim); err != nil {
		return nil, t, fmt.Errorf("the new table is refused: %w", err)
	}
	b, err := t.Encode()
	if err != nil {
		return nil, t, err
	}
	// What is checked is what is written, read back as the edge will.
	if len(b) > maxBytes && !lim.AcceptShrink {
		return nil, t, fmt.Errorf("the built table has %d bytes, over the %d the edge takes", len(b), maxBytes)
	}
	d, err := Decode(b)
	if err != nil {
		return nil, t, fmt.Errorf("the built table does not read back: %w", err)
	}
	if r := d.sample(src, 5000); r.Wrong > 0 {
		return nil, t, fmt.Errorf("the built table disagrees with the databases at %d of %d addresses, first %s",
			r.Wrong, r.IPv4+r.IPv6, r.First[0])
	}
	return b, t, nil
}

func threadCPU() time.Duration {
	var u unix.Rusage
	if unix.Getrusage(unix.RUSAGE_THREAD, &u) != nil {
		return 0
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

func saveStatus(st Status) {
	b, err := json.MarshalIndent(st, "", "  ")
	if err == nil {
		err = writeAtomic(StatusPath(), append(b, '\n'))
	}
	if err != nil {
		logging.Logf("[edge-geo] cannot write %s: %v", StatusPath(), err)
	}
}

// writeAtomic installs b as root's 0644 file: nothing secret, and a worker
// (the cfm account) reads it.
func writeAtomic(path string, b []byte) error {
	dir, base := filepath.Split(path)
	if old, _ := filepath.Glob(path + ".tmp-*"); len(old) > 0 {
		for _, o := range old { // left by a daemon that was stopped here
			if fi, err := os.Lstat(o); err == nil && time.Since(fi.ModTime()) > time.Hour {
				_ = os.Remove(o)
			}
		}
	}
	f, err := os.CreateTemp(dir, base+".tmp-*")
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	err = errors.Join(err, f.Chmod(0o644))
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// The daemon's pace. The first look waits for the start's own work; after
// that a look is a few stats, and a build follows only a changed file.
const (
	firstLook = time.Minute
	lookEvery = 5 * time.Minute
	// a failed build is tried again with nothing changed: it may have been
	// the disk, not the database
	retryAfter = time.Hour
)

// Run keeps the table current until ctx ends.
func Run(ctx context.Context, dirs []string) {
	var seen looked
	t := time.NewTimer(firstLook)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		look(dirs, &seen)
		t.Reset(lookEvery)
	}
}

// looked is what the files were at the last look, and when a failed build
// is due again (zero = it did not fail).
type looked struct {
	dbs, table string
	retry      time.Time
	rebuild    bool   // a changed file's build is still due
	err        string // logged once, not at every retry
}

// look updates the table when a file of the last look changed, or the table
// itself. A refused database is built again once an hour, not every time.
func look(dirs []string, seen *looked) {
	if _, err := os.Stat(EdgeBin); err != nil {
		return
	}
	var dbs string
	for _, d := range dirs {
		dbs += stamp(filepath.Join(d, enrich.CountryFileName)) + stamp(filepath.Join(d, enrich.ASNFileName))
	}
	if seen.dbs == dbs && seen.table == stamp(Path) && (seen.retry.IsZero() || time.Now().Before(seen.retry)) {
		return
	}
	lim := DefaultLimits
	// A database that was replaced under the same version and size may be the
	// good copy of a damaged one.
	lim.Rebuild = seen.rebuild || seen.dbs != "" && seen.dbs != dbs
	wrote, st, err := Update(dirs, lim)
	said := seen.err
	// The databases as they were before the build, the table as it is after
	// it: a database replaced meanwhile is seen at the next look.
	*seen = looked{dbs: dbs, table: stamp(Path)}
	if err != nil {
		seen.retry, seen.rebuild, seen.err = time.Now().Add(retryAfter), lim.Rebuild, err.Error()
	}
	switch {
	case err != nil && err.Error() == said:
	case err != nil:
		logging.Logf("[edge-geo] no new table: %v (country %q, ASN %q)", err, st.Country, st.ASN)
	case wrote:
		logging.Logf("[edge-geo] wrote %s: %d bytes, %d IPv4 and %d IPv6 ranges, %d countries, %d ASNs, %.2f s (%.2f s CPU), from %q and %q",
			Path, st.Bytes, st.Counts.IPv4, st.Counts.IPv6, st.Counts.Countries, st.Counts.ASNs, st.Seconds, st.CPU, st.Country, st.ASN)
		if st.Odd > 0 {
			logging.Logf("[edge-geo] %d records were no country or ASN and are not known in the table", st.Odd)
		}
	}
}

func stamp(p string) string {
	fi, err := os.Stat(p)
	if err != nil {
		return p + " -\n"
	}
	uid := -1
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		uid = int(st.Uid)
	}
	return fmt.Sprintf("%s %d %d %o %d\n", p, fi.Size(), fi.ModTime().UnixNano(), fi.Mode().Perm(), uid)
}
