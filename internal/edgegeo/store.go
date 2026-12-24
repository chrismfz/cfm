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
		// a refusal of other databases is over once these are back
		if old, err := LoadStatus(); err == nil && old.Error != "" {
			_ = os.Remove(StatusPath())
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

	var last *Table
	old, err := os.ReadFile(Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		// not "no table": there would be nothing to compare the new one with
		return false, err
	default:
		if last, err = Decode(old); err != nil {
			logging.Logf("[edge-geo] the table there is not usable and is built again: %v", err)
		} else if last.MadeFrom(src) && !lim.Rebuild {
			return true, nil
		}
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	t0, cpu0 := time.Now(), threadCPU()
	b, t, err := makeTable(src, last, lim)
	st.Seconds, st.CPU = time.Since(t0).Seconds(), (threadCPU() - cpu0).Seconds()
	if t != nil {
		st.Counts, st.Divided64 = t.Counts(), t.Divided64
	}
	if err != nil {
		return false, err
	}
	st.Bytes = len(b)
	return false, writeAtomic(Path, b)
}

// buildTable is Build (a var for tests).
var buildTable = Build

// makeTable builds, checks and encodes; the table comes back with an error
// too, for its counts.
func makeTable(src *Sources, last *Table, lim Limits) ([]byte, *Table, error) {
	t, err := buildTable(src)
	if err != nil {
		return nil, nil, err
	}
	if err := t.refuse(last, lim); err != nil {
		return nil, t, fmt.Errorf("refused, the table there stays: %w", err)
	}
	b, err := t.Encode()
	if err != nil {
		return nil, t, err
	}
	// What is checked is what is written, read back as the edge will.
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
	}
}

func stamp(p string) string {
	fi, err := os.Stat(p)
	if err != nil {
		return p + " -\n"
	}
	return fmt.Sprintf("%s %d %d\n", p, fi.Size(), fi.ModTime().UnixNano())
}
