package clam

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Per-day upload-scan counters (the ClamAV page's "scans per day" chart and
// its "uploads scanned" tile). The HealthSnapshot counters are lifetime-since-
// start and reset on every restart or config reload; history only keeps the
// infected rows (clean uploads are too many to store one row each). This is
// the small persistent middle: per UTC day and vhost, how many uploads reached
// clamd, how many were infected / sig-ignored, how many scans failed and how
// many were skipped (breaker open, outside the archive scope).
//
// Bounded by construction: dailyRetentionDays days, at most dailyHostCap hosts
// per day (the rest fold into DailyOtherHost). Writes are coalesced (one file
// write per dailySaveDelay at most) and flushed on a stop signal.
//
// The store is a package default that outlives the Manager: the daemon
// rebuilds the Manager on every config reload, and the day's counts must not
// reset with it. No default store is set in tests, so counting is a no-op
// there unless a test installs one on a temp path.

// DailyDefaultPath is where the daemon persists the per-day counters. A var
// so tests point it at a temp dir (SetDailyPathForTest).
var DailyDefaultPath = "/var/lib/cfm/clam_daily.json"

// SetDailyPathForTest points DailyDefaultPath at path and returns a restore func.
func SetDailyPathForTest(path string) (restore func()) {
	old := DailyDefaultPath
	DailyDefaultPath = path
	return func() { DailyDefaultPath = old }
}

const (
	dailyRetentionDays = 90
	dailyHostCap       = 500
	dailySaveDelay     = time.Minute

	// DailyOtherHost collects the hosts past dailyHostCap on one day.
	DailyOtherHost = "(other)"
	// DailyNoHost is the key of a scan whose job carried no Host.
	DailyNoHost = "(none)"
)

// DayCounts is one (day, host) cell.
type DayCounts struct {
	Scanned  uint64 `json:"scanned"`  // reached clamd and got a verdict (clean + infected, ignored included)
	Infected uint64 `json:"infected"` // infected and acted on (not sig-ignored)
	Ignored  uint64 `json:"ignored"`  // infected but downgraded to log-only by a signature exclude
	Errors   uint64 `json:"errors"`   // clamd transport error (dial / timeout / read)
	Skipped  uint64 `json:"skipped"`  // not scanned: breaker open or outside the scan scope
}

func (c *DayCounts) add(o DayCounts) {
	c.Scanned += o.Scanned
	c.Infected += o.Infected
	c.Ignored += o.Ignored
	c.Errors += o.Errors
	c.Skipped += o.Skipped
}

// IsZero reports an empty cell.
func (c DayCounts) IsZero() bool { return c == DayCounts{} }

type dailyField int

const (
	dailyScanned dailyField = iota
	dailyInfected
	dailyIgnored
	dailyErrors
	dailySkipped
)

// DailyStore holds the counters: day ("2006-01-02", UTC) → host → counts.
type DailyStore struct {
	path      string
	saveDelay time.Duration
	now       func() time.Time

	mu   sync.Mutex
	days map[string]map[string]*DayCounts
	last string // newest day seen, so pruning runs once per day change

	dirty  atomic.Bool
	saveMu sync.Mutex
}

// NewDailyStore returns an empty store persisted at path ("" = memory only).
func NewDailyStore(path string) *DailyStore {
	return &DailyStore{
		path:      path,
		saveDelay: dailySaveDelay,
		now:       time.Now,
		days:      map[string]map[string]*DayCounts{},
	}
}

type dailyFile struct {
	Version int                             `json:"version"`
	SavedAt time.Time                       `json:"saved_at"`
	Days    map[string]map[string]DayCounts `json:"days"`
}

// Load reads the file (a missing one is an empty store) and drops what is past
// retention. A corrupt file is reported and the store starts empty: the file
// is only a convenience for the chart, never worth refusing to scan over.
func (s *DailyStore) Load() error {
	if s == nil || s.path == "" {
		return nil
	}
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var f dailyFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for day, hosts := range f.Days {
		if _, perr := time.Parse("2006-01-02", day); perr != nil {
			continue
		}
		m := s.days[day]
		if m == nil {
			m = map[string]*DayCounts{}
			s.days[day] = m
		}
		for h, c := range hosts {
			cell := m[h]
			if cell == nil {
				cell = &DayCounts{}
				m[h] = cell
			}
			cell.add(c)
		}
	}
	s.pruneLocked(s.now())
	return nil
}

// pruneLocked drops days older than the retention window.
func (s *DailyStore) pruneLocked(now time.Time) {
	cutoff := now.UTC().AddDate(0, 0, -(dailyRetentionDays - 1)).Format("2006-01-02")
	for day := range s.days {
		if day < cutoff {
			delete(s.days, day)
		}
	}
}

func normDailyHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return DailyNoHost
	}
	return h
}

// add counts one event for host today.
func (s *DailyStore) add(host string, f dailyField) {
	if s == nil {
		return
	}
	now := s.now().UTC()
	day := now.Format("2006-01-02")
	h := normDailyHost(host)
	s.mu.Lock()
	if day != s.last {
		s.last = day
		s.pruneLocked(now)
	}
	m := s.days[day]
	if m == nil {
		m = map[string]*DayCounts{}
		s.days[day] = m
	}
	cell := m[h]
	if cell == nil {
		// The cap counts real hosts; the fold keys themselves always fit.
		if h != DailyOtherHost && h != DailyNoHost && len(m) >= dailyHostCap {
			h = DailyOtherHost
			cell = m[h]
		}
		if cell == nil {
			cell = &DayCounts{}
			m[h] = cell
		}
	}
	switch f {
	case dailyScanned:
		cell.Scanned++
	case dailyInfected:
		cell.Infected++
	case dailyIgnored:
		cell.Ignored++
	case dailyErrors:
		cell.Errors++
	case dailySkipped:
		cell.Skipped++
	}
	s.mu.Unlock()
	s.markDirty()
}

func (s *DailyStore) markDirty() {
	if s.path == "" {
		return
	}
	if s.saveDelay <= 0 {
		s.dirty.Store(true)
		s.Flush()
		return
	}
	if s.dirty.CompareAndSwap(false, true) {
		time.AfterFunc(s.saveDelay, s.Flush)
	}
}

// Flush writes a pending change; a no-op when nothing waits. Best effort:
// a failed write costs at most the counts since the last good one.
func (s *DailyStore) Flush() {
	if s == nil || s.path == "" || !s.dirty.CompareAndSwap(true, false) {
		return
	}
	if err := s.write(); err != nil {
		logf("[clam_daily] save failed path=%s err=%v", s.path, err)
	}
}

func (s *DailyStore) write() error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	f := dailyFile{Version: 1, SavedAt: s.now().UTC(), Days: make(map[string]map[string]DayCounts, len(s.days))}
	for day, hosts := range s.days {
		m := make(map[string]DayCounts, len(hosts))
		for h, c := range hosts {
			m[h] = *c
		}
		f.Days[day] = m
	}
	s.mu.Unlock()
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	// No MkdirAll: /var/lib/cfm is the package's (systemd StateDirectory).
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".clam_daily-*.json")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after the rename
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, s.path)
}

// DayRow is one day of a snapshot: the totals over the hosts kept, and the
// per-host cells when asked for.
type DayRow struct {
	Day    string               `json:"day"`
	Totals DayCounts            `json:"totals"`
	Hosts  map[string]DayCounts `json:"hosts,omitempty"`
}

// Snapshot returns the last `days` UTC days (today included), oldest first,
// with only the hosts keep accepts (nil = every host). Days with no kept
// counts are left out: the caller draws no bar for them. byHost adds the
// per-host cells.
func (s *DailyStore) Snapshot(days int, keep func(host string) bool, byHost bool) []DayRow {
	if s == nil {
		return nil
	}
	if days <= 0 || days > dailyRetentionDays {
		days = dailyRetentionDays
	}
	cutoff := s.now().UTC().AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]DayRow, 0, len(s.days))
	for day, hosts := range s.days {
		if day < cutoff {
			continue
		}
		row := DayRow{Day: day}
		for h, c := range hosts {
			if keep != nil && !keep(h) {
				continue
			}
			row.Totals.add(*c)
			if byHost {
				if row.Hosts == nil {
					row.Hosts = map[string]DayCounts{}
				}
				row.Hosts[h] = *c
			}
		}
		if row.Totals.IsZero() {
			continue
		}
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Day < out[j].Day })
	return out
}

// DailyRetentionDays is how many days the store keeps (for the API answer).
func DailyRetentionDays() int { return dailyRetentionDays }

var dailyDef atomic.Pointer[DailyStore]

// SetDailyStore installs (or with nil detaches) the package default store the
// scanner counts into.
func SetDailyStore(s *DailyStore) { dailyDef.Store(s) }

// DailyDefault returns the installed store, or nil.
func DailyDefault() *DailyStore { return dailyDef.Load() }

// FlushDaily writes the default store's pending counts (the daemon's stop
// signal handler calls it).
func FlushDaily() { DailyDefault().Flush() }

// countDaily is the scanner's hook: nil-safe, cheap (one mutex, no I/O).
func countDaily(host string, f dailyField) {
	if s := dailyDef.Load(); s != nil {
		s.add(host, f)
	}
}
