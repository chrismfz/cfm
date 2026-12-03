package notify

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	jsonlRetentionMu    sync.Mutex
	retentionPrunerOnce sync.Once
	// retentionPrunerOn: the 5 minute pruner runs in this process (the
	// daemon's Load). Without it (a one-shot CLI) every append prunes, as
	// before.
	retentionPrunerOn atomic.Bool
	// jsonlAppendsSincePrune counts rows appended per history file since its
	// last prune (under jsonlRetentionMu).
	jsonlAppendsSincePrune = map[string]int{}
)

// DefaultMaxAge is the delivery journal's MAX_AGE when notify.conf sets none
// (DefaultMaxAgeText, as the admin config shows it). The journal is only the
// per-channel delivery record the Notifier history/metrics pages read; every
// event and its delivery outcome is kept 30 days in alerts.db. It was 30 days
// until 2026-12; a notify.conf with an explicit max_age keeps its own.
const (
	DefaultMaxAge     = 7 * 24 * time.Hour
	DefaultMaxAgeText = "7d"
)

// pruneEveryAppends: every this many rows appended since the last prune,
// appendJSONL asks pruneNeeded (a stat) whether to prune between the 5 minute
// pruner's ticks (an alert storm).
const pruneEveryAppends = 1000

// A history at MAX_ENTRIES (mars and orion: 100 000 rows, 48 MB) was read,
// parsed and rewritten whole by every 5 minute prune, to drop the few rows
// added since: ~0.6 s of CPU and a 48 MB fsync each time (2026-11-26). The
// daemon now prunes only when the file has grown past MAX_ENTRIES by
// pruneSlack, or its oldest kept row has passed MAX_AGE + pruneAgeSlack (see
// below), and then trims it back to MAX_ENTRIES: the file holds up to MAX_ENTRIES + pruneSlack rows.
// A file the daemon did not leave as it is (another inode, a smaller size: a
// CLI prune, a hand edit) is pruned in full. Rows another process appended
// without a rewrite (a one-shot CLI's prune that dropped nothing) are not
// counted: the file can then pass the slack by those few rows.

// The age trigger has a slack too: with only "the oldest row has passed
// MAX_AGE", a busy history had a row cross that line every tick, so each 5
// minute prune read, rewrote and fsynced the whole file to drop a few rows
// (orion, 2026-12-03: 41 MB, 85 000 rows, 29% of the daemon's CPU samples in
// pruneJSONLWithLimits). The daemon now prunes for age only once the oldest
// kept row is pruneAgeSlack past MAX_AGE, and then still drops every row
// older than MAX_AGE: the file holds rows up to MAX_AGE + pruneAgeSlack old.

// pruneAgeSlack is how far past MAX_AGE the oldest row may get before a
// prune: a seventh (a day at 7 days), and at least an hour.
func pruneAgeSlack(maxAge time.Duration) time.Duration {
	return max(maxAge/7, time.Hour)
}

// pruneSlack is how far past MAX_ENTRIES the history may grow before a
// prune: a tenth, and at least one row.
func pruneSlack(maxEntries int) int {
	return max(maxEntries/10, 1)
}

// jsonlPruneState is what the last prune of a file left (under
// jsonlRetentionMu): the file it wrote (inode, size), the rows it kept, and
// the oldest kept row's time (zero when none had one).
type jsonlPruneState struct {
	ino    uint64
	size   int64
	kept   int
	oldest time.Time
}

var jsonlPruned = map[string]jsonlPruneState{}

// pruneNeeded reports whether a prune of path would drop a row, from what the
// last prune left and the rows appended since (jsonlRetentionMu held). True
// when it cannot tell.
func pruneNeeded(path string, maxEntries int, maxAge time.Duration, now time.Time) bool {
	st, ok := jsonlPruned[path]
	if !ok {
		return true
	}
	ino, size, err := fileIdentity(path)
	if err != nil || ino != st.ino || size < st.size {
		return true
	}
	if maxEntries > 0 && st.kept+jsonlAppendsSincePrune[path] > maxEntries+pruneSlack(maxEntries) {
		return true
	}
	if maxAge > 0 && !st.oldest.IsZero() && !st.oldest.After(now.Add(-(maxAge + pruneAgeSlack(maxAge)))) {
		return true
	}
	return false
}

type RetentionUsage struct {
	Path            string `json:"path"`
	Entries         int    `json:"entries"`
	ApproxSizeBytes int64  `json:"approx_size_bytes"`
	Oldest          string `json:"oldest,omitempty"`
	Newest          string `json:"newest,omitempty"`
}

func parseRetentionAge(raw string) (time.Duration, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return 0, nil
	}
	if d, err := time.ParseDuration(v); err == nil {
		return d, nil
	}
	if strings.HasSuffix(v, "d") {
		n, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(v, "d")))
		if err != nil || n <= 0 {
			return 0, fmt.Errorf("invalid max_age")
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return 0, fmt.Errorf("invalid max_age")
}

// retentionLimitsFrom is the journal's MAX_ENTRIES and MAX_AGE for a
// notify.conf [notifier] section: its own values when set and valid, else
// 100 000 rows and DefaultMaxAge.
func retentionLimitsFrom(n AdminNotifierConfig) (int, time.Duration) {
	maxEntries, maxAge := 100000, DefaultMaxAge
	if n.MaxEntries > 0 {
		maxEntries = n.MaxEntries
	}
	if d, err := parseRetentionAge(n.MaxAge); err == nil && d > 0 {
		maxAge = d
	}
	return maxEntries, maxAge
}

func activeRetentionLimits() (int, time.Duration) {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if cfg == nil {
		return 0, 0
	}
	return cfg.MaxEntries, cfg.MaxAge
}

func ensureRetentionPruner() {
	retentionPrunerOnce.Do(func() {
		retentionPrunerOn.Store(true)
		go func() {
			ticker := time.NewTicker(5 * time.Minute)
			defer ticker.Stop()
			for range ticker.C {
				if err := runRetentionPrune(); err != nil {
					continue
				}
			}
		}()
	})
}

func runRetentionPrune() error {
	cfgMu.RLock()
	current := cfg
	cfgMu.RUnlock()
	if current == nil || strings.TrimSpace(current.JSONLPath) == "" {
		return nil
	}
	maxEntries, maxAge := activeRetentionLimits()
	if maxEntries <= 0 && maxAge <= 0 {
		return nil
	}
	jsonlRetentionMu.Lock()
	defer jsonlRetentionMu.Unlock()
	now := time.Now().UTC()
	if !pruneNeeded(current.JSONLPath, maxEntries, maxAge, now) {
		return nil
	}
	jsonlAppendsSincePrune[current.JSONLPath] = 0
	return pruneJSONLWithLimits(current.JSONLPath, maxEntries, maxAge, now)
}

func pruneJSONLWithLimits(path string, maxEntries int, maxAge time.Duration, now time.Time) error {
	removeStaleRetentionTemps(path, now)
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()

	type row struct {
		line string
		ts   time.Time
	}
	rows := make([]row, 0, 256)
	read := 0
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		read++
		ts := parseJSONLTime(line)
		if maxAge > 0 && !ts.IsZero() && ts.Before(now.Add(-maxAge)) {
			continue
		}
		rows = append(rows, row{line: line, ts: ts})
	}
	if err := s.Err(); err != nil {
		return err
	}
	if maxEntries > 0 && len(rows) > maxEntries {
		rows = rows[len(rows)-maxEntries:]
	}
	var oldest time.Time
	for _, r := range rows {
		if !r.ts.IsZero() && (oldest.IsZero() || r.ts.Before(oldest)) {
			oldest = r.ts
		}
	}
	// What this prune leaves, for pruneNeeded (callers hold
	// jsonlRetentionMu); a failed write records nothing, so the next prune
	// reads the file again.
	record := func() {
		if ino, size, err := fileIdentity(path); err == nil {
			jsonlPruned[path] = jsonlPruneState{ino: ino, size: size, kept: len(rows), oldest: oldest}
		} else {
			delete(jsonlPruned, path)
		}
	}
	delete(jsonlPruned, path)
	if len(rows) == read {
		// Nothing to drop: leave the file as it is. Rewriting and fsyncing
		// a 40 MB history every 5 minutes for nothing is ~12 GB a day.
		record()
		return nil
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".retention-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	for _, r := range rows {
		if _, err := tmp.WriteString(r.line + "\n"); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
			return err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	record()
	return nil
}

// staleRetentionTempAge: a "<history>.retention-*" temp file older than this
// is left over from a prune that died between CreateTemp and its rename or
// remove (orion held a 15 MB one for a month). A prune in flight, ours or a
// one-shot CLI's, writes its temp file in well under a second.
const staleRetentionTempAge = time.Hour

// removeStaleRetentionTemps removes path's own leftover prune temp files
// ("<base>.retention-*" in its directory, regular files only) older than
// staleRetentionTempAge. Best effort: a failure leaves them for the next
// prune.
func removeStaleRetentionTemps(path string, now time.Time) {
	dir, base := filepath.Dir(path), filepath.Base(path)
	prefix := base + ".retention-"
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, prefix) || len(name) == len(prefix) || !e.Type().IsRegular() {
			continue
		}
		fi, err := e.Info()
		if err != nil || now.Sub(fi.ModTime()) < staleRetentionTempAge {
			continue
		}
		_ = os.Remove(filepath.Join(dir, name))
	}
}

// fileIdentity is path's inode and size.
func fileIdentity(path string) (uint64, int64, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, 0, err
	}
	if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(sys.Ino), fi.Size(), nil
	}
	return 0, fi.Size(), nil
}

func parseJSONLTime(line string) time.Time {
	// Only the three time keys, not a map of every field: a prune of 100 000
	// rows went from 565 ms and 4.7 M allocations to 342 ms and 1.0 M
	// (BenchmarkPruneJSONL). The keys match case-insensitively now (Go's
	// struct decoding); the rows CFM writes use the lowercase ones.
	var raw struct {
		Time      any `json:"time"`
		TS        any `json:"ts"`
		Timestamp any `json:"timestamp"`
	}
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		return time.Time{}
	}
	for _, v := range []any{raw.Time, raw.TS, raw.Timestamp} {
		if v := strings.TrimSpace(toString(v)); v != "" {
			if ts, err := time.Parse(time.RFC3339Nano, v); err == nil {
				return ts.UTC()
			}
			if ts, err := time.Parse(time.RFC3339, v); err == nil {
				return ts.UTC()
			}
		}
	}
	return time.Time{}
}

func JSONLUsage(path string) (RetentionUsage, error) {
	usage := RetentionUsage{Path: path}
	if strings.TrimSpace(path) == "" {
		return usage, nil
	}
	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return usage, nil
		}
		return usage, err
	}
	usage.ApproxSizeBytes = st.Size()

	f, err := os.Open(path)
	if err != nil {
		return usage, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	var oldest, newest time.Time
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		usage.Entries++
		ts := parseJSONLTime(line)
		if ts.IsZero() {
			continue
		}
		if oldest.IsZero() || ts.Before(oldest) {
			oldest = ts
		}
		if newest.IsZero() || ts.After(newest) {
			newest = ts
		}
	}
	if err := s.Err(); err != nil {
		return usage, err
	}
	if !oldest.IsZero() {
		usage.Oldest = oldest.Format(time.RFC3339Nano)
	}
	if !newest.IsZero() {
		usage.Newest = newest.Format(time.RFC3339Nano)
	}
	return usage, nil
}

func toString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case fmt.Stringer:
		return t.String()
	case nil:
		return ""
	default:
		return fmt.Sprintf("%v", t)
	}
}
