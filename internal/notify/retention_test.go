package notify

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func countLines(t *testing.T, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	s := bufio.NewScanner(f)
	for s.Scan() {
		n++
	}
	return n
}

// An append does not rewrite the history: the 5 minute pruner keeps it in
// bounds, and a storm prunes every pruneEveryAppends rows.
func TestAppendJSONLPrunesInBatches(t *testing.T) {
	prev := retentionPrunerOn.Load()
	retentionPrunerOn.Store(true)
	t.Cleanup(func() { retentionPrunerOn.Store(prev) })
	path := filepath.Join(t.TempDir(), "notify.log.jsonl")
	installTestConfig(t, &config{JSONLPath: path, MaxEntries: 10})
	jsonlRetentionMu.Lock()
	delete(jsonlAppendsSincePrune, path)
	jsonlRetentionMu.Unlock()

	now := time.Now().UTC()
	for i := 0; i < 50; i++ {
		if err := appendJSONL(path, map[string]any{"time": now.Format(time.RFC3339Nano), "i": i}); err != nil {
			t.Fatal(err)
		}
	}
	if got := countLines(t, path); got != 50 {
		t.Fatalf("pruned on append: %d rows, want all 50 until a prune runs", got)
	}
	// The periodic pruner trims it to MAX_ENTRIES and resets the count.
	if err := runRetentionPrune(); err != nil {
		t.Fatal(err)
	}
	if got := countLines(t, path); got != 10 {
		t.Fatalf("after the periodic prune: %d rows, want 10", got)
	}
	// A storm: the pruneEveryAppends-th append prunes.
	for i := 0; i < pruneEveryAppends; i++ {
		if err := appendJSONL(path, map[string]any{"time": now.Format(time.RFC3339Nano), "s": i}); err != nil {
			t.Fatal(err)
		}
	}
	if got := countLines(t, path); got != 10 {
		t.Fatalf("after %d appends: %d rows, want the storm prune to keep 10", pruneEveryAppends, got)
	}
}

// Without the periodic pruner (a one-shot CLI) every append prunes, as
// before; MAX_AGE alone drops expired rows, and a prune that drops nothing
// leaves the file untouched.
func TestAppendJSONLWithoutPrunerAndMaxAge(t *testing.T) {
	prev := retentionPrunerOn.Load()
	retentionPrunerOn.Store(false)
	t.Cleanup(func() { retentionPrunerOn.Store(prev) })
	path := filepath.Join(t.TempDir(), "notify.log.jsonl")
	installTestConfig(t, &config{JSONLPath: path, MaxAge: time.Hour})
	old := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339Nano)
	if err := os.WriteFile(path, []byte(`{"ts":"`+old+`","i":"old"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := appendJSONL(path, map[string]any{"time": time.Now().UTC().Format(time.RFC3339Nano)}); err != nil {
		t.Fatal(err)
	}
	if got := countLines(t, path); got != 1 {
		t.Fatalf("MAX_AGE without the pruner: %d rows, want the expired one dropped", got)
	}
	st, _ := os.Stat(path)
	time.Sleep(10 * time.Millisecond)
	if err := pruneJSONLWithLimits(path, 0, time.Hour, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if st2, _ := os.Stat(path); !os.SameFile(st, st2) {
		t.Fatal("a prune that dropped nothing rewrote the file")
	}
}

// parseJSONLTime reads the same keys, in the same order, as before.
func TestParseJSONLTime(t *testing.T) {
	ts := "2026-11-11T12:00:00.5Z"
	want, _ := time.Parse(time.RFC3339Nano, ts)
	for line, w := range map[string]time.Time{
		`{"time":"` + ts + `","host":"a"}`:               want,
		`{"ts":"` + ts + `"}`:                            want,
		`{"timestamp":"2026-11-11T12:00:00Z"}`:           want.Truncate(time.Second),
		`{"time":"","ts":"` + ts + `"}`:                  want,
		`{"time":"not a time","ts":"` + ts + `"}`:        want,
		`{"dropped":true,"event":{"time":"` + ts + `"}}`: {},
		`not json`:       {},
		`{"time":12345}`: {},
	} {
		if got := parseJSONLTime(line); !got.Equal(w) {
			t.Errorf("%s: %v, want %v", line, got, w)
		}
	}
}

// BenchmarkPruneJSONL: one prune of a 100 000-row history (MAX_ENTRIES'
// default), the cost every alert used to pay.
func BenchmarkPruneJSONL(b *testing.B) {
	dir := b.TempDir()
	src := filepath.Join(dir, "src.jsonl")
	f, _ := os.Create(src)
	w := bufio.NewWriter(f)
	now := time.Now().UTC()
	for i := 0; i < 100000; i++ {
		row, _ := json.Marshal(map[string]any{
			"time": now.Add(-time.Duration(i) * time.Second).Format(time.RFC3339Nano), "host": "mars.example",
			"event_id": fmt.Sprintf("ev-%d", i), "kind": "WEB/LOGIN_BRUTEFORCE", "srcip": "203.0.113.9",
			"reason": strings.Repeat("r", 120), "channel": "smtp", "status": "success", "count": 4,
		})
		w.Write(row)
		w.WriteByte('\n')
	}
	w.Flush()
	f.Close()
	raw, _ := os.ReadFile(src)
	path := filepath.Join(dir, "notify.log.jsonl")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		_ = os.WriteFile(path, raw, 0o600)
		b.StartTimer()
		if err := pruneJSONLWithLimits(path, 100000, 30*24*time.Hour, now); err != nil {
			b.Fatal(err)
		}
	}
}

// At MAX_ENTRIES the periodic prune no longer rewrites the whole history to
// drop a few rows: it waits until the file is pruneSlack past the limit, or
// its oldest row has passed MAX_AGE + pruneAgeSlack, or someone else rewrote
// the file.
func TestPeriodicPruneWaitsForTheSlack(t *testing.T) {
	prev := retentionPrunerOn.Load()
	retentionPrunerOn.Store(true)
	t.Cleanup(func() { retentionPrunerOn.Store(prev) })
	path := filepath.Join(t.TempDir(), "notify.log.jsonl")
	installTestConfig(t, &config{JSONLPath: path, MaxEntries: 100, MaxAge: time.Hour})
	jsonlRetentionMu.Lock()
	delete(jsonlAppendsSincePrune, path)
	delete(jsonlPruned, path)
	jsonlRetentionMu.Unlock()
	now := time.Now().UTC()
	add := func(n int, ts time.Time) {
		t.Helper()
		for i := 0; i < n; i++ {
			if err := appendJSONL(path, map[string]any{"time": ts.Format(time.RFC3339Nano), "i": i}); err != nil {
				t.Fatal(err)
			}
		}
	}
	add(150, now)
	if err := runRetentionPrune(); err != nil {
		t.Fatal(err)
	}
	if got := countLines(t, path); got != 100 {
		t.Fatalf("first prune: %d rows, want 100", got)
	}
	st, _ := os.Stat(path)

	// Under the slack (100 + 10): no rewrite.
	add(pruneSlack(100), now)
	if err := runRetentionPrune(); err != nil {
		t.Fatal(err)
	}
	if st2, _ := os.Stat(path); !os.SameFile(st, st2) || countLines(t, path) != 110 {
		t.Fatalf("under the slack: rewritten or trimmed (%d rows)", countLines(t, path))
	}
	// Past it: trimmed back to MAX_ENTRIES.
	add(1, now)
	if err := runRetentionPrune(); err != nil {
		t.Fatal(err)
	}
	if got := countLines(t, path); got != 100 {
		t.Fatalf("past the slack: %d rows, want 100", got)
	}

	// An oldest row past MAX_AGE + pruneAgeSlack prunes, whatever the count.
	old := now.Add(-3 * time.Hour).Format(time.RFC3339Nano)
	if err := os.WriteFile(path, []byte(`{"time":"`+old+`"}`+"\n"+`{"time":"`+now.Format(time.RFC3339Nano)+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// (a file rewritten behind the daemon's back is pruned in full, too)
	if err := runRetentionPrune(); err != nil {
		t.Fatal(err)
	}
	if got := countLines(t, path); got != 1 {
		t.Fatalf("an expired row in a rewritten file: %d rows, want 1", got)
	}
	jsonlRetentionMu.Lock()
	jsonlPruned[path] = jsonlPruneState{ino: jsonlPruned[path].ino, size: jsonlPruned[path].size, kept: 1, oldest: now.Add(-3 * time.Hour)}
	needed := pruneNeeded(path, 100, time.Hour, now)
	jsonlRetentionMu.Unlock()
	if !needed {
		t.Fatal("an oldest row past MAX_AGE + pruneAgeSlack did not ask for a prune")
	}
}

func TestPruneAgeSlack(t *testing.T) {
	for _, c := range []struct{ maxAge, want time.Duration }{
		{7 * 24 * time.Hour, 24 * time.Hour},
		{30 * 24 * time.Hour, 30 * 24 * time.Hour / 7},
		{time.Hour, time.Hour},
		{2 * time.Hour, time.Hour},
	} {
		if got := pruneAgeSlack(c.maxAge); got != c.want {
			t.Errorf("pruneAgeSlack(%v) = %v, want %v", c.maxAge, got, c.want)
		}
	}
}

// orion, 2026-12-03: with "oldest row past MAX_AGE" as the trigger, a busy
// journal had a row cross that line every tick, so every 5 minute prune
// rewrote the whole file. An oldest row just past MAX_AGE leaves the file as
// it is; one past MAX_AGE + pruneAgeSlack prunes it back to MAX_AGE.
func TestPeriodicPruneAgeHysteresis(t *testing.T) {
	prev := retentionPrunerOn.Load()
	retentionPrunerOn.Store(true)
	t.Cleanup(func() { retentionPrunerOn.Store(prev) })
	path := filepath.Join(t.TempDir(), "notify.log.jsonl")
	maxAge := DefaultMaxAge
	installTestConfig(t, &config{JSONLPath: path, MaxEntries: 100000, MaxAge: maxAge})
	jsonlRetentionMu.Lock()
	delete(jsonlAppendsSincePrune, path)
	delete(jsonlPruned, path)
	jsonlRetentionMu.Unlock()

	now := time.Now().UTC()
	row := func(ts time.Time) string { return `{"time":"` + ts.Format(time.RFC3339Nano) + `"}` + "\n" }
	// A first prune records the file (oldest row 1 h short of MAX_AGE).
	if err := os.WriteFile(path, []byte(row(now.Add(-maxAge+time.Hour))+row(now.Add(-maxAge/2))+row(now)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runRetentionPrune(); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if got := countLines(t, path); got != 3 {
		t.Fatalf("first prune: %d rows, want 3", got)
	}

	// Two hours on, the oldest row is an hour past MAX_AGE: no prune, so the
	// file stays as it is (the old trigger rewrote it here).
	jsonlRetentionMu.Lock()
	needed := pruneNeeded(path, 100000, maxAge, now.Add(2*time.Hour))
	jsonlRetentionMu.Unlock()
	if needed {
		t.Fatal("an oldest row an hour past MAX_AGE asked for a prune (the slack is a day)")
	}
	if st2, _ := os.Stat(path); !os.SameFile(st, st2) {
		t.Fatal("the file was rewritten under the age slack")
	}

	// Past MAX_AGE + the slack: a prune, down to MAX_AGE (not to
	// MAX_AGE + slack): the row that is maxAge/2 + 25 h old stays.
	later := now.Add(pruneAgeSlack(maxAge) + 2*time.Hour)
	jsonlRetentionMu.Lock()
	needed = pruneNeeded(path, 100000, maxAge, later)
	if needed {
		err := pruneJSONLWithLimits(path, 100000, maxAge, later)
		jsonlRetentionMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	} else {
		jsonlRetentionMu.Unlock()
		t.Fatal("an oldest row past MAX_AGE + pruneAgeSlack did not ask for a prune")
	}
	if got := countLines(t, path); got != 2 {
		t.Fatalf("after the age prune: %d rows, want 2 (only the one past MAX_AGE dropped)", got)
	}
}

func TestDefaultMaxAgeIsSevenDays(t *testing.T) {
	if DefaultMaxAge != 7*24*time.Hour {
		t.Fatalf("DefaultMaxAge = %v, want 7 days", DefaultMaxAge)
	}
	if d, err := parseRetentionAge(DefaultMaxAgeText); err != nil || d != DefaultMaxAge {
		t.Fatalf("DefaultMaxAgeText %q = %v, %v; want %v", DefaultMaxAgeText, d, err, DefaultMaxAge)
	}
	if got := defaultAdminConfig().Notifier.MaxAge; got != DefaultMaxAgeText {
		t.Fatalf("admin config default max_age = %q, want %q", got, DefaultMaxAgeText)
	}
	// A notify.conf without max_age runs with the default; one with an
	// explicit line keeps it.
	dir := t.TempDir()
	for _, c := range []struct {
		conf string
		want time.Duration
	}{
		{"[notifier]\nenabled = 0\njsonl_path = " + filepath.Join(dir, "n.jsonl") + "\n", DefaultMaxAge},
		{"[notifier]\nenabled = 0\njsonl_path = " + filepath.Join(dir, "n.jsonl") + "\nmax_age = 30d\n", 30 * 24 * time.Hour},
	} {
		if err := os.WriteFile(filepath.Join(dir, "notify.conf"), []byte(c.conf), 0o600); err != nil {
			t.Fatal(err)
		}
		admin, _, err := LoadAdminConfig(dir)
		if err != nil {
			t.Fatal(err)
		}
		if n, got := retentionLimitsFrom(admin.Notifier); got != c.want || n != 100000 {
			t.Errorf("conf %q: max_entries %d, max_age %v; want 100000, %v", c.conf, n, got, c.want)
		}
	}
}

// A prune removes the journal's own leftover temp files older than an hour,
// and nothing else.
func TestPruneRemovesStaleRetentionTemps(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notify.log.jsonl")
	now := time.Now()
	old := now.Add(-2 * time.Hour)
	files := map[string]struct {
		mtime   time.Time
		removed bool
	}{
		"notify.log.jsonl.retention-2059767277": {old, true},
		"notify.log.jsonl.retention-123":        {now.Add(-10 * time.Minute), false}, // a prune in flight
		"notify.log.jsonl.retention-":           {old, false},                        // no suffix: not CreateTemp's
		"notify.log.jsonl.bak":                  {old, false},
		"other.jsonl.retention-1":               {old, false},
		"xnotify.log.jsonl.retention-1":         {old, false},
	}
	for name, f := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, f.mtime, f.mtime); err != nil {
			t.Fatal(err)
		}
	}
	// A directory with the prefix is not a temp file.
	sub := filepath.Join(dir, "notify.log.jsonl.retention-dir")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(sub, old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"time":"`+now.UTC().Format(time.RFC3339Nano)+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	jsonlRetentionMu.Lock()
	err := pruneJSONLWithLimits(path, 100, time.Hour, now.UTC())
	jsonlRetentionMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range files {
		_, err := os.Stat(filepath.Join(dir, name))
		if gone := os.IsNotExist(err); gone != f.removed {
			t.Errorf("%s: removed=%v, want %v", name, gone, f.removed)
		}
	}
	if _, err := os.Stat(sub); err != nil {
		t.Errorf("the directory was removed: %v", err)
	}
	if got := countLines(t, path); got != 1 {
		t.Fatalf("the journal itself: %d rows, want 1", got)
	}
}
