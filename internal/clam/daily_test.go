package clam

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fixedClock(t *time.Time) func() time.Time { return func() time.Time { return *t } }

func TestDailyStore_RolloverAndSnapshot(t *testing.T) {
	now := time.Date(2026, 12, 1, 23, 59, 0, 0, time.UTC)
	s := NewDailyStore("")
	s.now = fixedClock(&now)
	s.add("Shop.Example.GR.", dailyScanned)
	s.add("shop.example.gr", dailyScanned)
	s.add("shop.example.gr", dailyInfected)
	s.add("", dailySkipped)
	now = now.Add(2 * time.Minute) // 2026-12-02 00:01 UTC: a new day
	s.add("shop.example.gr", dailyScanned)
	s.add("other.example.com", dailyErrors)
	s.add("other.example.com", dailyIgnored)

	rows := s.Snapshot(7, nil, true)
	if len(rows) != 2 || rows[0].Day != "2026-12-01" || rows[1].Day != "2026-12-02" {
		t.Fatalf("days = %+v", rows)
	}
	if got := rows[0].Totals; got != (DayCounts{Scanned: 2, Infected: 1, Skipped: 1}) {
		t.Fatalf("day 1 totals = %+v", got)
	}
	if got := rows[0].Hosts[DailyNoHost]; got.Skipped != 1 {
		t.Fatalf("empty host not keyed %q: %+v", DailyNoHost, rows[0].Hosts)
	}
	if got := rows[1].Hosts["other.example.com"]; got != (DayCounts{Errors: 1, Ignored: 1}) {
		t.Fatalf("day 2 other = %+v", got)
	}

	// A host filter keeps only its cells; a day with none is left out.
	only := s.Snapshot(7, func(h string) bool { return h == "other.example.com" }, false)
	if len(only) != 1 || only[0].Day != "2026-12-02" || only[0].Hosts != nil {
		t.Fatalf("filtered = %+v", only)
	}
	// days=1 is today only.
	if today := s.Snapshot(1, nil, false); len(today) != 1 || today[0].Totals.Scanned != 1 {
		t.Fatalf("today = %+v", today)
	}
}

func TestDailyStore_Retention(t *testing.T) {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	s := NewDailyStore("")
	s.now = fixedClock(&now)
	s.add("a.example", dailyScanned) // day 0
	now = now.AddDate(0, 0, dailyRetentionDays-1)
	s.add("a.example", dailyScanned) // still inside: 90 days incl. today
	if n := len(s.Snapshot(0, nil, false)); n != 2 {
		t.Fatalf("days kept = %d, want 2", n)
	}
	now = now.AddDate(0, 0, 1)
	s.add("a.example", dailyScanned) // a new day prunes the first
	rows := s.Snapshot(0, nil, false)
	if len(rows) != 2 || rows[0].Day == "2026-09-01" {
		t.Fatalf("retention not applied: %+v", rows)
	}
	if _, ok := s.days["2026-09-01"]; ok {
		t.Fatal("pruned day still stored")
	}
}

func TestDailyStore_HostCapFoldsIntoOther(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	s := NewDailyStore("")
	s.now = fixedClock(&now)
	for i := 0; i < dailyHostCap+25; i++ {
		s.add(fmt.Sprintf("h%04d.example", i), dailyScanned)
	}
	s.add("h0000.example", dailyScanned) // an existing host still counts as itself
	s.add("", dailyScanned)              // the fold keys always fit
	day := s.days["2026-12-02"]
	if len(day) != dailyHostCap+2 {
		t.Fatalf("hosts stored = %d, want cap + (other) + (none)", len(day))
	}
	if day[DailyOtherHost].Scanned != 25 {
		t.Fatalf("(other) = %+v, want 25", day[DailyOtherHost])
	}
	if day["h0000.example"].Scanned != 2 {
		t.Fatalf("existing host = %+v", day["h0000.example"])
	}
	if got := s.Snapshot(1, nil, false)[0].Totals.Scanned; got != uint64(dailyHostCap+27) {
		t.Fatalf("total = %d: folding lost counts", got)
	}
}

func TestDailyStore_PersistRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clam_daily.json")
	restore := SetDailyPathForTest(path)
	defer restore()

	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	s := NewDailyStore(DailyDefaultPath)
	s.now = fixedClock(&now)
	s.saveDelay = time.Hour // coalesced: nothing hits the disk until Flush
	s.add("a.example", dailyScanned)
	s.add("a.example", dailyInfected)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("written before the flush: %v", err)
	}
	s.Flush()
	s.Flush() // nothing pending: no-op
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("not written by Flush: %v", err)
	}

	r := NewDailyStore(path)
	r.now = fixedClock(&now)
	if err := r.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	rows := r.Snapshot(1, nil, true)
	if len(rows) != 1 || rows[0].Hosts["a.example"] != (DayCounts{Scanned: 1, Infected: 1}) {
		t.Fatalf("round trip = %+v", rows)
	}

	// A file past retention loads empty; a missing file is not an error.
	later := now.AddDate(0, 0, dailyRetentionDays+1)
	old := NewDailyStore(path)
	old.now = fixedClock(&later)
	if err := old.Load(); err != nil || len(old.Snapshot(0, nil, false)) != 0 {
		t.Fatalf("expired load = %v %+v", err, old.Snapshot(0, nil, false))
	}
	if err := NewDailyStore(filepath.Join(t.TempDir(), "absent.json")).Load(); err != nil {
		t.Fatalf("missing file: %v", err)
	}
}

// The scanner counts into the package default only when one is installed: a
// scan without one (every other test) writes nothing anywhere.
func TestDailyCounting_FromTheInlineScan(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	s := NewDailyStore("")
	s.now = fixedClock(&now)
	SetDailyStore(s)
	t.Cleanup(func() { SetDailyStore(nil) })

	clean := inlineManager(t, fakeClamd(t, "stream: OK\x00", false), nil)
	clean.ScanUploadSync(Job{Path: zipFile(t), Host: "h.example.com"})
	infected := inlineManager(t, fakeClamd(t, "stream: Win.Trojan.Hide-1 FOUND\x00", false), nil)
	infected.ScanUploadSync(Job{Path: zipFile(t), Host: "h.example.com", InfectedDir: t.TempDir()})
	// Out of the archive scope: skipped, not scanned.
	txt := filepath.Join(t.TempDir(), "a.txt")
	if err := os.WriteFile(txt, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	clean.ScanUploadSync(Job{Path: txt, Host: "h.example.com"})

	got := s.Snapshot(1, nil, true)[0].Hosts["h.example.com"]
	if got != (DayCounts{Scanned: 2, Infected: 1, Skipped: 1}) {
		t.Fatalf("counted = %+v", got)
	}
}
