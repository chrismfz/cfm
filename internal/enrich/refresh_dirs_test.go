package enrich

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const probeIP = "94.68.42.127"

func putASN(t *testing.T, dir string, asn uint32, mt time.Time) {
	t.Helper()
	writeMMDB(t, dir, asnFile, buildMMDB("GeoLite2-ASN", asnRecord(asn, "Test AS")), mt)
}

func waitASN(t *testing.T, want uint, lookup func() uint) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for lookup() != want {
		if time.Now().After(deadline) {
			t.Fatalf("ASN = %d, want %d", lookup(), want)
		}
		time.Sleep(time.Millisecond)
	}
}

func expire(e *Enricher) {
	e.statChk.Store(int64(time.Since(monoStart)) + 1 - int64(statEvery) - 1)
}

// A reader that only ever calls the fast lookups (internal/logingeo) must see
// a database that changed, or first appeared, after it was opened.
func TestFastLookupsPickUpANewDatabase(t *testing.T) {
	for name, look := range map[string]func(*Enricher) uint{
		"LookupGeoFast": func(e *Enricher) uint { return e.LookupGeoFast(probeIP).ASN },
		"LookupASNFast": func(e *Enricher) uint { n, _ := e.LookupASNFast(probeIP); return n },
	} {
		t.Run(name, func(t *testing.T) {
			dir, base := t.TempDir(), time.Now().Add(-time.Hour)
			e, _ := New(dir) // nothing downloaded yet
			defer e.Close()
			if n := look(e); n != 0 {
				t.Fatalf("ASN %d with no database", n)
			}
			putASN(t, dir, 6799, base)
			expire(e)
			waitASN(t, 6799, func() uint { return look(e) })
			putASN(t, dir, 3329, base.Add(time.Minute))
			expire(e)
			waitASN(t, 3329, func() uint { return look(e) })
		})
	}
}

// Started on the fallback directory, a reader moves to the updater's file once
// it is there, older mtime or not, and does not move back. Both databases.
func TestRefreshMovesToAnEarlierDirectory(t *testing.T) {
	cc := []string{"", "GR", "CY", "DE"}
	put := func(dir string, n uint32, mt time.Time) {
		putASN(t, dir, n, mt)
		writeMMDB(t, dir, cityFile, buildMMDB("GeoLite2-City", cityRecord(cc[n], "x", "y")), mt)
	}
	first, second, base := t.TempDir(), t.TempDir(), time.Now().Add(-time.Hour)
	put(second, 1, base)
	e, _ := New(first, second)
	defer e.Close()
	check := func(want uint, what string) {
		t.Helper()
		if r := e.LookupGeoFast(probeIP); r.ASN != want || r.CountryISO != cc[want] {
			t.Fatalf("%s: got AS%d %s, want AS%d %s", what, r.ASN, r.CountryISO, want, cc[want])
		}
	}
	check(1, "fallback not used")
	put(first, 2, base.Add(-time.Hour))
	e.RefreshNow()
	check(2, "still on the fallback")
	put(second, 3, base.Add(time.Minute))
	e.RefreshNow()
	check(2, "moved back to the fallback")
}

// Overlapping checks while files change and lookups run, then Close under
// them: never a step backwards, nothing open afterwards, no mapping left. The
// step is the file time the swap compares, not the content: a file replaced
// between the stat and the open is newer than its recorded time.
func TestOverlappingRefreshesAndClose(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	base := time.Now().Add(-24 * time.Hour)
	for round := range 15 {
		putASN(t, second, 1, base)
		_ = os.Remove(filepath.Join(first, asnFile))
		e, _ := New(first, second)
		var stop atomic.Bool
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for !stop.Load() {
					e.refreshFiles()
				}
			})
		}
		var back atomic.Bool
		wg.Go(func() {
			var last time.Time
			for !stop.Load() {
				e.LookupASNFast(probeIP)
				e.mu.RLock()
				path, m := e.asnPath, e.asnMTime
				e.mu.RUnlock()
				if filepath.Dir(path) != first {
					continue // still on the fallback, or closed
				}
				if m.Before(last) {
					back.Store(true)
				}
				last = m
			}
		})
		for i := range uint32(20) {
			writeAtomically(t, first, 100+i, base.Add(time.Duration(round*100+int(i)+1)*time.Second))
			time.Sleep(200 * time.Microsecond)
		}
		e.Close()
		time.Sleep(time.Millisecond)
		stop.Store(true)
		wg.Wait()
		if back.Load() {
			t.Fatal("a swap went back to an older file")
		}
		if e.Enabled() {
			t.Fatal("a check that overlapped Close reopened a database")
		}
	}
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		t.Skipf("no /proc/self/maps: %v", err)
	}
	if n := strings.Count(string(maps), first) + strings.Count(string(maps), second); n != 0 {
		t.Fatalf("%d mappings left after Close", n)
	}
}

// writeAtomically installs a database by rename, as the updater does.
func writeAtomically(t *testing.T, dir string, asn uint32, mt time.Time) {
	t.Helper()
	tmp := filepath.Join(dir, "tmp")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	putASN(t, tmp, asn, mt)
	if err := os.Rename(filepath.Join(tmp, asnFile), filepath.Join(dir, asnFile)); err != nil {
		t.Fatal(err)
	}
}

// RefreshNow has installed the new file when it returns, fast lookups running
// or not.
func TestRefreshNowIsDoneWhenItReturns(t *testing.T) {
	dir, base := t.TempDir(), time.Now().Add(-24*time.Hour)
	writeAtomically(t, dir, 1, base)
	e, _ := New(dir)
	defer e.Close()
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for !stop.Load() {
				e.LookupASNFast(probeIP)
			}
		})
	}
	defer wg.Wait()
	defer stop.Store(true)
	for i := range uint32(300) {
		writeAtomically(t, dir, 2+i, base.Add(time.Duration(i+1)*time.Second))
		e.RefreshNow()
		if n, _ := e.LookupASNFast(probeIP); n != uint(2+i) {
			t.Fatalf("round %d: RefreshNow returned with AS%d still loaded", i, n)
		}
	}
}

// A damaged file in the first directory does not hide a good one in the next,
// at start or later, and is taken once it is whole.
func TestADamagedDatabaseIsPassedOver(t *testing.T) {
	first, second, base := t.TempDir(), t.TempDir(), time.Now().Add(-time.Hour)
	if err := os.WriteFile(filepath.Join(first, asnFile), []byte("not a database"), 0o644); err != nil {
		t.Fatal(err)
	}
	putASN(t, second, 1, base)
	e, _ := New(first, second)
	defer e.Close()
	asn := func() uint { return e.LookupGeoFast(probeIP).ASN }
	if asn() != 1 {
		t.Fatalf("the good file was not used: %d", asn())
	}
	putASN(t, second, 4, base.Add(time.Minute))
	e.RefreshNow()
	if asn() != 4 {
		t.Fatalf("an update behind a damaged file was missed: %d", asn())
	}
	putASN(t, first, 2, base)
	e.RefreshNow()
	if asn() != 2 {
		t.Fatalf("the repaired file was not taken: %d", asn())
	}
}

func TestSupersedes(t *testing.T) {
	dirs, now := []string{"/a", "/b"}, time.Now()
	a, b := filepath.Join("/a", asnFile), filepath.Join("/b", asnFile)
	for _, c := range []struct {
		p    string
		m    time.Time
		cur  string
		want bool
	}{
		{b, now, "", true},
		{a, now.Add(-time.Hour), b, true},
		{b, now.Add(time.Hour), a, false}, // an overlapping, older check
		{a, now.Add(time.Second), a, true},
		{a, now, a, false},
	} {
		if got := supersedes(dirs, asnFile, c.p, c.m, c.cur, now); got != c.want {
			t.Errorf("supersedes(%s over %q) = %v, want %v", c.p, c.cur, got, c.want)
		}
	}
}
