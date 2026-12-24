package enrich

import (
	"os"
	"path/filepath"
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
// it is there, older mtime or not, and does not move back.
func TestRefreshMovesToAnEarlierDirectory(t *testing.T) {
	first, second, base := t.TempDir(), t.TempDir(), time.Now().Add(-time.Hour)
	putASN(t, second, 1, base)
	e, _ := New(first, second)
	defer e.Close()
	asn := func() uint { return e.LookupGeoFast(probeIP).ASN }
	if asn() != 1 {
		t.Fatalf("fallback not used: %d", asn())
	}
	putASN(t, first, 2, base.Add(-time.Hour))
	e.RefreshNow()
	if asn() != 2 {
		t.Fatalf("still on the fallback: ASN = %d", asn())
	}
	putASN(t, second, 3, base.Add(time.Minute))
	e.RefreshNow()
	if asn() != 2 {
		t.Fatalf("moved back to the fallback: ASN = %d", asn())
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
