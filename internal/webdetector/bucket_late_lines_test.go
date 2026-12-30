package webdetector

import (
	"testing"
	"time"
)

// Lines that waited at the edge while the daemon restarted count in the time they are from, whichever order
// the workers give them in.
func TestLateLinesCountInTheirOwnTime(t *testing.T) {
	e := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute})
	base := time.Now().Truncate(5 * time.Second).Add(-time.Minute)
	line := func(sec float64) {
		at := float64(base.Unix()) + sec
		e.ingest(LogRec{TS: at, IP: "203.0.113.9", Host: "a.test", Method: "GET", URI: "/", Status: 200}, "raw")
	}
	for _, s := range []float64{1, 2, 6, 31, 40, 2.5, 7, 12, 32, 41, -20, 4.999, 5, 0} {
		line(s)
	}
	b := e.hosts["a.test"].buckets
	want := map[int64]int{-20: 1, 0: 5, 5: 3, 10: 1, 30: 2, 40: 2}
	if len(b) != len(want) {
		t.Fatalf("%d buckets, want %d", len(b), len(want))
	}
	for i := range b {
		from := b[i].from.Unix() - base.Unix()
		if b[i].total != want[from] {
			t.Errorf("bucket at %d s: %d lines, want %d", from, b[i].total, want[from])
		}
		if i > 0 && b[i].from.Before(b[i-1].to) {
			t.Errorf("bucket at %d s is not after the one before", from)
		}
	}
}
