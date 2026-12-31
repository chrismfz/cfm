package webdetector

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"
)

func enginePolled(hosts int) *Engine {
	e := NewEngine(Config{Every: time.Second, Window: time.Minute})
	now := float64(time.Now().Unix())
	for i := range hosts * 7 {
		e.ingest(LogRec{TS: now, IP: fmt.Sprintf("10.0.%d.%d", i%9, i%200+1), Host: fmt.Sprintf("h%d.example", i%hosts), Method: "get",
			URI: fmt.Sprintf("/%d", i), UA: "ua", Status: []int{200, 404, 301}[i%3], Bytes: 10}, "raw")
	}
	return e
}

// The hosts of a scope read alone are the rows that the whole list has for them.
func TestTopShortOfOneScopeIsItsPartOfTheWhole(t *testing.T) {
	e := enginePolled(40)
	only := map[string]struct{}{"h3.example": {}, "h17.example": {}, "h30.example": {}, "absent.example": {}}
	var want []ShortRow
	for _, r := range e.TopShort(0) {
		if vhostAllowed(r.Host, only) {
			want = append(want, r)
		}
	}
	got := e.topShortOf(0, only)
	if len(want) != 3 || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if got := e.topShortOf(2, only); !reflect.DeepEqual(got, want[:2]) {
		t.Fatalf("limit 2: %+v", got)
	}
	if got := e.topShortOf(0, map[string]struct{}{}); len(got) != 0 {
		t.Fatalf("an empty scope reads %d hosts", len(got))
	}
}

func TestShortWindowHosts(t *testing.T) {
	e := enginePolled(12)
	names := func(rows []ShortRow) (out []string) {
		for _, r := range rows {
			out = append(out, r.Host)
		}
		slices.Sort(out)
		return out
	}
	for _, max := range []int{5000, 12, 5} {
		got := e.shortWindowHosts(max)
		slices.Sort(got)
		if want := names(e.TopShort(max)); !slices.Equal(got, want) {
			t.Errorf("max %d: %v, want %v", max, got, want)
		}
	}
}

func TestIPShortSharedKeepsAWhile(t *testing.T) {
	e := enginePolled(5)
	first := e.ipShortShared(10)
	if len(first) != 10 {
		t.Fatalf("%d rows", len(first))
	}
	if cap(first) > 20 {
		t.Errorf("the 10 rows kept hold room for %d: the whole window's", cap(first))
	}
	if again := e.ipShortShared(10); &again[0] != &first[0] {
		t.Error("walked again at once")
	}
	if other := e.ipShortShared(3); len(other) != 3 {
		t.Errorf("another limit got %d rows", len(other))
	}
	kept := e.ipShortShared(3)
	e.ipShortKept.at = time.Now().Add(-ipShortTTL)
	if again := e.ipShortShared(3); &again[0] == &kept[0] {
		t.Error("an old answer is still given")
	}
	if all := e.ipShortShared(0); len(all) <= 10 || len(e.ipShortKept.rows) != 3 {
		t.Errorf("limit 0: %d rows, %d kept", len(all), len(e.ipShortKept.rows))
	}
}
