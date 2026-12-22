package webdetector

import (
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestStrongInput(t *testing.T) {
	i := func(n int) *int { return &n }
	f := func(v float64) *float64 { return &v }
	for _, tc := range []struct {
		name string
		sig  *humanitySignals
		want bool
	}{
		{"no payload", nil, false},
		{"nothing reported", &humanitySignals{}, false},
		{"no input", &humanitySignals{PTR: i(0), TCH: i(0), KEY: i(0), MV: f(0)}, false},
		{"one pointermove, no movement (the farm)", &humanitySignals{PTR: i(1), TCH: i(0), KEY: i(0), MV: f(0)}, false},
		{"one pointermove, mv unreported", &humanitySignals{PTR: i(1), TCH: i(0), KEY: i(0)}, false},
		{"many pointermoves, no movement", &humanitySignals{PTR: i(40), TCH: i(0), KEY: i(0), MV: f(0)}, false},
		{"one key", &humanitySignals{PTR: i(0), TCH: i(0), KEY: i(1), MV: f(0)}, false},
		{"one touch", &humanitySignals{PTR: i(0), TCH: i(1), KEY: i(0), MV: f(0)}, false},
		{"one of each", &humanitySignals{PTR: i(1), TCH: i(1), KEY: i(1), MV: f(0)}, false},
		{"movement with no pointer event", &humanitySignals{PTR: i(0), TCH: i(0), KEY: i(0), MV: f(9)}, false},
		{"one pointermove that moved", &humanitySignals{PTR: i(1), TCH: i(0), KEY: i(0), MV: f(3)}, true},
		{"a mouse", &humanitySignals{PTR: i(13), TCH: i(0), KEY: i(0), MV: f(398)}, true},
		{"two touches", &humanitySignals{PTR: i(0), TCH: i(2), KEY: i(0), MV: f(0)}, true},
		{"two keys", &humanitySignals{PTR: i(0), TCH: i(0), KEY: i(2), MV: f(0)}, true},
		{"a touch drag", &humanitySignals{PTR: i(3), TCH: i(1), KEY: i(0), MV: f(0)}, true},
	} {
		if got := strongInput(tc.sig); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The clean rule reads strong people only, weighs the farm against them, and
// the count survives a save and a merge; a day saved without it clears
// nothing.
func TestAsnRep_CleanNeedsStrongPeople(t *testing.T) {
	resetAsnRep(t)
	AsnRepPath = filepath.Join(t.TempDir(), "asn_rep.json")
	asnRep.loaded.Store(true)
	now := time.Now().UTC()
	const asn = 64510
	for i := 0; i < 50; i++ {
		asnRep.note(asn, "ISP", "192.0.2."+strconv.Itoa(i), asnPeople, now)
	}
	if asnRep.clean(asn, now) {
		t.Fatal("50 people with token input made the ASN clean")
	}
	strong := func(n int) {
		for i := 0; i < n; i++ {
			asnRep.note(asn, "ISP", "192.0.2."+strconv.Itoa(i), asnStrong, now)
		}
	}
	strong(asnCleanMinPeople - 1)
	if asnRep.clean(asn, now) {
		t.Fatal("clean below the floor")
	}
	strong(asnCleanMinPeople)
	if !asnRep.clean(asn, now) {
		t.Fatal("not clean at the floor")
	}
	if err := SaveAsnRep(); err != nil {
		t.Fatal(err)
	}
	asnRep = newAsnRepStore()
	if _, err := LoadAsnRep(); err != nil || !asnRep.clean(asn, now) {
		t.Fatalf("not clean after a restart (%v)", err)
	}
	if r := asnRep.list(now, 0, 5); len(r) != 1 || r[0].People != 50 || r[0].Strong != asnCleanMinPeople {
		t.Fatalf("list %+v", r)
	}
	for i := 0; i < asnCleanMinPeople; i++ {
		asnRep.note(asn, "ISP", "198.51.100."+strconv.Itoa(i), asnFarm, now)
	}
	if asnRep.clean(asn, now) {
		t.Fatal("clean with as much farm as strong people (50 weak ones must not outvote it)")
	}
}
