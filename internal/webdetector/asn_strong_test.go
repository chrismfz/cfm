package webdetector

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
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
		{"a key next to two pointer events", &humanitySignals{PTR: i(2), TCH: i(0), KEY: i(1), MV: f(0)}, true},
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

// Strong people outside the 7-day window clear nothing, and a day saved by an
// older daemon brings its farm but no strong people.
func TestAsnRep_StrongWindowAndOldDays(t *testing.T) {
	resetAsnRep(t)
	now := time.Now().UTC()
	today := now.Unix() / 86400
	asnRep.asns[64511] = &asnRec{Days: []asnDay{{Day: today - asnRepDays, People: 9, Strong: 9}}}
	if asnRep.clean(64511, now) {
		t.Fatal("clean on people older than the window")
	}
	asnRep.asns[64512] = &asnRec{Days: []asnDay{{Day: today - 1, People: 500, Farm: 7}, {Day: today, People: 7, Strong: 7}}}
	if asnRep.clean(64512, now) {
		t.Fatal("clean with no more strong people than farm")
	}
	asnRep.asns[64512].Days[1].Strong = 8
	if !asnRep.clean(64512, now) {
		t.Fatal("not clean past the old days' farm")
	}
}

// With the dedupe full, a repeat strong solve is not counted again.
func TestAsnRep_StrongNotCountedPastTheDedupe(t *testing.T) {
	resetAsnRep(t)
	now := time.Now().UTC()
	asnRep.note(64513, "ISP", "192.0.2.1", asnPeople, now)
	for i := len(asnRep.seen); i < asnRepMaxSeen; i++ {
		asnRep.seen["x"+strconv.Itoa(i)] = struct{}{}
	}
	for i := 0; i < 2*asnCleanMinPeople; i++ {
		asnRep.note(64513, "ISP", "192.0.2.1", asnStrong, now)
	}
	if asnRep.clean(64513, now) {
		t.Fatal("one client cleared its ASN past the dedupe cap")
	}
	// Only the strong count stops: new people and farm still count.
	asnRep.note(64513, "ISP", "192.0.2.2", asnPeople, now)
	asnRep.note(64513, "ISP", "192.0.2.3", asnFarm, now)
	if r := asnRep.list(now, 0, 5); len(r) != 1 || r[0].People != 2 || r[0].Farm != 1 {
		t.Fatalf("past the cap: %+v, want 2 people and 1 farm", r)
	}
}

// End to end: a verify with the farm's one 0 px pointermove counts as people
// and never as strong; one that moved counts as both.
func TestVerify_StrongInputReachesAsnRep(t *testing.T) {
	resetAsnRep(t)
	base, _ := startVerifyServer(t) // every client is AS6799
	post := func(ip, body string) {
		t.Helper()
		if resp := postVerify(t, base, ip, "shop.example", confirmUA, body); resp.StatusCode != http.StatusSeeOther {
			t.Fatalf("%s: status=%d, want 303", ip, resp.StatusCode)
		}
	}
	row := func() AsnRepRow {
		t.Helper()
		r := asnRep.list(time.Now(), 0, 5)
		if len(r) != 1 || r[0].ASN != 6799 {
			t.Fatalf("rows %+v", r)
		}
		return r[0]
	}
	post("198.51.100.31", `{"v":1,"wd":false,"ptr":1,"tch":0,"key":0,"mv":0}`)
	if r := row(); r.People != 1 || r.Strong != 0 {
		t.Fatalf("a token event: people=%d strong=%d, want 1 / 0", r.People, r.Strong)
	}
	post("198.51.100.32", `{"v":1,"wd":false,"ptr":12,"tch":0,"key":0,"mv":400}`)
	r := row()
	if r.People != 2 || r.Strong != 1 {
		t.Fatalf("movement: people=%d strong=%d, want 2 / 1", r.People, r.Strong)
	}
	b, err := json.Marshal(r)
	if err != nil || !strings.Contains(string(b), `"people_strong":1`) {
		t.Fatalf("row %s (%v)", b, err)
	}
}
