package webdetector

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func resetAsnRep(t *testing.T) {
	t.Helper()
	old := asnRep
	asnRep = &asnRepStore{asns: map[uint]*asnRec{}, seen: map[string]struct{}{}}
	t.Cleanup(func() { asnRep = old })
}

func TestAsnRep_CountsClientsOnceADay(t *testing.T) {
	resetAsnRep(t)
	d0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ { // one client retrying: once
		asnRep.note(6079, "RCN", "198.51.100.7", false, d0.Add(time.Duration(i)*time.Minute))
	}
	// an IPv6 /64 is one client
	asnRep.note(6079, "RCN", "2001:db8:1:2::1", false, d0)
	asnRep.note(6079, "RCN", "2001:db8:1:2::99", false, d0)
	// people and farm are counted apart for the same client
	asnRep.note(6079, "RCN", "198.51.100.7", true, d0)
	// the next day counts again
	asnRep.note(6079, "RCN", "198.51.100.7", false, d0.Add(24*time.Hour))
	// no ASN, no address: not counted
	asnRep.note(0, "", "198.51.100.8", false, d0)
	asnRep.note(6079, "", "", false, d0)

	rows := asnRep.list(d0.Add(24*time.Hour), 1, 10)
	if len(rows) != 1 || rows[0].ASN != 6079 || rows[0].Farm != 3 || rows[0].People != 1 || rows[0].Name != "RCN" {
		t.Fatalf("rows %+v", rows)
	}
	if len(rows[0].Days) != 2 || rows[0].Days[0].Farm != 2 || rows[0].Days[1].Farm != 1 {
		t.Fatalf("days %+v", rows[0].Days)
	}
	// a line from before the day the store moved past is dropped
	asnRep.note(6079, "RCN", "198.51.100.50", false, d0)
	if r := asnRep.list(d0.Add(24*time.Hour), 1, 10); r[0].Farm != 3 {
		t.Fatalf("late line counted: %+v", r[0])
	}
}

func TestAsnRep_WindowAndSuspect(t *testing.T) {
	resetAsnRep(t)
	d0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	farm := func(asn uint, n int, at time.Time) {
		for i := 0; i < n; i++ {
			asnRep.note(asn, "", "198.51.100."+strconv.Itoa(i), false, at)
		}
	}
	people := func(asn uint, n int, at time.Time) {
		for i := 0; i < n; i++ {
			asnRep.note(asn, "", "203.0.113."+strconv.Itoa(i), true, at)
		}
	}
	farm(1, asnSuspectMinFarm, d0)   // 20 farm, 0 people: suspect
	farm(2, asnSuspectMinFarm-1, d0) // under the minimum
	farm(3, 90, d0)                  // 90 % farm: suspect
	people(3, 10, d0)                //
	farm(4, 89, d0)                  // 89 % farm: not
	people(4, 11, d0)                //
	for asn, want := range map[uint]bool{1: true, 2: false, 3: true, 4: false} {
		if got, known := asnRep.suspect(asn, d0); !known || got != want {
			t.Errorf("AS%d suspect %v known %v, want %v", asn, got, known, want)
		}
	}
	if _, known := asnRep.suspect(0, d0); known {
		t.Error("ASN 0 known")
	}
	if got, known := asnRep.suspect(99, d0); got || !known {
		t.Error("an unseen ASN must read not suspect")
	}
	// after the window the old days no longer count
	if got, _ := asnRep.suspect(1, d0.Add(asnRepDays*24*time.Hour)); got {
		t.Error("a day outside the window still counted")
	}
	// min_farm filters, most farm first
	rows := asnRep.list(d0, 50, 10)
	if len(rows) != 2 || rows[0].ASN != 3 || rows[1].ASN != 4 {
		t.Fatalf("list %+v", rows)
	}
}

func TestAsnRep_SaveLoad(t *testing.T) {
	resetAsnRep(t)
	prev := AsnRepPath
	AsnRepPath = filepath.Join(t.TempDir(), "asn_rep.json")
	t.Cleanup(func() { AsnRepPath = prev })
	d0 := time.Now().UTC()

	asnRep.note(6079, "RCN", "198.51.100.7", false, d0)
	// before the load nothing is saved
	if err := SaveAsnRep(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(AsnRepPath); !os.IsNotExist(err) {
		t.Fatal("saved before the load")
	}
	if n, err := LoadAsnRep(); err != nil || n != 0 { // missing file: nothing read
		t.Fatalf("load %d %v", n, err)
	}
	if r := asnRep.list(d0, 1, 10); len(r) != 1 { // the pre-load count stays
		t.Fatalf("pre-load count lost: %+v", r)
	}
	asnRep.note(3257, "GTT", "198.51.100.8", false, d0)
	if err := SaveAsnRep(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(AsnRepPath)
	var f asnRepFile
	if err := json.Unmarshal(b, &f); err != nil || f.Version != asnRepSaveVers || len(f.ASNs) != 2 {
		t.Fatalf("file %s %v", b, err)
	}
	// a restart: the file plus what was counted before the load, merged per day
	asnRep = &asnRepStore{asns: map[uint]*asnRec{}, seen: map[string]struct{}{}}
	asnRep.note(6079, "RCN", "198.51.100.9", false, d0)
	if n, err := LoadAsnRep(); err != nil || n != 2 {
		t.Fatalf("reload %d %v", n, err)
	}
	rows := asnRep.list(d0, 1, 10)
	if len(rows) != 2 || rows[0].ASN != 6079 || rows[0].Farm != 2 {
		t.Fatalf("after reload %+v", rows)
	}
	// a bad file is an error, never a silent empty store
	_ = os.WriteFile(AsnRepPath, []byte("{"), 0o600)
	if _, err := LoadAsnRep(); err == nil {
		t.Fatal("a corrupt file loaded")
	}
}

func TestSegReading(t *testing.T) {
	resetAsnRep(t)
	now := time.Now().UTC()
	for i := 0; i < 30; i++ {
		asnRep.note(6079, "RCN", "198.51.100."+strconv.Itoa(i), false, now)
	}
	base := ChallengeSolve{Scope: "web", V2Grain: v2GrainVhost, V2Via: "auto:suspicious_vhost", ASN: 6079}
	for _, tc := range []struct {
		name string
		mod  func(*ChallengeSolve)
		want string
	}{
		{"suspect ASN, English", func(s *ChallengeSolve) { s.acceptLang = "en-us" }, "in"},
		{"suspect ASN, no Accept-Language", func(s *ChallengeSolve) {}, "in"},
		{"suspect ASN, Greek first", func(s *ChallengeSolve) { s.acceptLang = "el-gr" }, "out_el"},
		{"an ASN not suspect", func(s *ChallengeSolve) { s.ASN = 3329 }, "out_asn"},
		{"a manual vhost arm", func(s *ChallengeSolve) { s.V2Via = "manual" }, ""},
		{"another grain", func(s *ChallengeSolve) { s.V2Grain = v2GrainAll }, ""},
		{"panel scope", func(s *ChallengeSolve) { s.Scope = "panel:2083" }, ""},
		{"no ASN", func(s *ChallengeSolve) { s.ASN = 0 }, ""},
	} {
		s := base
		tc.mod(&s)
		if got := s.segReading(now); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	s := ChallengeSolve{HumanityScored: true, Seg: "in"}
	if out := s.CorpusSuffix(); !strings.HasSuffix(out, " seg=in") {
		t.Errorf("suffix %q", out)
	}
}

func TestAsnRep_AdminOnly(t *testing.T) {
	_, mux := newStep3Engine(t)
	if rr := get(mux, scopedCtx("example.com"), "/api/v1/webdet/asn_rep"); rr.Code != http.StatusForbidden {
		t.Fatalf("scoped: expected 403, got %d", rr.Code)
	}
	rr := get(mux, adminCtx(), "/api/v1/webdet/asn_rep?min_farm=0&limit=5")
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"asns"`) {
		t.Fatalf("admin: %d %s", rr.Code, rr.Body.String())
	}
}
