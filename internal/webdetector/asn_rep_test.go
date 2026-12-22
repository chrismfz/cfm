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

	"cfm/internal/enrich"
)

func resetAsnRep(t *testing.T) {
	t.Helper()
	old := asnRep
	asnRep = newAsnRepStore()
	t.Cleanup(func() { asnRep = old })
}

func TestAsnRep_CountsClientsOnceADay(t *testing.T) {
	resetAsnRep(t)
	d0 := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	asnRep.clock = func() time.Time { return d0.Add(24 * time.Hour) }
	for i := 0; i < 5; i++ { // one client retrying: once
		asnRep.note(6079, "RCN", "198.51.100.7", asnFarm, d0.Add(time.Duration(i)*time.Minute))
	}
	// an IPv6 /64 is one client
	asnRep.note(6079, "RCN", "2001:db8:1:2::1", asnFarm, d0)
	asnRep.note(6079, "RCN", "2001:db8:1:2::99", asnFarm, d0)
	// people and farm are counted apart for the same client
	asnRep.note(6079, "RCN", "198.51.100.7", asnPeople, d0)
	// the next day counts again
	asnRep.note(6079, "RCN", "198.51.100.7", asnFarm, d0.Add(24*time.Hour))
	// no ASN, no address: not counted
	asnRep.note(0, "", "198.51.100.8", asnFarm, d0)
	asnRep.note(6079, "", "", asnFarm, d0)

	rows := asnRep.list(d0.Add(24*time.Hour), 1, 10)
	if len(rows) != 1 || rows[0].ASN != 6079 || rows[0].Farm != 3 || rows[0].People != 1 || rows[0].Name != "RCN" {
		t.Fatalf("rows %+v", rows)
	}
	if len(rows[0].Days) != 2 || rows[0].Days[0].Farm != 2 || rows[0].Days[1].Farm != 1 {
		t.Fatalf("days %+v", rows[0].Days)
	}
	// a late line from the day before counts into its own day, in order
	asnRep.note(6079, "RCN", "198.51.100.50", asnFarm, d0)
	if r := asnRep.list(d0.Add(24*time.Hour), 1, 10); r[0].Farm != 4 || r[0].Days[0].Farm != 3 || r[0].Days[1].Farm != 1 {
		t.Fatalf("late line: %+v", r[0])
	}
}

// A clock far ahead is ignored and never stops the count; a record with no
// day left in the window is dropped; past the cap the stale record goes,
// never the current one.
func TestAsnRep_ClockPruneEvict(t *testing.T) {
	resetAsnRep(t)
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	asnRep.clock = func() time.Time { return now }
	asnRep.note(1, "", "198.51.100.1", asnFarm, now.Add(30*24*time.Hour)) // far ahead: ignored
	asnRep.note(1, "", "198.51.100.2", asnFarm, now)
	if r := asnRep.list(now, 1, 10); len(r) != 1 || r[0].Farm != 1 {
		t.Fatalf("far-future line: %+v", r)
	}
	asnRep.note(2, "", "198.51.100.3", asnFarm, now.Add(-asnRepDays*24*time.Hour)) // out of the window: ignored
	if _, ok := asnRep.asns[2]; ok {
		t.Fatal("an out-of-window line opened a record")
	}
	// a week on, the day roll drops AS1
	now = now.Add(asnRepDays * 24 * time.Hour)
	asnRep.note(3, "", "198.51.100.4", asnFarm, now)
	if _, ok := asnRep.asns[1]; ok {
		t.Fatal("a record with no day in the window survived the day roll")
	}
	// eviction by the window: a stale record goes before a current one
	asnRep.asns[9] = &asnRec{Days: []asnDay{{Day: now.Unix()/86400 - asnRepDays, Farm: 1000}}}
	asnRep.evictLocked(now.Unix() / 86400)
	if _, ok := asnRep.asns[9]; ok {
		t.Fatal("a stale 1000-farm record kept over a current one")
	}
	if _, ok := asnRep.asns[3]; !ok {
		t.Fatal("the current record was evicted")
	}
}

func TestAsnRep_WindowAndSuspect(t *testing.T) {
	resetAsnRep(t)
	d0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	asnRep.clock = func() time.Time { return d0 }
	farm := func(asn uint, n int, at time.Time) {
		for i := 0; i < n; i++ {
			asnRep.note(asn, "", "198.51.100."+strconv.Itoa(i), asnFarm, at)
		}
	}
	people := func(asn uint, n int, at time.Time) {
		for i := 0; i < n; i++ {
			asnRep.note(asn, "", "203.0.113."+strconv.Itoa(i), asnPeople, at)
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

	asnRep.note(6079, "RCN", "198.51.100.7", asnFarm, d0)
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
	asnRep.note(3257, "GTT", "198.51.100.8", asnFarm, d0)
	if err := SaveAsnRep(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(AsnRepPath)
	var f asnRepFile
	if err := json.Unmarshal(b, &f); err != nil || f.Version != asnRepSaveVers || len(f.ASNs) != 2 {
		t.Fatalf("file %s %v", b, err)
	}
	// a restart: the file plus what was counted before the load, merged per day
	asnRep = newAsnRepStore()
	asnRep.note(6079, "RCN", "198.51.100.9", asnFarm, d0)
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
		asnRep.note(6079, "RCN", "198.51.100."+strconv.Itoa(i), asnFarm, now)
	}
	for i := 0; i < asnCleanMinPeople; i++ {
		asnRep.note(3329, "Vodafone GR", "192.0.2."+strconv.Itoa(i), asnPeople, now)
		asnRep.note(3329, "Vodafone GR", "192.0.2."+strconv.Itoa(i), asnStrong, now)
		asnRep.note(64555, "token events", "192.0.2."+strconv.Itoa(i), asnPeople, now)
	}
	asnRep.note(64777, "thin", "203.0.113.1", asnPeople, now)
	base := ChallengeSolve{Scope: "web", V2Grain: v2GrainVhost, V2Via: "auto:suspicious_vhost", ASN: 6079}
	for _, tc := range []struct {
		name string
		mod  func(*ChallengeSolve)
		want string
	}{
		{"suspect ASN, English", func(s *ChallengeSolve) { s.acceptLang = "en-us" }, "in"},
		{"suspect ASN, no Accept-Language", func(s *ChallengeSolve) {}, "in"},
		{"suspect ASN, Greek first", func(s *ChallengeSolve) { s.acceptLang = "el-gr" }, "out_el"},
		{"a clean ASN", func(s *ChallengeSolve) { s.ASN = 3329 }, "out_asn"},
		{"an ASN of people with token input only", func(s *ChallengeSolve) { s.ASN = 64555 }, "out_new"},
		{"an ASN with too few people", func(s *ChallengeSolve) { s.ASN = 64777 }, "out_new"},
		{"an ASN never seen", func(s *ChallengeSolve) { s.ASN = 64888 }, "out_new"},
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

// clearVerifyRejectThrottle empties the verify_reject log throttle (a
// package global) for a test, and again after it.
func clearVerifyRejectThrottle(t *testing.T) {
	t.Helper()
	clear := func() {
		verifyRejects.mu.Lock()
		verifyRejects.m = map[string]time.Time{}
		verifyRejects.mu.Unlock()
	}
	clear()
	t.Cleanup(clear)
}

// A verify_reject line carries the client's country and ASN. On web scope
// and unrelayed, no token or PoW counts as farm, a bad token or PoW as early
// (outside the share); a missing cookie, pow_disabled, a panel scope and a
// relayed request are not counted.
func TestVerifyReject_GeoAndAsnRep(t *testing.T) {
	resetAsnRep(t)
	clearVerifyRejectThrottle(t)
	var lines []string
	oldLog := verifyRejectLog
	verifyRejectLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { verifyRejectLog = oldLog })
	oldGeo := verifyRejectGeo.Load()
	t.Cleanup(func() { verifyRejectGeo.Store(oldGeo) })
	SetVerifyRejectGeo(func(ip string) enrich.Result {
		return enrich.Result{CountryISO: "US", ASN: 22773, ASNName: "Cox Communications", PTR: "never.example"}
	})
	req := func(ip string) *http.Request {
		r := pixelReq(http.MethodPost, "/__cfm_verify", ip, "")
		r.Header.Set("X-CFM-Peer", ip)
		return r
	}
	cases := []struct {
		reason string
		mut    func(*http.Request)
	}{
		{"missing_token", nil}, {"missing_pow", nil}, // farm
		{"bad_token", nil}, {"bad_pow", nil}, // early
		{"missing_cookie", nil}, {"pow_disabled", nil}, // not counted
		{"missing_token", func(r *http.Request) { r.Header.Set("X-CFM-Peer", "173.245.48.1") }}, // relayed
		{"missing_token", func(r *http.Request) { r.Header.Del("X-CFM-Peer") }},                 // unknown peer
		{"missing_pow", func(r *http.Request) { r.Header.Set("X-CFM-Panel-Port", "2096") }},     // panel scope
	}
	for i, c := range cases {
		ip := "198.51.100." + strconv.Itoa(200+i)
		r := req(ip)
		if c.mut != nil {
			c.mut(r)
		}
		logVerifyReject(r, ip, "h.gr", c.reason, "/")
	}
	if len(lines) != len(cases) {
		t.Fatalf("lines %v", lines)
	}
	for _, l := range lines {
		if !strings.HasSuffix(l, ` cc=US asn=22773 asn_name="Cox Communications"`) || strings.Contains(l, "ptr=") {
			t.Fatalf("line %q", l)
		}
	}
	rows := asnRep.list(time.Now(), 1, 10)
	if len(rows) != 1 || rows[0].ASN != 22773 || rows[0].Farm != 2 || rows[0].Early != 2 || rows[0].People != 0 || rows[0].Share != 1 {
		t.Fatalf("rows %+v", rows)
	}
	// early never makes an ASN suspect, nor enters the share
	resetAsnRep(t)
	for i := 0; i < 30; i++ {
		asnRep.note(64500, "", "192.0.2."+strconv.Itoa(i), asnEarly, time.Now())
	}
	if sus, _ := asnRep.suspect(64500, time.Now()); sus || len(asnRep.list(time.Now(), 1, 10)) != 0 {
		t.Fatal("early counted as farm")
	}
	// but it is reported with min_farm 0
	if rows := asnRep.list(time.Now(), 0, 10); len(rows) != 1 || rows[0].Early != 30 || rows[0].Farm != 0 || rows[0].Share != 0 || rows[0].Suspect {
		t.Fatalf("early-only row %+v", rows)
	}
	// no geo wired: no suffix, nothing counted
	resetAsnRep(t)
	SetVerifyRejectGeo(nil)
	lines = nil
	logVerifyReject(req("198.51.100.250"), "198.51.100.250", "h.gr", "missing_token", "/")
	if len(lines) != 1 || strings.Contains(lines[0], "asn=") || len(asnRep.list(time.Now(), 0, 10)) != 0 {
		t.Fatalf("no geo: %v %+v", lines, asnRep.list(time.Now(), 0, 10))
	}
}
