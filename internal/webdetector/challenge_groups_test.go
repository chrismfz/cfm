package webdetector

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// farmSolve is a G0b farm-A reject: c28caa00, sw_renderer+linux_sw, desktop,
// 1920x1080, dejavu+roboto, bf8a2279, America/*.
func farmSolve(ip, tz string) ChallengeSolve {
	return ChallengeSolve{
		IP: ip, Host: "shop.example.gr", URI: "/3338-zeno?q=" + ip,
		UA:             "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
		TLSFP:          "c28caa00",
		HumanityScored: true, HumanityTells: "sw_renderer,linux_sw,no_input", HumanityScore: 110,
		Scr: "1920x1080", Fnt: "dejavu+roboto", CVH: "bf8a2279", TZ: tz, TZCC: "match",
		CountryISO: "US", ASN: 6079, V2Grain: v2GrainVhost,
	}
}

func i32(n int) *int         { return &n }
func f64(f float64) *float64 { return &f }

func TestChallengeGroups_KeyAndThreshold(t *testing.T) {
	st := newChallengeGroupStore()
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	// 19 rejects from 19 networks: still a candidate
	for i := 0; i < 19; i++ {
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago"), nil, now))
	}
	if g := st.List(now, 0); len(g) != 0 || st.Candidates() != 1 {
		t.Fatalf("below the bar: groups %d candidates %d", len(g), st.Candidates())
	}
	// the tz city rotates (a set), the region does not: same key
	st.noteReject(groupObsOf(farmSolve("198.51.99.7", "America/Denver"), nil, now))
	g := st.List(now, 0)
	if len(g) != 1 || g[0].Rejects != 20 || g[0].Nets != 20 || st.Candidates() != 0 {
		t.Fatalf("group: %+v candidates %d", g, st.Candidates())
	}
	if g[0].Signature.Tells != "sw_renderer,linux_sw" || g[0].Signature.TZRegion != "America" || g[0].Signature.Device != "d" {
		t.Fatalf("signature: %+v", g[0].Signature)
	}
	if g[0].TopPath.V != "/3338-zeno?q" || g[0].TopPathPct != 100 || len(g[0].Sets["tz"]) != 2 {
		t.Fatalf("path/sets: %+v %+v", g[0].TopPath, g[0].Sets["tz"])
	}
	// another region is another key
	st.noteReject(groupObsOf(farmSolve("203.0.113.9", "Asia/Shanghai"), nil, now))
	if st.Candidates() != 1 {
		t.Fatalf("Asia must be its own key")
	}
}

// 20 rejects from one /24 are one network: never a group.
func TestChallengeGroups_NetsBar(t *testing.T) {
	st := newChallengeGroupStore()
	now := time.Now().UTC()
	for i := 0; i < 50; i++ {
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("198.51.100.%d", i), "America/New_York"), nil, now))
	}
	if g := st.List(now, 0); len(g) != 0 {
		t.Fatalf("one /24 became a group: %+v", g)
	}
}

func TestChallengeGroups_SolverSides(t *testing.T) {
	st := newChallengeGroupStore()
	now := time.Now().UTC()
	for i := 0; i < 25; i++ {
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago"), nil, now))
	}
	// the farm that got through: same path family, one pointer event
	farm := farmSolve("192.0.2.1", "America/Chicago")
	farm.V2Grain = v2GrainUnsolicited
	st.noteSolve(groupObsOf(farm, &humanitySignals{PTR: i32(1), MV: f64(0)}, now))
	// people-like by input
	p1 := farmSolve("192.0.2.2", "America/Chicago")
	p1.CountryISO = "GR"
	st.noteSolve(groupObsOf(p1, &humanitySignals{PTR: i32(40), MV: f64(900)}, now))
	// people-like by touch
	st.noteSolve(groupObsOf(farmSolve("192.0.2.3", "America/Chicago"), &humanitySignals{TCH: i32(3)}, now))
	// people-like by path
	p3 := farmSolve("192.0.2.4", "America/Chicago")
	p3.URI = "/contact"
	st.noteSolve(groupObsOf(p3, nil, now))
	// a solve with an unknown key never creates one
	st.noteSolve(groupObsOf(farmSolve("192.0.2.5", "Europe/Athens"), nil, now))
	g := st.List(now, 0)
	if len(g) != 1 || st.Candidates() != 0 {
		t.Fatalf("groups %d candidates %d", len(g), st.Candidates())
	}
	if g[0].PeopleLike.Clients != 3 || g[0].FarmThrough.Clients != 1 || g[0].FarmThrough.ByGrain[v2GrainUnsolicited] != 1 {
		t.Fatalf("sides: people %+v farm %+v", g[0].PeopleLike, g[0].FarmThrough)
	}
}

func TestChallengeGroups_TTLAndCaps(t *testing.T) {
	st := newChallengeGroupStore()
	t0 := time.Now().UTC().Add(-48 * time.Hour)
	for i := 0; i < 25; i++ {
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago"), nil, t0))
	}
	if g := st.List(t0.Add(23*time.Hour), 0); len(g) != 1 {
		t.Fatalf("live within the TTL: %d", len(g))
	}
	if g := st.List(t0.Add(25*time.Hour), 0); len(g) != 0 || st.Candidates() != 0 {
		t.Fatalf("expired: %d groups %d candidates", len(g), st.Candidates())
	}
	// members are capped, the rest counted
	now := time.Now().UTC()
	for i := 0; i < groupMaxMembers+10; i++ {
		ip := fmt.Sprintf("10.%d.%d.1", i/256, i%256)
		st.noteReject(groupObsOf(farmSolve(ip, "America/Chicago"), nil, now))
	}
	g := st.List(now, 0)
	if len(g) != 1 || g[0].Clients != groupMaxMembers+10 || !g[0].ClientsCapped {
		t.Fatalf("caps: %+v", g)
	}
	full, ok := st.Get(g[0].ID, now)
	if !ok || len(full.Members) != groupMaxMembers {
		t.Fatalf("members kept: %d", len(full.Members))
	}
}

// One network opens at most groupNewKeysPerNet keys an hour (a client field
// rotated per reject opens a key each time).
func TestChallengeGroups_NewKeysPerNet(t *testing.T) {
	st := newChallengeGroupStore()
	now := time.Now().UTC()
	for i := 0; i < 100; i++ {
		s := farmSolve("203.0.113.1", "Asia/Tokyo")
		s.Scr = fmt.Sprintf("%dx1", i)
		st.noteReject(groupObsOf(s, nil, now))
	}
	if len(st.keys) != groupNewKeysPerNet {
		t.Fatalf("one network opened %d keys", len(st.keys))
	}
	st.noteReject(groupObsOf(farmSolve("203.0.113.1", "Asia/Tokyo"), nil, now.Add(61*time.Minute)))
	if len(st.keys) != groupNewKeysPerNet+1 {
		t.Fatalf("the cap must reset after an hour: %d", len(st.keys))
	}
}

// A full store evicts the key with the fewest networks first: a flood of
// one-network keys never pushes out a real farm still under the bar, nor a
// group.
func TestChallengeGroups_KeyCapEviction(t *testing.T) {
	st := newChallengeGroupStore()
	now := time.Now().UTC()
	for i := 0; i < 25; i++ { // a group
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago"), nil, now))
	}
	for i := 0; i < 19; i++ { // a real farm just under the bar: 19 networks
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("192.0.%d.7", i), "Europe/Berlin"), nil, now))
	}
	for i := 0; i < groupMaxKeys+50; i++ { // the flood: one key per reject, many networks
		s := farmSolve(fmt.Sprintf("10.%d.%d.1", i/256, i%256), "Asia/Tokyo")
		s.Scr = fmt.Sprintf("%dx1", i)
		st.noteReject(groupObsOf(s, nil, now.Add(time.Duration(i)*time.Millisecond)))
	}
	if len(st.keys) != groupMaxKeys {
		t.Fatalf("keys %d", len(st.keys))
	}
	st.noteReject(groupObsOf(farmSolve("192.0.99.7", "Europe/Berlin"), nil, now.Add(time.Hour)))
	if g := st.List(now.Add(time.Hour), 0); len(g) != 2 {
		t.Fatalf("the group or the near-group was evicted by the flood: %d groups", len(g))
	}
}

func TestChallengeGroups_SaveLoad(t *testing.T) {
	st := newChallengeGroupStore()
	now := time.Now().UTC()
	for i := 0; i < 25; i++ {
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago"), nil, now))
	}
	p := filepath.Join(t.TempDir(), "challenge_groups.json")
	if err := st.saveTo(p, now); err != nil {
		t.Fatal(err)
	}
	st2 := newChallengeGroupStore()
	if n, err := st2.loadFrom(p, now); err != nil || n != 1 {
		t.Fatalf("load: %d %v", n, err)
	}
	a, b := st.List(now, 0), st2.List(now, 0)
	if len(b) != 1 || a[0].ID != b[0].ID || b[0].Rejects != 25 || b[0].Nets != 25 {
		t.Fatalf("restored: %+v", b)
	}
	// past the TTL nothing is restored; a missing file is empty
	st3 := newChallengeGroupStore()
	if n, _ := st3.loadFrom(p, now.Add(25*time.Hour)); n != 0 {
		t.Fatalf("restored past the TTL: %d", n)
	}
	if n, err := newChallengeGroupStore().loadFrom(filepath.Join(t.TempDir(), "none.json"), now); n != 0 || err != nil {
		t.Fatalf("missing file: %d %v", n, err)
	}
}

func TestPathFamily(t *testing.T) {
	for in, want := range map[string]string{
		"/3338-zeno?q=x":         "/3338-zeno?q",
		"/3338-zeno?order=1&q=x": "/3338-zeno?order,q",
		"/index.php/a/b":         "/index.php/..",
		"/":                      "/",
		"":                       "-",
		"/product-category?filter_size=1&filter_color=2": "/product-category?filter_color,filter_size",
	} {
		if got := pathFamily(in); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
}

// A corrupt snapshot never panics the verify path, an oversized one is
// refused, and a killed save's temp files are removed at start.
func TestChallengeGroups_LoadHardening(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "challenge_groups.json")
	now := time.Now().UTC()
	st := newChallengeGroupStore()
	for i := 0; i < 25; i++ {
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago"), nil, now))
	}
	if err := st.saveTo(p, now); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	var snap groupSnapshot
	_ = json.Unmarshal(b, &snap)
	snap.Entries[0].Members["x"] = nil
	snap.Entries[0].Solvers = map[string]*groupSolver{"y": nil}
	snap.Entries = append(snap.Entries, nil)
	b, _ = json.Marshal(snap)
	_ = os.WriteFile(p, b, 0o600)
	st2 := newChallengeGroupStore()
	if n, err := st2.loadFrom(p, now); err != nil || n != 1 {
		t.Fatalf("load: %d %v", n, err)
	}
	g := st2.List(now, 0) // view() over the loaded solvers
	if len(g) != 1 {
		t.Fatalf("groups %d", len(g))
	}
	for i := 0; i < groupMaxMembers+5; i++ { // evictOldestMember over the loaded members
		st2.noteReject(groupObsOf(farmSolve(fmt.Sprintf("10.9.%d.%d", i/256, i%256), "America/Chicago"), nil, now))
	}
	_ = os.WriteFile(p, make([]byte, groupSnapMaxBytes+1), 0o600)
	if _, err := newChallengeGroupStore().loadFrom(p, now); err == nil {
		t.Fatal("an oversized snapshot was loaded")
	}
	tmp := filepath.Join(dir, ".challenge_groups-123.json")
	_ = os.WriteFile(tmp, []byte("{}"), 0o600)
	prev := ChallengeGroupsPath
	ChallengeGroupsPath = filepath.Join(dir, "none.json")
	defer func() { ChallengeGroupsPath = prev }()
	if _, err := LoadChallengeGroups(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatal("a stale temp file was left")
	}
}

// The snapshot holds groups only, never candidates.
func TestChallengeGroups_SnapshotGroupsOnly(t *testing.T) {
	st := newChallengeGroupStore()
	now := time.Now().UTC()
	for i := 0; i < 25; i++ {
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago"), nil, now))
	}
	st.noteReject(groupObsOf(farmSolve("203.0.113.9", "Asia/Shanghai"), nil, now))
	p := filepath.Join(t.TempDir(), "g.json")
	if err := st.saveTo(p, now); err != nil {
		t.Fatal(err)
	}
	st2 := newChallengeGroupStore()
	if n, _ := st2.loadFrom(p, now); n != 1 || st2.Candidates() != 0 {
		t.Fatalf("restored %d, candidates %d", n, st2.Candidates())
	}
}
