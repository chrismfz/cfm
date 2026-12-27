package webdetector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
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
	if len(g) != 1 || g[0].Clients != groupMaxMembers || !g[0].ClientsCapped { // a floor, never an overcount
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
		"//3338-zeno?q=x":                    "/3338-zeno?q",
		"/3338-zeno?cfm_rt=abc&cfm_nc=1&q=x": "/3338-zeno?q",
		"/3338-zeno?cfm_nc=1":                "/3338-zeno",
		"/%CE%BA%CE%B1%CF%86%CE%AD":          "/καφέ",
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
	// a SYN saved in the older layout joins the one CFM writes now
	snap.Entries[0].Sets["tcpfp"] = map[string]int{"64240_2-4-8-1-3_1460_7": 5, "mstnw/64240/1460/7": 2, "-": 1}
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
	if tcp := g[0].Sets["tcpfp"]; len(tcp) != 2 || tcp[0].V != "mstnw/64240/1460/7" || tcp[0].N != 7 {
		t.Fatalf("SYNs: %+v", tcp)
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

// A farm spread over many path families: its solvers on any of the group's
// paths are the farm, not people; country decides nothing (a GR solver with
// no input on the group's path is farm-through).
func TestChallengeGroups_SpreadPathsAndCountry(t *testing.T) {
	st := newChallengeGroupStore()
	now := time.Now().UTC()
	for i := 0; i < 30; i++ {
		s := farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago")
		s.URI = fmt.Sprintf("/product-%d", i%10)
		st.noteReject(groupObsOf(s, nil, now))
	}
	for i := 0; i < 10; i++ {
		s := farmSolve(fmt.Sprintf("192.0.2.%d", i), "America/Chicago")
		s.URI = fmt.Sprintf("/product-%d", i)
		if i == 0 {
			s.CountryISO = "GR"
		}
		st.noteSolve(groupObsOf(s, &humanitySignals{PTR: i32(1), MV: f64(0)}, now))
	}
	g := st.List(now, 0)
	if len(g) != 1 || g[0].FarmThrough.Clients != 10 || g[0].PeopleLike.Clients != 0 {
		t.Fatalf("spread farm: people %+v farm %+v", g[0].PeopleLike, g[0].FarmThrough)
	}
}

// The network bar is exact (5 networks is a group, 4 is not), IPv6 clients
// group by /48 networks and a /64 is one client, and Get never returns a
// candidate.
func TestChallengeGroups_BarIPv6AndGet(t *testing.T) {
	st := newChallengeGroupStore()
	now := time.Now().UTC()
	for i := 0; i < 20; i++ { // 4 /48s, 20 rejects
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("2001:db8:%d::%d", i%4, i), "America/Chicago"), nil, now))
	}
	if g := st.List(now, 0); len(g) != 0 {
		t.Fatalf("4 networks made a group")
	}
	var id string
	for _, e := range st.keys {
		id = e.ID
	}
	if _, ok := st.Get(id, now); ok {
		t.Fatal("Get returned a candidate")
	}
	st.noteReject(groupObsOf(farmSolve("2001:db8:4::1", "America/Chicago"), nil, now))
	st.noteReject(groupObsOf(farmSolve("2001:db8:4::2", "America/Chicago"), nil, now)) // same /64: one client
	g := st.List(now, 0)
	if len(g) != 1 || g[0].Nets != 5 || g[0].Clients != 5 { // one /64 per /48 here
		t.Fatalf("5 networks: %+v", g)
	}
	full, ok := st.Get(id, now)
	if !ok || full.Members[0] == "" {
		t.Fatalf("Get: %v %+v", ok, full.Members)
	}
	if st.List(now, 1); len(st.List(now, 1)) != 1 {
		t.Fatal("limit")
	}
}

func TestChallengeGroups_DeviceAndUA(t *testing.T) {
	m := farmSolve("198.51.100.1", "Asia/Shanghai")
	m.UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) CriOS/131.0 Mobile/15E148"
	m.UAFamily, m.UAMajor = "Chrome", 131
	o := groupObsOf(m, nil, time.Now())
	if o.parts.Device != "m" || o.uaMajor != "Chrome/131" {
		t.Fatalf("device %q ua %q", o.parts.Device, o.uaMajor)
	}
	if o.parts.Tells != "sw_renderer,linux_sw" {
		t.Fatalf("no_input must leave the key: %q", o.parts.Tells)
	}
}

// The verify handler feeds the store: a ChallengeV2 reject opens a key, and
// a solve under a known key is filed as a solver.
func TestChallengeGroups_FedByVerify(t *testing.T) {
	prev := challengeGroups
	challengeGroups = newChallengeGroupStore()
	t.Cleanup(func() { challengeGroups = prev })
	base, capt := startVerifyServer(t)
	const (
		ip   = "203.0.113.19"
		host = "shop.example.com"
		ua   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	)
	MarkChallengeV2(ip, host)
	resp := postVerify(t, base, ip, host, ua, `{"v":1,"wd":true,"ptr":0,"tch":0,"key":0}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("want a reject, got %d", resp.StatusCode)
	}
	if n := len(challengeGroups.keys); n != 1 {
		t.Fatalf("the reject was not filed: %d keys", n)
	}
	resp = postVerify(t, base, ip, host, ua, `{"v":1,"wd":false,"ptr":7,"tch":0,"key":2}`)
	if resp.StatusCode == http.StatusForbidden {
		t.Fatal("clean solve refused")
	}
	solved, _ := capt.counts()
	if solved != 1 {
		t.Fatalf("solved %d", solved)
	}
	// open the clean solve's key, then a second clean solve is a solver
	challengeGroups.noteReject(groupObsOf(capt.solved[0], nil, time.Now().UTC()))
	resp = postVerify(t, base, ip, host, ua, `{"v":1,"wd":false,"ptr":7,"tch":0,"key":2}`)
	if resp.StatusCode == http.StatusForbidden {
		t.Fatal("second clean solve refused")
	}
	k, _ := groupKeyOf(capt.solved[0])
	if e := challengeGroups.keys[k]; e == nil || len(e.Solvers) != 1 {
		t.Fatalf("the solve was not filed under its key: %+v", e)
	}
}

// A solve with no path, or past a capped path set, is undetermined, never
// counted as the farm; a long host is cut; a candidate keeps small maps.
func TestChallengeGroups_UndeterminedAndCaps(t *testing.T) {
	st := newChallengeGroupStore()
	now := time.Now().UTC()
	for i := 0; i < 25; i++ {
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago"), nil, now))
	}
	s := farmSolve("192.0.2.9", "America/Chicago")
	s.URI = ""
	st.noteSolve(groupObsOf(s, nil, now))
	g := st.List(now, 0)
	if g[0].Undetermined.Clients != 1 || g[0].FarmThrough.Clients != 0 || g[0].PeopleLike.Clients != 0 {
		t.Fatalf("no path: %+v", g[0])
	}
	long := farmSolve("203.0.113.5", "Asia/Tokyo")
	long.Host = strings.Repeat("a", 5000)
	if o := groupObsOf(long, nil, now); len(o.host) != groupMaxHost {
		t.Fatalf("host not cut: %d", len(o.host))
	}
	// a candidate (one network) keeps at most groupCandMax members
	for i := 0; i < 100; i++ {
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("203.0.113.%d", i), "Asia/Tokyo"), nil, now))
	}
	for _, e := range st.keys {
		if !e.isGroup() && len(e.Members) > groupCandMax {
			t.Fatalf("candidate kept %d members", len(e.Members))
		}
	}
}

// The store-wide budget bounds members + solvers across every key; a key's
// eviction or expiry gives its share back; the solver parts say when capped.
func TestChallengeGroups_StoreBudget(t *testing.T) {
	prev := groupStoreBudget
	groupStoreBudget = 60
	t.Cleanup(func() { groupStoreBudget = prev })
	st := newChallengeGroupStore()
	now := time.Now().UTC()
	for i := 0; i < 50; i++ {
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago"), nil, now))
	}
	for i := 0; i < 50; i++ {
		st.noteReject(groupObsOf(farmSolve(fmt.Sprintf("192.0.%d.7", i), "Europe/Berlin"), nil, now))
	}
	for i := 0; i < 30; i++ {
		st.noteSolve(groupObsOf(farmSolve(fmt.Sprintf("203.0.%d.1", i), "America/Chicago"), nil, now))
	}
	total := 0
	for _, e := range st.keys {
		total += len(e.Members) + len(e.Solvers)
	}
	if total > groupStoreBudget || st.kept != total {
		t.Fatalf("budget: kept %d counted %d budget %d", st.kept, total, groupStoreBudget)
	}
	g := st.List(now, 0)
	capped := false
	for _, x := range g {
		capped = capped || x.SolversCapped || x.ClientsCapped
	}
	if !capped {
		t.Fatal("nothing says the counts are floors")
	}
	if n := st.List(now, 1); len(n) != 1 {
		t.Fatalf("limit: %d", len(n))
	}
	st.List(now.Add(25*time.Hour), 0) // everything expires
	if st.kept != 0 {
		t.Fatalf("expired keys kept %d", st.kept)
	}
}

// A group that rotates paths (more than groupPathsDiverse families): a
// solver without input on a new path is undetermined, never people-like.
func TestChallengeGroups_DiversePathsUndetermined(t *testing.T) {
	st := newChallengeGroupStore()
	now := time.Now().UTC()
	for i := 0; i < 40; i++ {
		s := farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago")
		s.URI = fmt.Sprintf("/slug-%d", i)
		st.noteReject(groupObsOf(s, nil, now))
	}
	s := farmSolve("192.0.2.77", "America/Chicago")
	s.URI = "/slug-new"
	st.noteSolve(groupObsOf(s, nil, now))
	g := st.List(now, 0)
	if g[0].Undetermined.Clients != 1 || g[0].PeopleLike.Clients != 0 {
		t.Fatalf("rotating paths: people %+v undetermined %+v", g[0].PeopleLike, g[0].Undetermined)
	}
}

// The rejects' stack: relay and SYN family mismatch over the rejects that
// carried them, tls_rtt without its TCP figure counted apart, both at once,
// and the SYN layouts as a set; no stack read at all leaves it out.
func TestChallengeGroups_Stack(t *testing.T) {
	st := newChallengeGroupStore()
	now := time.Date(2026, 12, 13, 22, 0, 0, 0, time.UTC)
	const linuxSYN = "mstnw/64240/1460/7/49/d"
	const winSYN = "mnwnns/64240/1460/8/119/d"
	win := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"
	add := func(i int, ua, rtt, tcp string) {
		s := farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago")
		s.UA, s.TLSRTT, s.TCPFP = ua, rtt, tcp
		st.noteReject(groupObsOf(s, nil, now))
	}
	for i := 0; i < 10; i++ { // a Windows UA from a Linux SYN through a relay
		add(i, win, "900000/60000/9000/0", linuxSYN)
	}
	for i := 10; i < 15; i++ { // the same UA, its own SYN, direct
		add(i, win, "20000/15000/3000/0", winSYN)
	}
	for i := 15; i < 18; i++ { // tls_rtt without the TCP figure, an unknown SYN family
		add(i, win, "900000/-/-/-", "mst/65535/1460/6/64/d")
	}
	for i := 18; i < 20; i++ { // nothing read (an older edge)
		add(i, win, "", "")
	}
	g := st.List(now, 0)
	if len(g) != 1 || g[0].Stack == nil {
		t.Fatalf("groups %+v", g)
	}
	want := GroupStack{
		Relay:    GroupShare{Pct: 66, N: 15}, // 10 of the 15 with a TCP figure
		RelayUnk: 3,
		SynMis:   GroupShare{Pct: 66, N: 15}, // the unknown family is not counted
		Joint:    GroupShare{Pct: 66, N: 15},
	}
	if *g[0].Stack != want {
		t.Fatalf("stack %+v, want %+v", *g[0].Stack, want)
	}
	tcp := g[0].Sets["tcpfp"]
	if len(tcp) == 0 || tcp[0].V != "mstnw/64240/1460/7" || tcp[0].N != 10 {
		t.Fatalf("tcpfp set %+v", tcp)
	}
	// a group none of whose rejects carried a stack reading shows none
	st2 := newChallengeGroupStore()
	for i := 0; i < 20; i++ {
		st2.noteReject(groupObsOf(farmSolve(fmt.Sprintf("198.51.%d.7", i), "America/Chicago"), nil, now))
	}
	if g2 := st2.List(now, 0); len(g2) != 1 || g2[0].Stack != nil {
		t.Fatalf("no stack read: %+v", g2)
	}
	// the counts survive a save / load; a hand-edited snapshot is clamped
	dir := t.TempDir()
	p := filepath.Join(dir, "g.json")
	if err := st.saveTo(p, now); err != nil {
		t.Fatal(err)
	}
	st3 := newChallengeGroupStore()
	if _, err := st3.loadFrom(p, now); err != nil {
		t.Fatal(err)
	}
	if g3 := st3.List(now, 0); len(g3) != 1 || g3[0].Stack == nil || *g3[0].Stack != want {
		t.Fatalf("after load: %+v", g3)
	}
	e := &groupEntry{Stack: groupStack{RelayKnown: 3, Relay: 9, SynKnown: -2, SynMis: 4, JointKnown: 1, Joint: 5}}
	sanitizeGroupEntry(e)
	if e.Stack != (groupStack{RelayKnown: 3, Relay: 3, JointKnown: 1, Joint: 1}) {
		t.Fatalf("sanitized %+v", e.Stack)
	}
}
