package webdetector

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/rand"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
)

// tClient is one browser client of a test crowd: its address, ASN (0 =
// unknown), country ("" = unknown) and UA string ("" = several / none).
type tClient struct {
	ip  string
	asn uint
	cc  string
	ua  string
}

// segShort builds a short window and a lookup from a crowd (one address
// per client, one request each unless repeated).
func segShort(cs []tClient) (*vhostShort, segLookup) {
	v := &vhostShort{ips: map[string]int{}, uaOn: true, ipUA: map[string]uint64{}, uaCounts: map[string]int{}}
	geo := map[string]tClient{}
	for _, c := range cs {
		v.ips[c.ip]++
		geo[c.ip] = c
		if c.ua != "" {
			v.ipUA[c.ip] = hash64(c.ua)
			v.uaCounts[c.ua]++
		} else {
			v.ipUA[c.ip] = 0
		}
	}
	v.req = len(cs)
	return v, func(ip string) (uint, string) { g := geo[ip]; return g.asn, g.cc }
}

func uaKey(ua string) string { return segUAKey(hash64(ua)) }

// mature gives a hand-built normal the weight of its runs on every kind it
// holds (a normal observed that many full runs, decay aside).
func mature(sn segNormalSnap) segNormalSnap {
	for k := 0; k < segKinds; k++ {
		if sn.Q[k] != nil {
			sn.W[k], sn.KindRuns[k] = float64(sn.Runs), sn.Runs
		}
	}
	return sn
}

func targetLine(t *testing.T, host, at, trigger string, armMin int, v *vhostShort, lookup segLookup, snap segNormalSnap) string {
	t.Helper()
	p := pickTargets(segTableFrom(v, lookup), snap)
	am := "-"
	if armMin >= 0 {
		am = fmt.Sprint(armMin)
	}
	return "host=" + host + " at=" + at + " trigger=" + trigger + " arm_min=" + am + " " + p.fields() + " ua=" + targetUA(v, p)
}

func ipN(prefix string, i int) string { return fmt.Sprintf("%s.%d.%d", prefix, i/250, i%250+1) }

// 1. The table: bot-UA addresses out, an IPv6 /64 one client (attributes
// from its busiest address), unknown ASN / country / UA never a key, and
// the UA kind unmeasured without ipsUniqUA.
func TestSegTableFrom(t *testing.T) {
	v := &vhostShort{
		ips: map[string]int{
			"192.0.2.1":       3,
			"192.0.2.2":       1,
			"198.51.100.9":    9, // bot UA
			"2001:db8:1:1::1": 1,
			"2001:db8:1:1::2": 5, // the /64's busiest
			"203.0.113.7":     2, // several UAs
		},
		botIPs: map[string]struct{}{"198.51.100.9": {}},
		uaOn:   true,
		ipUA: map[string]uint64{
			"192.0.2.1": hash64("ua-a"), "192.0.2.2": hash64("ua-a"),
			"2001:db8:1:1::1": hash64("ua-x"), "2001:db8:1:1::2": hash64("ua-b"),
			"203.0.113.7": 0, "198.51.100.9": hash64("googlebot"),
		},
	}
	geo := map[string]struct {
		asn uint
		cc  string
	}{
		"192.0.2.1": {6799, "gr"}, "192.0.2.2": {0, ""}, "2001:db8:1:1::2": {3329, "GR"},
		"2001:db8:1:1::1": {9999, "US"}, "203.0.113.7": {6799, "X1"},
	}
	lookup := func(ip string) (uint, string) { g := geo[ip]; return g.asn, g.cc }
	tb := segTableFrom(v, lookup)
	if tb.n != 4 || tb.all != 4 {
		t.Fatalf("clients %d/%d, want 4/4 (bot out, the /64 one)", tb.n, tb.all)
	}
	if got := len(tb.members[segKindASN]["AS6799"]); got != 2 {
		t.Fatalf("AS6799 clients %d, want 2", got)
	}
	if _, ok := tb.members[segKindASN]["AS9999"]; ok {
		t.Fatal("the /64's attributes come from its busiest address")
	}
	if _, ok := tb.members[segKindASN]["AS0"]; ok || len(tb.members[segKindASN]) != 2 {
		t.Fatalf("unknown ASN is not a key: %v", tb.members[segKindASN])
	}
	if len(tb.members[segKindCC]) != 1 || len(tb.members[segKindCC]["GR"]) != 2 {
		t.Fatalf("cc: %v (lower case read upper, unknown / malformed out)", tb.members[segKindCC])
	}
	if len(tb.members[segKindUA][uaKey("ua-a")]) != 2 || len(tb.members[segKindUA][uaKey("ua-b")]) != 1 || len(tb.members[segKindUA]) != 2 {
		t.Fatalf("ua: %v (several UAs: no key)", tb.members[segKindUA])
	}
	if len(tb.members[segKindNet]["2001:db8:1::/48"]) != 1 || len(tb.members[segKindNet]["192.0.2.0/24"]) != 2 {
		t.Fatalf("net: %v", tb.members[segKindNet])
	}
	// No ipsUniqUA kept (CHALLENGE_UNIQUA_MIN = 0): the UA kind reads "-".
	v.uaOn, v.ipUA = false, nil
	tb = segTableFrom(v, lookup)
	if tb.measured[segKindUA] || len(tb.members[segKindUA]) != 0 {
		t.Fatal("UA kind measured without ipsUniqUA")
	}
	p := pickTargets(tb, segNormalSnap{})
	for _, x := range p.top {
		if x.kind == segKindUA {
			t.Fatalf("a ua token without ipsUniqUA: %v", p.top)
		}
	}
	if got := targetUA(v, p); got != "-" {
		t.Fatalf("ua= %q, want -", got)
	}
	// No enricher: ASN and country unmeasured.
	tb = segTableFrom(v, nil)
	if tb.measured[segKindASN] || tb.measured[segKindCC] || !tb.measured[segKindNet] {
		t.Fatalf("measured %v", tb.measured)
	}
}

// 2. www.ekalogeropoulos.gr (2026-12-06): the browsing crowd 96 % AS55967
// against a normal of 1 %, its people Greek: one ASN segment covers it.
func TestPickTargets_OneASNFarm(t *testing.T) {
	var cs []tClient
	for i := 0; i < 192; i++ {
		cs = append(cs, tClient{ip: ipN("180.76", i), asn: 55967, cc: "CN"})
	}
	for i := 0; i < 8; i++ {
		cs = append(cs, tClient{ip: ipN("5.55", i*251), asn: 6799, cc: "GR"})
	}
	v, lookup := segShort(cs)
	snap := mature(segNormalSnap{Runs: 300,
		Q: [segKinds]map[string]float64{
			segKindASN: {"AS6799": 0.6, "AS3329": 0.2, "AS55967": 0.01},
			segKindNet: {"5.55.0.0/24": 0.05},
			segKindCC:  {"GR": 0.9, "CN": 0.01},
		},
		Other: [segKinds]float64{segKindASN: 0.1, segKindNet: 0.85, segKindCC: 0.05},
	})
	p := pickTargets(segTableFrom(v, lookup), snap)
	if segTokens(p.segs) != "asn:AS55967:96:96" || p.cover < 80 || p.fallback != "-" || p.why != "-" {
		t.Fatalf("pick: %s", p.fields())
	}
}

// 3. mydigit.gr (2026-12-07): a farm with one UA and two ASNs (RCN, Cox),
// all from one country. The narrow kinds are tried first, so the UA / ASN
// picks name it, not its country.
func mydigitCrowd(farmCC string, xN int) []tClient {
	var cs []tClient
	for i := 0; i < 160; i++ {
		c := tClient{ip: fmt.Sprintf("24.%d.%d.1", i/250, i%250), cc: farmCC, asn: 6079} // RCN, one /24 each
		if i >= 90 {
			c.asn = 22773 // Cox
		}
		if i < xN {
			c.ua = "mozilla/5.0 (windows nt 10.0; win64; x64) farm/1"
		} else {
			c.ua = fmt.Sprintf("mozilla/5.0 rotating/%d", i)
		}
		cs = append(cs, c)
	}
	for i := 0; i < 40; i++ {
		c := tClient{ip: ipN("79.0", i*251), asn: 6799, cc: "GR"}
		if i >= 25 {
			c.asn = 3329
		}
		if i < 20 {
			c.ua = "mozilla/5.0 (iphone) people"
		}
		cs = append(cs, c)
	}
	return cs
}

func mydigitNormal() segNormalSnap {
	return mature(segNormalSnap{Runs: 200,
		Q: [segKinds]map[string]float64{
			segKindASN: {"AS6799": 0.5, "AS3329": 0.3},
			segKindNet: {"79.0.0.0/24": 0.05},
			segKindUA:  {uaKey("mozilla/5.0 (iphone) people"): 0.3},
			segKindCC:  {"GR": 0.9},
		},
		Other: [segKinds]float64{segKindASN: 0.1, segKindNet: 0.9, segKindUA: 0.4, segKindCC: 0.05},
	})
}

func TestPickTargets_UAAndASNs(t *testing.T) {
	const farmUA = "mozilla/5.0 (windows nt 10.0; win64; x64) farm/1"
	// The real shape: one UA on 75 % of the clients, all US. The UA alone
	// covers it; the country (80 %, the largest share) is not named.
	v, lookup := segShort(mydigitCrowd("US", 150))
	p := pickTargets(segTableFrom(v, lookup), mydigitNormal())
	want := "segs=ua:" + uaKey(farmUA) + ":75:75 cover=100 excess=75 fallback=- why=-"
	if !strings.Contains(p.fields(), want) {
		t.Fatalf("pick: %s\nwant: %s", p.fields(), want)
	}
	if ua := targetUA(v, p); ua != url.QueryEscape(farmUA) {
		t.Fatalf("ua= %q", ua)
	}
	// The UA on 50 %: the first ASN is all inside it (skipped), the second
	// adds the rest and the picks stop past 80 %, still before the country.
	v, lookup = segShort(mydigitCrowd("US", 100))
	p = pickTargets(segTableFrom(v, lookup), mydigitNormal())
	want = "segs=ua:" + uaKey(farmUA) + ":50:50,asn:AS22773:35:35 cover=100 excess=75 fallback=- why=-"
	if !strings.Contains(p.fields(), want) {
		t.Fatalf("pick: %s\nwant: %s", p.fields(), want)
	}
}

// 3b. Only the country reaches the cover: it is picked, as the last pick
// after the narrow ones that fall short (or alone with none).
func TestPickTargets_CountryOnlyWhenNarrowFallShort(t *testing.T) {
	crowd := func(oneASN int) []tClient {
		var cs []tClient
		for i := 0; i < 160; i++ {
			c := tClient{ip: fmt.Sprintf("24.%d.%d.1", i/250, i%250), cc: "US", asn: uint(64600 + i%32),
				ua: fmt.Sprintf("mozilla/5.0 rotating/%d", i)}
			if i < oneASN {
				c.asn = 64500
			}
			cs = append(cs, c)
		}
		for i := 0; i < 40; i++ {
			cs = append(cs, tClient{ip: ipN("79.0", i*251), asn: 6799, cc: "GR"})
		}
		return cs
	}
	v, lookup := segShort(crowd(0))
	p := pickTargets(segTableFrom(v, lookup), mydigitNormal())
	if segTokens(p.segs) != "cc:US:80:80" || p.cover != 100 || p.why != "-" {
		t.Fatalf("country alone: %s", p.fields())
	}
	v, lookup = segShort(crowd(60))
	p = pickTargets(segTableFrom(v, lookup), mydigitNormal())
	if segTokens(p.segs) != "asn:AS64500:30:30,cc:US:80:80" || p.cover != 100 || p.why != "-" {
		t.Fatalf("narrow first, country last: %s", p.fields())
	}
}

// 4. A farm spread over many ASNs, nets and countries leaves no segment of
// 25 %: no_set, the whole vhost.
func TestPickTargets_SpreadFarm(t *testing.T) {
	var cs []tClient
	ccs := []string{"US", "BR", "CO", "VN", "IN", "ID", "MX", "TR", "PK", "EG", "NG", "PH", "TH", "AR", "PE"}
	for i := 0; i < 150; i++ {
		cs = append(cs, tClient{ip: ipN(fmt.Sprintf("%d.0", 100+i%30), i), asn: uint(60000 + i%30), cc: ccs[i%len(ccs)],
			ua: fmt.Sprintf("mozilla/5.0 spread/%d", i)})
	}
	for i := 0; i < 50; i++ {
		cs = append(cs, tClient{ip: ipN("5.55", i*251), asn: 6799, cc: "GR"})
	}
	v, lookup := segShort(cs)
	p := pickTargets(segTableFrom(v, lookup), mature(segNormalSnap{Runs: 50,
		Q:     [segKinds]map[string]float64{segKindASN: {"AS6799": 0.6}, segKindNet: {}, segKindUA: {}, segKindCC: {"GR": 0.9}},
		Other: [segKinds]float64{segKindASN: 0.3, segKindNet: 0.9, segKindUA: 0.5, segKindCC: 0.05}}))
	if p.why != "no_set" || p.fallback != "vhost" || len(p.segs) != 0 || p.cover != -1 {
		t.Fatalf("spread farm: %s", p.fields())
	}
}

// peopleCrowd draws one run of a site's people: a few Greek ISPs, each over
// a few /24s, a Zipf-like UA mix with a third unknown.
func peopleCrowd(r *rand.Rand, n int) []tClient {
	asns := []uint{6799, 3329, 1241, 25472, 12361}
	aw := []float64{0.45, 0.25, 0.15, 0.10, 0.05}
	pick := func(w []float64) int {
		x := r.Float64()
		for i, p := range w {
			if x < p {
				return i
			}
			x -= p
		}
		return len(w) - 1
	}
	uaw := make([]float64, 20)
	tot := 0.0
	for i := range uaw {
		uaw[i] = 1 / float64(i+1)
		tot += uaw[i]
	}
	for i := range uaw {
		uaw[i] /= tot
	}
	netw := []float64{0.4, 0.25, 0.15, 0.1, 0.1}
	seen := map[string]bool{}
	var cs []tClient
	for len(cs) < n {
		a := pick(aw)
		ip := fmt.Sprintf("%d.%d.%d.%d", 80+a, pick(netw), 0, 1+r.Intn(250))
		if seen[ip] {
			continue
		}
		seen[ip] = true
		cc := "GR"
		if x := r.Float64(); x > 0.97 {
			cc = "DE"
		} else if x > 0.92 {
			cc = "CY"
		}
		c := tClient{ip: ip, asn: asns[a], cc: cc}
		if r.Float64() > 0.33 {
			c.ua = fmt.Sprintf("mozilla/5.0 people/%d", pick(uaw))
		}
		cs = append(cs, c)
	}
	return cs
}

// 5. People shaped like their normal: no shift.
// 6. Under segNormalReadyWeight of normal: no_normal, lift "-", top printed.
func TestPickTargets_NoShiftAndNoNormal(t *testing.T) {
	s := newSegNormalStore()
	r := rand.New(rand.NewSource(1))
	at := time.Unix(1_800_000_000, 0)
	for i := 0; i < 5; i++ {
		v, lookup := segShort(peopleCrowd(r, 200))
		if !s.observe("people.gr", segTableFrom(v, lookup), at.Add(time.Duration(i)*5*time.Minute)) {
			t.Fatal("observe refused")
		}
	}
	v, lookup := segShort(peopleCrowd(r, 200))
	p := pickTargets(segTableFrom(v, lookup), s.snapshot("people.gr"))
	f := p.fields()
	if p.why != "no_normal" || p.fallback != "vhost" || !strings.Contains(f, " normal=5 ") || !strings.Contains(f, " excess=- ") {
		t.Fatalf("no_normal: %s", f)
	}
	if len(p.top) != 4 || !strings.HasPrefix(segTokens(p.top), "asn:AS6799:") {
		t.Fatalf("top: %s", f)
	}
	for _, x := range p.top {
		if x.lift != -1 {
			t.Fatalf("a lift without a normal: %s", f)
		}
	}
	for i := 5; i < 40; i++ {
		v, lookup := segShort(peopleCrowd(r, 200))
		s.observe("people.gr", segTableFrom(v, lookup), at.Add(time.Duration(i)*5*time.Minute))
	}
	// A crowd drawn from its normal: no segment, the whole vhost. Its
	// excess is sampling noise: on 200 clients a kind of ~25 keys (the
	// /24s, the UAs) reads 8-16 % by itself (measured on this generator),
	// so such a crowd reads no_shift or no_set: both mean "no segment".
	for i := 0; i < 5; i++ {
		v, lookup = segShort(peopleCrowd(r, 200))
		p = pickTargets(segTableFrom(v, lookup), s.snapshot("people.gr"))
		if (p.why != "no_shift" && p.why != "no_set") || p.fallback != "vhost" || len(p.segs) != 0 || p.excess >= 20 {
			t.Fatalf("people like their normal: %s", p.fields())
		}
	}
	// The same crowd every run: no excess at all, no_shift.
	same, lookup := segShort(peopleCrowd(r, 200))
	tb := segTableFrom(same, lookup)
	// 13 runs: 12 of effective weight once the 24 h decay is counted.
	for i := 0; i < 13; i++ {
		s.observe("same.gr", tb, at.Add(time.Duration(i)*5*time.Minute))
	}
	p = pickTargets(tb, s.snapshot("same.gr"))
	if p.why != "no_shift" || p.fallback != "vhost" || p.excess != 0 || !strings.Contains(p.fields(), " normal=13 ") {
		t.Fatalf("the crowd its normal is: %s", p.fields())
	}
	for _, x := range p.top {
		if x.lift != 1 {
			t.Fatalf("lift of the normal's own crowd: %s", p.fields())
		}
	}
}

// 7. Under targetMinClients clients: few_clients.
func TestPickTargets_FewClients(t *testing.T) {
	var cs []tClient
	for i := 0; i < 19; i++ {
		cs = append(cs, tClient{ip: ipN("180.76", i), asn: 55967, cc: "CN"})
	}
	v, lookup := segShort(cs)
	p := pickTargets(segTableFrom(v, lookup), mature(segNormalSnap{Runs: 100}))
	if p.why != "few_clients" || p.fallback != "vhost" || !strings.Contains(p.fields(), "clients=19/19 ") {
		t.Fatalf("few clients: %s", p.fields())
	}
}

// 8. Doctrine: the selection reads no datacenter list (a datacenter ASN and
// an eyeball ASN in the same place read the same) and no country by name (a
// GR segment with lift 3+ is picked exactly like a CN one).
func TestPickTargets_Doctrine(t *testing.T) {
	if !IsDatacenter(16509, "AMAZON-02") || IsDatacenter(6799, "OTENET-GR") {
		t.Fatal("fixture: AS16509 must be a datacenter ASN, AS6799 not")
	}
	crowd := func(asn uint, cc string) string {
		var cs []tClient
		for i := 0; i < 120; i++ {
			c := tClient{ip: ipN("10.1", i), asn: asn, cc: cc}
			if asn == 0 { // spread: one ASN and one /24 each, the country the only segment
				c.ip, c.asn = fmt.Sprintf("10.0.%d.1", i), uint(64600+i)
			}
			cs = append(cs, c)
		}
		for i := 0; i < 80; i++ {
			cs = append(cs, tClient{ip: ipN("10.2", i*251), asn: 1, cc: "ZZ"})
		}
		v, lookup := segShort(cs)
		snap := mature(segNormalSnap{Runs: 100,
			Q:     [segKinds]map[string]float64{segKindASN: {"AS1": 0.9}, segKindNet: {}, segKindCC: {"ZZ": 0.9}},
			Other: [segKinds]float64{segKindASN: 0.05, segKindNet: 0.95, segKindCC: 0.05}})
		f := pickTargets(segTableFrom(v, lookup), snap).fields()
		if asn != 0 {
			f = strings.ReplaceAll(f, fmt.Sprintf("AS%d", asn), "AS<n>")
		}
		return strings.ReplaceAll(f, ":"+cc+":", ":<cc>:")
	}
	if a, b := crowd(16509, "CN"), crowd(6799, "CN"); a != b {
		t.Fatalf("datacenter read differently:\n%s\n%s", a, b)
	}
	gr, cn := crowd(6799, "GR"), crowd(6799, "CN")
	if gr != cn || !strings.Contains(gr, "segs=asn:AS<n>:60:60 ") {
		t.Fatalf("GR picked unlike CN:\n%s\n%s", gr, cn)
	}
	// The country the only way to cover: a GR segment is picked exactly
	// like a CN one.
	gr, cn = crowd(0, "GR"), crowd(0, "CN")
	if gr != cn || !strings.Contains(gr, "segs=cc:<cc>:60:60 ") || !strings.Contains(gr, " fallback=- why=- ") {
		t.Fatalf("country-only GR picked unlike CN:\n%s\n%s", gr, cn)
	}
}

// The doctrine in the source: the would_target code and shift= (its
// population reading of the same table) call no IsDatacenter and hold no
// country code literal.
func TestWouldTarget_DoctrineSource(t *testing.T) {
	for _, file := range []string{"abuse_shadow_vhost_target.go", "abuse_shadow_vhost_shift.go"} {
		fs := token.NewFileSet()
		f, err := parser.ParseFile(fs, filepath.Join(".", file), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		// Two upper-case letters is a country code; "AS" is the ASN key's
		// prefix ("AS<n>"), the one such literal allowed.
		cc := regexp.MustCompile(`^"[A-Z]{2}"$`)
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Ident:
				if x.Name == "IsDatacenter" || x.Name == "dcAllPct" || x.Name == "dcFraction" {
					t.Errorf("%s: no datacenter list may be read (%s)", fs.Position(x.Pos()), x.Name)
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING && cc.MatchString(x.Value) && x.Value != `"AS"` {
					t.Errorf("%s: a country-shaped literal %s", fs.Position(x.Pos()), x.Value)
				}
			}
			return true
		})
	}
}

// 9. The redundant skip and the 3-segment cap: four disjoint ASNs of 25 %
// each over an empty normal; three picks reach 75 % and stop: no_set.
func TestPickTargets_RedundantAndCap(t *testing.T) {
	var cs []tClient
	for i := 0; i < 200; i++ {
		cs = append(cs, tClient{ip: ipN(fmt.Sprintf("10.%d", i/50), i), asn: uint(64500 + i/50), cc: "ZZ"})
	}
	v, lookup := segShort(cs)
	p := pickTargets(segTableFrom(v, lookup), mature(segNormalSnap{Runs: 100,
		Q: [segKinds]map[string]float64{segKindASN: {"AS1": 1}}}))
	if p.why != "no_set" || p.cover != 75 || len(p.segs) != 0 || p.excess != 100 {
		t.Fatalf("cap: %s", p.fields())
	}
	// The same four groups as /24s too, under a net normal: a /24 wholly
	// inside a picked ASN is skipped, so the picks stay three ASNs.
	p = pickTargets(segTableFrom(v, lookup), mature(segNormalSnap{Runs: 100,
		Q: [segKinds]map[string]float64{segKindASN: {"AS1": 1}, segKindNet: {"10.200.0.0/24": 1}}}))
	if p.why != "no_set" || p.cover != 75 {
		t.Fatalf("redundant: %s", p.fields())
	}
}

// 10. The normal store: decay, the key cap, the host LRU, the stale prune,
// touch, no feed from an empty table, and the snapshot API.
func TestSegNormals(t *testing.T) {
	s := newSegNormalStore()
	t0 := time.Unix(1_800_000_000, 0)
	one := func(key string) *segTable {
		tb := &segTable{n: targetMinClients}
		for k := range tb.members {
			tb.members[k] = map[string][]int{}
		}
		tb.measured[segKindASN] = true
		for i := 0; i < targetMinClients; i++ {
			tb.members[segKindASN][key] = append(tb.members[segKindASN][key], i)
		}
		return tb
	}
	s.observe("a.gr", one("AS1"), t0)
	s.observe("a.gr", one("AS2"), t0.Add(segNormalHalfLife))
	sn := s.snapshot("a.gr")
	if sn.Runs != 2 || fmt.Sprintf("%.4f/%.4f", sn.Q[segKindASN]["AS1"], sn.Q[segKindASN]["AS2"]) != "0.3333/0.6667" {
		t.Fatalf("decay: %+v", sn)
	}
	if sn.Q[segKindCC] != nil {
		t.Fatal("an unmeasured kind has no normal")
	}
	sn.Q[segKindASN]["AS1"] = 9 // a copy
	if s.snapshot("a.gr").Q[segKindASN]["AS1"] > 1 {
		t.Fatal("snapshot is not a copy")
	}
	// Key cap: 60 keys of equal share, the 48 kept, the rest in "other".
	tb := &segTable{n: 60}
	for k := range tb.members {
		tb.members[k] = map[string][]int{}
	}
	tb.measured[segKindNet] = true
	for i := 0; i < 60; i++ {
		tb.members[segKindNet][fmt.Sprintf("10.0.%d.0/24", i)] = []int{i}
	}
	s.observe("cap.gr", tb, t0)
	sn = s.snapshot("cap.gr")
	if len(sn.Q[segKindNet]) != segNormalMaxKeys || fmt.Sprintf("%.2f", sn.Other[segKindNet]) != "0.20" {
		t.Fatalf("key cap: %d keys, other %.3f", len(sn.Q[segKindNet]), sn.Other[segKindNet])
	}
	// No feed from an empty or nil table, nor under segNormalMinFeed clients.
	four := &segTable{n: segNormalMinFeed - 1}
	four.measured[segKindNet] = true
	four.members[segKindNet] = map[string][]int{"10.0.0.0/24": {0, 1, 2, 3}}
	if s.observe("empty.gr", &segTable{}, t0) || s.observe("empty.gr", nil, t0) || s.observe("empty.gr", four, t0) ||
		s.snapshot("empty.gr").Runs != 0 {
		t.Fatal("fed from an empty or too small table")
	}
	// Touch keeps an armed host; the stale ones go; touch makes no normal.
	s.touch("new.gr", t0)
	s.touch("a.gr", t0.Add(70*time.Hour))
	s.prune(t0.Add(80 * time.Hour))
	if s.snapshot("a.gr").Runs != 2 || s.snapshot("cap.gr").Runs != 0 || s.snapshot("new.gr").Runs != 0 {
		t.Fatalf("prune/touch: a=%d cap=%d", s.snapshot("a.gr").Runs, s.snapshot("cap.gr").Runs)
	}
	// Host LRU: at the cap the least recently updated host goes.
	s = newSegNormalStore()
	for i := 0; i < segNormalMaxHosts; i++ {
		s.observe(fmt.Sprintf("h%04d.gr", i), one("AS1"), t0.Add(time.Duration(i)*time.Second))
	}
	s.touch("h0000.gr", t0.Add(time.Hour)) // armed: kept alive
	s.observe("next.gr", one("AS1"), t0.Add(2*time.Hour))
	if len(s.hosts) != segNormalMaxHosts || s.snapshot("h0000.gr").Runs != 1 || s.snapshot("h0001.gr").Runs != 0 || s.snapshot("next.gr").Runs != 1 {
		t.Fatalf("LRU: %d hosts, h0000=%d h0001=%d", len(s.hosts), s.snapshot("h0000.gr").Runs, s.snapshot("h0001.gr").Runs)
	}
}

// 11. The run: a quiet unarmed crowd feeds the normal; an anomalous or
// armed one only touches it; run lines only for chal=auto, at most
// targetMaxRunLines a run, none with CHALLENGE_LOG off; the trigger and
// arm_min from the row's OWN ledger arm.
func TestWouldTarget_Run(t *testing.T) {
	segNormals.reset()
	vhostArms.reset()
	t.Cleanup(segNormals.reset)
	t.Cleanup(vhostArms.reset)
	var lines []string
	orig := wouldTargetLog
	wouldTargetLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { wouldTargetLog = orig })
	now := time.Unix(1_800_000_000, 0)
	var cs []tClient
	for i := 0; i < 30; i++ {
		cs = append(cs, tClient{ip: ipN("10.9", i)})
	}
	v, _ := segShort(cs)
	e := &Engine{cfg: Config{ChallengeLog: true, AbuseShadow: true}}
	n := 0
	e.targetRun("quiet.gr", "none", nil, v, nil, &n, now)
	e.targetRun("quiet.gr", "none", []string{tellBots}, v, nil, &n, now.Add(5*time.Minute))
	e.targetRun("quiet.gr", "none", []string{tellOneshot, tellUATop}, v, nil, &n, now.Add(10*time.Minute))
	e.targetRun("quiet.gr", "manual", nil, v, nil, &n, now.Add(15*time.Minute))
	e.targetRun("quiet.gr", "auto", nil, v, nil, &n, now.Add(20*time.Minute))
	if got := segNormals.snapshot("quiet.gr").Runs; got != 2 {
		t.Fatalf("fed %d runs, want 2 (quiet, bots only)", got)
	}
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "[challenge][vhost] action=would_target host=quiet.gr at=run trigger=- arm_min=- clients=30/30 normal=2 ") {
		t.Fatalf("run lines: %v", lines)
	}
	// The row's own arm: trigger and arm_min; a www. row does not inherit.
	vhostArms.openArm("shop.gr", "uniqip_on", SuspiciousRow{}, 25*time.Minute, 1, now)
	lines = nil
	e.targetRun("shop.gr", "auto", nil, v, nil, &n, now.Add(7*time.Minute))
	e.targetRun("www.shop.gr", "auto", nil, v, nil, &n, now.Add(7*time.Minute))
	if len(lines) != 2 || !strings.Contains(lines[0], " trigger=uniqip_on arm_min=7 ") || !strings.Contains(lines[1], "host=www.shop.gr at=run trigger=- arm_min=- ") {
		t.Fatalf("arm fields: %v", lines)
	}
	// A www. host under its apex's arm reads chal=none: still not fed.
	e.targetRun("www.shop.gr", "none", nil, v, nil, &n, now.Add(8*time.Minute))
	if segNormals.snapshot("www.shop.gr").Runs != 0 {
		t.Fatal("a crowd under its apex's arm fed the normal")
	}
	// A window whose bot-UA set hit its cap (the badge reads nothing then)
	// does not feed the normal.
	vc, _ := segShort(cs)
	vc.botIPsCapped = true
	e.targetRun("capped.gr", "none", nil, vc, nil, &n, now)
	if segNormals.snapshot("capped.gr").Runs != 0 {
		t.Fatal("a window with a capped bot-UA set fed the normal")
	}
	// At most targetMaxRunLines a run.
	lines, n = nil, 0
	for i := 0; i < targetMaxRunLines+5; i++ {
		e.targetRun(fmt.Sprintf("a%02d.gr", i), "auto", nil, v, nil, &n, now)
	}
	if len(lines) != targetMaxRunLines {
		t.Fatalf("%d run lines", len(lines))
	}
	// CHALLENGE_LOG off: no line, the normal still fed.
	lines, n = nil, 0
	e.cfg.ChallengeLog = false
	e.targetRun("auto.gr", "auto", nil, v, nil, &n, now)
	e.targetRun("fed.gr", "none", nil, v, nil, &n, now)
	if len(lines) != 0 || segNormals.snapshot("fed.gr").Runs != 1 {
		t.Fatalf("CHALLENGE_LOG off: %v", lines)
	}
}

// 11. The emit: the vhost_features line unchanged, the quiet row fed, and
// nothing at all with ABUSE_SHADOW off.
func TestWouldTarget_EmitFeedsNormal(t *testing.T) {
	resetVhostFeaturesForTest()
	t.Cleanup(resetVhostFeaturesForTest)
	segNormals.reset()
	t.Cleanup(segNormals.reset)
	var fl, tl []string
	of, ot := vhostFeaturesLog, wouldTargetLog
	vhostFeaturesLog = func(l string) { fl = append(fl, l) }
	wouldTargetLog = func(l string) { tl = append(tl, l) }
	t.Cleanup(func() { vhostFeaturesLog, wouldTargetLog = of, ot })
	now := time.Now()
	const host = "quiet.example.gr"
	run := func(cfg Config) *Engine {
		e := NewEngine(cfg)
		ts := float64(now.Unix())
		for i := 0; i < 30; i++ {
			e.ingest(LogRec{TS: ts + float64(i)*0.01, IP: ipN("10.7", i*251), Host: host, Method: "get", URI: "/", Proto: "http/2.0",
				UA: "mozilla/5.0 (windows nt 10.0) chrome/131.0", Status: 200}, "raw")
		}
		e.longwin.Tick(now, map[string]MiniMetrics{host: {RPSTotal: 1, UniqueIPs: 30}})
		e.emitAbuseShadowVhostFeatures(now)
		return e
	}
	run(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: false, ChallengeLog: true})
	if len(fl) != 0 || segNormals.snapshot(host).Runs != 0 {
		t.Fatal("ran with ABUSE_SHADOW off")
	}
	e := run(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: true, ChallengeLog: true})
	if len(fl) != 1 || segNormals.snapshot(host).Runs != 1 || len(tl) != 0 {
		t.Fatalf("features %d, normal %d, target lines %v", len(fl), segNormals.snapshot(host).Runs, tl)
	}
	// The line is what the plain window renders: the variant adds nothing.
	fields, r := e.vhostProfileShortRender(e.vhostProfileShort(host), "-")
	if !strings.Contains(fl[0], " chal=none ") || !strings.Contains(fl[0], fields+vhostFeaturesTail(r)+browserFields(r)) {
		t.Fatalf("features line changed: %s", fl[0])
	}
	sn := segNormals.snapshot(host)
	if sn.Q[segKindUA][uaKey("mozilla/5.0 (windows nt 10.0) chrome/131.0")] != 1 {
		t.Fatalf("UA normal: %v", sn.Q[segKindUA])
	}
}

// 12. The exact line: an IPv6 net token parses by its first colon and its
// last two, the UA is query-escaped, a forging host is refused.
func TestWouldTarget_LineFormat(t *testing.T) {
	segNormals.reset()
	t.Cleanup(segNormals.reset)
	var lines []string
	orig := wouldTargetLog
	wouldTargetLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { wouldTargetLog = orig })
	var cs []tClient
	for i := 0; i < 24; i++ {
		cs = append(cs, tClient{ip: fmt.Sprintf("2001:db8:7:%x::1", i), ua: "mozilla/5.0 (x11; linux) a=b c"})
	}
	v, _ := segShort(cs)
	e := &Engine{cfg: Config{ChallengeLog: true, AbuseShadow: true}}
	if c := e.logWouldTarget("v6.example.gr", "arm", "uniqip_on", 0, v); c == "" {
		t.Fatal("no line")
	}
	ua := uaKey("mozilla/5.0 (x11; linux) a=b c")
	want := "[challenge][vhost] action=would_target host=v6.example.gr at=arm trigger=uniqip_on arm_min=0 clients=24/24 normal=- segs=- cover=- excess=- fallback=vhost why=no_normal" +
		" top=net:2001:db8:7::/48:100:-,ua:" + ua + ":100:- ua=mozilla%2F5.0+%28x11%3B+linux%29+a%3Db+c"
	if len(lines) != 1 || lines[0] != want {
		t.Fatalf("line:\n%v\nwant:\n%s", lines, want)
	}
	for _, f := range strings.Fields(lines[0]) {
		if strings.Count(f, "=") > 1 && !strings.HasPrefix(f, "ua=") {
			t.Fatalf("a value carries '=': %s", f)
		}
	}
	// Parse a token: kind by the first colon, share and lift by the last two.
	top := strings.TrimPrefix(regexp.MustCompile(`top=\S+`).FindString(lines[0]), "top=")
	tok := strings.Split(top, ",")[0]
	kind, rest, _ := strings.Cut(tok, ":")
	i := strings.LastIndexByte(rest, ':')
	j := strings.LastIndexByte(rest[:i], ':')
	if kind != "net" || rest[:j] != "2001:db8:7::/48" || rest[j+1:i] != "100" || rest[i+1:] != "-" {
		t.Fatalf("token %q parsed as %q %q %q %q", tok, kind, rest[:j], rest[j+1:i], rest[i+1:])
	}
	// A forging host writes nothing.
	lines = nil
	if c := e.logWouldTarget("x.gr segs=asn:AS1:99:99", "arm", "uniqip_on", 0, v); c != "" || len(lines) != 0 {
		t.Fatalf("forging host written: %v", lines)
	}
	// The UA is cut to targetUAMaxBytes, never inside an escape.
	long := strings.Repeat("é", 200)
	v2, _ := segShort([]tClient{{ip: "192.0.2.1", ua: long}})
	got := targetUA(v2, targetPick{top: []segTok{{kind: segKindUA, key: uaKey(long)}}})
	if len(got) > targetUAMaxBytes || strings.Contains(got[len(got)-2:], "%") {
		t.Fatalf("ua cut: %d bytes, tail %q", len(got), got[len(got)-3:])
	}
	if _, err := url.QueryUnescape(got); err != nil {
		t.Fatalf("ua cut inside an escape: %v", err)
	}
}

// 13. At the arm: logArmContext writes one at=arm line, the arm's outcome
// row carries it as shadow.would_target, and a scoped caller never sees it.
func TestWouldTarget_AtArm(t *testing.T) {
	vhostArms.reset()
	segNormals.reset()
	t.Cleanup(vhostArms.reset)
	t.Cleanup(segNormals.reset)
	var lines []string
	orig := wouldTargetLog
	wouldTargetLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { wouldTargetLog = orig })
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	e := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: true, ChallengeLog: true})
	e.history = hs
	now := time.Now()
	const host = "armed.example.gr"
	ts := float64(now.Unix())
	for i := 0; i < 25; i++ {
		e.ingest(LogRec{TS: ts + float64(i)*0.01, IP: ipN("10.8", i), Host: host, Method: "get", URI: "/p", Proto: "http/2.0",
			UA: "mozilla/5.0 farm", Status: 200}, "raw")
	}
	info, _ := e.armOpened(host, "uniqip_on", SuspiciousRow{UniqueIPs: 160}, 25*time.Minute, now)
	e.logArmContext(host, "uniqip_on", info, now)
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "[challenge][vhost] action=would_target host="+host+" at=arm trigger=uniqip_on arm_min=0 clients=25/25 normal=- ") ||
		!strings.HasSuffix(lines[0], " ua=mozilla%2F5.0+farm") {
		t.Fatalf("at=arm: %v", lines)
	}
	e.armClosed(host, "cooled", now.Add(25*time.Minute))
	rows, _ := hs.QueryEvents(host, "", "challenge_vhost_arm_outcome", 10)
	if len(rows) != 1 {
		t.Fatalf("rows %d", len(rows))
	}
	sh, _ := rows[0].Payload["shadow"].(map[string]interface{})
	wt, _ := sh["would_target"].(string)
	if !strings.HasPrefix(wt, "clients=25/25 normal=- segs=- ") || strings.Contains(wt, "ua=") {
		t.Fatalf("shadow.would_target = %q", wt)
	}
	// Off with either gate: no line.
	lines = nil
	e.cfg.AbuseShadow = false
	info, _ = e.armOpened("b"+host, "uniqip_on", SuspiciousRow{}, 25*time.Minute, now)
	e.logArmContext("b"+host, "uniqip_on", info, now)
	e.logWouldTargetUniqPaths(host)
	if len(lines) != 0 {
		t.Fatalf("lines with ABUSE_SHADOW off: %v", lines)
	}
	e.cfg.AbuseShadow = true
	e.logWouldTargetUniqPaths(host)
	if len(lines) != 1 || !strings.Contains(lines[0], " at=arm trigger=uniqpaths_short arm_min=0 ") {
		t.Fatalf("uniqpaths_short: %v", lines)
	}
}

// 14. The target variant merges the shadow's own per-bucket UA map (ipsUA)
// across buckets (one UA in every bucket keeps it; two read 0), with
// ABUSE_SHADOW on and CHALLENGE_UNIQUA_MIN at 0 (the fleet's real config:
// the key is never read); vhostProfileShort carries none of it and renders
// the same readings.
func TestVhostProfileShortTarget_MergesUA(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true})
	if e.cfg.ChallengeIPUniqUAMin != 0 {
		t.Fatal("fixture: the UA-churn rule must be off")
	}
	now := float64(time.Now().Unix())
	const host = "ua.example.gr"
	in := func(ip, ua string, at float64) {
		e.ingest(LogRec{TS: at, IP: ip, Host: host, Method: "get", URI: "/", Proto: "http/2.0", UA: ua, Status: 200}, "raw")
	}
	in("10.0.0.1", "ua-x", now)
	in("10.0.0.1", "ua-x", now+5) // another bucket, the same UA
	in("10.0.0.2", "ua-x", now)
	in("10.0.0.2", "ua-y", now+5) // another bucket, another UA
	in("10.0.0.3", "ua-x", now)
	in("10.0.0.3", "ua-y", now) // two UAs in one bucket
	in("10.0.0.3", "ua-x", now) // ...and back: still several
	in("10.0.0.4", "-", now)    // no UA: not kept
	tv := e.vhostProfileShortTarget(host)
	if !tv.uaOn || tv.ipUA["10.0.0.1"] != hash64("ua-x") || tv.ipUA["10.0.0.2"] != 0 || tv.ipUA["10.0.0.3"] != 0 {
		t.Fatalf("ipUA: %v", tv.ipUA)
	}
	if _, ok := tv.ipUA["10.0.0.4"]; ok {
		t.Fatal("an address with no UA has a UA")
	}
	if tv.uaCounts["ua-x"] != 5 || tv.uaCounts["ua-y"] != 2 {
		t.Fatalf("uaCounts: %v", tv.uaCounts)
	}
	// The hash resolves to the UA string the line prints (ua=).
	tb := segTableFrom(tv, nil)
	if !tb.measured[segKindUA] || len(tb.members[segKindUA][segUAKey(hash64("ua-x"))]) != 1 {
		t.Fatalf("UA kind: %v", tb.members[segKindUA])
	}
	if got := targetUA(tv, targetPick{top: []segTok{{kind: segKindUA, key: segUAKey(hash64("ua-x"))}}}); got != "ua-x" {
		t.Fatalf("ua= %q", got)
	}
	// The churn rule's map stays empty: its key is 0.
	e.mu.RLock()
	for _, b := range e.hosts[host].buckets {
		if b.ipsUniqUA != nil {
			e.mu.RUnlock()
			t.Fatal("ipsUniqUA kept with CHALLENGE_UNIQUA_MIN = 0")
		}
	}
	e.mu.RUnlock()
	pv := e.vhostProfileShort(host)
	if pv.uaOn || pv.ipUA != nil || pv.uaCounts != nil {
		t.Fatal("vhostProfileShort pays for the target inputs")
	}
	a, _ := e.vhostProfileShortRender(pv, "-")
	b, _ := e.vhostProfileShortRender(tv, "-")
	if a != b {
		t.Fatalf("renders differ:\n%s\n%s", a, b)
	}
	// ABUSE_SHADOW off: no map, no cost, the UA kind not measured, even
	// with the UA-churn rule configured (its map is not the shadow's).
	for _, cfg := range []Config{{}, {ChallengeIPUniqUAMin: 8}} {
		cfg.Every, cfg.Window = time.Second, 2*time.Minute
		e2 := NewEngine(cfg)
		e2.ingest(LogRec{TS: now, IP: "10.0.0.1", Host: host, Method: "get", URI: "/", UA: "ua-x", Status: 200}, "raw")
		e2.mu.RLock()
		kept := e2.hosts[host].buckets[0].ipsUA != nil
		e2.mu.RUnlock()
		if v := e2.vhostProfileShortTarget(host); kept || v.uaOn || v.ipUA != nil || segTableFrom(v, nil).measured[segKindUA] {
			t.Fatalf("ABUSE_SHADOW off (%+v): map kept %v, UA kind on", cfg.ChallengeIPUniqUAMin, kept)
		}
	}
}

// The shadow UA map's caps: maxUAIPsPerBucket addresses a bucket (past it
// an address reads no UA), one hash an address (0 once a second arrives,
// for good).
func TestNoteBucketUA_Caps(t *testing.T) {
	var b bucketSW
	for i := 0; i < maxUAIPsPerBucket+10; i++ {
		noteBucketUA(&b, fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255), 7)
	}
	if len(b.ipsUA) != maxUAIPsPerBucket {
		t.Fatalf("%d addresses kept", len(b.ipsUA))
	}
	noteBucketUA(&b, "10.0.0.0", 8)
	noteBucketUA(&b, "10.0.0.0", 7)
	if b.ipsUA["10.0.0.0"] != 0 {
		t.Fatal("several UAs must read 0 for good")
	}
	noteBucketUA(&b, "10.0.0.1", 7)
	if b.ipsUA["10.0.0.1"] != 7 {
		t.Fatal("the same UA again changed it")
	}
}

// The cost of the shadow UA map per ingested record (BenchmarkIngestShadowUA
// against BenchmarkIngestNoShadowUA: the same records with ABUSE_SHADOW off).
func benchmarkIngestUA(b *testing.B, shadow bool) {
	e := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: shadow})
	now := float64(time.Now().Unix())
	recs := make([]LogRec, 2000)
	for i := range recs {
		recs[i] = LogRec{TS: now, IP: fmt.Sprintf("10.1.%d.%d", i/250, i%250+1), Host: "bench.gr", Method: "get", URI: "/p",
			Proto: "http/2.0", UA: fmt.Sprintf("mozilla/5.0 chrome/%d", i%40), Status: 200}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e.ingest(recs[i%len(recs)], "raw")
	}
}

func BenchmarkNoteBucketUA(b *testing.B) {
	var bk bucketSW
	ips := make([]string, 2000)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.1.%d.%d", i/250, i%250+1)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		noteBucketUA(&bk, ips[i%len(ips)], hash64("mozilla/5.0 chrome/131.0"))
	}
}

func BenchmarkIngestShadowUA(b *testing.B)   { benchmarkIngestUA(b, true) }
func BenchmarkIngestNoShadowUA(b *testing.B) { benchmarkIngestUA(b, false) }

// segRunTable is one quiet run of the UA kind: heavy clients on key
// "heavy" (none at 0) and the rest round-robin over tail keys.
func segRunTable(n, heavy, tailKeys int) *segTable {
	tb := &segTable{n: n, all: n}
	for k := range tb.members {
		tb.members[k] = map[string][]int{}
	}
	tb.measured[segKindUA] = true
	for i := 0; i < n; i++ {
		key := fmt.Sprintf("tail%03d", i%tailKeys)
		if i < heavy {
			key = "heavy"
		}
		tb.members[segKindUA][key] = append(tb.members[segKindUA][key], i)
	}
	return tb
}

// A key that grows heavy after the normal matured gets
// in. A day of tail keys (70: the working set has room; 250: it is full and
// churns), then a key at 30 % of every run. At the 24 h half-life its q is
// 0.3 x (1 - 2^-d) / (1 - 2^-(d+1)) after d days: 0.20 after one, 0.28
// after three. At an arm where it holds that share it is not named.
func TestSegNormals_NewHeavyKeyGetsIn(t *testing.T) {
	for _, tail := range []int{70, 250} {
		s := newSegNormalStore()
		t0 := time.Unix(1_800_000_000, 0)
		quiet, withNew := segRunTable(400, 0, tail), segRunTable(400, 120, tail)
		run := 0
		at := func() time.Time { return t0.Add(time.Duration(run) * 5 * time.Minute) }
		for ; run < 288; run++ {
			s.observe("v.gr", quiet, at())
		}
		for d := 1; d <= 3; d++ {
			for i := 0; i < 288; i++ {
				s.observe("v.gr", withNew, at())
				run++
			}
			q := s.snapshot("v.gr").Q[segKindUA]["heavy"]
			if (d == 1 && q < 0.10) || (d == 3 && q < 0.25) || q > 0.32 {
				t.Fatalf("tail=%d day %d: q(heavy) = %.4f", tail, d, q)
			}
		}
		sn := s.snapshot("v.gr")
		if len(sn.Q[segKindUA]) > segNormalMaxKeys {
			t.Fatalf("tail=%d: readers see %d keys", tail, len(sn.Q[segKindUA]))
		}
		s.mu.Lock()
		work := len(s.hosts["v.gr"].sum[segKindUA])
		s.mu.Unlock()
		if work > segNormalWorkKeys {
			t.Fatalf("tail=%d: working set %d keys", tail, work)
		}
		p := pickTargets(withNew, sn)
		if len(p.segs) != 0 || p.fallback != "vhost" || strings.Contains(p.fields(), "segs=ua:heavy") {
			t.Fatalf("tail=%d: the learned key named at an arm: %s", tail, p.fields())
		}
		for _, x := range p.top {
			if x.kind == segKindUA && x.key == "heavy" && (x.lift < 0 || x.lift > 1) {
				t.Fatalf("tail=%d: heavy's lift %d", tail, x.lift)
			}
		}
	}
}

// A key seen in ONE run (a burst) stays small in the
// normal, full working set included, and an arm where it holds half the
// crowd still names it.
func TestSegNormals_OneRunBurstStaysSmall(t *testing.T) {
	for _, tail := range []int{70, 250} {
		s := newSegNormalStore()
		t0 := time.Unix(1_800_000_000, 0)
		quiet := segRunTable(400, 0, tail)
		run := 0
		for ; run < 288; run++ {
			s.observe("v.gr", quiet, t0.Add(time.Duration(run)*5*time.Minute))
		}
		burst := segRunTable(400, 200, tail)
		s.observe("v.gr", burst, t0.Add(time.Duration(run)*5*time.Minute))
		run++
		if q := s.snapshot("v.gr").Q[segKindUA]["heavy"]; q >= targetLiftFloor {
			t.Fatalf("tail=%d: q(burst) = %.4f right after it", tail, q)
		}
		for i := 0; i < 12; i++ {
			s.observe("v.gr", quiet, t0.Add(time.Duration(run)*5*time.Minute))
			run++
		}
		sn := s.snapshot("v.gr")
		if q := sn.Q[segKindUA]["heavy"]; q >= targetLiftFloor {
			t.Fatalf("tail=%d: q(burst) = %.4f an hour later", tail, q)
		}
		if p := pickTargets(burst, sn); segTokens(p.segs) != "ua:heavy:50:50" {
			t.Fatalf("tail=%d: the burst not named: %s", tail, p.fields())
		}
	}
}

// A small vhost's thin quiet runs (8 clients) feed its normal
// at 8/20 of a run each, and it becomes ready once the weight reaches 12.
func TestSegNormals_SmallVhostBecomesReady(t *testing.T) {
	s := newSegNormalStore()
	t0 := time.Unix(1_800_000_000, 0)
	small := segRunTable(8, 0, 4)
	run := 0
	for ; run < 20; run++ {
		if !s.observe("small.gr", small, t0.Add(time.Duration(run)*5*time.Minute)) {
			t.Fatal("a quiet run of 8 clients refused")
		}
	}
	sn := s.snapshot("small.gr")
	if sn.ready(segKindUA) || sn.W[segKindUA] > 8.01 || sn.W[segKindUA] < 7.5 || sn.KindRuns[segKindUA] != 20 {
		t.Fatalf("after 20 thin runs: W=%.2f runs=%d", sn.W[segKindUA], sn.KindRuns[segKindUA])
	}
	arm := segRunTable(40, 30, 4) // a farm UA at 75 %
	if p := pickTargets(arm, sn); p.why != "no_normal" {
		t.Fatalf("not ready yet: %s", p.fields())
	}
	for ; run < 40; run++ {
		s.observe("small.gr", small, t0.Add(time.Duration(run)*5*time.Minute))
	}
	sn = s.snapshot("small.gr")
	if !sn.ready(segKindUA) {
		t.Fatalf("after 40 thin runs: W=%.2f", sn.W[segKindUA])
	}
	if p := pickTargets(arm, sn); segTokens(p.segs) != "ua:heavy:75:75" {
		t.Fatalf("ready: %s", p.fields())
	}
	// The arm's own size bar stays 20 clients.
	if p := pickTargets(segRunTable(19, 15, 4), sn); p.why != "few_clients" {
		t.Fatalf("few clients at the arm: %s", p.fields())
	}
}

// Readiness is per kind. The UA kind measured only from the
// last run (CHALLENGE_UNIQUA_MIN turned on later) is not read: its keys
// read lift "-" and are never candidates, while the ready ASN kind is.
func TestPickTargets_PerKindReadiness(t *testing.T) {
	s := newSegNormalStore()
	t0 := time.Unix(1_800_000_000, 0)
	var people []tClient
	for i := 0; i < 100; i++ {
		people = append(people, tClient{ip: ipN("79.0", i*251), asn: 6799})
	}
	v, lookup := segShort(people)
	tb := segTableFrom(v, lookup)
	tb.measured[segKindUA] = false
	for i := 0; i < 30; i++ {
		s.observe("k.gr", tb, t0.Add(time.Duration(i)*5*time.Minute))
	}
	tb.measured[segKindUA] = true
	s.observe("k.gr", tb, t0.Add(30*5*time.Minute))
	sn := s.snapshot("k.gr")
	if sn.KindRuns[segKindUA] != 1 || sn.ready(segKindUA) || !sn.ready(segKindASN) || sn.Runs != 31 {
		t.Fatalf("readiness: W=%v runs=%v", sn.W, sn.KindRuns)
	}
	// The arm: a farm on one ASN with one UA (80 %, never seen).
	var cs []tClient
	for i := 0; i < 160; i++ {
		cs = append(cs, tClient{ip: fmt.Sprintf("24.%d.%d.1", i/250, i%250), asn: 64500, ua: "mozilla/5.0 new"})
	}
	for i := 0; i < 40; i++ {
		cs = append(cs, tClient{ip: ipN("79.0", i*251), asn: 6799})
	}
	v, lookup = segShort(cs)
	p := pickTargets(segTableFrom(v, lookup), sn)
	if segTokens(p.segs) != "asn:AS64500:80:80" || p.why != "-" {
		t.Fatalf("pick: %s", p.fields())
	}
	for _, x := range p.top {
		if x.kind == segKindUA && x.lift != -1 {
			t.Fatalf("an unready kind's lift: %s", p.fields())
		}
	}
	// With only the unready kind holding the farm: no candidate from it.
	tb2 := segTableFrom(v, nil) // no enricher: asn / cc not measured
	if p := pickTargets(tb2, sn); strings.Contains(p.fields(), "segs=ua:") {
		t.Fatalf("an unready kind picked: %s", p.fields())
	}
}

// The sample order is keyed per process: the same seed gives
// the same 400 of a big crowd, another seed another sample.
func TestSegTableFrom_SampleKeyedPerProcess(t *testing.T) {
	prev := setSegSampleSeedForTest(1)
	t.Cleanup(func() { setSegSampleSeedForTest(prev) })
	var cs []tClient
	for i := 0; i < 1000; i++ {
		cs = append(cs, tClient{ip: ipN("10.3", i)})
	}
	v, _ := segShort(cs)
	sample := func() string {
		tb := segTableFrom(v, nil)
		var nets []string
		for net, m := range tb.members[segKindNet] {
			nets = append(nets, fmt.Sprintf("%s=%d", net, len(m)))
		}
		sort.Strings(nets)
		return fmt.Sprint(tb.n, tb.all, nets)
	}
	a := sample()
	if b := sample(); a != b {
		t.Fatalf("same seed, another sample")
	}
	setSegSampleSeedForTest(2)
	if c := sample(); c == a {
		t.Fatalf("another seed, the same sample: %s", c)
	}
	if !strings.HasPrefix(a, "400 1000 ") {
		t.Fatalf("sample size: %s", a)
	}
}

// The line names only the automatic arms' triggers.
func TestTargetTriggerOK(t *testing.T) {
	for _, tr := range []string{"uniqip_max", "uniqip_on", "score_on", "uniqpaths_short"} {
		if !targetTriggerOK(tr) {
			t.Errorf("%s refused", tr)
		}
	}
	for _, tr := range []string{"", "-", "manual", "x why=-", "score_on "} {
		if targetTriggerOK(tr) {
			t.Errorf("%q accepted", tr)
		}
	}
}

// The UA kind's data depends on no unread key (2026-12-08: the UA kind read
// the UA-churn rule's map, kept only with CHALLENGE_UNIQUA_MIN, which
// detectors/webdetector_register.go never reads, so it never measured on
// the fleet). The ipsUA fill and the variant's uaOn read only
// cfg.AbuseShadow among the config fields; TestWebdetRegister_ReadsAbuseShadow
// (detectors) pins that ABUSE_SHADOW is read into it.
func TestShadowUAKind_GatedOnAbuseShadowOnly(t *testing.T) {
	cfgFields := func(file, anchor string) map[string]bool {
		fs := token.NewFileSet()
		f, err := parser.ParseFile(fs, filepath.Join(".", file), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		found := false
		ast.Inspect(f, func(n ast.Node) bool {
			stmt, ok := n.(*ast.IfStmt)
			if !ok {
				return true
			}
			hit := false
			ast.Inspect(stmt.Body, func(m ast.Node) bool {
				if id, ok := m.(*ast.Ident); ok && id.Name == anchor {
					hit = true
				}
				return true
			})
			if !hit {
				return true
			}
			// The innermost if around the anchor: its condition's cfg fields.
			inner := false
			ast.Inspect(stmt.Body, func(m ast.Node) bool {
				if s2, ok := m.(*ast.IfStmt); ok {
					ast.Inspect(s2.Body, func(x ast.Node) bool {
						if id, ok := x.(*ast.Ident); ok && id.Name == anchor {
							inner = true
						}
						return true
					})
				}
				return true
			})
			if inner {
				return true
			}
			found = true
			ast.Inspect(stmt.Cond, func(m ast.Node) bool {
				if sel, ok := m.(*ast.SelectorExpr); ok {
					if x, ok := sel.X.(*ast.SelectorExpr); ok && x.Sel.Name == "cfg" {
						got[sel.Sel.Name] = true
					}
				}
				return true
			})
			return true
		})
		if !found {
			t.Fatalf("%s: no if around %s", file, anchor)
		}
		return got
	}
	if got := cfgFields("engine.go", "noteBucketUA"); len(got) != 1 || !got["AbuseShadow"] {
		t.Fatalf("the ipsUA fill reads %v, want only AbuseShadow", got)
	}
	src, err := os.ReadFile("abuse_shadow_vhost_profile_short.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "v.uaOn = e.cfg.AbuseShadow") || strings.Contains(string(src), "ipsUniqUA") {
		t.Fatal("the variant's UA kind must follow AbuseShadow and never read ipsUniqUA")
	}
}
