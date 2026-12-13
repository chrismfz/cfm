package solverfarm

import (
	"fmt"
	"strings"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
)

// twinHarness is a primary with a JA4N twin, fed like the register feeds them.
type twinHarness struct {
	*harness
	twin  *Detector
	lines []ShadowFinding
}

func newTwinHarness(t *testing.T, cfg Config) *twinHarness {
	t.Helper()
	th := &twinHarness{harness: newHarness(t, cfg)}
	th.d.countryFn = ipCountry
	th.twin = New(cfg)
	th.twin.nowFn = func() time.Time { return th.clock }
	th.twin.SetShadow(func(sf ShadowFinding) { th.lines = append(th.lines, sf) })
	th.d.SetTwin(th.twin)
	return th
}

// solveBoth enqueues one solve to the primary (keyed on fp) and to the twin
// (keyed on ja4n), the way the register's feedTwin does.
func (th *twinHarness) solveBoth(host, ip, fp, ja4n string, input int8) {
	ev := core.InputEvent{When: th.clock, Scope: host, SrcIP: ip, UserAgent: chromeUA, Fingerprint: fp, Source: "challenge",
		Humanity: &core.Humanity{Score: 0, Input: input}}
	th.d.Enqueue(ev)
	th.twin.CountCoverage(ja4n != "", fp != "")
	if ja4n != "" {
		ev.Fingerprint = ja4n
		th.twin.Enqueue(ev)
	}
}

// The shadow's whole point: one coarse TLS id over two JA4Ns. The farm's JA4N
// alone spans the subnets and countries, the people's does not; the twin
// reports the farm's JA4N, says the primary flagged the vhost too, and
// counts the input the cluster reported. It sends no alert and no finding.
func TestJA4NShadowReportsTheFarmsJA4N(t *testing.T) {
	th := newTwinHarness(t, Config{FPTrack: true, MinFPSubnets: 8, MinFPCountries: 6})
	published := 0
	SetFindingSink(func(Finding) { published++ })
	defer SetFindingSink(nil)

	for i := 0; i < 12; i++ { // the farm: 12 /24s, 12 countries, no input
		th.solveBoth("shop.example", fmt.Sprintf("203.0.%d.1", i), "c28caa00", "t13d1516h2_farm", core.HumanityInputNone)
	}
	for i := 0; i < 5; i++ { // the people: one /24 (one country), with input
		th.solveBoth("shop.example", fmt.Sprintf("203.0.40.%d", i+1), "c28caa00", "t13d1517h2_people", core.HumanityInputSome)
	}
	alerts := th.run(t)
	if len(alerts) != 1 || alerts[0].Extra["top_fp"] != "c28caa00" {
		t.Fatalf("primary: got %d alerts (%v), want its usual c28caa00 finding", len(alerts), alerts)
	}
	if published != 1 {
		t.Fatalf("findings published = %d, want 1 (the primary's only: the twin publishes none)", published)
	}
	if len(th.lines) != 1 {
		t.Fatalf("twin lines = %d, want 1", len(th.lines))
	}
	sf := th.lines[0]
	if sf.Fingerprint != "t13d1516h2_farm" || !sf.PrimaryFlagged || sf.Tracks != "fp_concentration" {
		t.Fatalf("twin finding = %+v, want the farm's JA4N, fp_concentration, flagged by the primary", sf.Finding)
	}
	if sf.Humanity == nil || sf.Humanity.N != 12 || sf.Humanity.Input != 0 {
		t.Fatalf("twin humanity = %+v, want the farm's 12 solves and no input", sf.Humanity)
	}
	// The same pass on the primary's key counts the people too.
	if h := findingHumanityOf(alerts[0]); !strings.Contains(h, "n=17") {
		t.Errorf("primary humanity line = %q, want n=17 (the coarse id holds both)", h)
	}
	line := th.twin.ShadowLine(sf)
	for _, want := range []string{"signal=farm_ja4n", "host=shop.example", "ja4n=t13d1516h2_farm", "tlsfp_flag=1", "input=0", "input_grcy=0", "n=12"} {
		if !strings.Contains(line, want) {
			t.Errorf("line %q lacks %q", line, want)
		}
	}
}

func findingHumanityOf(a core.Alert) string {
	for _, s := range a.Samples {
		if strings.Contains(s, "humanity of") {
			return s
		}
	}
	return ""
}

// A subnet-spread verdict needs no fingerprint: the twin never reports one
// (it would repeat the primary), and a solve without a JA4N never reaches it.
func TestJA4NShadowSkipsSubnetSpreadAndMissingJA4N(t *testing.T) {
	th := newTwinHarness(t, Config{FPTrack: true, MinSubnets: 30, MinSolves: 15, MinFPSubnets: 8, MinFPCountries: 6})
	for i := 0; i < 40; i++ { // 40 /24s, every solve its own JA4N: spread, no concentration
		th.solveBoth("big.example", fmt.Sprintf("203.0.%d.1", i), "", fmt.Sprintf("ja4n_%d", i), core.HumanityInputUnknown)
	}
	for i := 0; i < 12; i++ { // a concentrated farm with no JA4 at all
		th.solveBoth("other.example", fmt.Sprintf("203.0.%d.2", i), "aaaa0000", "", core.HumanityInputNone)
	}
	if th.twin.covTotal != 52 || th.twin.covWith != 40 {
		t.Fatalf("coverage = %d/%d, want 40 with a JA4N of 52", th.twin.covWith, th.twin.covTotal)
	}
	alerts := th.run(t)
	if len(alerts) != 2 {
		t.Fatalf("primary alerts = %d, want 2 (big.example spread, other.example fp)", len(alerts))
	}
	if len(th.lines) != 0 {
		t.Fatalf("twin lines = %+v, want none", th.lines)
	}
}

// The twin keeps the cooldown: a farm that keeps running writes one line per
// Cooldown, not one per pass.
func TestJA4NShadowCooldown(t *testing.T) {
	th := newTwinHarness(t, Config{FPTrack: true, MinFPSubnets: 8, MinFPCountries: 6, Cooldown: 30 * time.Minute})
	burst := func() {
		for i := 0; i < 12; i++ {
			th.solveBoth("shop.example", fmt.Sprintf("203.0.%d.1", i), "c28caa00", "t13d_farm", core.HumanityInputNone)
		}
	}
	burst()
	th.run(t)
	th.clock = th.clock.Add(time.Minute)
	burst()
	th.run(t)
	if len(th.lines) != 1 {
		t.Fatalf("twin lines = %d, want 1 inside the cooldown", len(th.lines))
	}
	th.clock = th.clock.Add(31 * time.Minute)
	burst()
	th.run(t)
	if len(th.lines) != 2 {
		t.Fatalf("twin lines = %d, want 2 after the cooldown", len(th.lines))
	}
}

// Input is counted from the reading, per country, and only for "some".
func TestHumanityInputCounts(t *testing.T) {
	a := newHumanityAcc()
	a.add(hs0, "", "GR", core.HumanityInputSome)
	a.add(hs0, "", "GR", core.HumanityInputNone)
	a.add(hs0, "", "US", core.HumanityInputSome)
	a.add(hs0, "", "", core.HumanityInputSome)
	a.add(hsNone, "", "GR", core.HumanityInputUnknown)
	s := a.summary("fp_concentration", "x", time.Minute, false)
	if s.Input != 3 || s.InputByCountry["GR"] != 1 || s.InputByCountry["US"] != 1 {
		t.Fatalf("input = %d by country %v, want 3 (GR 1, US 1, one with no country)", s.Input, s.InputByCountry)
	}
}

// ShadowLine renders a hostile value as one token.
func TestShadowLineTokens(t *testing.T) {
	d := New(Config{})
	line := d.ShadowLine(ShadowFinding{Finding: Finding{Host: "a b=c", Fingerprint: "", Tracks: "cross_host"}})
	if !strings.Contains(line, "host=a_b_c ") || !strings.Contains(line, "ja4n=- ") || !strings.Contains(line, " n=0") {
		t.Fatalf("line = %q", line)
	}
}

// captureShadowLog collects the lines shadowLogf writes during one test.
func captureShadowLog(t *testing.T) *[]string {
	t.Helper()
	var got []string
	prev := shadowLogf
	shadowLogf = func(format string, args ...interface{}) { got = append(got, fmt.Sprintf(format, args...)) }
	t.Cleanup(func() { shadowLogf = prev })
	return &got
}

// The twin marks nothing: the primary's vhost and fingerprint hooks fire for
// the primary's verdict only, never with a JA4N; the primary's own finding
// is written as the farm_tlsfp line (the other side of the comparison), with
// the input split, unknown readings in neither count.
func TestJA4NShadowMarksNothingAndWritesThePrimaryLine(t *testing.T) {
	th := newTwinHarness(t, Config{FPTrack: true, MinFPSubnets: 8, MinFPCountries: 6})
	logged := captureShadowLog(t)
	var hostMarks int
	var fpMarks []string
	th.d.SetFarmHook(func(string, time.Duration) { hostMarks++ })
	th.d.SetFarmFPHook(func(fp string, _ time.Duration) { fpMarks = append(fpMarks, fp) })
	for i := 0; i < 12; i++ {
		input := core.HumanityInputNone
		if i == 0 {
			input = core.HumanityInputUnknown
		}
		th.solveBoth("shop.example", fmt.Sprintf("203.0.%d.1", i), "c28caa00", "t13d1516h2_farm", input)
	}
	alerts := th.run(t)
	if len(alerts) != 1 || len(th.lines) != 1 {
		t.Fatalf("alerts = %d, twin lines = %d, want 1 and 1", len(alerts), len(th.lines))
	}
	for _, fp := range fpMarks {
		if fp != "c28caa00" {
			t.Fatalf("fingerprint marks = %v, want only the primary's c28caa00", fpMarks)
		}
	}
	if hostMarks != 1 {
		t.Fatalf("vhost marks = %d, want 1 (the primary's)", hostMarks)
	}
	var primary string
	for _, l := range *logged {
		if strings.Contains(l, "signal=farm_tlsfp") {
			primary = l
		}
	}
	for _, want := range []string{"host=shop.example ", "tls_fp=c28caa00 ", "tracks=fp_concentration ", "share=- ", " input=0 ", " input_none=11 "} {
		if !strings.Contains(primary, want) {
			t.Fatalf("farm_tlsfp line %q lacks %q", primary, want)
		}
	}
	if strings.Contains(primary, "tlsfp_flag") {
		t.Fatalf("farm_tlsfp line %q carries the twin's flag", primary)
	}
}

// The coverage line: the first pass starts the clock (and drops what came
// before it), then one line per hour with the solves since.
func TestJA4NShadowCoverageLine(t *testing.T) {
	th := newTwinHarness(t, Config{FPTrack: true, MinFPSubnets: 8, MinFPCountries: 6})
	logged := captureShadowLog(t)
	cov := func() []string {
		var out []string
		for _, l := range *logged {
			if strings.Contains(l, "signal=farm_ja4n_cov") {
				out = append(out, l)
			}
		}
		return out
	}
	th.solveBoth("a.example", "203.0.1.1", "x", "j1", core.HumanityInputSome) // before the first pass: dropped
	th.run(t)
	th.solveBoth("a.example", "203.0.1.2", "x", "j1", core.HumanityInputSome)
	th.solveBoth("a.example", "203.0.1.3", "x", "", core.HumanityInputSome)
	th.solveBoth("a.example", "203.0.1.4", "", "", core.HumanityInputSome) // proxied or plain HTTP: no tls_fp either
	th.clock = th.clock.Add(30 * time.Minute)
	th.run(t)
	if n := len(cov()); n != 0 {
		t.Fatalf("coverage lines before the hour = %d, want 0", n)
	}
	th.clock = th.clock.Add(31 * time.Minute)
	th.run(t)
	lines := cov()
	if len(lines) != 1 || !strings.Contains(lines[0], "solves=3 ja4n=1 missing=2 no_tlsfp=1 ") {
		t.Fatalf("coverage lines = %q, want one with solves=3 ja4n=1 missing=2 no_tlsfp=1", lines)
	}
}

// Input, none and unknown are three counts: an unknown reading is neither.
func TestHumanityInputNoneCount(t *testing.T) {
	a := newHumanityAcc()
	a.add(hs0, "", "GR", core.HumanityInputNone)
	a.add(hs0, "", "GR", core.HumanityInputUnknown)
	a.add(hs0, "", "GR", core.HumanityInputSome)
	s := a.summary("fp_concentration", "x", time.Minute, false)
	if s.Input != 1 || s.InputNone != 1 || s.N != 3 {
		t.Fatalf("input=%d none=%d n=%d, want 1, 1, 3", s.Input, s.InputNone, s.N)
	}
}

// An address with no AS reads AS?, never AS0 counted like a real one.
func TestShadowLineUnknownASN(t *testing.T) {
	d := New(Config{})
	d.asnFn = func(ip string) uint {
		if ip == "203.0.113.1" {
			return 6079
		}
		return 0
	}
	line := d.ShadowLine(ShadowFinding{Finding: Finding{Host: "h", Tracks: "fp_concentration", IPs: []string{"203.0.113.1", "198.51.100.1"}}})
	if !strings.Contains(line, "AS6079:1") || !strings.Contains(line, "AS?:1") || strings.Contains(line, "AS0") {
		t.Fatalf("line = %q", line)
	}
}
