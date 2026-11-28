package webdetector

import (
	"strings"
	"testing"

	"cfm/internal/detectors/solverfarm"
)

func farmSummary(n int, qual map[string]int) *solverfarm.HumanitySummary {
	return &solverfarm.HumanitySummary{Cluster: "cross_host", Fingerprint: "c28caa00", N: n, QualByCountry: qual}
}

// The two shapes the design names: the 2026-11-28 DE pool on mathematica.gr
// qualifies; a Greek-audience finding (a coarse bucket's Greek visitors at
// hs 0) never does, however many solves it has.
func TestFarmOutAudience(t *testing.T) {
	gr := audienceSet([]string{"GR", "CY"})
	cases := []struct {
		name       string
		h          *solverfarm.HumanitySummary
		aud        map[string]bool
		out, pct   int
		wouldEnter bool
	}{
		{"nil summary", nil, gr, 0, 0, false},
		{"empty summary", farmSummary(0, nil), gr, 0, 0, false},
		{"DE farm", farmSummary(300, map[string]int{"DE": 250, "US": 17, "GR": 30}), gr, 267, 89, true},
		{"Greek audience", farmSummary(300, map[string]int{"GR": 290, "CY": 5, "DE": 5}), gr, 5, 1, false},
		// Solves at hs 1-59 / 100+ / none / no country are in N only, so they
		// pull the share down: 79 of 100 is below the threshold.
		{"rounded down below threshold", farmSummary(100, map[string]int{"US": 79}), gr, 79, 79, false},
		{"exactly at threshold", farmSummary(100, map[string]int{"US": 80}), gr, 80, 80, true},
		// Country keys are compared upper-cased.
		{"lower-case key", farmSummary(10, map[string]int{"gr": 10}), gr, 0, 0, false},
		// CHALLENGE_V2_CONFIRM_AUDIENCE=none: everyone is outside.
		{"no audience", farmSummary(10, map[string]int{"GR": 9}), map[string]bool{}, 9, 90, true},
	}
	for _, c := range cases {
		out, pct := farmOutAudience(c.h, c.aud)
		if out != c.out || pct != c.pct {
			t.Errorf("%s: got out=%d pct=%d, want out=%d pct=%d", c.name, out, pct, c.out, c.pct)
		}
		if got := pct >= farmEntryOutAudPct; got != c.wouldEnter {
			t.Errorf("%s: would_enter=%v, want %v", c.name, got, c.wouldEnter)
		}
	}
}

func TestFarmEntryShadowLine(t *testing.T) {
	gr := audienceSet([]string{"GR", "CY"})
	f := solverfarm.Finding{Host: "WWW.Mathematica.gr", Humanity: farmSummary(300, map[string]int{"DE": 250, "US": 17, "GR": 30})}
	f.Humanity.Truncated = true
	got := farmEntryShadowLine(f, gr, "manual")
	want := "[abuse-shadow] signal=would_enter_under_attack host=www.mathematica.gr reason=solver_farm would_enter=1 out_aud=89 out=267 n=300 truncated=1 aud=CY,GR cluster=cross_host fp=c28caa00 under_attack=manual"
	if got != want {
		t.Fatalf("line:\n got  %s\n want %s", got, want)
	}

	// A subnet-spread finding has no fingerprint, and a Greek one reads 0.
	g := solverfarm.Finding{Host: "anastasiadi.gr", Humanity: &solverfarm.HumanitySummary{Cluster: "subnet_spread", N: 50, QualByCountry: map[string]int{"GR": 50}}}
	got = farmEntryShadowLine(g, gr, "none")
	for _, sub := range []string{" would_enter=0 ", " out_aud=0 ", " fp=- ", " cluster=subnet_spread ", " truncated=0 "} {
		if !strings.Contains(got, sub) {
			t.Errorf("line %q lacks %q", got, sub)
		}
	}

	// No humanity summary (no evidence covered the cluster): no line.
	if l := farmEntryShadowLine(solverfarm.Finding{Host: "x.gr"}, gr, "none"); l != "" {
		t.Errorf("finding without humanity wrote %q", l)
	}
	if l := audienceLabel(map[string]bool{}); l != "none" {
		t.Errorf("empty audience label = %q", l)
	}
}
