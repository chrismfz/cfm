package webdetector

import (
	"strings"
	"testing"
)

// seg= rides the v2_confirm (ask) line too, exactly once, whatever asked:
// an ask nobody clicks is farm the P8 / P10 read must count
// (docs/abuse-defense-progress.md 2026-12-21).
func TestConfirmLine_CarriesSegOnce(t *testing.T) {
	cases := map[string]ChallengeSolve{
		"plain":           {Seg: "in"},
		"fallback":        {Seg: "in", ConfirmFallback: true},
		"arm":             {Seg: "in", ConfirmArm: "asn"},
		"scored":          {Seg: "in", HumanityScored: true},
		"ask unscored":    {Seg: "in", ConfirmByAsk: true},
		"ask scored":      {Seg: "in", ConfirmByAsk: true, HumanityScored: true},
		"ask scored+grp":  {Seg: "in", ConfirmByAsk: true, HumanityScored: true, WouldGroup: "0123456789"},
		"scored+fallback": {Seg: "in", HumanityScored: true, ConfirmFallback: true},
	}
	for name, s := range cases {
		s.IP, s.Host, s.V2Grain = "198.51.100.7", "example.gr", v2GrainVhost
		if n := strings.Count(s.ConfirmLine(), " seg=in"); n != 1 {
			t.Errorf("%s: seg=in %d times, want 1: %q", name, n, s.ConfirmLine())
		}
		s.Seg = ""
		if l := s.ConfirmLine(); strings.Contains(l, "seg=") {
			t.Errorf("%s: no reading must write no seg=: %q", name, l)
		}
	}
}
