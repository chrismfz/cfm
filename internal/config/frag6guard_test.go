package config

import (
	"strings"
	"testing"
)

// FRAG6_GUARD (the CVE-2026-139281 guard) is on unless explicitly turned off:
// an absent key or a typo must not silently drop the mitigation.
func TestFrag6Guard(t *testing.T) {
	for _, c := range []struct {
		line string
		want bool
	}{
		{"", true},
		{`FRAG6_GUARD = 1`, true},
		{`FRAG6_GUARD = 0`, false},
		{`FRAG6_GUARD = off # kill switch`, false},
		{`FRAG6_GUARD = "no"`, false},
		{`FRAG6_GUARD = "nope"`, true},
	} {
		cfg, err := ParseCFMConf(strings.NewReader(c.line))
		if err != nil {
			t.Fatalf("%q: %v", c.line, err)
		}
		if cfg.Hardening.Frag6Guard != c.want {
			t.Errorf("%q: Frag6Guard = %t, want %t", c.line, cfg.Hardening.Frag6Guard, c.want)
		}
	}
	if !IsKnownKey("FRAG6_GUARD") {
		t.Fatal("FRAG6_GUARD is not a known cfm.conf key")
	}
}
