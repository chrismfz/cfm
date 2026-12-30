package config

import (
	"strings"
	"testing"
)

// The kernel-bug guards (FRAG6_GUARD: CVE-2026-139281, ICMP_ERR_GUARD:
// CVE-2026-157840) are on unless explicitly turned off: an absent key or a
// typo must not silently drop the mitigation, and one key never moves the
// other guard.
func TestKernelGuards(t *testing.T) {
	guards := map[string]func(*Config) bool{
		"FRAG6_GUARD":    func(c *Config) bool { return c.Hardening.Frag6Guard },
		"ICMP_ERR_GUARD": func(c *Config) bool { return c.Hardening.ICMPErrGuard },
	}
	for key, get := range guards {
		for _, c := range []struct {
			val  string
			want bool
		}{
			{``, true},
			{` = 1`, true},
			{` = 0`, false},
			{` = off # kill switch`, false},
			{` = "no"`, false},
			{` = "nope"`, true},
		} {
			line := ""
			if c.val != "" {
				line = key + c.val
			}
			cfg, err := ParseCFMConf(strings.NewReader(line))
			if err != nil {
				t.Fatalf("%q: %v", line, err)
			}
			if get(cfg) != c.want {
				t.Errorf("%q: %s = %t, want %t", line, key, get(cfg), c.want)
			}
			for other, oget := range guards {
				if other != key && !oget(cfg) {
					t.Errorf("%q turned %s off", line, other)
				}
			}
		}
		if !IsKnownKey(key) {
			t.Fatalf("%s is not a known cfm.conf key", key)
		}
	}
}
