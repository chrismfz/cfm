package detectors

import (
	"strings"
	"testing"

	"cfm/internal/detconf"
	webdet "cfm/internal/webdetector"
)

// CHALLENGE_V2_AUTO_VHOST: only an explicit `off` disarms the node. A blank,
// comment-only or typo'd value keeps the shipped default — silently
// disarming every automatic challenge is the dangerous direction.
func TestChallengeV2AutoVhostKnob(t *testing.T) {
	def := webdet.DefaultChallengeV2AutoVhost
	cases := []struct {
		raw  *string
		want string
	}{
		{nil, def},
		{strp(""), def},
		{strp(`""`), def},
		{strp("; note"), def},
		{strp("bogus"), def},
		{strp("1"), def},
		{strp("off"), ""},
		{strp("off ; keep v1 everywhere"), ""},
		{strp("off,under_attack"), ""},
		{strp("under_attack"), "under_attack"},
		{strp("suspicious_vhost, vhost_config"), "suspicious_vhost,vhost_config"},
	}
	for _, c := range cases {
		kv := KV{}
		if c.raw != nil {
			kv["CHALLENGE_V2_AUTO_VHOST"] = *c.raw
		}
		if got := strings.Join(challengeV2AutoVhost(kv), ","); got != c.want {
			name := "<absent>"
			if c.raw != nil {
				name = *c.raw
			}
			t.Errorf("CHALLENGE_V2_AUTO_VHOST=%q: got %q, want %q", name, got, c.want)
		}
	}
}

func strp(s string) *string { return &s }

// (h) CHALLENGE_V2_MANUAL and CHALLENGE_TIER_PIN_STORE_PATH are retired with
// the v1 tier (2026-12-07): present, each gets one "retired and IGNORED"
// note per reload (the register logs them); absent, nothing is said.
func TestRetiredChallengeTierKeys(t *testing.T) {
	if notes := retiredChallengeTierKeys(KV{"CHALLENGE_V2_ALL": "1"}); len(notes) != 0 {
		t.Fatalf("no retired key: %q", notes)
	}
	notes := retiredChallengeTierKeys(KV{"CHALLENGE_V2_MANUAL": "0 ; v1 please", "CHALLENGE_TIER_PIN_STORE_PATH": "/var/lib/cfm/pins.json"})
	if len(notes) != 2 {
		t.Fatalf("notes: %q", notes)
	}
	if !strings.HasPrefix(notes[0], "CHALLENGE_V2_MANUAL = 0 is retired and IGNORED") {
		t.Fatalf("CHALLENGE_V2_MANUAL note: %q", notes[0])
	}
	if !strings.HasPrefix(notes[1], "CHALLENGE_TIER_PIN_STORE_PATH = /var/lib/cfm/pins.json is retired and IGNORED") {
		t.Fatalf("CHALLENGE_TIER_PIN_STORE_PATH note: %q", notes[1])
	}
	// The key has no typed reader any more: a save never refuses its value.
	if _, typed := detconf.KeyTypes["CHALLENGE_V2_MANUAL"]; typed {
		t.Fatal("CHALLENGE_V2_MANUAL still has a key type")
	}
}

// CHALLENGE_MALFORMED_MIN / _TTL are retired (2026-12-08): each present key
// gets one "retired and IGNORED" note per reload, and neither has a type.
func TestRetiredMalformedKeys(t *testing.T) {
	if notes := retiredMalformedKeys(KV{"CHALLENGE_UNIQUA_MIN": "12"}); len(notes) != 0 {
		t.Fatalf("no retired key: %q", notes)
	}
	notes := retiredMalformedKeys(KV{"CHALLENGE_MALFORMED_MIN": "15 ; old", "CHALLENGE_MALFORMED_TTL": "30m"})
	if len(notes) != 2 || !strings.HasPrefix(notes[0], "CHALLENGE_MALFORMED_MIN = 15 is retired and IGNORED") ||
		!strings.HasPrefix(notes[1], "CHALLENGE_MALFORMED_TTL = 30m is retired and IGNORED") {
		t.Fatalf("notes: %q", notes)
	}
	for _, k := range []string{"CHALLENGE_MALFORMED_MIN", "CHALLENGE_MALFORMED_TTL"} {
		if _, typed := detconf.KeyTypes[k]; typed {
			t.Fatalf("%s still has a key type", k)
		}
	}
}
