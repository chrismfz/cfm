package detectors

import (
	"os"
	"strings"
	"testing"
)

// The segment arm (operator, 2026-12-30) and the crowd challenge (operator,
// 2027-01-01) are on where the config does not say.
func TestChallengeArmsOnByDefault(t *testing.T) {
	src, err := os.ReadFile("webdetector_register.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`ConfigureChallengeVhostSegment(kvBool(kv, "CHALLENGE_VHOST_SEGMENT", true))`,
		`ConfigureChallengeCrowdArm(kvBool(kv, "CHALLENGE_CROWD_ARM", true))`,
	} {
		if !strings.Contains(string(src), want) {
			t.Errorf("webdetector_register.go lacks %s", want)
		}
	}
}
