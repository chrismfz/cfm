package detectors

import (
	"os"
	"strings"
	"testing"
)

// The segment arm is on where the config does not say (operator, 2026-12-30).
func TestVhostSegmentIsOnByDefault(t *testing.T) {
	src, err := os.ReadFile("webdetector_register.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `ConfigureChallengeVhostSegment(kvBool(kv, "CHALLENGE_VHOST_SEGMENT", true))`) {
		t.Error("CHALLENGE_VHOST_SEGMENT is not on by default")
	}
}
