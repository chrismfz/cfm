package detectors

import (
	"os"
	"regexp"
	"testing"
)

// The shipped default of a challenge switch is decided by the operator: the
// reader's fallback and the commented line in detectors.conf state the same.
func TestWebdetectorSwitchDefaults(t *testing.T) {
	src, err := os.ReadFile("webdetector_register.go")
	if err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile("../../configs/detectors.conf")
	if err != nil {
		t.Fatal(err)
	}
	for key, on := range map[string]bool{
		"CHALLENGE_V2_OS_LIE":                   true,
		"CHALLENGE_VHOST_FARM_BACKOFF":          false,
		"CHALLENGE_SUSPICIOUS_VHOST_COUNT_OWN":  false,
		"CHALLENGE_SUSPICIOUS_VHOST_SCORE_HOLD": false,
	} {
		val, lit := "0", "false"
		if on {
			val, lit = "1", "true"
		}
		if !regexp.MustCompile(`kvBool\(kv, "` + key + `", ` + lit + `\)`).Match(src) {
			t.Errorf("%s: the reader's default is not %s", key, lit)
		}
		if !regexp.MustCompile(`(?m)^;` + key + ` = ` + val + `$`).Match(conf) {
			t.Errorf("%s: detectors.conf does not show ;%s = %s", key, key, val)
		}
	}
}
