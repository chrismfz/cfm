package webdetector

import (
	"strings"
	"testing"
)

func TestLogURI(t *testing.T) {
	for in, want := range map[string]string{
		"/":                      "/",
		"/a/b?x=1&y=%20":         "/a/b?x=1&y=%20",
		"/a b":                   "/a%20b",
		`/a ua="b result=solved`: "/a%20ua=%22b%20result=solved",
		"/a\tb":                  "/a%09b",
		"/\x7f":                  "/%7F",
		"/ά":                     "/ά",
	} {
		if got := LogURI(in); got != want {
			t.Errorf("LogURI(%q) = %q, want %q", in, got, want)
		}
	}
}

// A next with spaces or a quote stays ONE uri= token on every challenge line
// that writes it unquoted, so it can neither add a field nor end the line's
// own fields early.
func TestChallengeLines_URIIsOneToken(t *testing.T) {
	s := ChallengeSolve{IP: "203.0.113.5", Host: "a.gr", URI: `/a ua="b result=solved enforced=challenge`, HumanityScored: true}
	for name, line := range map[string]string{
		"solved":  s.SolvedLine(),
		"reject":  s.RejectLine(),
		"confirm": s.ConfirmLine(),
	} {
		f := strings.Fields(line)
		if len(f) < 4 || f[1] != "ip=203.0.113.5" || f[3] != "uri=/a%20ua=%22b%20result=solved%20enforced=challenge" {
			t.Errorf("%s line: %q", name, line)
		}
	}
}
