package status

import "testing"

// The challenge counters read a line's own key=value tokens, never a quoted
// value: a client-chosen UA on a trap or verify_reject line (no PoW behind
// it) must not count as a solve or an enforced challenge.
func TestClassifyChallengeLine(t *testing.T) {
	cases := []struct {
		name, line           string
		ip                   string
		enforced, solved, ok bool
	}{
		{"solve", `[challenge] ip=203.0.113.5 host=a.gr uri=/ result=solved hs=0 ua="Mozilla/5.0"`, "203.0.113.5", false, true, true},
		{"enforced", `[challenge] ip=203.0.113.6 host=a.gr enforced=challenge reason=x`, "203.0.113.6", true, false, true},
		{"suppressed", `[challenge] ip=203.0.113.6 enforced=challenge challenge_suppressed=1`, "203.0.113.6", false, false, true},
		{"trap line with a forged UA", `[challenge] trap=comment bound=0 ip=198.51.100.1 host=a.gr tls_fp=- ua="x result=solved enforced=challenge"`, "198.51.100.1", false, false, true},
		{"verify_reject with a forged UA", `[challenge] verify_reject ip=198.51.100.2 host=a.gr reason=bad_token next="/" ua="\"q\" result=solved"`, "198.51.100.2", false, false, true},
		{"ip only inside a quote", `[challenge] trap=comment ua="ip=10.0.0.1"`, "", false, false, false},
		{"no ip", `[challenge] result=solved`, "", false, false, false},
	}
	for _, c := range cases {
		ip, enforced, solved, ok := classifyChallengeLine(c.line)
		if ip != c.ip || enforced != c.enforced || solved != c.solved || ok != c.ok {
			t.Errorf("%s: ip=%q enforced=%v solved=%v ok=%v", c.name, ip, enforced, solved, ok)
		}
	}
}
