package clam

import (
	"strings"
	"testing"
)

func TestWAFOutcome(t *testing.T) {
	for _, c := range []struct{ action, rule, reason, token, text string }{
		{"none", "", "", "none", "not stopped: no rule matched"},
		{"partial", "", "", "partial", "not stopped: no active rule matched (this site has WAF excludes)"},
		{"none", "402", "X", "none", "not stopped: no rule matched"},
		{"logonly", "402", "WAF_X:Y", "logonly:402", "not stopped: only logged (rule 402, WAF_X:Y)"},
		{"challenge_v2", "401", "", "challenge_v2:401", "challenged: the site gets the upload only if the visitor passes (rule 401)"},
		{"logonly", "4 02\nx", "", "logonly", "not stopped: only logged"},
		{"off", "", "", "off", "not checked: the WAF did not inspect this request"},
		{"", "", "", "-", "not reported by the edge"},
		{"passed", "402", "X", "-", "not reported by the edge"},
	} {
		w := NewWAFOutcome(c.action, c.rule, c.reason)
		if w.Token() != c.token || w.Text() != c.text {
			t.Errorf("%q/%q: token %q text %q, want %q / %q", c.action, c.rule, w.Token(), w.Text(), c.token, c.text)
		}
	}
	if w := (WAFOutcome{}); strings.Contains(w.Text(), "not stopped") {
		t.Error("an unreported outcome must not read as passed")
	}
}
