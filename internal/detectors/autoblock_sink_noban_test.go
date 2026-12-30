package detectors

import (
	"testing"
	"time"

	"cfm/internal/detectors/core"
	"cfm/internal/proxyipfilter"
)

// A detector finding on an ignored address is recorded, and bans or reports
// nothing; an unlisted address is banned as before.
func TestSectionSinkNeverBansANoBanFeed(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	proxyipfilter.PrepareNoBanFeed("MYNOBAN", []string{"192.0.2.10"}, nil).Publish()

	for _, pol := range []blockPolicy{{Mode: "permanent"}, {Mode: "ttl", TTL: time.Hour}} {
		fw := &sinkSetFake{left: map[string]time.Duration{}}
		in := &capturingSink{}
		s := &sectionSink{section: "dovecot", pol: pol, fw: fw, inner: in, last: map[string]time.Time{}}
		s.Publish(core.Alert{When: time.Now(), Kind: "MAIL/AUTHFAIL", Key: "192.0.2.10", Extra: map[string]string{"reason": "auth_fail"}})
		if len(fw.left) != 0 || len(fw.reports) != 0 {
			t.Fatalf("%s: banned %v, reported %v", pol.Mode, fw.left, fw.reports)
		}
		if len(in.got) != 1 || in.got[0].Extra["reason"] != "auth_fail" ||
			in.got[0].Extra["blocked"] != "no" || in.got[0].Extra["noban"] != "feed:MYNOBAN" {
			t.Fatalf("%s: outcome %+v", pol.Mode, in.got)
		}
		if got := outcomeBlocked(in.got[0].Extra); got != "No (never auto-banned: feed:MYNOBAN)" {
			t.Fatalf("log line: Blocked: %s", got)
		}
		s.Publish(core.Alert{When: time.Now(), Kind: "MAIL/AUTHFAIL", Key: "192.0.2.11"})
		if _, ok := fw.left["192.0.2.11"]; !ok {
			t.Fatalf("%s: an unlisted address was not banned: %v", pol.Mode, fw.left)
		}
	}
}

// Nor does a detector challenge it (cfm_endpoints' stage 2); a webdetector
// challenge has asked the feed itself, where a lockdown withdraws the
// exemption, so the sink lets it through.
func TestSectionSinkNoBanChallenge(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	proxyipfilter.PrepareNoBanFeed("MYNOBAN", []string{"192.0.2.10"}, nil).Publish()

	for detector, spared := range map[string]bool{"": true, "webdetector": false} {
		in := &capturingSink{}
		s := &sectionSink{section: "cfm_endpoints", pol: blockPolicy{Mode: "dryrun"}, fw: &sinkSetFake{left: map[string]time.Duration{}},
			inner: in, last: map[string]time.Time{}, chalState: map[string]challengeState{}}
		s.Publish(core.Alert{When: time.Now(), Kind: "CFM/ENDPOINTS", Key: "192.0.2.10",
			Extra: map[string]string{"action": "challenge", "detector": detector, "challenge_notify": "0"}})
		if len(in.got) != 1 || (in.got[0].Extra["noban"] != "") != spared {
			t.Fatalf("detector %q: outcome %+v", detector, in.got)
		}
	}
}
