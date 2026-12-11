package detectors

import (
	"path/filepath"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
	webdet "cfm/internal/webdetector"
)

func malpathTestAlert(ip, rule string) core.Alert {
	return core.Alert{
		When: time.Now(),
		Kind: core.AlertKind("WEB/CHALLENGE"),
		Key:  ip,
		Extra: map[string]string{
			"detector": "webdetector", "ip": ip, "action": "challenge", "rule": rule,
			"ttl": "10m", "host": "shop.example.gr", "challenge_log": "0", "challenge_notify": "0",
		},
	}
}

// A malpath hit inside ANOTHER rule's challenge cooldown still sets the
// malpath decision on the bridge (HoldChallengeIP: the clearance revoke, the
// v2 mark, the hold), once; inside the malpath rule's own cooldown nothing
// is re-set; a live block is left alone; in dryrun nothing is set.
func TestSink_MalpathInsideAnotherRulesCooldown(t *testing.T) {
	b := webdet.NewNginxBridge(filepath.Join(t.TempDir(), "cfm.sock"), "tok", time.Minute, time.Minute)
	SetNginxBridge(b)
	t.Cleanup(func() { SetNginxBridge(nil) })
	const ip = "203.0.113.77"

	s := newSectionSink("webdetector", blockPolicy{Mode: "ttl", TTL: time.Hour}, &capturingSink{}, nil, nil, nil, 30*time.Minute, nil, nil).(*sectionSink)
	s.Publish(malpathTestAlert(ip, "CHALLENGE_ERR_RATIO"))
	if _, reason := b.GetIPDecision(ip); reason != "CHALLENGE_ERR_RATIO" || b.ClearanceRevoked(ip) {
		t.Fatalf("setup: first challenge reason %q revoked %v", reason, b.ClearanceRevoked(ip))
	}
	cap := s.inner.(*capturingSink)
	s.Publish(malpathTestAlert(ip, webdet.ChallengePathsRule))
	if !b.ClearanceRevoked(ip) {
		t.Fatal("malpath inside another rule's cooldown: no clearance revoke")
	}
	if action, reason := b.GetIPDecision(ip); action != "challenge" || reason != webdet.ChallengePathsRule {
		t.Fatalf("decision %q reason %q, want challenge / %s", action, reason, webdet.ChallengePathsRule)
	}
	last := cap.got[len(cap.got)-1]
	if last.Extra["enforced"] != "challenge_suppressed" || last.Extra["malpath_decision"] != "1" {
		t.Fatalf("outcome: %v", last.Extra)
	}
	// Once: a second malpath hit inside the cooldown re-sets nothing.
	s.Publish(malpathTestAlert(ip, webdet.ChallengePathsRule))
	if last := cap.got[len(cap.got)-1]; last.Extra["malpath_decision"] == "1" {
		t.Fatal("re-set inside the malpath decision's own cooldown")
	}

	// The malpath rule's own cooldown: nothing re-set (the documented
	// behaviour, challenge_v2.go).
	const ip2 = "203.0.113.78"
	s.Publish(malpathTestAlert(ip2, webdet.ChallengePathsRule))
	s.Publish(malpathTestAlert(ip2, webdet.ChallengePathsRule))
	if last := cap.got[len(cap.got)-1]; last.Extra["enforced"] != "challenge_suppressed" || last.Extra["malpath_decision"] == "1" {
		t.Fatalf("own cooldown: %v", last.Extra)
	}

	// A live block (a WAF block push after the other rule's challenge) is
	// left alone, and a later hit may still set the decision.
	const ip4 = "203.0.113.80"
	s.Publish(malpathTestAlert(ip4, "CHALLENGE_ERR_RATIO"))
	b.BlockIP(ip4, time.Hour)
	s.Publish(malpathTestAlert(ip4, webdet.ChallengePathsRule))
	if action, _ := b.GetIPDecision(ip4); action != "block" {
		t.Fatalf("a live block was weakened to %q", action)
	}
	if last := cap.got[len(cap.got)-1]; last.Extra["malpath_decision"] == "1" {
		t.Fatal("decision claimed over a block")
	}

	// Dryrun: nothing reaches the bridge, even inside another rule's
	// cooldown.
	const ip3 = "203.0.113.79"
	d := newSectionSink("webdetector", blockPolicy{Mode: "dryrun"}, &capturingSink{}, nil, nil, nil, 30*time.Minute, nil, nil).(*sectionSink)
	d.chalState[ip3] = challengeState{LastSeen: time.Now(), LastRule: "CHALLENGE_ERR_RATIO"}
	d.Publish(malpathTestAlert(ip3, webdet.ChallengePathsRule))
	if action, _ := b.GetIPDecision(ip3); action != "" || b.ClearanceRevoked(ip3) {
		t.Fatalf("dryrun reached the bridge: %q", action)
	}
}
