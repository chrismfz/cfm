package webdetector

import (
	"testing"
	"time"
)

// The bridge's own writers change its state in memory and nothing else. They
// used to POST the same change to the bridge's own socket as well, and that
// second write landed after whatever came in between: a re-arm was cleared
// again, a solve was undone. With the socket served, no request may arrive.
func TestBridgeWritersDoNotCallTheirOwnSocket(t *testing.T) {
	sock := shortSockPath(t)
	b := NewNginxBridge(sock, "tok", time.Minute, time.Minute)
	t.Cleanup(serveGeneration(t, b, sock))

	const ip, host = "203.0.113.140", "selfpost.example"
	b.ChallengeIPWithReason(ip, time.Minute, "CHALLENGE_ERR_RATIO")
	b.BlockIP("203.0.113.141", time.Minute)
	b.ChallengeVhostWithReason(host, time.Minute, "manual")
	b.ClearVhost(host, "test")
	if n := b.snapshotBridgeStats(0, 0).Timing.SamplesTotal; n != 0 {
		t.Fatalf("the bridge handled %d of its own requests, want 0", n)
	}
	if a, _ := b.GetIPDecision(ip); a != "challenge" {
		t.Fatalf("ip decision = %q, want challenge", a)
	}
	if a, _ := b.GetIPDecision("203.0.113.141"); a != "block" {
		t.Fatalf("ip decision = %q, want block", a)
	}
	b.mu.RLock()
	_, armed := b.vhState[host]
	b.mu.RUnlock()
	if armed {
		t.Fatal("ClearVhost left the vhost armed")
	}
}
