package webdetector

import (
	"testing"
	"time"

	"cfm/internal/detectors/core"
	"cfm/internal/proxyipfilter"
)

// IP_SCORE_RULES' challenge asks the NOBAN feeds as the other per-IP triggers
// do: a listed address is neither challenged nor alerted, unless it reached a
// vhost in lockdown. An unlisted one is.
func TestEmitIPBlocksChallengeAsksTheNoBanFeeds(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	const monitor, plain = "192.0.2.10", "203.0.113.9"
	proxyipfilter.PrepareNoBanFeed("MYNOBAN", []string{monitor}, nil).Publish()
	prev := banGoodBot
	banGoodBot = newBanGoodBot()
	banGoodBot.verify = func(string, string) (string, bool) { return "", true }
	t.Cleanup(func() { banGoodBot = prev })

	run := func(lockdown bool) map[string]string {
		e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute,
			OpenRestySock: "/nonexistent/cfm_noban_test.sock",
			IPScoreRules:  []IPScoreRule{{Action: "challenge", MinScore: 0.01}}})
		e.banPTRFn = func(string) (string, bool) { return "", true }
		if lockdown {
			e.nginxBridge.setVhostLockdowns(map[string]time.Time{"shop.example": time.Now().Add(time.Hour)})
		}
		now := float64(time.Now().Unix())
		for i := 0; i < 3000; i++ {
			for _, ip := range []string{monitor, plain} {
				e.ingest(LogRec{TS: now, IP: ip, Host: "shop.example", Method: "get", URI: "/", Status: 200}, "raw")
			}
		}
		out := make(chan core.Alert, 16)
		e.emitIPBlocks(time.Now(), out)
		return drainKeys(out)
	}
	got := run(false)
	if _, ok := got[monitor]; ok || got[plain] == "" {
		t.Fatalf("alerts %v, want only %s", got, plain)
	}
	if got = run(true); got[monitor] == "" {
		t.Fatalf("a lockdown must withdraw it: %v", got)
	}
}
