package webdetector

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// [webdetector] WAF_TEST_IPS: an operator's own test address keeps no state in
// the bridge (docs/waf.md "Testing the WAF from your own address"). On
// 2026-12-17 a test run from one address got its benign samples refused at the
// edge, because the first block hit left an ipState block that decided every
// request after it.

func TestWAFTestIP_PushKeepsNoState(t *testing.T) {
	resetChallengeV2Marks(t)
	b := NewNginxBridge("/tmp/cfm-test-waftest.sock", "tok", time.Minute, time.Minute)
	b.SetWAFTestFunc(func(ip string) bool { return ip == "203.0.113.7" })

	var triggers atomic.Int32
	b.SetTriggerHook(func(_, _, _ string, _ time.Duration, _, _, _ string, _ int, _, _, _, _ string, _ []int, _ string, _ []string) {
		triggers.Add(1)
	})

	for _, action := range []string{"block", "challenge", "challenge_v2", "challenge_click"} {
		body := `{"ip":"203.0.113.7","action":"` + action + `","host":"a.example","uri":"/x","method":"post","reason":"WAF_UPLOAD_FNAME","waf_rule_id":401,"ttl_sec":600}`
		if code := postIPPush(t, b, body); code != http.StatusOK {
			t.Fatalf("%s push rejected: %d", action, code)
		}
	}
	b.mu.Lock()
	_, stored := b.ipState["203.0.113.7"]
	b.mu.Unlock()
	if stored {
		t.Fatalf("a WAF test address's push stored an ipState decision")
	}
	if challengeV2MarkCovers("203.0.113.7", "a.example", "web") {
		t.Fatalf("a WAF test address's challenge_v2 push armed a rung mark")
	}
	if arm := confirmArm("", "203.0.113.7"); arm != "" {
		t.Fatalf("a WAF test address's challenge_click push asks for the click: %q", arm)
	}
	// The hook still runs: it writes cfm.waf.log (and checks IsWAFTestIP).
	waitFor(t, func() bool { return triggers.Load() == 4 })

	// Anyone else still gets the state.
	if code := postIPPush(t, b, `{"ip":"203.0.113.8","action":"block","reason":"WAF_UPLOAD_FNAME","waf_rule_id":401,"ttl_sec":600}`); code != http.StatusOK {
		t.Fatalf("push rejected: %d", code)
	}
	b.mu.Lock()
	_, stored = b.ipState["203.0.113.8"]
	b.mu.Unlock()
	if !stored {
		t.Fatalf("a normal address's block push stored no ipState")
	}
}

func TestWAFTestIP_DecisionIgnoresIPState(t *testing.T) {
	b := NewNginxBridge("/tmp/cfm-test-waftest2.sock", "tok", time.Minute, time.Minute)
	// A block left from before the address became a test address (or set by
	// another source, the engine's own scoring).
	if code := postIPPush(t, b, `{"ip":"203.0.113.9","action":"block","reason":"WAF_X","waf_rule_id":401,"ttl_sec":600}`); code != http.StatusOK {
		t.Fatalf("push rejected: %d", code)
	}
	if got := decisionIPAction(t, b, "203.0.113.9", "a.example"); got != "block" {
		t.Fatalf("before: ip_action=%q, want block", got)
	}
	b.SetWAFTestFunc(func(ip string) bool { return ip == "203.0.113.9" })
	if got := decisionIPAction(t, b, "203.0.113.9", "a.example"); got != "allow" {
		t.Fatalf("test address: ip_action=%q, want allow", got)
	}
	// A reload that empties the list restores the normal answer.
	b.SetWAFTestFunc(nil)
	if got := decisionIPAction(t, b, "203.0.113.9", "a.example"); got != "block" {
		t.Fatalf("after clearing the list: ip_action=%q, want block", got)
	}
}

func TestWAFTestIP_ObserveDropped(t *testing.T) {
	b := NewNginxBridge("/tmp/cfm-test-waftest3.sock", "tok", time.Minute, time.Minute)
	b.SetWAFTestFunc(func(ip string) bool { return ip == "203.0.113.10" })
	var seen atomic.Int32
	b.SetObserveHook(func(ip, _, _, _ string, _ int, _ string, _ int, _ string) {
		if ip == "203.0.113.10" {
			t.Errorf("a WAF test address's observation reached the engine")
		}
		seen.Add(1)
	})
	post := func(ip string) {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/nginx/observe",
			strings.NewReader(`{"ip":"`+ip+`","host":"a.example","uri":"/x","method":"post","status":403,"reason":"WAF_X","waf_rule_id":401}`))
		req.Header.Set("X-CFM-Token", "tok")
		b.handleObserve(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("observe rejected: %d", rr.Code)
		}
	}
	post("203.0.113.10")
	post("203.0.113.11")
	waitFor(t, func() bool { return seen.Load() == 1 })
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("condition not met within 3s")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
