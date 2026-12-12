package webdetector

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"cfm/internal/enrich"
)

const (
	uaStackFarmJA4  = "t13d1517h2_8daaf6152771_d8a2da3f94cd" // the farm's Chromium stack
	uaStackSafari   = "t13d2014h2_a09f3c656075_14788d8d241b" // Safari's own list
	uaStackAdGuard  = "t13d1514h2_8daaf6152771_bc9a4605e104" // AdGuard's filtering
	uaStackAdGuardR = "t13d1515h2_8daaf6152771_0ece2fe8a3fb" // the same, resumed
	uaStackIPhoneUA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1"
)

// The ua_stack member fires on the pinned pair only, never through a known
// interceptor's part c (on the JA4 or the session-free JA4N), and is one of
// the would_ask members.
func TestWouldAskUAStack_Member(t *testing.T) {
	for name, c := range map[string]struct {
		s    ChallengeSolve
		want bool
	}{
		"safari on the farm's stack":  {ChallengeSolve{UAFamily: "Safari", JA4: uaStackFarmJA4}, true},
		"crios on the farm's stack":   {ChallengeSolve{UAFamily: "CriOS", JA4: uaStackFarmJA4, JA4N: uaStackFarmJA4}, true},
		"safari on safari's stack":    {ChallengeSolve{UAFamily: "Safari", JA4: uaStackSafari}, false},
		"chrome on the same stack":    {ChallengeSolve{UAFamily: "Chrome", JA4: uaStackFarmJA4}, false},
		"safari behind adguard":       {ChallengeSolve{UAFamily: "Safari", JA4: uaStackAdGuard}, false},
		"safari behind adguard (res)": {ChallengeSolve{UAFamily: "Safari", JA4: uaStackAdGuardR, JA4N: uaStackAdGuard}, false},
		"adguard on the ja4n only":    {ChallengeSolve{UAFamily: "Safari", JA4: uaStackFarmJA4, JA4N: uaStackAdGuard}, false},
		"no ja4":                      {ChallengeSolve{UAFamily: "Safari"}, false},
	} {
		if got := wouldAskUAStack(&c.s); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	// the line keeps the reading behind an interceptor: the member, not the
	// reading, leaves it out
	if uaStackContradiction("Safari", uaStackAdGuard) != "safari/not_apple" {
		t.Fatal("the ua_stack reading changed")
	}
	found := false
	for _, m := range wouldAskMembers {
		found = found || m.name == wouldAskUAStackMember
	}
	if !found {
		t.Fatal("ua_stack is not a would_ask member")
	}
}

// The ua_stack member asks with no ask_ctx, on a key-only or ptr1 solve
// whatever their switches say, only with both switches on; as an ordinary
// member it qualifies nothing.
func TestConfirmAskByUAStack(t *testing.T) {
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskUAStack(true)
	t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false); ConfigureChallengeV2AskUAStack(false) })
	for name, s := range map[string]ChallengeSolve{
		"no ctx":   {Scope: "web", WouldAsk: "ua_stack"},
		"key-only": {Scope: "web", WouldAsk: "ua_stack", WouldAskKeyOnly: true},
		"ptr1":     {Scope: "web", WouldAsk: "ua_stack", WouldAskPtr1: true},
		"with hw":  {Scope: "web", WouldAsk: "hw+ua_stack", AskCtx: "orph"},
	} {
		if !confirmAskRequired(s) || !confirmAskByUAStack(s) || !confirmAskCtxFree(s) {
			t.Errorf("%s: not asked", name)
		}
	}
	for name, s := range map[string]ChallengeSolve{
		"panel":     {Scope: "panel:2083", WouldAsk: "ua_stack"},
		"clicked":   {Scope: "web", WouldAsk: "ua_stack", V2Confirm: confirmClicked},
		"no member": {Scope: "web", WouldAsk: "hw"},
		"prefix":    {Scope: "web", WouldAsk: "ua_stackx"},
	} {
		if confirmAskByUAStack(s) {
			t.Errorf("%s: asked by ua_stack", name)
		}
	}
	if askMembersQualify("ua_stack") {
		t.Fatal("ua_stack qualified as an ordinary member")
	}
	ConfigureChallengeV2AskUAStack(false)
	if confirmAskRequired(ChallengeSolve{Scope: "web", WouldAsk: "ua_stack"}) {
		t.Fatal("ASK_UA_STACK off (the default): asked")
	}
	ConfigureChallengeV2AskUAStack(true)
	ConfigureChallengeV2ConfirmAsk(false)
	if confirmAskRequired(ChallengeSolve{Scope: "web", WouldAsk: "ua_stack"}) {
		t.Fatal("CONFIRM_ASK off: asked")
	}
}

// End to end on the verify server: an iPhone Safari UA over the farm's
// stack, one synthetic pointer event, on a vhost with no ask_ctx and the C6
// skip on, ASK_PTR1 off. Switch off: it clears with ua_stack on its would_ask
// line (SHADOW). On: asked; a re-post over Safari's own stack with no click is
// asked again; the click passes; the ask is not booked in the ask_clk
// ledger. The same solve behind AdGuard clears.
func TestVerify_UAStackAsk(t *testing.T) {
	base, capt := startVerifyServer(t)
	setSolveEnricher(t, func(ip string) enrich.Result {
		return enrich.Result{Country: "United States", CountryISO: "US", ASN: 3356, ASNName: "Level 3"}
	})
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	ResetSolverFarmMarks()
	ResetDCFracShadowMarks()
	askClicks.reset()
	reSolves.reset()
	uaStackAsked.resetForTest()
	t.Cleanup(func() { askClicks.reset(); reSolves.reset(); uaStackAsked.resetForTest() })
	const (
		host  = "uastack-ask.example.gr"
		tuple = "1|TLSv1.3|TLS_AES_128_GCM_SHA256|X25519|h2|HTTP/2.0|r"
		body  = `{"v":1,"wd":false,"ptr":1,"tch":0,"key":0,"mv":0}`
	)
	tls := func(ja4 string) map[string]string {
		return map[string]string{"X-CFM-TLS": tuple + "|" + ja4 + "|" + ja4}
	}
	with := func(h map[string]string, k, v string) map[string]string {
		out := map[string]string{}
		for a, b := range h {
			out[a] = b
		}
		out[k] = v
		return out
	}
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskPtr1(false)
	ConfigureChallengeV2AskRules(false, false, true) // the ask_clk skip on
	ConfigureChallengeV2AskUAStack(false)
	t.Cleanup(func() {
		ConfigureChallengeV2ConfirmAsk(false)
		ConfigureChallengeV2AskRules(false, false, false)
		ConfigureChallengeV2AskUAStack(false)
	})
	// the vhost's asks are clicked (40 %): the C6 skip would clear an
	// ordinary member's ask here
	t0 := time.Now().Add(-(confirmTokenTTL + time.Minute))
	for i := 0; i < 30; i++ {
		ip := strconv.Itoa(11+i) + ".51.100.7"
		askClicks.noteAsk(host, ip, t0)
		if i < 12 {
			askClicks.noteClick(host, ip, t0.Add(time.Second))
		}
	}

	// 1. ASK_UA_STACK off (the default): clears; the member is on the line.
	post := verifyPoster(t, base, "203.0.113.170", host, uaStackIPhoneUA, time.Now().UTC())
	if resp := post(body, tls(uaStackFarmJA4)); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("switch off: status %d, want 303", resp.StatusCode)
	}
	capt.mu.Lock()
	if len(capt.solved) != 1 {
		capt.mu.Unlock()
		t.Fatalf("setup: %d solves", len(capt.solved))
	}
	s := capt.solved[0]
	capt.mu.Unlock()
	if s.UAFamily != "Safari" || !s.WouldAskPtr1 || !hasAskMember(s.WouldAsk, wouldAskUAStackMember) {
		t.Fatalf("switch off: family %q ptr1 %v would_ask %q", s.UAFamily, s.WouldAskPtr1, s.WouldAsk)
	}

	// 2. On: asked; no click re-posts (over another stack) are asked again.
	ConfigureChallengeV2AskUAStack(true)
	post = verifyPoster(t, base, "203.0.113.171", host, uaStackIPhoneUA, time.Now().UTC())
	resp := post(body, tls(uaStackFarmJA4))
	tok := resp.Header.Get(confirmHeader)
	if resp.StatusCode != http.StatusForbidden || tok == "" {
		t.Fatalf("ua_stack member: status=%d token=%q, want 403 + a token", resp.StatusCode, tok)
	}
	if resp := post(body, with(tls(uaStackFarmJA4), confirmHeader, tok)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("re-post without the click: status %d, want 403", resp.StatusCode)
	}
	if resp := post(body, with(tls(uaStackSafari), confirmHeader, tok)); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("re-post over Safari's stack without the click: status %d, want 403", resp.StatusCode)
	}
	if _, n := askClicks.share(host, time.Now().Add(confirmTokenTTL+time.Second)); n != 30 {
		t.Fatalf("the ua_stack ask was booked in the ask_clk ledger: %d asks", n)
	}
	capt.mu.Lock()
	before := len(capt.solved)
	capt.mu.Unlock()
	if resp := post(body, with(with(tls(uaStackFarmJA4), confirmHeader, tok), clickHeader, "1")); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("click: status %d, want 303", resp.StatusCode)
	}
	capt.mu.Lock()
	after := len(capt.solved)
	capt.mu.Unlock()
	if after != before+1 {
		t.Fatal("the click did not clear")
	}

	// 3. Behind AdGuard: clears with the switch on.
	post = verifyPoster(t, base, "203.0.113.172", host, uaStackIPhoneUA, time.Now().UTC())
	if resp := post(body, tls(uaStackAdGuard)); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("AdGuard: status %d, want 303", resp.StatusCode)
	}
}

// ask_by names every rule that asks (C4's read).
func TestAskByOf(t *testing.T) {
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskGroup(true)
	ConfigureChallengeV2AskUAStack(true)
	t.Cleanup(func() {
		ConfigureChallengeV2ConfirmAsk(false)
		ConfigureChallengeV2AskGroup(false)
		ConfigureChallengeV2AskUAStack(false)
	})
	s := ChallengeSolve{Scope: "web", WouldAsk: "hw+group+ua_stack", AskCtx: "farm"}
	if got := askByOf(s, false); got != "ordinary+group+ua_stack" {
		t.Fatalf("all: %q", got)
	}
	if got := askByOf(s, true); got != "group+ua_stack" {
		t.Fatalf("C6 skip: %q", got)
	}
	if got := askByOf(ChallengeSolve{Scope: "web", WouldAsk: "hw"}, false); got != "" {
		t.Fatalf("no ctx: %q", got)
	}
}
