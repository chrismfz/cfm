package webdetector

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"cfm/internal/enrich"
)

// G2 (2026-12-11): the group member fires on a live group's key that carries
// a tell, never on a tell-less key (a device shape a site's audience shares),
// and not with the group shadow off.
func TestWouldAskGroup_Member(t *testing.T) {
	st := withGroupStore(t)
	now := time.Now().UTC()
	_, s := seedShadowGroup(t, st, now) // farmSolve: sw_renderer,linux_sw
	if !wouldAskGroup(&s) {
		t.Fatal("a live group's key with tells: the member did not fire")
	}
	other := s
	other.Scr = "1x1"
	if wouldAskGroup(&other) {
		t.Fatal("another key fired")
	}
	// a live group whose key has no tell besides no_input
	clean := farmSolve("203.0.113.1", "Europe/Athens")
	clean.HumanityTells = "no_input"
	for i := 0; i < 25; i++ {
		c := clean
		c.IP = fmt.Sprintf("198.18.%d.7", i)
		st.noteReject(groupObsOf(c, nil, now))
	}
	if wouldGroupOf(clean) == "" {
		t.Fatal("setup: the tell-less key is not a live group")
	}
	if wouldAskGroup(&clean) {
		t.Fatal("a tell-less group key fired the member")
	}
	ConfigureChallengeGroupShadow(false)
	if wouldAskGroup(&s) {
		t.Fatal("group shadow off: fired")
	}
}

// The group member asks with no ask_ctx, on a key-only or ptr1 solve
// whatever their switches say, and only with both switches on; as an
// ordinary member it qualifies nothing.
func TestConfirmAskByGroup(t *testing.T) {
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskGroup(true)
	t.Cleanup(func() { ConfigureChallengeV2ConfirmAsk(false); ConfigureChallengeV2AskGroup(false) })
	for name, s := range map[string]ChallengeSolve{
		"no ctx":   {Scope: "web", WouldAsk: "group"},
		"key-only": {Scope: "web", WouldAsk: "group", WouldAskKeyOnly: true},
		"ptr1":     {Scope: "web", WouldAsk: "group", WouldAskPtr1: true},
		"with hw":  {Scope: "web", WouldAsk: "hw+group", AskCtx: "orph"},
	} {
		if !confirmAskRequired(s) || !confirmAskByGroup(s) {
			t.Errorf("%s: not asked", name)
		}
	}
	for name, s := range map[string]ChallengeSolve{
		"panel":     {Scope: "panel:2083", WouldAsk: "group"},
		"clicked":   {Scope: "web", WouldAsk: "group", V2Confirm: confirmClicked},
		"no member": {Scope: "web", WouldAsk: "hw"},
		"prefix":    {Scope: "web", WouldAsk: "groupx"},
	} {
		if confirmAskByGroup(s) {
			t.Errorf("%s: asked by group", name)
		}
	}
	if askMembersQualify("group") {
		t.Fatal("group qualified as an ordinary member")
	}
	ConfigureChallengeV2AskGroup(false)
	if confirmAskRequired(ChallengeSolve{Scope: "web", WouldAsk: "group"}) {
		t.Fatal("ASK_GROUP off: asked")
	}
	ConfigureChallengeV2AskGroup(true)
	ConfigureChallengeV2ConfirmAsk(false)
	if confirmAskRequired(ChallengeSolve{Scope: "web", WouldAsk: "group"}) {
		t.Fatal("CONFIRM_ASK off: asked")
	}
}

// End to end on the verify server: a ptr1 farm-shaped solve under a live
// group's key is asked on a vhost with no ask_ctx, with ASK_PTR1 off and the
// ask_clk skip on; its re-post with the same pointer event and no click is
// asked again; the click passes. With ASK_GROUP off it clears, as before.
func TestVerify_GroupAsk(t *testing.T) {
	base, capt := startVerifyServer(t)
	setSolveEnricher(t, func(ip string) enrich.Result {
		return enrich.Result{Country: "United States", CountryISO: "US", ASN: 3356, ASNName: "Level 3"}
	})
	st := withGroupStore(t)
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	ResetSolverFarmMarks()
	ResetDCFracShadowMarks()
	askClicks.reset()
	reSolves.reset()
	groupAsked.resetForTest()
	t.Cleanup(func() { askClicks.reset(); reSolves.reset(); groupAsked.resetForTest() })
	const host = "group.example.gr"
	ua := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36"
	body := `{"v":1,"wd":false,"ptr":1,"tch":0,"key":0,"mv":0,"hc":8,"dm":32,"ow":1440,"oh":900,"sw":1440,"sh":900,"tz":"America/New_York","cvh":"abcd1234","fnt":12,"glr":"ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)"}`
	// the same client changing its time zone on the re-post (another
	// region: another group key)
	bodyTZ := strings.Replace(body, "America/New_York", "Asia/Tokyo", 1)
	ConfigureChallengeV2ConfirmAsk(true)
	ConfigureChallengeV2AskPtr1(false)
	ConfigureChallengeV2AskRules(false, false, true) // the ask_clk skip on
	ConfigureChallengeV2AskGroup(false)
	t.Cleanup(func() {
		ConfigureChallengeV2ConfirmAsk(false)
		ConfigureChallengeV2AskRules(false, false, false)
		ConfigureChallengeV2AskGroup(false)
	})

	// 1. no group yet: the solve clears; its readings seed the group.
	post := verifyPoster(t, base, "203.0.113.160", host, ua, time.Now().UTC())
	if resp := post(body, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("no group: status %d, want 303", resp.StatusCode)
	}
	if n, _ := capt.counts(); n != 1 {
		t.Fatalf("setup: %d solves", n)
	}
	seed := capt.solved[0]
	if seed.HumanityTells == "" || tellsWithoutNoInput(seed.HumanityTells) == "-" {
		t.Fatalf("setup: the solve carries no tell (%q)", seed.HumanityTells)
	}
	if seed.Scr == "" || seed.TZ == "" || seed.CVH == "" {
		t.Fatalf("setup: the key's readings are not filled (scr %q tz %q cvh %q)", seed.Scr, seed.TZ, seed.CVH)
	}
	now := time.Now()
	for i := 0; i < 25; i++ {
		s := seed
		s.IP = fmt.Sprintf("198.51.%d.9", i)
		st.noteReject(groupObsOf(s, nil, now))
	}
	if wouldGroupOf(seed) == "" {
		t.Fatal("setup: no live group")
	}
	// the vhost's asks are clicked (40 %): the C6 skip would clear an
	// ordinary member's ask here
	t0 := now.Add(-(confirmTokenTTL + time.Minute))
	for i := 0; i < 30; i++ {
		ip := strconv.Itoa(11+i) + ".51.100.7"
		askClicks.noteAsk(host, ip, t0)
		if i < 12 {
			askClicks.noteClick(host, ip, t0.Add(time.Second))
		}
	}

	// 2. ASK_GROUP off: clears as before.
	post = verifyPoster(t, base, "203.0.113.161", host, ua, time.Now().UTC())
	if resp := post(body, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("ASK_GROUP off: status %d, want 303", resp.StatusCode)
	}

	// 3. ASK_GROUP on: asked; a re-post with no click is asked again; the
	// click passes.
	ConfigureChallengeV2AskGroup(true)
	post = verifyPoster(t, base, "203.0.113.162", host, ua, time.Now().UTC())
	resp := post(body, nil)
	tok := resp.Header.Get(confirmHeader)
	if resp.StatusCode != http.StatusForbidden || tok == "" {
		t.Fatalf("group member: status=%d token=%q, want 403 + a token", resp.StatusCode, tok)
	}
	if resp := post(body, map[string]string{confirmHeader: tok}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("re-post without the click: status %d, want 403", resp.StatusCode)
	}
	if resp := post(bodyTZ, map[string]string{confirmHeader: tok}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("re-post leaving the group (another tz) without the click: status %d, want 403", resp.StatusCode)
	}
	// a group-only ask is not booked in the vhost's ask_clk ledger
	if _, n := askClicks.share(host, time.Now().Add(confirmTokenTTL+time.Second)); n != 30 {
		t.Fatalf("the group ask was booked in the ask_clk ledger: %d asks", n)
	}
	before, _ := capt.counts()
	if resp := post(body, map[string]string{confirmHeader: tok, clickHeader: "1"}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("click: status %d, want 303", resp.StatusCode)
	}
	if after, _ := capt.counts(); after != before+1 {
		t.Fatal("the click did not clear")
	}

	// 4. A suspect vhost (join), an ordinary member firing too, the C6 skip
	// on: the ask is the group's alone (C6 would have spared the ordinary
	// one), so it stays out of the ledger as well.
	for _, c := range []string{"a", "b", "c"} {
		refJoinHosts.note(host, c, time.Now())
	}
	ConfigureChallengeV2AskPtr1(true) // the ptr1 solve is then an ordinary ask too
	t.Cleanup(func() { ConfigureChallengeV2AskPtr1(false) })
	var asked []ChallengeSolve
	var amu sync.Mutex
	SubscribeChallengeWithheldEvents(func(s ChallengeSolve) { amu.Lock(); asked = append(asked, s); amu.Unlock() })
	withheldOnce.resetForTest()
	t.Cleanup(func() { ResetChallengeSolveSubscribers(); withheldOnce.resetForTest() })
	post = verifyPoster(t, base, "203.0.113.163", host, ua, time.Now().UTC())
	if resp := post(body, nil); resp.StatusCode != http.StatusForbidden || resp.Header.Get(confirmHeader) == "" {
		t.Fatalf("suspect vhost: status %d, want 403 + a token", resp.StatusCode)
	}
	amu.Lock()
	n := len(asked)
	var last ChallengeSolve
	if n > 0 {
		last = asked[n-1]
	}
	amu.Unlock()
	if n == 0 || !confirmAskOrdinary(last) || !confirmAskByGroup(last) {
		t.Fatalf("setup: the ask must be both ordinary and the group's (would_ask %q ctx %q)", last.WouldAsk, last.AskCtx)
	}
	if _, n := askClicks.share(host, time.Now().Add(confirmTokenTTL+time.Second)); n != 30 {
		t.Fatalf("an ask the C6 skip would have spared was booked: %d asks", n)
	}
}
