package webdetector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The emergency arm from cfm-web (2026-12-15): the ip kind (an address or a
// CIDR), a deny on every client kind, and the click ("Challenge + click",
// FingerprintPolicy.Confirm). docs/challenge.md §7.1.

func TestIPPolicyKind(t *testing.T) {
	resetFPPolicies(t)
	SetFingerprintPolicies([]FingerprintPolicy{
		{ID: "203.0.113.0/24", Kind: "ip", Action: "challenge_v2"},
		{ID: "203.0.113.9", Kind: "ip", Action: "deny"},
		{ID: "198.51.100.7/16", Kind: "ip", Action: "challenge"}, // masked to 198.51.0.0/16
		{ID: "2001:db8:1:2::/64", Kind: "ip", Action: "challenge_v2", Confirm: true},
		{ID: "192.0.2.1", Kind: "ip", Action: "deny", ExpiresAt: time.Now().Add(-time.Minute)},
		{ID: "not-an-ip", Kind: "ip", Action: "deny"},
		{ID: "192.0.2.0/24", Kind: "ip", Action: "observe"},
	})

	cases := []struct {
		ip, want string
	}{
		{"203.0.113.9", "deny"},          // the /32 beats the /24
		{"203.0.113.10", "challenge_v2"}, // the /24
		{"198.51.200.1", "challenge"},    // the masked /16
		{"2001:db8:1:2:aa::1", "challenge_v2"},
		{"2001:db8:1:3::1", ""},        // another /64
		{"192.0.2.1", ""},              // expired
		{"192.0.2.2", ""},              // unknown action dropped
		{"::ffff:203.0.113.9", "deny"}, // an IPv4-mapped address is the IPv4 one
		{"garbage", ""},
	}
	for _, c := range cases {
		if got := ClientPolicy(c.ip, "", nil).Action; got != c.want {
			t.Errorf("ClientPolicy(%s) = %q, want %q", c.ip, got, c.want)
		}
	}
	if h := ClientPolicy("2001:db8:1:2::5", "", nil); !h.Confirm || h.Kind != "ip" {
		t.Errorf("ip /64 click policy: %+v", h)
	}
	// The ip kind needs no geo resolver on the verify side.
	if got := GeoPolicyActionForIP("203.0.113.9"); got != "deny" {
		t.Errorf("verify-side ip lookup without a resolver: %q", got)
	}
}

func TestClientPolicyStrongestWins(t *testing.T) {
	resetFPPolicies(t)
	t.Cleanup(func() { SetFingerprintPolicyGeoResolver(nil) })
	SetFingerprintPolicies([]FingerprintPolicy{
		{ID: "GR", Kind: "country", Action: "challenge"},
		{ID: "6799", Kind: "asn", Action: "deny"},
		{ID: "203.0.113.0/24", Kind: "ip", Action: "challenge_v2", Confirm: true},
	})
	// ip click policy vs country challenge: the click wins.
	if h := ClientPolicy("203.0.113.5", "GR", func() uint64 { return 0 }); h.Action != "challenge_v2" || !h.Confirm || h.Kind != "ip" {
		t.Fatalf("ip click over country challenge: %+v", h)
	}
	// An ASN deny outranks both (a country challenge no longer shadows it).
	if h := ClientPolicy("203.0.113.5", "GR", func() uint64 { return 6799 }); h.Action != "deny" || h.Kind != "asn" {
		t.Fatalf("asn deny: %+v", h)
	}
}

func TestPolicyConfirmFlag(t *testing.T) {
	resetFPPolicies(t)
	t.Cleanup(func() { SetFingerprintPolicyGeoResolver(nil) })
	SetFingerprintPolicies([]FingerprintPolicy{
		{ID: "c28caa00", Kind: "tls", Action: "challenge_v2", Confirm: true},
		{ID: "5b6cecc9", Kind: "tls", Action: "challenge", Confirm: true}, // click only rides challenge_v2
		{ID: "CN", Kind: "country", Action: "challenge_v2", Confirm: true},
		{ID: "RU", Kind: "country", Action: "deny", Confirm: true}, // a deny asks no click
	})
	SetFingerprintPolicyGeoResolver(func(ip string) (string, uint64) {
		switch ip {
		case "198.51.100.1":
			return "CN", 0
		case "198.51.100.2":
			return "RU", 0
		}
		return "GR", 0
	})
	cases := []struct{ fp, ip, want string }{
		{"c28caa00", "192.0.2.1", "tls"},
		{"5b6cecc9", "192.0.2.1", ""},
		{"", "198.51.100.1", "country"},
		{"", "198.51.100.2", ""},
		{"", "192.0.2.1", ""},
	}
	for _, c := range cases {
		if got := policyConfirmArm(c.fp, c.ip); got != c.want {
			t.Errorf("policyConfirmArm(%q, %s) = %q, want %q", c.fp, c.ip, got, c.want)
		}
	}
	// FP_POLICY = 0 turns the click off with the rest.
	ConfigureFingerprintPolicyEnforcement(false, nil)
	if got := policyConfirmArm("c28caa00", "198.51.100.1"); got != "" {
		t.Errorf("disabled enforcement still asks for the click: %q", got)
	}
	ConfigureFingerprintPolicyEnforcement(true, nil)
}

// A deny decides the decision path: ip_action=block, which no per-IP entry
// or solved-ok state softens, and no M2M carve-out lifts.
func TestPolicyDenyBlocksOnTheDecisionPath(t *testing.T) {
	resetFPPolicies(t)
	b := NewNginxBridge("/tmp/cfm-test-policydeny.sock", "tok", time.Minute, time.Minute)
	SetFingerprintPolicies([]FingerprintPolicy{{ID: "GR", Kind: "country", Action: "deny"}})

	if p := geoFloorDecision(t, b, "%2Fshop"); p["ip_action"] != "block" {
		t.Fatalf("country deny: ip_action=%v", p["ip_action"])
	}
	if p := geoFloorDecision(t, b, "%2Fwc-api%2Fv3%2Forders"); p["ip_action"] != "block" {
		t.Fatalf("country deny on an M2M endpoint: ip_action=%v", p["ip_action"])
	}

	b.mu.Lock()
	b.ipState["203.0.113.77"] = bridgeIPEntry{Action: "challenge", Expires: time.Now().Add(time.Minute)}
	b.cfg.OkIPTTL = time.Minute
	b.okState[okStateKey{IP: "203.0.113.77", Host: "example.com", Scope: "web"}] = time.Now().Add(time.Minute)
	b.mu.Unlock()
	if p := geoFloorDecision(t, b, "%2Fshop"); p["ip_action"] != "block" {
		t.Fatalf("deny under a per-IP challenge and a solved-ok state: ip_action=%v", p["ip_action"])
	}

	// The ip kind floors a challenge the same way as a country.
	SetFingerprintPolicies([]FingerprintPolicy{{ID: "203.0.113.0/24", Kind: "ip", Action: "challenge_v2", Confirm: true}})
	b.mu.Lock()
	delete(b.ipState, "203.0.113.77")
	b.okState = map[okStateKey]time.Time{}
	b.mu.Unlock()
	if p := geoFloorDecision(t, b, "%2Fshop"); p["ip_action"] != "challenge" {
		t.Fatalf("ip challenge floor: ip_action=%v", p["ip_action"])
	}
}

// "Challenge + click" at the verify: a solve covered by an armed click policy
// is asked for the button even WITH input, its re-post passes only with the
// button's click, and the solve says which policy asked.
func TestVerify_PolicyClickAsksEvenWithInput(t *testing.T) {
	base, capt := startVerifyServer(t)
	resetFPPolicies(t)
	const ip, host = "198.51.100.30", "shop.example"
	SetFingerprintPolicies([]FingerprintPolicy{{ID: ip, Kind: "ip", Action: "challenge_v2", Confirm: true}})

	// Real pointer input: under attack on it would pass; under the arm it is asked.
	input := `{"v":1,"wd":false,"ptr":12,"tch":0,"key":0,"mv":400,"hc":8,"ow":1440,"oh":900}`
	post := verifyPoster(t, base, ip, host, confirmUA, time.Now().UTC())
	resp := post(input, nil)
	tok := resp.Header.Get(confirmHeader)
	if resp.StatusCode != http.StatusForbidden || tok == "" {
		t.Fatalf("first POST: status=%d token=%q, want 403 + a token", resp.StatusCode, tok)
	}
	// A key event or pointer moves without the button's click: asked again.
	if resp := post(input, map[string]string{confirmHeader: tok}); resp.StatusCode != http.StatusForbidden || resp.Header.Get(confirmHeader) != tok {
		t.Fatalf("re-post without the click: status=%d, want 403 and the same token", resp.StatusCode)
	}
	if solved, _ := capt.counts(); solved != 0 {
		t.Fatal("a re-post without the click cleared the solve")
	}
	if resp := post(input, map[string]string{confirmHeader: tok, clickHeader: "1"}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("clicked re-post: status=%d, want 303", resp.StatusCode)
	}
	solved, _ := capt.counts()
	if solved != 1 {
		t.Fatalf("solved=%d, want 1", solved)
	}
	s := capt.solved[0]
	if s.V2Confirm != confirmClicked || s.ConfirmArm != "ip" {
		t.Errorf("solve: confirm=%q arm=%q, want clicked / ip", s.V2Confirm, s.ConfirmArm)
	}
	if !strings.Contains(s.HumanitySuffix(), " v2_confirm_arm=ip") {
		t.Errorf("solve line lacks v2_confirm_arm: %q", s.HumanitySuffix())
	}

	// Another address, no policy: input passes straight through.
	if resp := verifyPoster(t, base, "198.51.100.31", host, confirmUA, time.Now().UTC())(input, nil); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("unarmed client with input: status=%d, want 303", resp.StatusCode)
	}
}

func TestConfirmLine_NamesThePolicyArm(t *testing.T) {
	s := ChallengeSolve{IP: "198.51.100.30", Host: "shop.example", URI: "/", ConfirmArm: "asn"}
	if l := s.ConfirmLine(); !strings.Contains(l, " confirm=arm v2_confirm_arm=asn") {
		t.Errorf("confirm line: %q", l)
	}
}

// GET /nginx/ippolicy: the clearance-path lookup answers only a deny, and
// says whether any client deny is armed (the edge asks nothing per client
// while none is).
func TestHandleIPPolicy(t *testing.T) {
	resetFPPolicies(t)
	b := NewNginxBridge("/tmp/ippolicy-test.sock", "tok", time.Minute, time.Minute)
	call := func(token, ip string) (int, map[string]any) {
		req := httptest.NewRequest("GET", "/nginx/ippolicy?ip="+url.QueryEscape(ip), nil)
		if token != "" {
			req.Header.Set("X-CFM-Token", token)
		}
		rec := httptest.NewRecorder()
		b.handleIPPolicy(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if code, _ := call("", "203.0.113.5"); code != 403 {
		t.Fatalf("missing token: code=%d, want 403", code)
	}
	// A challenge policy is no deny: armed=false, nothing per client.
	SetFingerprintPolicies([]FingerprintPolicy{{ID: "203.0.113.0/24", Kind: "ip", Action: "challenge_v2", Confirm: true}})
	if _, out := call("tok", "203.0.113.5"); out["action"] != "" || out["armed"] != false {
		t.Fatalf("challenge only: %v", out)
	}
	SetFingerprintPolicies([]FingerprintPolicy{
		{ID: "203.0.113.0/24", Kind: "ip", Action: "deny"},
		{ID: "198.51.100.0/24", Kind: "ip", Action: "challenge"},
	})
	if _, out := call("tok", "203.0.113.5"); out["action"] != "deny" || out["armed"] != true {
		t.Fatalf("denied client: %v", out)
	}
	if _, out := call("tok", "198.51.100.5"); out["action"] != "" || out["armed"] != true {
		t.Fatalf("challenged client: %v", out)
	}
	if _, out := call("tok", ""); out["action"] != "" {
		t.Fatalf("no ip: %v", out)
	}
	ConfigureFingerprintPolicyEnforcement(false, nil)
	if _, out := call("tok", "203.0.113.5"); out["action"] != "" || out["armed"] != false {
		t.Fatalf("FP_POLICY = 0: %v", out)
	}
	ConfigureFingerprintPolicyEnforcement(true, nil)
}

// Overlapping ip policies: a broader emergency deny is not hidden by a
// narrower challenge; too wide a prefix is refused.
func TestIPPolicyOverlapAndBounds(t *testing.T) {
	resetFPPolicies(t)
	SetFingerprintPolicies([]FingerprintPolicy{
		{ID: "203.0.113.5", Kind: "ip", Action: "challenge_v2"},
		{ID: "203.0.113.0/24", Kind: "ip", Action: "deny"},
		{ID: "0.0.0.0/0", Kind: "ip", Action: "deny"},
		{ID: "10.0.0.0/7", Kind: "ip", Action: "deny"},
		{ID: "::/0", Kind: "ip", Action: "deny"},
	})
	if got := ClientPolicy("203.0.113.5", "", nil).Action; got != "deny" {
		t.Errorf("narrow challenge over broad deny: %q, want deny", got)
	}
	for _, ip := range []string{"192.0.2.1", "11.1.1.1", "2001:db8::1"} {
		if got := ClientPolicy(ip, "", nil).Action; got != "" {
			t.Errorf("too wide a prefix matched %s: %q", ip, got)
		}
	}
}

func TestIPPolicyCapKeepsTheStrongest(t *testing.T) {
	resetFPPolicies(t)
	ps := make([]FingerprintPolicy, 0, ipPolicyMax+1)
	for i := 0; i < ipPolicyMax; i++ {
		ps = append(ps, FingerprintPolicy{ID: fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255), Kind: "ip", Action: "challenge"})
	}
	ps = append(ps, FingerprintPolicy{ID: "198.51.0.0/16", Kind: "ip", Action: "deny"})
	SetFingerprintPolicies(ps)
	if got := ClientPolicy("198.51.7.7", "", nil).Action; got != "deny" {
		t.Errorf("the deny was cut at the cap: %q", got)
	}
}

// The clearance-path lookup honours the decision path's bypasses and the
// edge's country.
func TestHandleIPPolicyBypassesAndEdgeCountry(t *testing.T) {
	resetFPPolicies(t)
	b := NewNginxBridge("/tmp/ippolicy-test2.sock", "tok", time.Minute, time.Minute)
	b.hostBypassFunc = func(h string) bool { return h == "webmail.example.com" }
	SetFingerprintPolicies([]FingerprintPolicy{{ID: "GR", Kind: "country", Action: "deny"}})
	call := func(q string) map[string]any {
		req := httptest.NewRequest("GET", "/nginx/ippolicy?"+q, nil)
		req.Header.Set("X-CFM-Token", "tok")
		rec := httptest.NewRecorder()
		b.handleIPPolicy(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	if out := call("ip=203.0.113.5&host=shop.example.com&country=GR"); out["action"] != "deny" {
		t.Errorf("edge country deny: %v", out)
	}
	if out := call("ip=203.0.113.5&host=webmail.example.com&country=GR"); out["action"] != "" {
		t.Errorf("host bypass must win: %v", out)
	}
	if out := call("ip=203.0.113.5&host=shop.example.com&country=IT"); out["action"] != "" {
		t.Errorf("another country: %v", out)
	}
}

// A 403 a client deny caused is skipped by the 403 counters.
func TestClientPolicyDeny403IsSkipped(t *testing.T) {
	resetFPPolicies(t)
	SetFingerprintPolicies([]FingerprintPolicy{{ID: "203.0.113.0/24", Kind: "ip", Action: "deny"}})
	if !skip403(LogRec{IP: "203.0.113.5", Status: 403, UpstreamName: upstreamPolicyBlock}) {
		t.Error("a client deny's 403 (cfm_block_policy) must be skipped")
	}
	// Keyed on the label alone: a WAF block or an IP ban from the same denied
	// client (a host the deny does not reach, e.g. a bypassed one) still counts.
	if skip403(LogRec{IP: "203.0.113.5", Status: 403, UpstreamName: "cfm_block"}) {
		t.Error("a plain cfm_block 403 from a denied client must count")
	}
	if skip403(LogRec{IP: "203.0.113.5", Status: 429, UpstreamName: upstreamPolicyBlock}) {
		t.Error("only a 403 is skipped")
	}
}

func TestIPPolicyBareIPv6IsItsSlash64(t *testing.T) {
	resetFPPolicies(t)
	SetFingerprintPolicies([]FingerprintPolicy{
		{ID: "2001:db8:1:2::5", Kind: "ip", Action: "deny"},
		{ID: "2001:db8:9:9::5/128", Kind: "ip", Action: "deny"},
		{ID: "198.51.100.7", Kind: "ip", Action: "deny"},
	})
	if h := ClientPolicyForIP("2001:db8:1:2:ffff::1"); h.Action != "deny" {
		t.Errorf("a bare IPv6 target must cover its /64: %+v", h)
	}
	if h := ClientPolicyForIP("2001:db8:1:3::5"); h.Action != "" {
		t.Errorf("the next /64 must not be covered: %+v", h)
	}
	if h := ClientPolicyForIP("2001:db8:9:9::6"); h.Action != "" {
		t.Errorf("an explicit /128 stays a /128: %+v", h)
	}
	if h := ClientPolicyForIP("198.51.100.8"); h.Action != "" {
		t.Errorf("a bare IPv4 target is a /32: %+v", h)
	}
}

func TestConfirmLine_FallbackUnderAnArm(t *testing.T) {
	s := ChallengeSolve{IP: "198.51.100.30", Host: "shop.example", URI: "/", ConfirmArm: "ip", ConfirmFallback: true}
	if l := s.ConfirmLine(); !strings.Contains(l, " confirm=fallback v2_confirm_arm=ip") {
		t.Errorf("confirm line: %q", l)
	}
}

// A WAF rule at challenge_click: its push stores a plain challenge, arms v2 and asks
// the solve for the button's click, on every web host of the IP; an unblock ends it.
func TestVerify_WAFRuleClickAsksEvenWithInput(t *testing.T) {
	base, capt := startVerifyServer(t)
	resetFPPolicies(t)
	resetChallengeV2Marks(t)
	const ip, host = "198.51.100.40", "shop.example"
	b := NewNginxBridge("/tmp/cfm-test-wafclick.sock", "tok", time.Minute, time.Minute)
	got := make(chan string, 1)
	b.SetTriggerHook(func(_, action, _ string, _ time.Duration, _, _, _ string, _ int, _, _, _, _ string, _ []int, _ string, _ []string) {
		got <- action
	})
	if code := postIPPush(t, b, `{"ip":"`+ip+`","action":"challenge_click","host":"other.example","uri":"/","method":"get","reason":"WAF_X","waf_rule_id":302,"ttl_sec":600}`); code != http.StatusOK {
		t.Fatalf("push: %d", code)
	}
	if a := <-got; a != "challenge_click" {
		t.Errorf("the hook got %q", a)
	}
	b.mu.Lock()
	stored := b.ipState[ip].Action
	b.mu.Unlock()
	if stored != "challenge" || !challengeV2MarkCovers(ip, host, "web") {
		t.Fatalf("stored %q, v2 mark %v", stored, challengeV2MarkCovers(ip, host, "web"))
	}

	input := `{"v":1,"wd":false,"ptr":12,"tch":0,"key":0,"mv":400,"hc":8,"ow":1440,"oh":900}`
	post := verifyPoster(t, base, ip, host, confirmUA, time.Now().UTC())
	resp := post(input, nil)
	tok := resp.Header.Get(confirmHeader)
	if resp.StatusCode != http.StatusForbidden || tok == "" {
		t.Fatalf("first POST: status=%d token=%q, want 403 + a token", resp.StatusCode, tok)
	}
	if resp := post(input, map[string]string{confirmHeader: tok}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("re-post without the click: status=%d", resp.StatusCode)
	}
	if resp := post(input, map[string]string{confirmHeader: tok, clickHeader: "1"}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("clicked re-post: status=%d, want 303", resp.StatusCode)
	}
	if solved, _ := capt.counts(); solved != 1 || capt.solved[0].ConfirmArm != "waf" {
		t.Fatalf("solved=%d arm=%q", solved, capt.solved[0].ConfirmArm)
	}

	// a policy that would spare a good bot does not stand in front of the mark
	SetFingerprintPolicies([]FingerprintPolicy{{ID: ip, Kind: "ip", Action: "challenge_v2", Confirm: true}})
	if arm := confirmArm("", ip); arm != "waf" {
		t.Errorf("beside an ip policy: %q", arm)
	}
	clearChallengeV2Marks(ip)
	if arm := confirmArm("", ip); arm != "ip" {
		t.Errorf("after an unblock the policy is left: %q", arm)
	}
	resetFPPolicies(t)
	if arm := confirmArm("", ip); arm != "" {
		t.Errorf("after an unblock: %q", arm)
	}
	// challenge_v2 asks for no click
	postIPPush(t, b, `{"ip":"`+ip+`","action":"challenge_v2","host":"o.example","uri":"/","method":"get","reason":"WAF_X","waf_rule_id":302,"ttl_sec":600}`)
	if arm := confirmArm("", ip); arm != "" {
		t.Errorf("challenge_v2: %q", arm)
	}
}
