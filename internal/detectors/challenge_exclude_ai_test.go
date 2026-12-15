package detectors

import (
	"bufio"
	"os"
	"strings"
	"testing"
)

const shippedAIExclude = "../../configs/challenge_exclude_ai.txt"

// The generated AI file (scripts/build_ai_fetchers.py) must load whole: the
// loader drops a rule with one unusable or too-wide nets entry, and a dropped
// rule means that bot is challenged again on every vhost-wide challenge.
func TestShippedAIExcludeFile_LoadsEveryRule(t *testing.T) {
	f, err := os.Open(shippedAIExclude)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer f.Close()
	want := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if strings.HasPrefix(strings.TrimSpace(sc.Text()), "ua=") {
			want++
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read: %v", err)
	}
	ce, err := LoadChallengeExclude(shippedAIExclude)
	if err != nil || ce == nil {
		t.Fatalf("load: ce=%v err=%v", ce, err)
	}
	if ce.Len() != want || want == 0 {
		t.Fatalf("loaded %d rules, file has %d rule lines", ce.Len(), want)
	}
	for _, r := range ce.rules {
		if len(r.nets) == 0 || r.ua == "" || r.action != "skip_vhost_only" || r.modeAny {
			t.Errorf("rule is not nets AND ua, skip_vhost_only: %q", r.raw)
		}
	}
}

// Every bot the file names is exempt from a vhost-wide challenge from its
// own ranges, with a UA as the bot sends it (the first address of each
// rule's first range, so an operator's list change never breaks the test);
// the same UA from elsewhere is not (104.28.219.140, seen 2026-12-15, is a
// WARP client calling itself ChatGPT-User while it scanned for /.env), and
// neither is a browser on the operators' networks.
func TestShippedAIExcludeFile_RealAndSpoofedClients(t *testing.T) {
	ce, err := LoadChallengeExclude(shippedAIExclude)
	if err != nil || ce == nil {
		t.Fatalf("load: %v", err)
	}
	none := func() string { return "" }
	uaFor := map[string]string{
		"*chatgpt-user*":     "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot",
		"*oai-searchbot*":    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36; compatible; OAI-SearchBot/1.4; robots.txt; +https://openai.com/searchbot",
		"*gptbot*":           "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.3; +https://openai.com/gptbot)",
		"*perplexitybot*":    "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
		"*perplexity-user*":  "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)",
		"*claudebot*":        "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
		"*claude-searchbot*": "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +searchbot@anthropic.com)",
		"*claude-user*":      "Claude-User",
	}
	seen := map[string]bool{}
	for _, r := range ce.rules {
		ua, ok := uaFor[r.ua]
		if !ok {
			t.Errorf("rule for an unknown UA %q: add it here with the UA the bot sends", r.ua)
			continue
		}
		seen[r.ua] = true
		ip := r.nets[0].Addr().String()
		act, rule, ok := ce.MatchNoDNS(ip, "shop.gr", ua, none, none, "CHALLENGE_VHOST")
		if !ok || act != "skip_vhost_only" {
			t.Errorf("%s %q: not exempt (ok=%v act=%q)", ip, ua, ok, act)
		}
		// The lift's log line carries the rule cut to 160 characters: it must
		// still name the bot.
		if ok && !strings.HasPrefix(rule, "ua="+r.ua+";") {
			t.Errorf("logged rule %q does not start with the bot's ua=%s", rule, r.ua)
		}
	}
	for tok := range uaFor {
		if !seen[tok] {
			t.Errorf("no rule for %s", tok)
		}
	}
	held := []struct{ ip, ua string }{
		{"104.28.219.140", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ChatGPT-User/1.0; +https://openai.com/bot)"},
		{"203.0.113.7", "Claude-User"},
		// Anthropic's SHARED outbound range (every customer's connectors,
		// Claude Code cloud sandboxes: a review session egressed from
		// 160.79.106.145): a chosen "Claude-User" UA from there must not lift
		// a vhost-wide challenge (review of the first draft, 2026-12-15).
		{"160.79.106.145", "curl/8 Claude-User"},
		{"153.61.216.10", "Claude-User"},
		// bots.json listed 153.61.208.192/27, inside the shared 153.61.208.0/20:
		// the generator drops it.
		{"153.61.208.200", "Claude-User"},
		{"160.79.106.183", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"},
		{"9.205.30.158", "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)"},
	}
	for _, c := range held {
		if _, rule, ok := ce.MatchNoDNS(c.ip, "shop.gr", c.ua, none, none, "CHALLENGE_VHOST"); ok {
			t.Errorf("%s %q: exempt by %q, want challenged", c.ip, c.ua, rule)
		}
	}
}

func TestChallengeExcludeWithRules(t *testing.T) {
	var nilCE *ChallengeExclude
	if got := nilCE.WithRules(nil); got != nil {
		t.Fatalf("nil+nil = %v, want nil", got)
	}
	op := &ChallengeExclude{rules: []challengeExcludeRule{{raw: "op", ua: "*x*", action: "skip"}}}
	ai := &ChallengeExclude{rules: []challengeExcludeRule{{raw: "ai", ua: "*x*", action: "skip_vhost_only"}}}
	got := op.WithRules(ai)
	if got.Len() != 2 || got.rules[0].raw != "op" || got.rules[1].raw != "ai" {
		t.Fatalf("order: %+v", got.rules)
	}
	if op.Len() != 1 || ai.Len() != 1 {
		t.Fatal("WithRules modified an argument")
	}
	// The operator's rule matches first: its action wins.
	if act, _, _ := got.Match("1.2.3.4", "h", "x", "", "", "CHALLENGE_VHOST"); act != "skip" {
		t.Fatalf("action = %q, want the operator rule's skip", act)
	}
	if nilCE.WithRules(ai).Len() != 1 || op.WithRules(nil).Len() != 1 {
		t.Fatal("nil side")
	}
}
