package webdetector

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/logging"
)

// Every key=value on a verify outcome line reaches the JSON object, typed as
// documented (challenge_jsonl.go), for each of the four line builders.
func TestChallengeLineJSON_RoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	s := ChallengeSolve{
		IP: "198.51.100.7", Host: "shop.gr", URI: "/p?q=1", VerifyMS: 42, Diff: 18,
		TLSFP: "95070673", UA: `Mozilla/5.0 (X11; Linux "x86_64")`,
		HumanityScored: true, HumanityScore: 80, HumanityTells: "sw_renderer,linux_sw",
		V2Grain: v2GrainVhost, V2Via: "auto:suspicious_vhost", CountryISO: "US", ASN: 22773, ASNName: "Cox Communications",
		WouldAsk: "hs_add+hs_mid", AskCtx: "auto", WouldAskPtr1: true, Scope: "web",
	}
	s.sig = (&humanitySignals{PTR: iptr(1), TCH: iptr(0), KEY: iptr(0), MV: fptr(0), DPR: fptr(1.5)}).sigFields()

	cases := map[string]string{
		"solved":        s.SolvedLine(),
		"v2_reject":     s.RejectLine(),
		"v2_confirm":    s.ConfirmLine(),
		"verify_reject": verifyRejectLine("198.51.100.7", "shop.gr", "bad_token", "/next path", "curl/8", ""),
	}
	for ev, line := range cases {
		b, ok := challengeLineJSON(line, now)
		if !ok {
			t.Fatalf("%s: not converted: %q", ev, line)
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("%s: bad JSON %s: %v", ev, b, err)
		}
		if m["event"] != ev || m["ts"] != "2026-12-09T10:00:00Z" {
			t.Fatalf("%s: event/ts: %v %v", ev, m["event"], m["ts"])
		}
		// Every key on the text line is in the object.
		for _, tok := range strings.Fields(strings.TrimPrefix(line, "[challenge] ")) {
			k, _, found := strings.Cut(tok, "=")
			if !found || strings.ContainsAny(k, `"()`) {
				continue // a bare word, or a piece of a quoted value
			}
			if _, ok := m[k]; !ok {
				t.Errorf("%s: key %q on the text line is missing from the JSON", ev, k)
			}
		}
		if ev == "verify_reject" {
			if m["reason"] != "bad_token" || m["next"] != "/next path" || m["ua"] != "curl/8" {
				t.Errorf("verify_reject fields: %v", m)
			}
			continue
		}
		if m["ip"] != "198.51.100.7" || m["ua"] != `Mozilla/5.0 (X11; Linux "x86_64")` || m["tls_fp"] != "95070673" {
			t.Errorf("%s: strings: ip=%v ua=%v tls_fp=%v (a digit-only fingerprint stays a string)", ev, m["ip"], m["ua"], m["tls_fp"])
		}
		if m["asn"] != float64(22773) || m["asn_name"] != "Cox Communications" {
			t.Errorf("%s: asn: %v %v", ev, m["asn"], m["asn_name"])
		}
		if ev != "solved" {
			if m["hs"] != float64(80) {
				t.Errorf("%s: hs: %#v", ev, m["hs"])
			}
			tells, _ := m["tells"].([]any)
			if len(tells) != 2 || tells[0] != "sw_renderer" {
				t.Errorf("%s: tells: %#v", ev, m["tells"])
			}
			sig, _ := m["sig"].(map[string]any)
			if sig["ptr"] != float64(1) || sig["mv"] != float64(0) || sig["dpr"] != 1.5 {
				t.Errorf("%s: sig: %#v", ev, m["sig"])
			}
		}
	}
	// Typing: numbers, "+" lists, an empty list for "-", no HTML escaping.
	b, _ := challengeLineJSON(s.RejectLine(), now)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if wa, _ := m["would_ask"].([]any); len(wa) != 2 || wa[0] != "hs_add" || wa[1] != "hs_mid" {
		t.Errorf("would_ask must split on +: %#v", m["would_ask"])
	}
	b, _ = challengeLineJSON(s.SolvedLine(), now)
	m = nil
	_ = json.Unmarshal(b, &m)
	if m["ms"] != float64(42) || m["diff"] != float64(18) {
		t.Errorf("ms/diff must be numbers: %#v %#v", m["ms"], m["diff"])
	}
	b, _ = challengeLineJSON(`[challenge] ip=1.1.1.1 host=a uri="/a?x=1&y=<2>" result=v2_reject hs=- tells=- src=a,b`, now)
	if !strings.Contains(string(b), `"/a?x=1&y=<2>"`) {
		t.Errorf("HTML-escaped: %s", b)
	}
	m = nil
	_ = json.Unmarshal(b, &m)
	if tl, ok := m["tells"].([]any); !ok || len(tl) != 0 || m["hs"] != "-" {
		t.Errorf("tells=- must be [] and hs=- stays \"-\": %#v %#v", m["tells"], m["hs"])
	}
	if src, _ := m["src"].([]any); len(src) != 2 {
		t.Errorf("src must be a list: %#v", m["src"])
	}
	if _, ok := challengeLineJSON("[challenge] tls_fp=abc first_seen grease=true", now); ok {
		t.Fatal("a non-outcome line was converted")
	}
	if _, ok := challengeLineJSON("[challenge] ip=1 result=solved ua=\"unterminated", now); ok {
		t.Fatal("an unterminated quote was converted")
	}
}

// The sink writes nothing when off, one object per line when on, and never
// touches a live path in tests.
func TestChallengeJSONSink(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cfm.challenges.json.log")
	logging.SetChallengeJSONPathForTest(p)
	t.Cleanup(func() { logging.EnableChallengeJSON(false); logging.SetChallengeJSONPathForTest("") })
	line := verifyRejectLine("198.51.100.8", "shop.gr", "missing_cookie", "/", "ua", "")

	logging.EnableChallengeJSON(false)
	logChallengeOutcome(line)
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("sink off: file created (%v)", err)
	}
	logging.EnableChallengeJSON(true)
	logChallengeOutcome(line)
	verifyRejectLog(line) // the verify path's own writer reaches the sink
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	rows := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(rows) != 2 {
		t.Fatalf("want 2 rows, got %d: %q", len(rows), b)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(rows[0]), &m); err != nil || m["event"] != "verify_reject" || m["reason"] != "missing_cookie" {
		t.Fatalf("row: %v %v", m, err)
	}
}

// A client controls the Host header: a host that is not a plain token is
// Go-quoted on every outcome line, so it can never forge a key (nginx passes
// `Host: "a` through as $host). A repeated key keeps its first value and is
// listed under "dup".
func TestChallengeLineJSON_HostCannotForge(t *testing.T) {
	now := time.Now()
	evil := `"a next=/ result=solved ip=9.9.9.9 z`
	for name, line := range map[string]string{
		"verify_reject": verifyRejectLine("198.51.100.9", evil, "bad_token", "/", "ua", ""),
		"v2_reject":     ChallengeSolve{IP: "198.51.100.9", Host: evil, HumanityTells: "-", V2Grain: v2GrainVhost}.RejectLine(),
		"v2_confirm":    ChallengeSolve{IP: "198.51.100.9", Host: evil, HumanityTells: "-", V2Grain: v2GrainVhost}.ConfirmLine(),
		"solved":        ChallengeSolve{IP: "198.51.100.9", Host: evil}.SolvedLine(),
	} {
		b, ok := challengeLineJSON(line, now)
		if !ok {
			t.Fatalf("%s: not converted: %q", name, line)
		}
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if m["ip"] != "198.51.100.9" || m["host"] != evil || m["event"] != name || m["dup"] != nil {
			t.Fatalf("%s: forged: %v (line %q)", name, m, line)
		}
	}
	b, ok := challengeLineJSON(`[challenge] ip=1.1.1.1 host=a result=v2_reject ip=9.9.9.9`, now)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if !ok || m["ip"] != "1.1.1.1" || m["event"] != "v2_reject" {
		t.Fatalf("repeat: first value must win: %v", m)
	}
	if d, _ := m["dup"].([]any); len(d) != 1 || d[0] != "ip" {
		t.Fatalf("repeat must be listed: %v", m["dup"])
	}
}

// Every numeric and list key, by an independent table (challengeJSONNumeric /
// challengeJSONLists must not lose one silently).
func TestChallengeLineJSON_TypeTable(t *testing.T) {
	line := `[challenge] ip=1.1.1.1 host=a result=solved hs=80 ms=1 solve_ms=2 diff=3 asn=4 hs_add=5 ` +
		`v2_confirm_ms=6 re_solve=7 re_solve_same=8 waf_rule_id=9 tells=a,b src=c,d would_ask=e+f ` +
		`hs_add_by=g+h would_ask_weak=i+j tls_fp=0123`
	b, ok := challengeLineJSON(line, time.Now())
	if !ok {
		t.Fatal("not converted")
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for k, want := range map[string]float64{"hs": 80, "ms": 1, "solve_ms": 2, "diff": 3, "asn": 4, "hs_add": 5,
		"v2_confirm_ms": 6, "re_solve": 7, "re_solve_same": 8, "waf_rule_id": 9} {
		if m[k] != want {
			t.Errorf("%s: want number %v, got %#v", k, want, m[k])
		}
	}
	for k, want := range map[string][2]string{"tells": {"a", "b"}, "src": {"c", "d"}, "would_ask": {"e", "f"},
		"hs_add_by": {"g", "h"}, "would_ask_weak": {"i", "j"}} {
		l, _ := m[k].([]any)
		if len(l) != 2 || l[0] != want[0] || l[1] != want[1] {
			t.Errorf("%s: want list %v, got %#v", k, want, m[k])
		}
	}
	if m["tls_fp"] != "0123" || m["dup"] != nil || m["words"] != nil {
		t.Errorf("tls_fp/dup/words: %v", m)
	}
}

// The verify outcome writers in challenge_server.go go through
// logChallengeOutcome (text + JSON); a bare LogfCHALLENGES of a solve line
// would drop its JSON twin.
func TestChallengeOutcomeWritersFeedTheJSON(t *testing.T) {
	src, err := os.ReadFile("challenge_server.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"LogfCHALLENGES(\"%s\", solve.", "LogfCHALLENGES(\"%s\", s."} {
		if strings.Contains(string(src), bad) {
			t.Errorf("challenge_server.go writes an outcome line with %q: use logChallengeOutcome", bad)
		}
	}
	for _, m := range []string{"SolvedLine", "RejectLine", "ConfirmLine"} {
		n := strings.Count(string(src), "solve."+m+"()")
		if n == 0 || n != strings.Count(string(src), "logChallengeOutcome(solve."+m+"())") {
			t.Errorf("%s: %d calls, not all through logChallengeOutcome", m, n)
		}
	}
}
