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

// conv is logging.ChallengeLineJSON decoded.
func conv(t *testing.T, line string, now time.Time) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(logging.ChallengeLineJSON(line, now), &m); err != nil {
		t.Fatalf("bad JSON for %q: %v", line, err)
	}
	return m
}

// Every key=value on a verify outcome line reaches the JSON object, typed as
// documented (logging.ChallengeLineJSON), for each of the four line builders.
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
		"verify_reject": verifyRejectLine("198.51.100.7", "shop.gr", "bad_token", "/next path", "curl/8", "") +
			ChallengeSolve{CountryISO: "US", ASN: 22773, ASNName: "Cox Communications"}.GeoSuffix(),
	}
	for ev, line := range cases {
		m := conv(t, line, now)
		if m["event"] != ev || m["ts"] != "2026-12-09T10:00:00Z" || m["tag"] != "challenge" || m["msg"] != nil || m["dup"] != nil {
			t.Fatalf("%s: event/ts/tag/msg/dup: %v", ev, m)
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
			if m["reason"] != "bad_token" || m["next"] != "/next path" || m["ua"] != "curl/8" ||
				m["cc"] != "US" || m["asn"] != float64(22773) || m["asn_name"] != "Cox Communications" {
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
	// The builders' own typing: would_ask splits on +, ms/diff are numbers.
	if wa, _ := conv(t, s.RejectLine(), now)["would_ask"].([]any); len(wa) != 2 || wa[0] != "hs_add" || wa[1] != "hs_mid" {
		t.Errorf("would_ask must split on +: %#v", wa)
	}
	if m := conv(t, s.SolvedLine(), now); m["ms"] != float64(42) || m["diff"] != float64(18) {
		t.Errorf("ms/diff must be numbers: %#v %#v", m["ms"], m["diff"])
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
		m := conv(t, line, now)
		if m["ip"] != "198.51.100.9" || m["host"] != evil || m["event"] != name || m["dup"] != nil {
			t.Fatalf("%s: forged: %v (line %q)", name, m, line)
		}
	}
}

// verifyRejectLog (the verify path's writer) reaches the JSON twin.
func TestVerifyRejectLogReachesJSON(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cfm.challenges.json.log")
	logging.SetChallengeJSONPathForTest(p)
	logging.ConfigureChallengeLogs(true, true)
	t.Cleanup(func() { logging.ConfigureChallengeLogs(true, false); logging.SetChallengeJSONPathForTest("") })
	verifyRejectLog(verifyRejectLine("198.51.100.8", "shop.gr", "missing_cookie", "/", "ua", ""))
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil || m["event"] != "verify_reject" || m["reason"] != "missing_cookie" {
		t.Fatalf("row: %v %v", m, err)
	}
}

// The request-fed lines quote a Host header that is not a plain token, so it
// cannot add a key (a trap URL needs one GET).
func TestTrapLineQuotesHost(t *testing.T) {
	for _, h := range []string{`"a"result=solved`, `a result=solved enforced=challenge`} {
		m := conv(t, trapLine("comment", false, "198.51.100.3", h, "", "ua"), time.Now())
		if m["host"] != h || m["result"] != nil || m["enforced"] != nil || m["msg"] != nil {
			t.Fatalf("trap row forged by %q: %v", h, m)
		}
	}
}
