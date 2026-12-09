package detectors

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cfm/internal/logging"
	webdet "cfm/internal/webdetector"
)

// The hook-written result=solved line: every field older tooling reads keeps
// its place, src=, scope= and ref= follow the geo fields, and the legacy free-text
// " - (AS…, Country)" tail stays last.
func TestChallengeSolvedLine_FieldOrder(t *testing.T) {
	s := webdet.ChallengeSolve{
		IP: "203.0.113.40", Host: "shop.example.com", URI: "/", Diff: 16, UA: "Mozilla/5.0",
		Country: "Greece", CountryISO: "GR", ASN: 6799, ASNName: "OTEnet S.A.", PTR: "ppp.otenet.gr",
		SrcResolved: true, Scope: "panel:2083", Ref: "AbCd1234",
	}
	line := challengeSolvedLine(s, "WAF_IP_HOST", 602) + s.LegacyGeoTail()
	if !strings.HasPrefix(line, "[challenge] ip=203.0.113.40 host=shop.example.com uri=/ result=solved ") {
		t.Fatalf("head moved: %q", line)
	}
	const tail = ` reason=WAF_IP_HOST waf_rule_id=602 cc=GR asn=6799 asn_name="OTEnet S.A." ptr=ppp.otenet.gr src=- scope=panel:2083 ref=AbCd1234 - (AS6799 OTEnet S.A., Greece)`
	if !strings.HasSuffix(line, tail) {
		t.Fatalf("tail:\n got %q\nwant suffix %q", line, tail)
	}
	// Unset (a literal that never went through verify): no scope= or ref= at all.
	s.Scope, s.Ref = "", ""
	if got := challengeSolvedLine(s, "", 0); strings.Contains(got, "scope=") || strings.Contains(got, "ref=") {
		t.Fatalf("unset scope rendered: %q", got)
	}
}

// The hook-written solve line carries the under-attack confirm, inside the
// humanity suffix.
func TestChallengeSolvedLine_CarriesConfirm(t *testing.T) {
	s := webdet.ChallengeSolve{
		IP: "203.0.113.41", Host: "shop.example.com", URI: "/", UA: "Mozilla/5.0",
		HumanityScored: true, V2Grain: "vhost", V2Confirm: "clicked", V2ConfirmMS: 2100,
	}
	if line := challengeSolvedLine(s, "", 0); !strings.Contains(line, " v2=vhost v2_confirm=clicked v2_confirm_ms=2100") {
		t.Fatalf("confirm missing from the solve line: %q", line)
	}
}

// The real JA4 (SHADOW, N6) follows ref= on both solved-line writers, before
// the legacy tail; ja4n only when it differs (a resumed connection); nothing
// at all when the edge sent none.
func TestChallengeSolvedLine_JA4AfterRef(t *testing.T) {
	s := webdet.ChallengeSolve{
		IP: "203.0.113.42", Host: "shop.example.com", URI: "/", UA: "Mozilla/5.0",
		Country: "Greece", CountryISO: "GR", ASN: 6799, ASNName: "OTEnet S.A.",
		Ref: "AbCd1234",
		JA4: "t13d1515h2_8daaf6152771_0ece2fe8a3fb", JA4N: "t13d1514h2_8daaf6152771_bc9a4605e104",
	}
	const want = ` ref=AbCd1234 ja4=t13d1515h2_8daaf6152771_0ece2fe8a3fb ja4n=t13d1514h2_8daaf6152771_bc9a4605e104`
	if line := challengeSolvedLine(s, "", 0) + s.LegacyGeoTail(); !strings.HasSuffix(line, want+" - (AS6799 OTEnet S.A., Greece)") {
		t.Fatalf("hook line:\n got %q\nwant %q before the legacy tail", line, want)
	}
	if line := s.SolvedLine(); !strings.HasSuffix(line, want) {
		t.Fatalf("fallback line:\n got %q\nwant suffix %q", line, want)
	}
	s.JA4N = s.JA4
	if line := s.SolvedLine(); strings.Contains(line, "ja4n=") {
		t.Fatalf("equal ja4n repeated: %q", line)
	}
	s.JA4, s.JA4N = "", ""
	if line := challengeSolvedLine(s, "", 0); strings.Contains(line, "ja4") {
		t.Fatalf("no JA4 must add nothing: %q", line)
	}
}

// ua_stack= (SHADOW) rides the hook-written solve line too, after ja4= and
// before the legacy tail.
func TestChallengeSolvedLine_UAStack(t *testing.T) {
	s := webdet.ChallengeSolve{
		IP: "203.0.113.43", Host: "shop.example.com", URI: "/", UA: "Mozilla/5.0", UAFamily: "Safari",
		Country: "Greece", CountryISO: "GR", ASN: 6799, ASNName: "OTEnet S.A.",
		JA4: "t13d1517h2_8daaf6152771_cb7bf5808d99",
	}
	const want = ` ja4=t13d1517h2_8daaf6152771_cb7bf5808d99 ua_stack=safari/not_apple - (AS6799 OTEnet S.A., Greece)`
	if line := challengeSolvedLine(s, "", 0) + s.LegacyGeoTail(); !strings.HasSuffix(line, want) {
		t.Fatalf("hook line:\n got %q\nwant suffix %q", line, want)
	}
}

// The hook's solved line reaches the JSON twin without its free-text geo
// tail (which the parser would read as words, or as a key for an ASN name
// holding "="), typed, with host and reason quoted when not a token (a
// forged Host header cannot write a key).
func TestChallengeSolvedLine_JSONTwin(t *testing.T) {
	p := filepath.Join(t.TempDir(), "cfm.challenges.json.log")
	logging.SetChallengeJSONPathForTest(p)
	logging.EnableChallengeJSON(true)
	t.Cleanup(func() { logging.EnableChallengeJSON(false); logging.SetChallengeJSONPathForTest("") })
	s := webdet.ChallengeSolve{
		IP: "203.0.113.44", Host: `"x result=v2_reject ip=9.9.9.9`, URI: "/", UA: "Mozilla/5.0",
		Country: "Greece", CountryISO: "GR", ASN: 6799, ASNName: "A=B Telecom",
	}
	logChallengeSolved(s, "WAF CVE", 602)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	if m["event"] != "solved" || m["ip"] != "203.0.113.44" || m["dup"] != nil || m["asn_name"] != "A=B Telecom" || m["reason"] != "WAF CVE" ||
		m["waf_rule_id"] != float64(602) || m["words"] != nil || m["A"] != nil {
		t.Fatalf("hook line JSON: %v", m)
	}
}
