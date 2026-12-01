package detectors

import (
	"strings"
	"testing"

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
	line := challengeSolvedLine(s, "WAF_IP_HOST", 602)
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
