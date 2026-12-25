package webdetector

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgenative"
	"cfm/internal/enrich"
)

type asnBuildEnricher struct {
	countingEnricher
	asked int
}

func (e *asnBuildEnricher) LookupASNBuild(string) (uint, string, uint64) {
	e.asked++
	return 6799, "OTE", 100
}

// The edge's native ASN is compared only when the edge sent it, and an
// enricher that cannot say its database's build compares nothing.
func TestSeeNativeASN(t *testing.T) {
	b := NewNginxBridge("/tmp/cfm-test.sock", "tok", time.Minute, time.Minute)
	b.seeNativeASN("192.0.2.1", "6799", "100") // no enricher
	b.enr = &countingEnricher{}
	b.seeNativeASN("192.0.2.1", "6799", "100")
	e := &asnBuildEnricher{}
	b.enr = e
	b.seeNativeASN("192.0.2.1", "", "")
	b.seeNativeASN("", "6799", "100")
	if e.asked != 0 {
		t.Fatalf("looked up %d times for nothing", e.asked)
	}
	before := edgenative.ASN.Read()
	b.seeNativeASN("192.0.2.1", "6799", "100")
	b.seeNativeASN("192.0.2.1", "3329", "100")
	after := edgenative.ASN.Read()
	if after.V4.Agree-before.V4.Agree != 1 || after.V4.Differ-before.V4.Differ != 1 {
		t.Errorf("before %+v after %+v", before, after)
	}
}

// The edge's ASN decides only with asnd=1, and 0 is an answer.
func TestDecidingEdgeASN(t *testing.T) {
	for q, want := range map[string]struct {
		n  uint32
		ok bool
	}{
		"":                            {},
		"asn=6799&asnb=100":           {}, // shadow
		"asnb=0":                      {}, // nothing reported
		"asnd=1":                      {},
		"asn=&asnd=1":                 {},
		"asn=x&asnd=1":                {},
		"asn=4294967296&asnd=1":       {},
		"asn=6799&asnb=100&asnd=1":    {6799, true},
		"asn=4294967295&asnb=&asnd=1": {4294967295, true},
		"asn=0&asnb=100&asnd=1":       {0, true},
	} {
		v, err := url.ParseQuery(q)
		if err != nil {
			t.Fatal(err)
		}
		if n, ok := decidingEdgeASN(v); ok != want.ok || ok && n != want.n {
			t.Errorf("%q: %d %v, want %+v", q, n, ok, want)
		}
	}
}

// Where the edge's ASN decides, the ASN policies, the challenge-access entries
// and the clearance path's deny use it; in shadow, or without one, the
// daemon's own (ownASN: 1).
type ownASN struct {
	countingEnricher
	asked int
}

func (o *ownASN) LookupCachedOrAsync(string) enrich.Result {
	o.asked++
	return enrich.Result{ASN: 1}
}

func TestEdgeASNDecides(t *testing.T) {
	resetFPPolicies(t)
	t.Cleanup(func() { SetFingerprintPolicyGeoResolver(nil) })
	SetFingerprintPolicyGeoResolver(func(string) (string, uint64) { return "DE", 1 })
	b := NewNginxBridge("/tmp/cfm-test-edgeasn.sock", "tok", time.Minute, time.Minute)
	c := &ownASN{}
	b.enr = c
	SetFingerprintPolicies([]FingerprintPolicy{{ID: "64500", Kind: "asn", Action: "deny"}})
	ask := func(h func(*httptest.ResponseRecorder, string), args string) map[string]any {
		t.Helper()
		rr := httptest.NewRecorder()
		h(rr, args)
		var out map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatalf("%d %s", rr.Code, rr.Body)
		}
		return out
	}
	decision := func(rr *httptest.ResponseRecorder, args string) {
		req := httptest.NewRequest("GET", "/nginx/decision?ip=203.0.113.77&host=example.com&uri=%2F&method=GET&ua=x&country=GR"+args, nil)
		req.Header.Set("X-CFM-Token", "tok")
		b.handleDecision(rr, req)
	}
	policy := func(rr *httptest.ResponseRecorder, args string) {
		req := httptest.NewRequest("GET", "/nginx/ippolicy?ip=203.0.113.77&country=GR"+args, nil)
		req.Header.Set("X-CFM-Token", "tok")
		b.handleIPPolicy(rr, req)
	}
	for _, x := range []struct {
		args string
		deny bool
	}{
		{"&asn=64500&asnb=5&asnd=1", true},
		{"&asn=64500&asnb=5", false}, // shadow: the daemon's own is 1
		{"&asn=0&asnb=5&asnd=1", false},
		{"&asnb=0", false},
		{"", false},
	} {
		c.asked = 0
		p := ask(decision, x.args)
		if (p["ip_action"] == "block") != x.deny {
			t.Errorf("decision%s: %v, want deny %v", x.args, p["ip_action"], x.deny)
		}
		if decides := strings.Contains(x.args, "asnd=1"); decides != (c.asked == 0) {
			t.Errorf("decision%s: %d lookups of the daemon's own", x.args, c.asked)
		}
		if p := ask(policy, x.args); (p["action"] == "deny") != x.deny {
			t.Errorf("ippolicy%s: %v, want deny %v", x.args, p, x.deny)
		}
	}
	// "no record" from the edge is not the daemon's ASN 1
	SetFingerprintPolicies([]FingerprintPolicy{{ID: "1", Kind: "asn", Action: "deny"}})
	if p := ask(decision, "&asn=0&asnd=1"); p["ip_action"] == "block" {
		t.Errorf("asn=0 fell back to the daemon's own")
	}
	if p := ask(decision, "&asnb=0"); p["ip_action"] != "block" {
		t.Errorf("no ASN from the edge: the daemon's own does not decide: %v", p)
	}
	if p := ask(policy, "&asn=0&asnd=1"); p["action"] == "deny" {
		t.Errorf("ippolicy: asn=0 fell back to the daemon's own")
	}

	SetFingerprintPolicies(nil)
	var got uint32
	b.ChallengeAccessExempt = func(_ ChallengeAccessInput, asn func() uint32) bool { got = asn(); return false }
	b.mu.Lock()
	b.ipState["203.0.113.77"] = bridgeIPEntry{Action: "challenge", Expires: time.Now().Add(time.Minute)}
	b.mu.Unlock()
	ask(decision, "&asn=64500&asnd=1")
	if got != 64500 {
		t.Errorf("challenge access was given ASN %d", got)
	}
}
