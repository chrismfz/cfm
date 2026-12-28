package webdetector

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func resetClientDeny(t *testing.T) {
	t.Helper()
	resetFPPolicies(t)
	SetEdgeClientDenyMode("")
	t.Cleanup(func() { SetEdgeClientDenyMode("") })
}

func clientDenyFeed(t *testing.T, b *NginxBridge, query string) (map[string]any, clientDenies) {
	t.Helper()
	req := httptest.NewRequest("GET", "/nginx/clientdeny"+query, nil)
	req.Header.Set("X-CFM-Token", "tok")
	rec := httptest.NewRecorder()
	b.handleClientDeny(rec, req)
	if rec.Code != 200 || rec.Header().Get("Content-Length") != strconv.Itoa(rec.Body.Len()) {
		t.Fatalf("clientdeny%s: %d, length %q of %d", query, rec.Code, rec.Header().Get("Content-Length"), rec.Body.Len())
	}
	var raw map[string]any
	var d clientDenies
	if json.Unmarshal(rec.Body.Bytes(), &raw) != nil || json.Unmarshal(rec.Body.Bytes(), &d) != nil {
		t.Fatalf("clientdeny%s: %s", query, rec.Body)
	}
	return raw, d
}

// The fixture was shared with the Lua match (edge-native/0007-edge-lists): the daemon's answers
// and its feed (F lines) here, the edge's answers from that feed there.
func TestClientDenyFixture(t *testing.T) {
	resetClientDeny(t)
	f, err := os.Open("../../scripts/tests/fixtures/client_deny.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b := NewNginxBridge("/tmp/clientdeny-test.sock", "tok", time.Minute, time.Minute)
	now := time.Now()
	var ps []FingerprintPolicy
	var want []string
	sets, checked := 1, 0
	ready := false
	prepare := func() {
		if ready {
			return
		}
		ready = true
		SetFingerprintPolicies(ps)
		_, d := clientDenyFeed(t, b, "")
		var got []string
		for kind, m := range map[string]map[string]int64{"country": d.Country, "asn": d.ASN, "net": d.Net} {
			for k, exp := range m {
				if exp != 0 {
					exp -= now.Unix()
				}
				got = append(got, fmt.Sprintf("F %s %s %d", kind, k, exp))
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("set %d: the feed is\n%s\nthe fixture says\n%s", sets, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		x := strings.Fields(line)
		switch x[0] {
		case "P":
			p := FingerprintPolicy{Kind: x[1], ID: x[2], Action: x[3]}
			if n, err := strconv.Atoi(x[4]); err != nil {
				t.Fatal(line)
			} else if n != 0 {
				p.ExpiresAt = now.Add(time.Duration(n) * time.Second)
			}
			ps = append(ps, p)
		case "F":
			want = append(want, line)
		case "R":
			prepare()
			ps, want, ready = nil, nil, false
			sets++
		case "C":
			prepare()
			if x[4] == "ask" {
				continue
			}
			country := strings.TrimPrefix(x[2], "-")
			asn, _ := strconv.ParseUint(x[3], 10, 32)
			got := "no"
			if ClientPolicy(x[1], country, func() uint64 { return asn }).Action == "deny" {
				got = "deny"
			}
			if got != x[4] {
				t.Errorf("set %d: %s: the daemon says %s", sets, line, got)
			}
			checked++
		default:
			t.Fatalf("unknown line %q", line)
		}
	}
	if err := sc.Err(); err != nil || checked < 30 || sets < 4 {
		t.Fatalf("read %d checks in %d sets: %v", checked, sets, err)
	}
}

func TestClientDenyFeedModes(t *testing.T) {
	resetClientDeny(t)
	b := NewNginxBridge("/tmp/clientdeny-test2.sock", "tok", time.Minute, time.Minute)
	rec := httptest.NewRecorder()
	b.handleClientDeny(rec, httptest.NewRequest("GET", "/nginx/clientdeny", nil))
	if rec.Code != 403 {
		t.Fatalf("without a token: %d", rec.Code)
	}

	// Unset: the edge decides.
	if _, d := clientDenyFeed(t, b, ""); d.Mode != "enforce" {
		t.Errorf("the default: %+v", d)
	}
	SetEdgeClientDenyMode("log")

	// Nothing armed: a list, empty, and no name for it.
	if _, d := clientDenyFeed(t, b, ""); d.Mode != "log" || d.Set != "" || len(d.Country)+len(d.ASN)+len(d.Net) != 0 {
		t.Errorf("nothing armed: %+v", d)
	}
	if raw, _ := clientDenyFeed(t, b, "?set=&mode=log"); raw["same"] != true {
		t.Errorf("held already: %v", raw)
	}
	// A challenge is no deny: the same empty set.
	SetFingerprintPolicies([]FingerprintPolicy{{ID: "GR", Kind: "country", Action: "challenge_v2"}, {ID: "0a0b0c0d", Action: "deny"}})
	if raw, _ := clientDenyFeed(t, b, "?set=&mode=log"); raw["same"] != true {
		t.Errorf("a challenge and a fingerprint deny: %v", raw)
	}

	arm := []FingerprintPolicy{{ID: "RU", Kind: "country", Action: "deny", ExpiresAt: time.Now().Add(time.Hour)}, {ID: "192.0.2.1", Kind: "ip", Action: "deny"}}
	SetFingerprintPolicies(arm)
	_, d := clientDenyFeed(t, b, "?set=&mode=log")
	if d.Set == "" || len(d.Country) != 1 || len(d.Net) != 1 || clientDenySet() != d.Set {
		t.Fatalf("armed: %+v, a decision says %q", d, clientDenySet())
	}
	held := "?mode=log&set=" + url.QueryEscape(d.Set)
	SetFingerprintPolicies([]FingerprintPolicy{arm[1], arm[0]}) // the next pull, in another order
	if raw, _ := clientDenyFeed(t, b, held); raw["same"] != true {
		t.Errorf("the same denies pulled again: %v", raw)
	}

	SetEdgeClientDenyMode("Enforce")
	if _, e := clientDenyFeed(t, b, held); e.Mode != "enforce" || e.Set != d.Set || len(e.Net) != 1 {
		t.Errorf("a new mode must reach a worker that holds the set: %+v", e)
	}
	if clientDenySet() != "" {
		t.Error("nothing to compare in enforce, yet the decision names a set")
	}
	SetEdgeClientDenyMode("off")
	if _, e := clientDenyFeed(t, b, held); e.Mode != "off" || len(e.Net) != 0 {
		t.Errorf("off: %+v", e)
	}
	SetEdgeClientDenyMode("yes") // unknown: compares only
	if _, e := clientDenyFeed(t, b, ""); e.Mode != "log" {
		t.Errorf("an unknown mode: %+v", e)
	}

	ConfigureFingerprintPolicyEnforcement(false, nil)
	if _, e := clientDenyFeed(t, b, held); e.Set != "" || len(e.Country)+len(e.Net) != 0 {
		t.Errorf("FP_POLICY = 0: %+v", e)
	}
	ConfigureFingerprintPolicyEnforcement(true, nil)
	if _, e := clientDenyFeed(t, b, ""); e.Set != d.Set {
		t.Errorf("FP_POLICY = 1 again: %+v", e)
	}

	SetEdgeClientDenyMode("enforce")
	b.hostBypassFunc = func(string) bool { return false }
	if _, e := clientDenyFeed(t, b, ""); e.Mode != "off" || len(e.Net) != 0 {
		t.Errorf("a host bypass the edge cannot see: %+v", e)
	}
}

// A decision names the set it was made with, whoever the client is.
func TestDecisionNamesTheDenySet(t *testing.T) {
	resetClientDeny(t)
	b := NewNginxBridge("/tmp/clientdeny-test3.sock", "tok", time.Minute, time.Minute)
	SetEdgeClientDenyMode("log")
	decide := func(country string) map[string]any {
		req := httptest.NewRequest("GET", "/nginx/decision?ip=203.0.113.77&host=shop.example.com&uri=/&method=GET&country="+country, nil)
		req.Header.Set("X-CFM-Token", "tok")
		rec := httptest.NewRecorder()
		b.handleDecision(rec, req)
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := decide("RU"); out["policy_set"] != nil {
		t.Errorf("nothing armed: %v", out)
	}
	SetFingerprintPolicies([]FingerprintPolicy{{ID: "RU", Kind: "country", Action: "deny"}})
	if out := decide("RU"); out["policy_set"] != clientDenySet() || out["policy_deny"] != true {
		t.Errorf("denied: %v", out)
	}
	if out := decide("GR"); out["policy_set"] != clientDenySet() || out["policy_deny"] != nil {
		t.Errorf("not denied: %v", out)
	}
	SetEdgeClientDenyMode("enforce")
	if out := decide("GR"); out["policy_set"] != nil {
		t.Errorf("enforce: %v", out)
	}
}

// Until the first pull after the daemon's start the store is empty because
// nobody filled it: never served as "none armed".
func TestClientDenyFeedBeforeTheFirstPull(t *testing.T) {
	resetClientDeny(t)
	b := NewNginxBridge("/tmp/clientdeny-test4.sock", "tok", time.Minute, time.Minute)
	fpPolicies.mu.Lock()
	fpPolicies.lastSet = time.Time{}
	fpPolicies.mu.Unlock()
	for _, q := range []string{"", "?set=&mode=enforce"} {
		if raw, _ := clientDenyFeed(t, b, q); raw["wait"] != true || raw["set"] != nil || raw["same"] != nil {
			t.Errorf("before the first pull%s: %v", q, raw)
		}
	}
	SetEdgeClientDenyMode("off")
	if raw, d := clientDenyFeed(t, b, ""); raw["wait"] != nil || d.Mode != "off" {
		t.Errorf("off: %v", raw)
	}
	SetEdgeClientDenyMode("log")
	ConfigureFingerprintPolicyEnforcement(false, nil)
	if raw, _ := clientDenyFeed(t, b, ""); raw["wait"] != nil {
		t.Errorf("FP_POLICY = 0: %v", raw)
	}
	ConfigureFingerprintPolicyEnforcement(true, nil)
	SetFingerprintPolicies(nil)
	if raw, d := clientDenyFeed(t, b, ""); raw["wait"] != nil || d.Mode != "log" {
		t.Errorf("a pull with nothing in it: %v", raw)
	}
}
