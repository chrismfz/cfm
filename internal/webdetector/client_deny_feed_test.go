package webdetector

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgetables"
)

func resetClientDeny(t *testing.T) {
	t.Helper()
	resetFPPolicies(t)
	SetEdgeClientDenyMode("")
	t.Cleanup(func() { SetEdgeClientDenyMode("") })
}

func clientDenyList(b *NginxBridge) edgetables.Denies {
	if d := edgeLists(b).Denies; d != nil {
		return *d
	}
	return edgetables.Denies{}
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
		d := clientDenyList(b)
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

func TestClientDenyModes(t *testing.T) {
	resetClientDeny(t)
	SetFingerprintPolicies([]FingerprintPolicy{
		{ID: "GR", Kind: "country", Action: "challenge_v2"}, {ID: "0a0b0c0d", Action: "deny"}, // neither is a client deny
		{ID: "RU", Kind: "country", Action: "deny", ExpiresAt: time.Now().Add(time.Hour)}, {ID: "192.0.2.1", Kind: "ip", Action: "deny"},
	})
	b := NewNginxBridge("/tmp/clientdeny-test2.sock", "tok", time.Minute, time.Minute)
	check := func(name string, mode edgetables.Mode, country, net int) {
		t.Helper()
		if d := clientDenyList(b); d.Mode != mode || len(d.Country) != country || len(d.ASN) != 0 || len(d.Net) != net {
			t.Errorf("%s: %+v", name, d)
		}
	}
	check("the default: the edge decides", edgetables.Enforce, 1, 1)
	SetEdgeClientDenyMode("log")
	check("log", edgetables.Log, 1, 1)
	SetEdgeClientDenyMode("yes") // unknown: the daemon decides
	check("an unknown mode", edgetables.Log, 1, 1)
	SetEdgeClientDenyMode("off")
	check("off", edgetables.Off, 0, 0)
	SetEdgeClientDenyMode("Enforce")
	ConfigureFingerprintPolicyEnforcement(false, nil)
	check("FP_POLICY = 0", edgetables.Enforce, 0, 0)
	ConfigureFingerprintPolicyEnforcement(true, nil)
	check("FP_POLICY = 1 again", edgetables.Enforce, 1, 1)
	b.hostBypassFunc = func(string) bool { return false }
	check("a host bypass the edge cannot see", edgetables.Off, 0, 0)
}

// Until the first pull after the daemon's start the store is empty because
// nobody filled it: never listed as "none armed".
func TestClientDenyBeforeTheFirstPull(t *testing.T) {
	resetClientDeny(t)
	b := NewNginxBridge("/tmp/clientdeny-test4.sock", "tok", time.Minute, time.Minute)
	fpPolicies.mu.Lock()
	fpPolicies.lastSet = time.Time{}
	fpPolicies.mu.Unlock()
	if l := edgeLists(b); l.Denies != nil || l.Policies != nil {
		t.Errorf("before the first pull: %+v %+v", l.Denies, l.Policies)
	}
	SetFingerprintPolicies(nil)
	if l := edgeLists(b); l.Denies == nil || l.Policies == nil {
		t.Error("a pull with nothing in it is a list")
	}
}

// The decision says that a client deny is what refuses: the edge logs it as
// cfm_block_policy, which the 403 counters skip, in every mode of the edge's own match.
func TestDecisionSaysPolicyDeny(t *testing.T) {
	resetClientDeny(t)
	b := NewNginxBridge("/tmp/clientdeny-test3.sock", "tok", time.Minute, time.Minute)
	SetFingerprintPolicies([]FingerprintPolicy{{ID: "RU", Kind: "country", Action: "deny"}})
	for _, mode := range []string{"enforce", "log", "off"} {
		SetEdgeClientDenyMode(mode)
		for country, want := range map[string]any{"RU": true, "GR": nil} {
			req := httptest.NewRequest("GET", "/nginx/decision?ip=203.0.113.77&host=shop.example.com&uri=/&method=GET&country="+country, nil)
			req.Header.Set("X-CFM-Token", "tok")
			rec := httptest.NewRecorder()
			b.handleDecision(rec, req)
			var out map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if out["policy_deny"] != want || (out["ip_action"] == "block") != (want != nil) {
				t.Errorf("%s, %s: %v", mode, country, out)
			}
		}
	}
}
