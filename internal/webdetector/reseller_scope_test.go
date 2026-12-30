package webdetector

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// ritaScope is the token of cpanelFixture's reseller: alice's, bob's and her own.
var ritaScope = []string{"a.gr", "www.a.gr", "b.gr", "www.b.gr", "rita.gr", "www.rita.gr"}

// A reseller's excludes on one customer's site leave the others' room alone,
// though each entry records the reseller's whole token as its scope_hosts.
func TestResellerExcludesDoNotUseUpACustomersRoom(t *testing.T) {
	cpanelFixture(t)
	e := newTenantWAFEngine(t)
	add := func(q string, hosts ...string) int {
		rr := httptest.NewRecorder()
		e.handleWAFExcludeAdd(rr, scopedReq("POST", "/api/v1/waf/exclude/add?ttl=24h&"+q, hosts...))
		return rr.Code
	}
	var ids []int
	for _, r := range WAFRules() {
		if !WAFFamilyKeptForTenant(r.ReasonFamily) && r.ID < 1000 {
			ids = append(ids, r.ID)
		}
	}
	if len(ids) <= scopedWAFRuleExcludeMax {
		t.Fatalf("only %d rules to exclude", len(ids))
	}
	for _, id := range ids[:scopedWAFRuleExcludeMax] {
		if code := add("type=host&value=b.gr&rule_ids="+itoa(id), ritaScope...); code != http.StatusOK {
			t.Fatalf("reseller, rule %d on bob's site: %d", id, code)
		}
	}
	if code := add("type=host&value=a.gr&rule_ids=402", "a.gr", "www.a.gr"); code != http.StatusOK {
		t.Errorf("alice, with none of her own: %d", code)
	}
	if code := add("type=host&value=b.gr&rule_ids="+itoa(ids[scopedWAFRuleExcludeMax]), "b.gr", "www.b.gr"); code != http.StatusTooManyRequests {
		t.Errorf("bob, whose site is full: %d", code)
	}
	// The reseller's room is that of the accounts together.
	if code := add("type=host&value=rita.gr&rule_ids=402", ritaScope...); code != http.StatusOK {
		t.Errorf("reseller on their own site: %d", code)
	}
}

// "All my sites" from a login over several accounts would be every customer's.
func TestPathExcludeOverSeveralAccountsNamesItsSites(t *testing.T) {
	cpanelFixture(t)
	for _, tc := range []struct {
		name, query string
		hosts       []string
		add         bool
		want        int
	}{
		{"account, its sites", "", []string{"a.gr", "www.a.gr"}, true, 0},
		{"reseller, none named", "", ritaScope, true, http.StatusBadRequest},
		{"reseller, one named", "?scope_hosts=b.gr", ritaScope, true, 0},
		{"reseller, another's", "?scope_hosts=z.gr", ritaScope, true, http.StatusForbidden},
		{"reseller, removing", "", ritaScope, false, 0},
	} {
		if _, code, msg := challengePathExcludeScope(scopedReq("POST", "/x"+tc.query, tc.hosts...), tc.add); code != tc.want {
			t.Errorf("%s: %d %q, want %d", tc.name, code, msg, tc.want)
		}
	}
}

func TestChallengeVhostActiveListsTheCallersOwn(t *testing.T) {
	e := newPathExcludeEngine(t)
	for _, h := range []string{"a.gr", "z.gr"} {
		e.ManualChallengeVhost(h, time.Hour, "test")
	}
	rr := httptest.NewRecorder()
	e.handleChallengeVhostActive(rr, scopedReq("GET", "/api/v1/challenge/vhost/active", ritaScope...))
	var out struct {
		Rows []struct {
			Host   string `json:"host"`
			Manual bool   `json:"manual_active"`
		} `json:"rows"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil || rr.Code != http.StatusOK {
		t.Fatalf("%d %v %s", rr.Code, err, rr.Body)
	}
	// The arm on a.gr covers www.a.gr; z.gr is another account's.
	var hosts []string
	for _, r := range out.Rows {
		if r.Manual {
			hosts = append(hosts, r.Host)
		}
	}
	if got := strings.Join(hosts, " "); got != "a.gr www.a.gr" {
		t.Errorf("rows %q", got)
	}
	rr = httptest.NewRecorder()
	e.handleChallengeVhostActive(rr, scopedReq("GET", "/api/v1/challenge/vhost/active"))
	if strings.Contains(rr.Body.String(), ".gr") {
		t.Errorf("a token with no vhost sees %s", rr.Body)
	}
}

func TestClipHosts(t *testing.T) {
	in := []string{"a", "b", "c", "d", "e", "f", "g"}
	if got := strings.Join(clipHosts(in), " "); got != "a b c d e …(+2)" || in[5] != "f" {
		t.Errorf("clipHosts = %q, input now %v", got, in)
	}
}
