package webdetector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ritaScope is the token of cpanelFixture's reseller: alice's, bob's and her own.
var ritaScope = []string{"a.gr", "www.a.gr", "b.gr", "www.b.gr", "rita.gr", "www.rita.gr"}

// A reseller's excludes on one customer's site leave the others' room alone.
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

// Every way a vhost can be under a challenge has to reach a cPanel page: this
// list is all it has.
func TestChallengeVhostActiveListsTheCallersOwn(t *testing.T) {
	e := newPathExcludeEngine(t)
	e.ManualChallengeVhost("a.gr", time.Hour, "test")
	e.ManualChallengeVhost("z.gr", time.Hour, "test") // another account's
	e.ManualChallengeVhost("*.shop.gr", time.Hour, "test")
	e.chalAPI.RecordVhostAuto("b.gr", true, SuspiciousRow{Host: "b.gr"}, 0.7, 0.6, time.Hour)
	e.cfg.UnderAttack, e.attack = true, newUnderAttackTracker()
	e.SetVhostAttackOverride("rita.gr", true, time.Now(), time.Hour)

	list := func(hosts ...string) string {
		rr := httptest.NewRecorder()
		e.handleChallengeVhostActive(rr, scopedReq("GET", "/api/v1/challenge/vhost/active", hosts...))
		var out struct {
			Rows []struct {
				Host   string `json:"host"`
				Manual bool   `json:"manual_active"`
				Auto   bool   `json:"auto_active"`
				State  string `json:"state"`
			} `json:"rows"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil || rr.Code != http.StatusOK || out.Rows == nil {
			t.Fatalf("%d %v %s", rr.Code, err, rr.Body)
		}
		var got []string
		for _, r := range out.Rows {
			why := r.State
			if r.Manual {
				why = "manual"
			} else if r.Auto {
				why = "auto"
			}
			got = append(got, r.Host+"="+why)
		}
		return strings.Join(got, " ")
	}
	// The arm on a.gr covers www.a.gr; quiet.gr has nothing on.
	if got, want := list(append(ritaScope, "quiet.gr")...), "a.gr=manual b.gr=auto rita.gr=under_attack www.a.gr=manual"; got != want {
		t.Errorf("rows %q, want %q", got, want)
	}
	if got := list("*.shop.gr"); got != "*.shop.gr=manual" {
		t.Errorf("a token holding a wildcard: %q", got)
	}
	if got := list(); got != "" {
		t.Errorf("a token with no vhost: %q", got)
	}
}

func TestClipHosts(t *testing.T) {
	in := []string{"a", "b", "c", "d", "e", "f", "g"}
	if got := strings.Join(clipHosts(in), " "); got != "a b c d e …(+2)" || in[5] != "f" {
		t.Errorf("clipHosts = %q, input now %v", got, in)
	}
}

// A host entry covers a host its scope takes AND its value matches: dropping
// the scope hosts the value can never match changes no answer, and keeps one
// entry from carrying a reseller's every host to the edge.
func TestHostExcludeKeepsOnlyTheScopeItCanApplyTo(t *testing.T) {
	scope := scopeSet("a.gr", "www.a.gr", "shop.a.gr", "b.gr", "*.c.gr")
	hosts := []string{"a.gr", "www.a.gr", "shop.a.gr", "www.shop.a.gr", "new.a.gr", "b.gr", "www.b.gr", "x.c.gr", "c.gr", "z.gr"}
	for _, value := range []string{"a.gr", "www.a.gr", "shop.a.gr", "b.gr", "www.b.gr", "x.c.gr", "*.a.gr", "*.c.gr"} {
		s := newExcludeStore(filepath.Join(t.TempDir(), "x.json"))
		if !s.AddEntry("host", value, scope, nil, excludeOpts{}) {
			t.Fatalf("add %s", value)
		}
		full := compiledExcludeEntry{Type: "host", Scope: compileScopeMatcher(scopeMapToHosts(scope)), Value: compileValueMatcher("host", value),
			waf: newWAFExcludeMatcher(excludeEntry{Type: "host", Value: value, ScopeHosts: scopeMapToHosts(scope)})}
		for _, h := range hosts {
			if got, want := s.MatchWAF(h, "/"), full.wafCovers(h, "/"); got != want {
				t.Errorf("%s on %s: %v, with the whole scope %v", value, h, got, want)
			}
			if got, want := s.MatchChallenge(h), full.challengeHostCovers(h); got != want {
				t.Errorf("challenge %s on %s: %v, with the whole scope %v", value, h, got, want)
			}
		}
		if value == "b.gr" {
			if got := strings.Join(s.List()[0].ScopeHosts, " "); got != "*.c.gr b.gr" {
				t.Errorf("b.gr stored with scope %q", got)
			}
		}
		if !s.Remove("host", value, scope) || len(s.List()) != 0 {
			t.Errorf("%s: not removed by the same call that added it", value)
		}
	}
	// The value matches nothing in the scope: never stored as a global entry.
	if got := scopeHostsForValue("z.gr", []string{"a.gr"}); len(got) != 1 {
		t.Errorf("scope emptied: %v", got)
	}
}

// Each site's history is read by that site's owner: a path entry a reseller
// puts on several must not name one customer's site to another.
func TestTenantExcludeHistoryNamesOnlyItsOwnSite(t *testing.T) {
	e := newTenantWAFEngine(t)
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "h.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Close()
	e.history = hs
	var mailed TenantPolicyEvent
	SetTenantPolicySink(func(ev TenantPolicyEvent) { mailed = ev })
	defer SetTenantPolicySink(nil)
	e.recordTenantWAFExclude(TenantPolicyEvent{Action: "add", Hosts: []string{"a.gr", "b.gr"}, Type: "path", Value: "/x", RuleIDs: []int{402}})
	for own, other := range map[string]string{"a.gr": "b.gr", "b.gr": "a.gr"} {
		rows, err := hs.QueryEvents(own, "", "waf_exclude_change", 10)
		if err != nil || len(rows) != 1 {
			t.Fatalf("%s: %d rows, %v", own, len(rows), err)
		}
		if raw, _ := json.Marshal(rows[0]); !strings.Contains(string(raw), own) || strings.Contains(string(raw), other) {
			t.Errorf("%s's row: %s", own, raw)
		}
	}
	if !strings.Contains(mailed.Summary(), "a.gr, b.gr") {
		t.Errorf("the administrator's notice: %q", mailed.Summary())
	}
}

// Off cPanel there are no account files to count by: the issuer's word counts.
func TestScopeAccountsSaidByTheIssuer(t *testing.T) {
	said := func(n int, hosts ...string) *http.Request {
		r := scopedReq("POST", "/x", hosts...)
		return r.WithContext(context.WithValue(r.Context(), CtxScopeAccountsKey{}, n))
	}
	if _, code, _ := challengePathExcludeScope(said(2, "one.gr", "two.gr"), true); code != http.StatusBadRequest {
		t.Errorf("two accounts, no site named: %d", code)
	}
	if _, code, msg := challengePathExcludeScope(said(1, "one.gr", "two.gr"), true); code != 0 {
		t.Errorf("one account: %d %s", code, msg)
	}
	e := newTenantWAFEngine(t)
	add := func(n int, host string, id int) int {
		rr := httptest.NewRecorder()
		r := said(n, "one.gr", "two.gr")
		r.URL.RawQuery = "ttl=24h&type=host&value=" + host + "&rule_ids=" + itoa(id)
		e.handleWAFExcludeAdd(rr, r)
		return rr.Code
	}
	var ids []int
	for _, r := range WAFRules() {
		if !WAFFamilyKeptForTenant(r.ReasonFamily) && r.ID < 1000 {
			ids = append(ids, r.ID)
		}
	}
	for _, id := range ids[:scopedWAFRuleExcludeMax] {
		if code := add(2, "one.gr", id); code != http.StatusOK {
			t.Fatalf("rule %d: %d", id, code)
		}
	}
	if code := add(1, "two.gr", ids[0]); code != http.StatusTooManyRequests {
		t.Errorf("one account over its limit: %d", code)
	}
	if code := add(2, "two.gr", ids[0]); code != http.StatusOK {
		t.Errorf("the second account's room: %d", code)
	}
}
